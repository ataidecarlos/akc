//! SQLite-backed encrypted secret store for the akc server.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use hmac::{Hmac, Mac};
use rand::RngCore;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::config::read_key_file;
use crate::crypto::{self, KdfParams};

type HmacSha256 = Hmac<Sha256>;

const SALT_LEN: usize = 32;
const DEK_LEN: usize = 32;
const SCHEMA_VERSION: i64 = 1;

pub struct Db {
    conn: Connection,
    dek: Zeroizing<[u8; DEK_LEN]>,
    name_key: Zeroizing<[u8; 32]>,
}

impl Db {
    pub fn open(path: &Path, master_key: &str) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("cannot create database directory {}", parent.display())
            })?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("cannot open database {}", path.display()))?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS meta (
                 key TEXT PRIMARY KEY,
                 value BLOB NOT NULL
             );
             CREATE TABLE IF NOT EXISTS secrets (
                 name_id BLOB PRIMARY KEY,
                 name_ct BLOB NOT NULL,
                 value_ct BLOB NOT NULL,
                 created_at TEXT NOT NULL,
                 updated_at TEXT NOT NULL,
                 revision INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS secret_history (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 name_id BLOB NOT NULL,
                 name_ct BLOB NOT NULL,
                 value_ct BLOB NOT NULL,
                 action TEXT NOT NULL CHECK (action IN ('set', 'delete')),
                 changed_at TEXT NOT NULL,
                 revision INTEGER NOT NULL
             );",
        )?;

        let (salt, wrapped) = match meta_get(&conn, "kdf_salt")? {
            Some(salt) => {
                let wrapped = meta_get(&conn, "wrapped_dek")?
                    .context("database is missing its wrapped data key")?;
                ensure!(
                    salt.len() == SALT_LEN,
                    "database has an invalid key derivation salt"
                );
                (salt, wrapped)
            }
            None => {
                let mut salt = vec![0u8; SALT_LEN];
                rand::rngs::OsRng.fill_bytes(&mut salt);
                let mut dek = [0u8; DEK_LEN];
                rand::rngs::OsRng.fill_bytes(&mut dek);
                let mut kek = crypto::derive_key(master_key, &salt, &KdfParams::DEFAULT)?;
                let wrapped = crypto::seal(&kek, &dek, b"akc:dek:v1")?;
                zeroize::Zeroize::zeroize(&mut kek);
                let tx = conn.unchecked_transaction()?;
                meta_set(&tx, "kdf_salt", &salt)?;
                meta_set(&tx, "wrapped_dek", &wrapped)?;
                meta_set(&tx, "schema_version", &SCHEMA_VERSION.to_le_bytes())?;
                tx.commit()?;
                (salt, wrapped)
            }
        };

        let mut kek = crypto::derive_key(master_key, &salt, &KdfParams::DEFAULT)?;
        let dek_bytes = crypto::open(&kek, &wrapped, b"akc:dek:v1")
            .map_err(|_| anyhow::anyhow!("wrong master key or corrupted database"))?;
        zeroize::Zeroize::zeroize(&mut kek);
        ensure!(
            dek_bytes.len() == DEK_LEN,
            "database data key has an invalid length"
        );
        let mut dek = Zeroizing::new([0u8; DEK_LEN]);
        dek.copy_from_slice(&dek_bytes);

        let mut hasher = Sha256::new();
        hasher.update(*dek);
        hasher.update(b"akc:name-key:v1");
        let digest = hasher.finalize();
        let mut name_key = Zeroizing::new([0u8; 32]);
        name_key.copy_from_slice(&digest);

        Ok(Db {
            conn,
            dek,
            name_key,
        })
    }

    pub fn list_names(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare("SELECT name_id, name_ct FROM secrets")?;
        let rows: Vec<(Vec<u8>, Vec<u8>)> = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?;
        let mut names = Vec::with_capacity(rows.len());
        for (name_id, name_ct) in rows {
            names.push(self.open_name(&name_id, &name_ct)?);
        }
        names.sort();
        Ok(names)
    }

    pub fn get(&self, name: &str) -> Result<Option<String>> {
        let name_id = self.name_id(name);
        let value_ct: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT value_ct FROM secrets WHERE name_id = ?1",
                params![&name_id[..]],
                |row| row.get(0),
            )
            .optional()?;
        match value_ct {
            Some(value_ct) => Ok(Some(self.open_value(&name_id, &value_ct)?)),
            None => Ok(None),
        }
    }

    pub fn set(&mut self, name: &str, value: &str) -> Result<()> {
        ensure!(!name.is_empty(), "secret name must not be empty");
        let name_id = self.name_id(name);
        let name_ct = self.seal_name(&name_id, name)?;
        let value_ct = self.seal_value(&name_id, value)?;
        let now = now();
        let tx = self.conn.transaction()?;
        let revision: i64 = tx.query_row(
            "SELECT COALESCE(MAX(revision), 0) + 1 FROM secret_history",
            [],
            |row| row.get(0),
        )?;
        tx.execute(
            "INSERT INTO secrets (name_id, name_ct, value_ct, created_at, updated_at, revision)
             VALUES (?1, ?2, ?3, ?4, ?4, ?5)
             ON CONFLICT(name_id) DO UPDATE SET
                 name_ct = excluded.name_ct,
                 value_ct = excluded.value_ct,
                 updated_at = excluded.updated_at,
                 revision = excluded.revision",
            params![&name_id[..], &name_ct, &value_ct, &now, revision],
        )?;
        tx.execute(
            "INSERT INTO secret_history (name_id, name_ct, value_ct, action, changed_at, revision)
             VALUES (?1, ?2, ?3, 'set', ?4, ?5)",
            params![&name_id[..], &name_ct, &value_ct, &now, revision],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn delete_many(&mut self, names: &[String]) -> Result<()> {
        ensure!(!names.is_empty(), "no secret name given");
        let targets: Vec<(String, [u8; 32])> = names
            .iter()
            .map(|name| (name.clone(), self.name_id(name)))
            .collect();
        let tx = self.conn.transaction()?;
        for (name, name_id) in targets {
            let existing: Option<(Vec<u8>, Vec<u8>)> = tx
                .query_row(
                    "SELECT name_ct, value_ct FROM secrets WHERE name_id = ?1",
                    params![&name_id[..]],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            let Some((name_ct, value_ct)) = existing else {
                bail!("key not found: {name}");
            };
            let now = now();
            let revision: i64 = tx.query_row(
                "SELECT COALESCE(MAX(revision), 0) + 1 FROM secret_history",
                [],
                |row| row.get(0),
            )?;
            tx.execute(
                "INSERT INTO secret_history (name_id, name_ct, value_ct, action, changed_at, revision)
                 VALUES (?1, ?2, ?3, 'delete', ?4, ?5)",
                params![&name_id[..], &name_ct, &value_ct, &now, revision],
            )?;
            tx.execute(
                "DELETE FROM secrets WHERE name_id = ?1",
                params![&name_id[..]],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn count(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM secrets", [], |row| row.get(0))?)
    }

    fn name_id(&self, name: &str) -> [u8; 32] {
        let mut mac =
            HmacSha256::new_from_slice(&*self.name_key).expect("HMAC accepts any key length");
        mac.update(name.as_bytes());
        let digest = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    fn name_aad(name_id: &[u8; 32]) -> Vec<u8> {
        let mut aad = b"akc:name:v1".to_vec();
        aad.extend_from_slice(name_id);
        aad
    }

    fn value_aad(name_id: &[u8; 32]) -> Vec<u8> {
        let mut aad = b"akc:value:v1".to_vec();
        aad.extend_from_slice(name_id);
        aad
    }

    fn seal_name(&self, name_id: &[u8; 32], name: &str) -> Result<Vec<u8>> {
        crypto::seal(&self.dek, name.as_bytes(), &Self::name_aad(name_id))
    }

    fn open_name(&self, name_id: &[u8], name_ct: &[u8]) -> Result<String> {
        let id: [u8; 32] = name_id
            .try_into()
            .map_err(|_| anyhow::anyhow!("stored name id has an invalid length"))?;
        let plaintext = crypto::open(&self.dek, name_ct, &Self::name_aad(&id))?;
        String::from_utf8(plaintext).context("stored secret name is not valid UTF-8")
    }

    fn seal_value(&self, name_id: &[u8; 32], value: &str) -> Result<Vec<u8>> {
        crypto::seal(&self.dek, value.as_bytes(), &Self::value_aad(name_id))
    }

    fn open_value(&self, name_id: &[u8; 32], value_ct: &[u8]) -> Result<String> {
        let plaintext = crypto::open(&self.dek, value_ct, &Self::value_aad(name_id))?;
        String::from_utf8(plaintext).context("stored secret value is not valid UTF-8")
    }
}

/// Import a legacy single-file akc vault into the database. Returns the number
/// of secrets imported.
pub fn import_vault(db: &mut Db, vault_path: &Path, key_file: &Path) -> Result<usize> {
    let master = read_key_file(key_file)?;
    let bytes = std::fs::read(vault_path)
        .with_context(|| format!("cannot read vault {}", vault_path.display()))?;
    let plaintext = crypto::decrypt_payload(&bytes, &master)
        .with_context(|| format!("cannot decrypt vault {}", vault_path.display()))?;
    let store: serde_json::Value =
        serde_json::from_slice(&plaintext).context("vault does not contain a valid akc store")?;
    ensure!(
        store.get("version").and_then(|v| v.as_u64()) == Some(1),
        "unsupported vault format version"
    );
    let secrets = store
        .get("secrets")
        .and_then(|v| v.as_object())
        .context("vault is missing its secrets object")?;
    for (name, value) in secrets {
        let value = value
            .as_str()
            .context("vault contains a non-string secret value")?;
        db.set(name, value)
            .with_context(|| format!("cannot import secret `{name}`"))?;
    }
    Ok(secrets.len())
}

fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn meta_get(conn: &Connection, key: &str) -> Result<Option<Vec<u8>>> {
    Ok(conn
        .query_row(
            "SELECT value FROM meta WHERE key = ?1",
            params![key],
            |row| row.get(0),
        )
        .optional()?)
}

fn meta_set(conn: &Connection, key: &str, value: &[u8]) -> Result<()> {
    conn.execute(
        "INSERT INTO meta (key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )?;
    Ok(())
}

/// Make a temporary database path for tests.
#[cfg(test)]
fn temp_path(tag: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    std::env::temp_dir().join(format!(
        "akc-db-{tag}-{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cleanup(path: &Path) {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
    }

    #[test]
    fn set_get_list_delete_roundtrip() {
        let path = temp_path("crud");
        let mut db = Db::open(&path, "master-pass").unwrap();
        db.set("alpha", "one").unwrap();
        db.set("zeta", "two").unwrap();
        db.set("alpha", "updated").unwrap();
        assert_eq!(db.get("alpha").unwrap().as_deref(), Some("updated"));
        assert_eq!(db.get("zeta").unwrap().as_deref(), Some("two"));
        assert_eq!(db.get("missing").unwrap(), None);
        assert_eq!(db.list_names().unwrap(), vec!["alpha", "zeta"]);
        db.delete_many(&["alpha".to_string()]).unwrap();
        assert_eq!(db.get("alpha").unwrap(), None);
        assert_eq!(db.list_names().unwrap(), vec!["zeta"]);
        cleanup(&path);
    }

    #[test]
    fn database_is_encrypted_at_rest() {
        let path = temp_path("encrypted");
        let mut db = Db::open(&path, "master-pass").unwrap();
        db.set("SUPER_NAME", "SUPER_SECRET_VALUE").unwrap();
        drop(db);
        for suffix in ["", "-wal", "-shm"] {
            let bytes = std::fs::read(format!("{}{suffix}", path.display())).unwrap_or_default();
            assert!(
                !bytes.windows(10).any(|w| w == b"SUPER_NAME"),
                "plaintext name in database{suffix}"
            );
            assert!(
                !bytes.windows(17).any(|w| w == b"SUPER_SECRET_VALUE"),
                "plaintext value in database{suffix}"
            );
        }
        cleanup(&path);
    }

    #[test]
    fn wrong_master_key_is_rejected() {
        let path = temp_path("wrongkey");
        let mut db = Db::open(&path, "right").unwrap();
        db.set("a", "b").unwrap();
        drop(db);
        let err = Db::open(&path, "wrong").err().unwrap().to_string();
        assert!(err.contains("wrong master key"), "{err}");
        cleanup(&path);
    }

    #[test]
    fn delete_of_a_missing_name_removes_nothing() {
        let path = temp_path("atomic-delete");
        let mut db = Db::open(&path, "master-pass").unwrap();
        db.set("keep", "me").unwrap();
        let err = db
            .delete_many(&["keep".to_string(), "absent".to_string()])
            .unwrap_err()
            .to_string();
        assert!(err.contains("key not found: absent"), "{err}");
        assert_eq!(db.get("keep").unwrap().as_deref(), Some("me"));
        cleanup(&path);
    }

    #[test]
    fn history_records_sets_and_deletes() {
        let path = temp_path("history");
        let mut db = Db::open(&path, "master-pass").unwrap();
        db.set("a", "1").unwrap();
        db.set("a", "2").unwrap();
        db.delete_many(&["a".to_string()]).unwrap();
        let count: i64 = db
            .conn
            .query_row("SELECT COUNT(*) FROM secret_history", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 3);
        cleanup(&path);
    }

    #[test]
    fn import_vault_reads_a_legacy_store() {
        // Build a legacy container directly, the same format akc 5 writes.
        let dir = temp_path("import");
        std::fs::create_dir_all(&dir).unwrap();
        let vault = dir.join("old.akc");
        let key = dir.join("master.key");
        std::fs::write(&key, "master-pass\n").unwrap();
        let payload = serde_json::json!({
            "version": 1,
            "secrets": { "github": "token-123", "smb": "pass-456" }
        })
        .to_string();
        let encrypted = crypto::encrypt_payload_with_params(
            payload.as_bytes(),
            "master-pass",
            KdfParams::DEFAULT,
        )
        .unwrap();
        std::fs::write(&vault, encrypted).unwrap();

        let db_path = dir.join("akc.db");
        let mut db = Db::open(&db_path, "master-pass").unwrap();
        let count = import_vault(&mut db, &vault, &key).unwrap();
        assert_eq!(count, 2);
        assert_eq!(db.get("github").unwrap().as_deref(), Some("token-123"));
        assert_eq!(db.get("smb").unwrap().as_deref(), Some("pass-456"));
        drop(db);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
