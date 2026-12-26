//! SQLite-backed encrypted secret store for the akc server.

use std::fmt;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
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
const SCHEMA_VERSION: i64 = 2;

/// Typed error so the HTTP layer does not have to match error strings.
#[derive(Debug)]
pub struct KeyNotFound(pub String);

impl fmt::Display for KeyNotFound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "secret not found: {}", self.0)
    }
}

impl std::error::Error for KeyNotFound {}

pub struct Db {
    conn: Connection,
    path: Option<std::path::PathBuf>,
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
             PRAGMA secure_delete=ON;",
        )?;
        harden_db_permissions(path);

        let has_meta = table_exists(&conn, "meta")?;
        let has_secrets = table_exists(&conn, "secrets")?;
        let has_history = table_exists(&conn, "secret_history")?;
        let fresh = !has_meta && !has_secrets && !has_history;

        if fresh {
            conn.execute_batch(
                "CREATE TABLE meta (
                     key TEXT PRIMARY KEY,
                     value BLOB NOT NULL
                 );
                 CREATE TABLE secrets (
                     name_id BLOB PRIMARY KEY,
                     name_ct BLOB NOT NULL,
                     value_ct BLOB NOT NULL,
                     created_at TEXT NOT NULL,
                     updated_at TEXT NOT NULL,
                     revision INTEGER NOT NULL
                 );",
            )?;
            let mut salt = vec![0u8; SALT_LEN];
            rand::rngs::OsRng.fill_bytes(&mut salt);
            let mut dek = Zeroizing::new([0u8; DEK_LEN]);
            rand::rngs::OsRng.fill_bytes(&mut *dek);
            let mut kek = crypto::derive_key(master_key, &salt, &KdfParams::DEFAULT)?;
            let wrapped = crypto::seal(&kek, &*dek, b"akc:dek:v1")?;
            zeroize::Zeroize::zeroize(&mut kek);
            let tx = conn.unchecked_transaction()?;
            meta_set(&tx, "kdf_salt", &salt)?;
            meta_set(&tx, "wrapped_dek", &wrapped)?;
            meta_set(&tx, "schema_version", &SCHEMA_VERSION.to_le_bytes())?;
            meta_set(&tx, "revision", &0i64.to_le_bytes())?;
            tx.commit()?;
        } else {
            ensure!(
                has_meta && has_secrets,
                "database is incomplete or corrupted: missing meta or secrets table"
            );
            let version = meta_i64(&conn, "schema_version")?
                .context("database is incomplete or corrupted: missing schema_version")?;
            ensure!(
                version >= 1,
                "database has an invalid schema version: {version}"
            );
            ensure!(
                version <= SCHEMA_VERSION,
                "database schema version {version} is newer than this build supports ({SCHEMA_VERSION})"
            );
            if version == 1 {
                migrate_v1_to_v2(&conn)?;
            }
        }

        let salt = meta_get(&conn, "kdf_salt")?
            .context("database is incomplete or corrupted: missing kdf_salt")?;
        let wrapped = meta_get(&conn, "wrapped_dek")?
            .context("database is incomplete or corrupted: missing wrapped_dek")?;
        ensure!(
            salt.len() == SALT_LEN,
            "database has an invalid key derivation salt"
        );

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
            path: Some(path.to_path_buf()),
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
        validate_name(name)?;
        let tx = self.conn.transaction()?;
        write_secret(&tx, &self.dek, &self.name_key, name, value)?;
        tx.commit()?;
        self.checkpoint()?;
        Ok(())
    }

    pub fn delete_many(&mut self, names: &[String]) -> Result<()> {
        ensure!(!names.is_empty(), "no secret name given");
        for name in names {
            validate_name(name)?;
        }
        let targets: Vec<(String, [u8; 32])> = names
            .iter()
            .map(|name| (name.clone(), self.name_id(name)))
            .collect();
        let tx = self.conn.transaction()?;
        for (name, name_id) in targets {
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM secrets WHERE name_id = ?1",
                    params![&name_id[..]],
                    |row| row.get(0),
                )
                .optional()?;
            if exists.is_none() {
                return Err(anyhow::Error::new(KeyNotFound(name)));
            }
            tx.execute(
                "DELETE FROM secrets WHERE name_id = ?1",
                params![&name_id[..]],
            )?;
        }
        tx.commit()?;
        self.checkpoint()?;
        Ok(())
    }

    pub fn count(&self) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM secrets", [], |row| row.get(0))?)
    }

    pub fn ping(&self) -> Result<()> {
        // Touch the schema and metadata so a damaged/missing table is not
        // reported as healthy by a trivial `SELECT 1`.
        self.conn
            .query_row("SELECT COUNT(*) FROM meta", [], |row| row.get::<_, i64>(0))?;
        self.conn
            .query_row("SELECT COUNT(*) FROM secrets", [], |row| {
                row.get::<_, i64>(0)
            })?;
        Ok(())
    }

    /// Return every secret as decrypted `(name, value)` pairs, sorted by name.
    pub fn export_entries(&self) -> Result<Vec<(String, String)>> {
        let names = self.list_names()?;
        let mut entries = Vec::with_capacity(names.len());
        for name in names {
            let value = self
                .get(&name)?
                .with_context(|| format!("secret disappeared during export: {name}"))?;
            entries.push((name, value));
        }
        Ok(entries)
    }

    /// Re-wrap the data key under a new master key. Secrets themselves are not
    /// re-encrypted, so this is fast and atomic.
    pub fn rekey(&mut self, new_master_key: &str) -> Result<()> {
        ensure!(
            !new_master_key.is_empty(),
            "new master key must not be empty"
        );
        let mut salt = vec![0u8; SALT_LEN];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let mut kek = crypto::derive_key(new_master_key, &salt, &KdfParams::DEFAULT)?;
        let wrapped = crypto::seal(&kek, &*self.dek, b"akc:dek:v1")?;
        zeroize::Zeroize::zeroize(&mut kek);
        let tx = self.conn.transaction()?;
        meta_set(&tx, "kdf_salt", &salt)?;
        meta_set(&tx, "wrapped_dek", &wrapped)?;
        tx.commit()?;
        self.checkpoint()?;
        Ok(())
    }

    /// Import a set of secrets atomically into an empty database.
    pub fn import_secrets(&mut self, entries: &[(String, String)]) -> Result<usize> {
        ensure!(
            self.count()? == 0,
            "database already contains secrets; import into a fresh database"
        );
        let tx = self.conn.transaction()?;
        for (name, value) in entries {
            validate_name(name)?;
            write_secret(&tx, &self.dek, &self.name_key, name, value)?;
        }
        tx.commit()?;
        self.checkpoint()?;
        Ok(entries.len())
    }

    fn checkpoint(&self) -> Result<()> {
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        if let Some(path) = self.path.as_deref() {
            harden_db_permissions(path);
        }
        Ok(())
    }

    fn name_id(&self, name: &str) -> [u8; 32] {
        name_id_with(&self.name_key, name)
    }

    fn open_name(&self, name_id: &[u8], name_ct: &[u8]) -> Result<String> {
        let id: [u8; 32] = name_id
            .try_into()
            .map_err(|_| anyhow::anyhow!("stored name id has an invalid length"))?;
        let plaintext = crypto::open(&self.dek, name_ct, &name_aad(&id))?;
        String::from_utf8(plaintext).context("stored secret name is not valid UTF-8")
    }

    fn open_value(&self, name_id: &[u8; 32], value_ct: &[u8]) -> Result<String> {
        let plaintext = crypto::open(&self.dek, value_ct, &value_aad(name_id))?;
        String::from_utf8(plaintext).context("stored secret value is not valid UTF-8")
    }
}

pub fn validate_name(name: &str) -> Result<()> {
    ensure!(!name.is_empty(), "secret name must not be empty");
    ensure!(
        name != "." && name != "..",
        "secret name must not be '.' or '..'"
    );
    ensure!(
        !name.contains('\0'),
        "secret name must not contain NUL bytes"
    );
    Ok(())
}

fn name_id_with(name_key: &[u8; 32], name: &str) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(name_key).expect("HMAC accepts any key length");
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

fn write_secret(
    conn: &Connection,
    dek: &[u8; DEK_LEN],
    name_key: &[u8; 32],
    name: &str,
    value: &str,
) -> Result<()> {
    let name_id = name_id_with(name_key, name);
    let name_ct = crypto::seal(dek, name.as_bytes(), &name_aad(&name_id))?;
    let value_ct = crypto::seal(dek, value.as_bytes(), &value_aad(&name_id))?;
    let now = now();
    let revision = next_revision(conn)?;
    conn.execute(
        "INSERT INTO secrets (name_id, name_ct, value_ct, created_at, updated_at, revision)
         VALUES (?1, ?2, ?3, ?4, ?4, ?5)
         ON CONFLICT(name_id) DO UPDATE SET
             name_ct = excluded.name_ct,
             value_ct = excluded.value_ct,
             updated_at = excluded.updated_at,
             revision = excluded.revision",
        params![&name_id[..], &name_ct, &value_ct, &now, revision],
    )?;
    Ok(())
}

fn next_revision(conn: &Connection) -> Result<i64> {
    let current = meta_i64(conn, "revision")?.unwrap_or(0);
    let next = current.saturating_add(1);
    meta_set(conn, "revision", &next.to_le_bytes())?;
    Ok(next)
}

/// Read a legacy single-file vault and return its secrets without writing
/// anything. Decryption uses the old vault key, which may differ from the new
/// database master key.
pub fn read_legacy_vault(
    vault_path: &Path,
    vault_key_file: &Path,
) -> Result<Vec<(String, String)>> {
    let vault_key = read_key_file(vault_key_file)?;
    let bytes = std::fs::read(vault_path)
        .with_context(|| format!("cannot read vault {}", vault_path.display()))?;
    let plaintext = crypto::decrypt_payload(&bytes, &vault_key)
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
    let mut entries = Vec::with_capacity(secrets.len());
    for (name, value) in secrets {
        let value = value
            .as_str()
            .context("vault contains a non-string secret value")?;
        entries.push((name.clone(), value.to_string()));
    }
    Ok(entries)
}

fn migrate_v1_to_v2(conn: &Connection) -> Result<()> {
    // v1 stored old and deleted ciphertext in secret_history. Securely remove
    // that table and compact the file so the old values do not linger.
    conn.execute_batch(
        "PRAGMA secure_delete=ON;
         PRAGMA wal_checkpoint(TRUNCATE);
         DROP TABLE IF EXISTS secret_history;
         VACUUM;
         PRAGMA wal_checkpoint(TRUNCATE);",
    )?;
    meta_set(conn, "schema_version", &SCHEMA_VERSION.to_le_bytes())?;
    if meta_i64(conn, "revision")?.is_none() {
        let max_revision: i64 = conn.query_row(
            "SELECT COALESCE(MAX(revision), 0) FROM secrets",
            [],
            |row| row.get(0),
        )?;
        meta_set(conn, "revision", &max_revision.to_le_bytes())?;
    }
    Ok(())
}

/// Best-effort tightening of database/WAL file modes on Unix.
fn harden_db_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for suffix in ["", "-wal", "-shm"] {
            let p = format!("{}{suffix}", path.display());
            if let Ok(metadata) = std::fs::metadata(&p) {
                let mut perms = metadata.permissions();
                if perms.mode() & 0o777 != 0o600 {
                    perms.set_mode(0o600);
                    let _ = std::fs::set_permissions(&p, perms);
                }
            }
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        params![name],
        |row| row.get(0),
    )?;
    Ok(count > 0)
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

fn meta_i64(conn: &Connection, key: &str) -> Result<Option<i64>> {
    match meta_get(conn, key)? {
        Some(bytes) => {
            let raw: [u8; 8] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("meta value `{key}` has an invalid length"))?;
            Ok(Some(i64::from_le_bytes(raw)))
        }
        None => Ok(None),
    }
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
        db.delete_many(&["SUPER_NAME".to_string()]).unwrap();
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
    fn delete_removes_ciphertext_not_keeps_history() {
        let path = temp_path("erase");
        let mut db = Db::open(&path, "master-pass").unwrap();
        db.set("a", "old-value").unwrap();
        db.delete_many(&["a".to_string()]).unwrap();
        let count: i64 = db
            .conn
            .query_row("SELECT COUNT(*) FROM secrets", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
        let has_history = table_exists(&db.conn, "secret_history").unwrap();
        assert!(!has_history, "secret_history must not exist in schema v2");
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
            .unwrap_err();
        assert!(err.downcast_ref::<KeyNotFound>().is_some());
        assert_eq!(db.get("keep").unwrap().as_deref(), Some("me"));
        cleanup(&path);
    }

    #[test]
    fn invalid_names_are_rejected() {
        for name in ["", ".", ".."] {
            assert!(validate_name(name).is_err(), "{name:?} should be rejected");
        }
        let path = temp_path("invalid-name");
        let mut db = Db::open(&path, "master-pass").unwrap();
        assert!(db.set("..", "x").is_err());
        assert!(db.delete_many(&[".".to_string()]).is_err());
        cleanup(&path);
    }

    #[test]
    fn database_without_key_metadata_fails_closed() {
        let path = temp_path("incomplete");
        let mut db = Db::open(&path, "master-pass").unwrap();
        db.set("a", "b").unwrap();
        db.conn
            .execute("DELETE FROM meta WHERE key = 'kdf_salt'", [])
            .unwrap();
        drop(db);
        let err = Db::open(&path, "master-pass").err().unwrap().to_string();
        assert!(err.contains("missing kdf_salt"), "{err}");
        cleanup(&path);
    }

    #[test]
    fn ping_detects_missing_schema_tables() {
        let path = temp_path("ping-damage");
        let db = Db::open(&path, "master-pass").unwrap();
        db.ping().unwrap();
        db.conn.execute_batch("DROP TABLE secrets;").unwrap();
        assert!(db.ping().is_err());
        drop(db);
        cleanup(&path);
    }

    #[test]
    fn newer_schema_is_rejected() {
        let path = temp_path("future-schema");
        let db = Db::open(&path, "master-pass").unwrap();
        meta_set(&db.conn, "schema_version", &999i64.to_le_bytes()).unwrap();
        drop(db);
        let err = Db::open(&path, "master-pass").err().unwrap().to_string();
        assert!(err.contains("newer than this build"), "{err}");
        cleanup(&path);
    }

    #[test]
    fn v1_database_is_migrated_and_history_removed() {
        let path = temp_path("migrate-v1");
        let mut db = Db::open(&path, "master-pass").unwrap();
        db.set("a", "1").unwrap();
        // Simulate the old v1 schema and its history table.
        db.conn
            .execute_batch(
                "CREATE TABLE secret_history (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     name_id BLOB NOT NULL,
                     name_ct BLOB NOT NULL,
                     value_ct BLOB NOT NULL,
                     action TEXT NOT NULL,
                     changed_at TEXT NOT NULL,
                     revision INTEGER NOT NULL
                 );
                 INSERT INTO secret_history (name_id, name_ct, value_ct, action, changed_at, revision)
                 VALUES (x'00', x'00', x'00', 'set', 'old', 1);",
            )
            .unwrap();
        meta_set(&db.conn, "schema_version", &1i64.to_le_bytes()).unwrap();
        drop(db);
        let db = Db::open(&path, "master-pass").unwrap();
        assert!(!table_exists(&db.conn, "secret_history").unwrap());
        assert_eq!(
            meta_i64(&db.conn, "schema_version").unwrap(),
            Some(SCHEMA_VERSION)
        );
        assert_eq!(db.get("a").unwrap().as_deref(), Some("1"));
        drop(db);
        cleanup(&path);
    }

    #[test]
    fn rekey_rewraps_without_losing_secrets() {
        let path = temp_path("rekey");
        let mut db = Db::open(&path, "old-master").unwrap();
        db.set("a", "value").unwrap();
        db.rekey("new-master").unwrap();
        drop(db);
        let err = Db::open(&path, "old-master").err().unwrap().to_string();
        assert!(err.contains("wrong master key"), "{err}");
        let db = Db::open(&path, "new-master").unwrap();
        assert_eq!(db.get("a").unwrap().as_deref(), Some("value"));
        cleanup(&path);
    }

    #[test]
    fn import_is_atomic_and_requires_empty_database() {
        let dir = temp_path("import");
        std::fs::create_dir_all(&dir).unwrap();
        let vault = dir.join("old.akc");
        let key = dir.join("old.key");
        std::fs::write(&key, "old-pass\n").unwrap();
        let payload = serde_json::json!({
            "version": 1,
            "secrets": { "github": "token-123", "smb": "pass-456" }
        })
        .to_string();
        let encrypted =
            crypto::encrypt_payload_with_params(payload.as_bytes(), "old-pass", KdfParams::DEFAULT)
                .unwrap();
        std::fs::write(&vault, encrypted).unwrap();

        let entries = read_legacy_vault(&vault, &key).unwrap();
        let db_path = dir.join("akc.db");
        let mut db = Db::open(&db_path, "new-master").unwrap();
        let count = db.import_secrets(&entries).unwrap();
        assert_eq!(count, 2);
        assert_eq!(db.get("github").unwrap().as_deref(), Some("token-123"));
        assert_eq!(db.get("smb").unwrap().as_deref(), Some("pass-456"));
        let err = db.import_secrets(&entries).err().unwrap().to_string();
        assert!(err.contains("already contains secrets"), "{err}");
        drop(db);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
