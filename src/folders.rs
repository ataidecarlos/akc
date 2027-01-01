use std::fmt;
use std::fs;
use std::io;
use std::path::Path;

use crate::crypto::{self, CryptoError, KEY_LEN};
use crate::text::strip_windows_prefix;

pub const FOLDERS_FILE: &str = "folders";
const MAX_FILE_SIZE: usize = 4 * 1024 * 1024;
const MAX_ENTRIES: usize = 4096;
const MAX_PATH_BYTES: usize = 32 * 1024;
const MAX_PROJECT_BYTES: usize = 256;
const MAX_TAG_BYTES: usize = 256;

#[derive(Debug)]
pub enum FolderError {
    Io(io::Error),
    Damaged(String),
    Crypto(CryptoError),
    Invalid(&'static str),
}

impl fmt::Display for FolderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "could not access the folder permissions: {e}"),
            Self::Damaged(reason) => {
                write!(f, "the folder permissions file is damaged ({reason})")
            }
            Self::Crypto(e) => write!(f, "{e}"),
            Self::Invalid(reason) => write!(f, "invalid folder permission: {reason}"),
        }
    }
}

impl std::error::Error for FolderError {}

impl From<io::Error> for FolderError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<CryptoError> for FolderError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}

#[derive(Clone, Debug)]
pub struct FolderEntry {
    pub path: String,
    pub project: String,
    pub tag: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct FolderStore {
    pub entries: Vec<FolderEntry>,
}

fn folder_ad(vault_id: &[u8; 16], project_id: &[u8; 16], path: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        crate::format::FOLDER_AD_PREFIX.len()
            + 16
            + 16
            + 4
            + crate::format::FIELD_FOLDER.len()
            + 4
            + path.len(),
    );
    out.extend_from_slice(crate::format::FOLDER_AD_PREFIX);
    out.extend_from_slice(vault_id);
    out.extend_from_slice(project_id);
    out.extend_from_slice(&(crate::format::FIELD_FOLDER.len() as u32).to_be_bytes());
    out.extend_from_slice(crate::format::FIELD_FOLDER);
    out.extend_from_slice(&(path.len() as u32).to_be_bytes());
    out.extend_from_slice(path.as_bytes());
    out
}

pub fn make_tag(
    project_key: &[u8; KEY_LEN],
    vault_id: &[u8; 16],
    project_id: &[u8; 16],
    path: &str,
) -> Result<Vec<u8>, FolderError> {
    if path.len() > MAX_PATH_BYTES {
        return Err(FolderError::Invalid("path is too long"));
    }
    Ok(crypto::encrypt(
        project_key,
        b"",
        &folder_ad(vault_id, project_id, path),
    )?)
}

pub fn verify_tag(
    tag: &[u8],
    project_key: &[u8; KEY_LEN],
    vault_id: &[u8; 16],
    project_id: &[u8; 16],
    path: &str,
) -> bool {
    match crypto::decrypt(project_key, tag, &folder_ad(vault_id, project_id, path)) {
        Ok(plaintext) => plaintext.is_empty(),
        Err(_) => false,
    }
}

fn paths_equal_for_remove(a: &str, b: &str) -> bool {
    #[cfg(windows)]
    {
        a.eq_ignore_ascii_case(b)
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}

pub fn canonical_folder(path: &Path) -> Result<String, String> {
    let canonical =
        fs::canonicalize(path).map_err(|e| format!("could not resolve the project folder: {e}"))?;
    let text = canonical
        .to_str()
        .ok_or_else(|| "the project folder path is not valid Unicode".to_owned())?;
    Ok(strip_windows_prefix(text))
}

impl FolderStore {
    pub fn load(state_dir: &Path) -> Result<Self, FolderError> {
        match fs::read(state_dir.join(FOLDERS_FILE)) {
            Ok(bytes) => Self::from_bytes(&bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(FolderError::Io(e)),
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, FolderError> {
        if bytes.len() > MAX_FILE_SIZE {
            return Err(FolderError::Damaged("file too large".into()));
        }
        let mut reader = Reader::new(bytes);
        let magic = reader
            .take(crate::format::FOLDERS_MAGIC.len())
            .map_err(|_| FolderError::Damaged("truncated".into()))?;
        if magic != crate::format::FOLDERS_MAGIC {
            return Err(FolderError::Damaged("bad magic".into()));
        }
        let count = reader
            .u32()
            .map_err(|_| FolderError::Damaged("truncated".into()))? as usize;
        if count > MAX_ENTRIES {
            return Err(FolderError::Damaged("too many entries".into()));
        }
        let mut entries = Vec::with_capacity(count.min(256));
        for _ in 0..count {
            let path_bytes = reader
                .blob(MAX_PATH_BYTES)
                .map_err(|e| FolderError::Damaged(e.to_owned()))?;
            let path = String::from_utf8(path_bytes.to_vec())
                .map_err(|_| FolderError::Damaged("invalid UTF-8 path".into()))?;
            if path.is_empty() {
                return Err(FolderError::Damaged("empty path".into()));
            }
            let project_bytes = reader
                .blob(MAX_PROJECT_BYTES)
                .map_err(|e| FolderError::Damaged(e.to_owned()))?;
            let project = String::from_utf8(project_bytes.to_vec())
                .map_err(|_| FolderError::Damaged("invalid UTF-8 project name".into()))?;
            if project.is_empty() {
                return Err(FolderError::Damaged("empty project name".into()));
            }
            let tag = reader
                .blob(MAX_TAG_BYTES)
                .map_err(|e| FolderError::Damaged(e.to_owned()))?
                .to_vec();
            if tag.is_empty() {
                return Err(FolderError::Damaged("empty tag".into()));
            }
            entries.push(FolderEntry { path, project, tag });
        }
        if !reader.is_empty() {
            return Err(FolderError::Damaged("trailing bytes".into()));
        }
        Ok(Self { entries })
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, FolderError> {
        if self.entries.len() > MAX_ENTRIES {
            return Err(FolderError::Invalid("too many entries"));
        }
        let mut out = Vec::new();
        out.extend_from_slice(crate::format::FOLDERS_MAGIC);
        out.extend_from_slice(&(self.entries.len() as u32).to_be_bytes());
        for entry in &self.entries {
            push_blob(
                &mut out,
                entry.path.as_bytes(),
                MAX_PATH_BYTES,
                "path too long",
            )?;
            push_blob(
                &mut out,
                entry.project.as_bytes(),
                MAX_PROJECT_BYTES,
                "project name too long",
            )?;
            push_blob(&mut out, &entry.tag, MAX_TAG_BYTES, "tag too long")?;
        }
        if out.len() > MAX_FILE_SIZE {
            return Err(FolderError::Invalid("file too large"));
        }
        Ok(out)
    }

    pub fn save(&self, state_dir: &Path) -> Result<(), FolderError> {
        let bytes = self.to_bytes()?;
        crate::atomic::write_atomic(&state_dir.join(FOLDERS_FILE), &bytes)?;
        Ok(())
    }

    pub fn contains_raw(&self, path: &str, project: &str) -> bool {
        self.entries
            .iter()
            .any(|entry| entry.project == project && entry.path == path)
    }

    pub fn is_allowed(
        &self,
        project_key: &[u8; KEY_LEN],
        vault_id: &[u8; 16],
        project_id: &[u8; 16],
        project: &str,
        path: &str,
    ) -> bool {
        self.entries.iter().any(|entry| {
            entry.project == project
                && entry.path == path
                && verify_tag(&entry.tag, project_key, vault_id, project_id, &entry.path)
        })
    }

    pub fn drop_entry(&mut self, path: &str, project: &str) -> bool {
        let before = self.entries.len();
        self.entries
            .retain(|entry| !(entry.project == project && entry.path == path));
        self.entries.len() != before
    }

    pub fn allow(
        &mut self,
        project_key: &[u8; KEY_LEN],
        vault_id: &[u8; 16],
        project_id: &[u8; 16],
        project: &str,
        path: &str,
    ) -> Result<bool, FolderError> {
        if project.len() > MAX_PROJECT_BYTES {
            return Err(FolderError::Invalid("project name too long"));
        }
        if self.is_allowed(project_key, vault_id, project_id, project, path) {
            return Ok(false);
        }
        self.entries
            .retain(|entry| !(entry.project == project && entry.path == path));
        let tag = make_tag(project_key, vault_id, project_id, path)?;
        self.entries.push(FolderEntry {
            path: path.to_owned(),
            project: project.to_owned(),
            tag,
        });
        Ok(true)
    }

    pub fn reseal_project(
        &mut self,
        old_key: &[u8; KEY_LEN],
        new_key: &[u8; KEY_LEN],
        vault_id: &[u8; 16],
        project_id: &[u8; 16],
        project: &str,
    ) -> Result<bool, FolderError> {
        let mut changed = false;
        for entry in &mut self.entries {
            if entry.project == project
                && verify_tag(&entry.tag, old_key, vault_id, project_id, &entry.path)
            {
                entry.tag = make_tag(new_key, vault_id, project_id, &entry.path)?;
                changed = true;
            }
        }
        Ok(changed)
    }

    pub fn remove_paths(&mut self, candidates: &[String]) -> Vec<(String, String)> {
        let mut removed = Vec::new();
        self.entries.retain(|entry| {
            let hit = candidates
                .iter()
                .any(|candidate| paths_equal_for_remove(&entry.path, candidate));
            if hit {
                removed.push((entry.path.clone(), entry.project.clone()));
            }
            !hit
        });
        removed.sort();
        removed
    }
}

fn push_blob(
    out: &mut Vec<u8>,
    bytes: &[u8],
    limit: usize,
    error: &'static str,
) -> Result<(), FolderError> {
    if bytes.len() > limit {
        return Err(FolderError::Invalid(error));
    }
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], &'static str> {
        if self.bytes.len() < len {
            return Err("truncated");
        }
        let (head, tail) = self.bytes.split_at(len);
        self.bytes = tail;
        Ok(head)
    }

    fn u32(&mut self) -> Result<u32, &'static str> {
        let bytes = self.take(4)?;
        let mut arr = [0u8; 4];
        arr.copy_from_slice(bytes);
        Ok(u32::from_be_bytes(arr))
    }

    fn blob(&mut self, limit: usize) -> Result<&'a [u8], &'static str> {
        let len = self.u32()? as usize;
        if len > limit {
            return Err("field too large");
        }
        self.take(len)
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tag_for(key: &[u8; KEY_LEN], vault: &[u8; 16], project: &[u8; 16], path: &str) -> Vec<u8> {
        make_tag(key, vault, project, path).unwrap()
    }

    #[test]
    fn tag_binds_path_project_vault_and_key() {
        let key = [1u8; KEY_LEN];
        let other_key = [2u8; KEY_LEN];
        let vault = [3u8; 16];
        let other_vault = [4u8; 16];
        let project = [5u8; 16];
        let other_project = [6u8; 16];
        let tag = tag_for(&key, &vault, &project, "/home/user/proj");
        assert!(verify_tag(&tag, &key, &vault, &project, "/home/user/proj"));
        assert!(!verify_tag(
            &tag,
            &key,
            &vault,
            &project,
            "/home/user/other"
        ));
        assert!(!verify_tag(
            &tag,
            &key,
            &vault,
            &other_project,
            "/home/user/proj"
        ));
        assert!(!verify_tag(
            &tag,
            &key,
            &other_vault,
            &project,
            "/home/user/proj"
        ));
        assert!(!verify_tag(
            &tag,
            &other_key,
            &vault,
            &project,
            "/home/user/proj"
        ));
        let mut tampered = tag.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(!verify_tag(
            &tampered,
            &key,
            &vault,
            &project,
            "/home/user/proj"
        ));
    }

    #[test]
    fn store_roundtrip_and_damage_rejection() {
        let mut store = FolderStore::default();
        let key = [1u8; KEY_LEN];
        let vault = [2u8; 16];
        let project = [3u8; 16];
        assert!(
            store
                .allow(&key, &vault, &project, "work", "/tmp/work")
                .unwrap()
        );
        assert!(
            !store
                .allow(&key, &vault, &project, "work", "/tmp/work")
                .unwrap()
        );
        store.entries.push(FolderEntry {
            path: "/tmp/other".into(),
            project: "other".into(),
            tag: tag_for(&key, &vault, &project, "/tmp/other"),
        });
        let bytes = store.to_bytes().unwrap();
        let parsed = FolderStore::from_bytes(&bytes).unwrap();
        assert_eq!(parsed.entries.len(), 2);
        assert!(parsed.is_allowed(&key, &vault, &project, "work", "/tmp/work"));
        assert!(!parsed.is_allowed(&key, &vault, &project, "work", "/tmp/other"));
        assert!(FolderStore::from_bytes(&bytes[..bytes.len() - 1]).is_err());
        let mut bad = bytes.clone();
        bad[0] ^= 1;
        assert!(FolderStore::from_bytes(&bad).is_err());
        let huge_count = [
            crate::format::FOLDERS_MAGIC.as_slice(),
            &u32::MAX.to_be_bytes(),
        ]
        .concat();
        assert!(FolderStore::from_bytes(&huge_count).is_err());
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(FolderStore::from_bytes(&trailing).is_err());
    }

    #[test]
    fn copied_entry_and_invalid_tag_do_not_allow() {
        let key = [1u8; KEY_LEN];
        let vault = [2u8; 16];
        let project = [3u8; 16];
        let mut store = FolderStore::default();
        store
            .allow(&key, &vault, &project, "work", "/tmp/work")
            .unwrap();
        assert!(store.is_allowed(&key, &vault, &project, "work", "/tmp/work"));
        let mut copied_path = FolderStore {
            entries: store.entries.clone(),
        };
        copied_path.entries[0].path = "/tmp/copied".into();
        assert!(!copied_path.is_allowed(&key, &vault, &project, "work", "/tmp/copied"));
        let mut copied_project = FolderStore {
            entries: store.entries.clone(),
        };
        copied_project.entries[0].project = "other".into();
        let other_project = [7u8; 16];
        let other_key = [8u8; KEY_LEN];
        assert!(!copied_project.is_allowed(
            &other_key,
            &vault,
            &other_project,
            "other",
            "/tmp/work"
        ));
        let mut bad_tag = FolderStore {
            entries: store.entries.clone(),
        };
        bad_tag.entries[0].tag = vec![0u8; 28];
        assert!(!bad_tag.is_allowed(&key, &vault, &project, "work", "/tmp/work"));
        store
            .allow(&key, &vault, &project, "work", "/tmp/work")
            .unwrap();
        assert_eq!(store.entries.len(), 1);
    }

    #[test]
    fn access_comparisons_are_exact_but_remove_ignores_case_on_windows() {
        let key = [1u8; KEY_LEN];
        let vault = [2u8; 16];
        let project = [3u8; 16];
        let mut store = FolderStore::default();
        store
            .allow(&key, &vault, &project, "work", "/tmp/Work")
            .unwrap();
        assert!(store.contains_raw("/tmp/Work", "work"));
        assert!(!store.contains_raw("/tmp/work", "work"));
        assert!(!store.is_allowed(&key, &vault, &project, "work", "/tmp/work"));
        assert!(store.is_allowed(&key, &vault, &project, "work", "/tmp/Work"));
        assert!(!store.drop_entry("/tmp/work", "work"));
        assert!(store.drop_entry("/tmp/Work", "work"));
        assert!(store.entries.is_empty());
        store
            .allow(&key, &vault, &project, "work", "/tmp/Work")
            .unwrap();
        #[cfg(windows)]
        {
            let removed = store.remove_paths(&["/tmp/work".into()]);
            assert_eq!(removed.len(), 1);
        }
        #[cfg(not(windows))]
        {
            let removed = store.remove_paths(&["/tmp/work".into()]);
            assert!(removed.is_empty());
            assert_eq!(store.entries.len(), 1);
        }
    }

    #[test]
    fn reseal_updates_only_valid_entries_of_that_project() {
        let old_key = [1u8; KEY_LEN];
        let new_key = [2u8; KEY_LEN];
        let vault = [3u8; 16];
        let project_a = [4u8; 16];
        let project_b = [5u8; 16];
        let mut store = FolderStore::default();
        store
            .allow(&old_key, &vault, &project_a, "a", "/tmp/valid")
            .unwrap();
        store
            .allow(&old_key, &vault, &project_b, "b", "/tmp/other")
            .unwrap();
        store.entries.push(FolderEntry {
            path: "/tmp/invalid".into(),
            project: "a".into(),
            tag: vec![0u8; 28],
        });
        assert!(
            store
                .reseal_project(&old_key, &new_key, &vault, &project_a, "a")
                .unwrap()
        );
        assert!(store.is_allowed(&new_key, &vault, &project_a, "a", "/tmp/valid"));
        assert!(!store.is_allowed(&old_key, &vault, &project_a, "a", "/tmp/valid"));
        assert!(!store.is_allowed(&new_key, &vault, &project_a, "a", "/tmp/invalid"));
        assert_eq!(store.entries[2].tag, vec![0u8; 28]);
        assert!(store.is_allowed(&old_key, &vault, &project_b, "b", "/tmp/other"));
        assert!(
            !store
                .reseal_project(&old_key, &new_key, &vault, &project_a, "a")
                .unwrap()
        );
    }

    #[test]
    fn remove_paths_removes_all_projects_for_folder() {
        let mut store = FolderStore::default();
        let key = [1u8; KEY_LEN];
        let vault = [2u8; 16];
        let project_a = [3u8; 16];
        let project_b = [4u8; 16];
        store
            .allow(&key, &vault, &project_a, "a", "/tmp/work")
            .unwrap();
        store
            .allow(&key, &vault, &project_b, "b", "/tmp/work")
            .unwrap();
        store
            .allow(&key, &vault, &project_a, "a", "/tmp/other")
            .unwrap();
        let removed = store.remove_paths(&["/tmp/work".into()]);
        assert_eq!(removed.len(), 2);
        assert_eq!(store.entries.len(), 1);
        assert_eq!(store.entries[0].path, "/tmp/other");
    }
}
