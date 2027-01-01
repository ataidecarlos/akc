use std::fs::{self, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::crypto::{self, KEY_LEN};

pub const ACTIVITY_DIR: &str = "activity";
pub const RETENTION_SECS: u64 = 90 * 86_400;
pub const MAX_LOG_BYTES: usize = 1024 * 1024;
const ROTATE_BYTES: usize = MAX_LOG_BYTES / 2;
const MAX_RECORD_BYTES: usize = 64 * 1024;
pub const WARNING_PREFIX: &str = "activity log: ";
pub const CHANGED_ACTION: &str = "log changed from outside, entries may be missing";

const MAX_GRANT_BYTES: usize = 64;
const MAX_ACTION_BYTES: usize = 256;
const MAX_SECRET_NAME_BYTES: usize = 256;
const MAX_SECRETS_SHOWN: usize = 64;
const MAX_FOLDER_BYTES: usize = 512;

const ENTRY_VERSION: u8 = 1;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Actor {
    You,
    Grant { name: String, id: [u8; 16] },
}

impl Actor {
    pub fn display(&self) -> String {
        match self {
            Self::You => "you".to_owned(),
            Self::Grant { name, .. } => format!("grant {}", crate::text::safe_text(name)),
        }
    }

    pub fn matches(&self, filter: &str) -> bool {
        match self {
            Self::You => filter == "you",
            Self::Grant { name, .. } => filter == name,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityEntry {
    pub when: u64,
    pub actor: Actor,
    pub action: String,
    pub secrets: Vec<String>,
    pub secrets_omitted: u32,
    pub folder: Option<String>,
}

impl ActivityEntry {
    pub fn new(
        when: u64,
        actor: Actor,
        action: &str,
        secrets: &[&str],
        folder: Option<&str>,
    ) -> Self {
        let actor = match actor {
            Actor::You => Actor::You,
            Actor::Grant { name, id } => Actor::Grant {
                name: clamp(&name, MAX_GRANT_BYTES),
                id,
            },
        };
        let secrets_omitted =
            u32::try_from(secrets.len().saturating_sub(MAX_SECRETS_SHOWN)).unwrap_or(u32::MAX);
        let secrets = secrets
            .iter()
            .take(MAX_SECRETS_SHOWN)
            .map(|name| clamp(name, MAX_SECRET_NAME_BYTES))
            .collect();
        Self {
            when,
            actor,
            action: clamp(action, MAX_ACTION_BYTES),
            secrets,
            secrets_omitted,
            folder: folder.map(|folder| clamp(folder, MAX_FOLDER_BYTES)),
        }
    }
}

#[derive(Clone, Debug)]
pub struct NumberedEntry {
    pub number: u64,
    pub entry: ActivityEntry,
}

#[derive(Debug)]
pub struct LoadResult {
    pub entries: Vec<NumberedEntry>,
    pub damaged: bool,
    pub partial_tail: bool,
    pub valid_len: usize,
    pub max_number: u64,
}

#[derive(Debug)]
pub struct AppendReport {
    pub repaired_damage: bool,
}

pub struct RekeyFiles {
    pub old_path: PathBuf,
    pub new_path: PathBuf,
    pub damaged: bool,
}

fn clamp(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes.saturating_sub(3);
    while !input.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = input[..end].to_owned();
    out.push_str("...");
    out
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub fn derive_log_key(project_key: &[u8; KEY_LEN]) -> Zeroizing<[u8; KEY_LEN]> {
    let hkdf = Hkdf::<Sha256>::new(None, project_key);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hkdf.expand(crate::format::ACTIVITY_LOG_KEY_INFO, out.as_mut())
        .expect("32 bytes fits HKDF-SHA256 output");
    out
}

pub fn derive_log_id(project_key: &[u8; KEY_LEN]) -> [u8; 16] {
    let hkdf = Hkdf::<Sha256>::new(None, project_key);
    let mut out = [0u8; 16];
    hkdf.expand(crate::format::ACTIVITY_LOG_ID_INFO, &mut out)
        .expect("16 bytes fits HKDF-SHA256 output");
    out
}

pub fn log_path(state_dir: &Path, project_key: &[u8; KEY_LEN]) -> PathBuf {
    state_dir
        .join(ACTIVITY_DIR)
        .join(format!("{}.log", hex(&derive_log_id(project_key))))
}

fn ensure_activity_dir(state_dir: &Path) -> io::Result<PathBuf> {
    let dir = state_dir.join(ACTIVITY_DIR);
    if !dir.exists() {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&dir)?;
    }
    let metadata = fs::metadata(&dir)?;
    if !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "activity path is not a directory",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid has no preconditions and does not touch memory.
        let euid = unsafe { libc::geteuid() };
        if metadata.uid() != euid {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "activity directory is not owned by the current user",
            ));
        }
        if metadata.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "activity directory must be accessible only by the current user (mode 0700)",
            ));
        }
        if metadata.mode() & 0o200 == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "activity directory is not writable by the current user",
            ));
        }
    }
    Ok(dir)
}

fn record_ad(vault_id: &[u8; 16], project_id: &[u8; 16], number: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(crate::format::ACTIVITY_AD_PREFIX.len() + 16 + 16 + 8);
    out.extend_from_slice(crate::format::ACTIVITY_AD_PREFIX);
    out.extend_from_slice(vault_id);
    out.extend_from_slice(project_id);
    out.extend_from_slice(&number.to_be_bytes());
    out
}

fn push_bytes(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

fn encode_entry(entry: &ActivityEntry) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(ENTRY_VERSION);
    match &entry.actor {
        Actor::You => out.push(0),
        Actor::Grant { name, id } => {
            out.push(1);
            push_bytes(&mut out, name.as_bytes());
            out.extend_from_slice(id);
        }
    }
    out.extend_from_slice(&entry.when.to_be_bytes());
    push_bytes(&mut out, entry.action.as_bytes());
    out.extend_from_slice(&(entry.secrets.len() as u32).to_be_bytes());
    for secret in &entry.secrets {
        push_bytes(&mut out, secret.as_bytes());
    }
    out.extend_from_slice(&entry.secrets_omitted.to_be_bytes());
    match &entry.folder {
        Some(folder) => {
            out.push(1);
            push_bytes(&mut out, folder.as_bytes());
        }
        None => out.push(0),
    }
    out
}

struct EntryReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> EntryReader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.offset.checked_add(len)?;
        if end > self.bytes.len() {
            return None;
        }
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        Some(slice)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|bytes| bytes[0])
    }

    fn u32(&mut self) -> Option<u32> {
        let bytes = self.take(4)?;
        Some(u32::from_be_bytes(bytes.try_into().ok()?))
    }

    fn u64(&mut self) -> Option<u64> {
        let bytes = self.take(8)?;
        Some(u64::from_be_bytes(bytes.try_into().ok()?))
    }

    fn text(&mut self, max: usize) -> Option<String> {
        let len = self.u32()? as usize;
        if len > max {
            return None;
        }
        let bytes = self.take(len)?;
        String::from_utf8(bytes.to_vec()).ok()
    }
}

fn decode_entry(bytes: &[u8]) -> Option<ActivityEntry> {
    let mut reader = EntryReader { bytes, offset: 0 };
    let version = reader.u8()?;
    if version != ENTRY_VERSION {
        return None;
    }
    let actor = match reader.u8()? {
        0 => Actor::You,
        1 => {
            let name = reader.text(MAX_GRANT_BYTES)?;
            let raw = reader.take(16)?;
            let mut id = [0u8; 16];
            id.copy_from_slice(raw);
            Actor::Grant { name, id }
        }
        _ => return None,
    };
    let when = reader.u64()?;
    let action = reader.text(MAX_ACTION_BYTES)?;
    let count = reader.u32()? as usize;
    if count > MAX_SECRETS_SHOWN {
        return None;
    }
    let mut secrets = Vec::with_capacity(count);
    for _ in 0..count {
        secrets.push(reader.text(MAX_SECRET_NAME_BYTES)?);
    }
    let secrets_omitted = reader.u32()?;
    let folder = match reader.u8()? {
        0 => None,
        1 => Some(reader.text(MAX_FOLDER_BYTES)?),
        _ => return None,
    };
    if reader.offset != bytes.len() {
        return None;
    }
    Some(ActivityEntry {
        when,
        actor,
        action,
        secrets,
        secrets_omitted,
        folder,
    })
}

fn encode_record(
    key: &[u8; KEY_LEN],
    vault_id: &[u8; 16],
    project_id: &[u8; 16],
    number: u64,
    entry: &ActivityEntry,
) -> io::Result<Vec<u8>> {
    let plaintext = encode_entry(entry);
    let blob = crypto::encrypt(key, &plaintext, &record_ad(vault_id, project_id, number))
        .map_err(|_| io::Error::other("could not encrypt activity record"))?;
    let mut out = Vec::with_capacity(4 + 8 + blob.len());
    let len =
        u32::try_from(8 + blob.len()).map_err(|_| io::Error::other("activity record too large"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&number.to_be_bytes());
    out.extend_from_slice(&blob);
    Ok(out)
}

fn encoded_record_len(entry: &ActivityEntry) -> usize {
    4 + 8 + 12 + encode_entry(entry).len() + 16
}

struct Frame {
    offset: usize,
    len: usize,
    number: u64,
}

struct Framing {
    frames: Vec<Frame>,
    damaged: bool,
    partial_tail: bool,
    valid_len: usize,
    max_number: u64,
}

fn scan_framing(bytes: &[u8]) -> Framing {
    let mut frames = Vec::new();
    let mut damaged = false;
    let mut partial_tail = false;
    let mut valid_len = 0usize;
    let mut max_number = 0u64;
    let mut offset = 0usize;
    while offset < bytes.len() {
        if bytes.len() - offset < 4 {
            partial_tail = true;
            break;
        }
        let len = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        if !(8 + 12 + 16..=MAX_RECORD_BYTES).contains(&len) {
            damaged = true;
            break;
        }
        if bytes.len() - offset - 4 < len {
            partial_tail = true;
            break;
        }
        let number = u64::from_be_bytes(bytes[offset + 4..offset + 12].try_into().unwrap());
        max_number = max_number.max(number);
        frames.push(Frame {
            offset,
            len,
            number,
        });
        offset += 4 + len;
        valid_len = offset;
    }
    Framing {
        frames,
        damaged,
        partial_tail,
        valid_len,
        max_number,
    }
}

fn parse_log(
    bytes: &[u8],
    key: &[u8; KEY_LEN],
    vault_id: &[u8; 16],
    project_id: &[u8; 16],
) -> LoadResult {
    let framing = scan_framing(bytes);
    let mut damaged = framing.damaged;
    let mut entries = Vec::new();
    let mut expected_number: Option<u64> = None;
    for frame in &framing.frames {
        let record = &bytes[frame.offset + 4..frame.offset + 4 + frame.len];
        let blob = &record[8..];
        let gap =
            expected_number.is_some_and(|previous| frame.number != previous.saturating_add(1));
        match crypto::decrypt(key, blob, &record_ad(vault_id, project_id, frame.number)) {
            Ok(plaintext) => match decode_entry(&plaintext) {
                Some(entry) => {
                    if gap && entry.action != CHANGED_ACTION {
                        damaged = true;
                    }
                    entries.push(NumberedEntry {
                        number: frame.number,
                        entry,
                    });
                }
                None => damaged = true,
            },
            Err(_) => damaged = true,
        }
        expected_number = Some(frame.number);
    }
    entries.sort_by_key(|numbered| numbered.number);
    LoadResult {
        entries,
        damaged,
        partial_tail: framing.partial_tail,
        valid_len: framing.valid_len,
        max_number: framing.max_number,
    }
}

fn read_file(path: &Path) -> io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

pub fn load(
    state_dir: &Path,
    vault_id: &[u8; 16],
    project_id: &[u8; 16],
    project_key: &[u8; KEY_LEN],
    _now: u64,
) -> io::Result<LoadResult> {
    let key = derive_log_key(project_key);
    let path = log_path(state_dir, project_key);
    let Some(bytes) = read_file(&path)? else {
        return Ok(LoadResult {
            entries: Vec::new(),
            damaged: false,
            partial_tail: false,
            valid_len: 0,
            max_number: 0,
        });
    };
    let parsed = parse_log(&bytes, &key, vault_id, project_id);
    Ok(parsed)
}

pub fn load_for_display(
    state_dir: &Path,
    vault_id: &[u8; 16],
    project_id: &[u8; 16],
    project_key: &[u8; KEY_LEN],
    now: u64,
) -> io::Result<LoadResult> {
    let mut parsed = load(state_dir, vault_id, project_id, project_key, now)?;
    let cutoff = now.saturating_sub(RETENTION_SECS);
    parsed
        .entries
        .retain(|numbered| numbered.entry.when > cutoff);
    Ok(parsed)
}

fn select_newest(entries: Vec<NumberedEntry>, now: u64, force_trim: bool) -> Vec<NumberedEntry> {
    let cutoff = now.saturating_sub(RETENTION_SECS);
    let mut entries: Vec<NumberedEntry> = entries
        .into_iter()
        .filter(|numbered| numbered.entry.when > cutoff)
        .collect();
    entries.sort_by_key(|numbered| numbered.number);
    let total: usize = entries
        .iter()
        .map(|numbered| encoded_record_len(&numbered.entry))
        .sum();
    if !force_trim && total <= MAX_LOG_BYTES {
        return entries;
    }
    let mut kept_rev = Vec::new();
    let mut size = 0usize;
    for numbered in entries.into_iter().rev() {
        let record_len = encoded_record_len(&numbered.entry);
        if !kept_rev.is_empty() && size + record_len > ROTATE_BYTES {
            break;
        }
        size += record_len;
        kept_rev.push(numbered);
    }
    kept_rev.reverse();
    kept_rev
}

fn write_entries_atomic(
    path: &Path,
    key: &[u8; KEY_LEN],
    vault_id: &[u8; 16],
    project_id: &[u8; 16],
    entries: &[NumberedEntry],
) -> io::Result<()> {
    let mut bytes = Vec::new();
    for numbered in entries {
        bytes.extend_from_slice(&encode_record(
            key,
            vault_id,
            project_id,
            numbered.number,
            &numbered.entry,
        )?);
    }
    crate::atomic::write_atomic(path, &bytes)
}

#[derive(Debug)]
pub struct AppendCache {
    pub(crate) len: u64,
    next_number: u64,
    first_when: Option<u64>,
}

pub fn append(
    state_dir: &Path,
    vault_id: &[u8; 16],
    project_id: &[u8; 16],
    project_key: &[u8; KEY_LEN],
    entry: ActivityEntry,
    now: u64,
) -> io::Result<AppendReport> {
    let mut cache = None;
    append_cached(
        state_dir,
        vault_id,
        project_id,
        project_key,
        entry,
        now,
        &mut cache,
    )
}

pub fn append_cached(
    state_dir: &Path,
    vault_id: &[u8; 16],
    project_id: &[u8; 16],
    project_key: &[u8; KEY_LEN],
    entry: ActivityEntry,
    now: u64,
    cache: &mut Option<AppendCache>,
) -> io::Result<AppendReport> {
    let hint = cache.take();
    let (report, updated) = append_inner(
        state_dir,
        vault_id,
        project_id,
        project_key,
        entry,
        now,
        hint,
    )?;
    *cache = Some(updated);
    Ok(report)
}

fn framing_has_unexplained_gap(
    framing: &Framing,
    bytes: &[u8],
    key: &[u8; KEY_LEN],
    vault_id: &[u8; 16],
    project_id: &[u8; 16],
) -> bool {
    let mut expected: Option<u64> = None;
    for frame in &framing.frames {
        if expected.is_some_and(|previous| frame.number != previous.saturating_add(1)) {
            let record = &bytes[frame.offset + 4..frame.offset + 4 + frame.len];
            let explained = crypto::decrypt(
                key,
                &record[8..],
                &record_ad(vault_id, project_id, frame.number),
            )
            .ok()
            .and_then(|plaintext| decode_entry(&plaintext))
            .is_some_and(|entry| entry.action == CHANGED_ACTION);
            if !explained {
                return true;
            }
        }
        expected = Some(frame.number);
    }
    false
}

fn append_inner(
    state_dir: &Path,
    vault_id: &[u8; 16],
    project_id: &[u8; 16],
    project_key: &[u8; KEY_LEN],
    entry: ActivityEntry,
    now: u64,
    cache: Option<AppendCache>,
) -> io::Result<(AppendReport, AppendCache)> {
    let dir = ensure_activity_dir(state_dir)?;
    let key = derive_log_key(project_key);
    let path = dir.join(format!("{}.log", hex(&derive_log_id(project_key))));
    let cutoff = now.saturating_sub(RETENTION_SECS);
    let entry_plain_len = encode_entry(&entry).len();
    let record_len = 4 + 8 + 12 + entry_plain_len + 16;
    let mut changed_from_cache = false;

    if let Some(cached) = &cache {
        let file_len = match fs::metadata(&path) {
            Ok(metadata) => Some(metadata.len()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        };
        if file_len != Some(cached.len) {
            changed_from_cache = true;
        } else {
            let recent = cached.first_when.is_none_or(|when| when > cutoff);
            if recent && cached.len as usize + record_len <= MAX_LOG_BYTES {
                let number = cached.next_number.max(1);
                let record = encode_record(&key, vault_id, project_id, number, &entry)?;
                let mut options = OpenOptions::new();
                options.write(true).append(true);
                match options.open(&path) {
                    Ok(mut file) => {
                        file.write_all(&record)?;
                        let updated = AppendCache {
                            len: cached.len + record.len() as u64,
                            next_number: number.saturating_add(1),
                            first_when: cached.first_when.or(Some(entry.when)),
                        };
                        return Ok((
                            AppendReport {
                                repaired_damage: false,
                            },
                            updated,
                        ));
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        changed_from_cache = true;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
    }

    let existing = read_file(&path)?;
    if let Some(cached) = &cache {
        let actual_len = existing.as_ref().map(|bytes| bytes.len() as u64);
        if actual_len != Some(cached.len) {
            changed_from_cache = true;
        }
    }
    let framing = existing.as_ref().map_or_else(
        || Framing {
            frames: Vec::new(),
            damaged: false,
            partial_tail: false,
            valid_len: 0,
            max_number: 0,
        },
        |bytes| scan_framing(bytes),
    );
    let marker = if changed_from_cache {
        cache.as_ref().map(|cached| {
            let remembered = cached.next_number.max(1);
            let found = framing.max_number.saturating_add(1).max(1);
            let marker_number = remembered.max(found);
            (
                marker_number,
                ActivityEntry::new(now, Actor::You, CHANGED_ACTION, &[], None),
            )
        })
    } else {
        None
    };
    let number = match &marker {
        Some((marker_number, _)) => marker_number.saturating_add(1),
        None => framing.max_number.saturating_add(1).max(1),
    };
    let marker_len = marker
        .as_ref()
        .map(|(_, entry)| 4 + 8 + 12 + encode_entry(entry).len() + 16)
        .unwrap_or(0);
    let new_numbered = NumberedEntry { number, entry };
    let oldest_old = framing.frames.first().is_some_and(|frame| {
        let Some(bytes) = existing.as_ref() else {
            return false;
        };
        let record = &bytes[frame.offset + 4..frame.offset + 4 + frame.len];
        crypto::decrypt(
            &key,
            &record[8..],
            &record_ad(vault_id, project_id, frame.number),
        )
        .ok()
        .and_then(|plaintext| decode_entry(&plaintext))
        .is_some_and(|entry| entry.when <= cutoff)
    });
    let base_len = if framing.partial_tail {
        framing.valid_len
    } else {
        existing.as_ref().map_or(0, Vec::len)
    };
    let unexplained_gap = existing.as_ref().is_some_and(|bytes| {
        framing_has_unexplained_gap(&framing, bytes, &key, vault_id, project_id)
    });
    let should_rewrite = framing.damaged
        || unexplained_gap
        || base_len + marker_len + record_len > MAX_LOG_BYTES
        || oldest_old;
    if should_rewrite {
        let parsed = match &existing {
            Some(bytes) => parse_log(bytes, &key, vault_id, project_id),
            None => LoadResult {
                entries: Vec::new(),
                damaged: false,
                partial_tail: false,
                valid_len: 0,
                max_number: 0,
            },
        };
        let repaired_damage = parsed.damaged || changed_from_cache;
        let first_before = parsed.entries.first().map(|n| n.entry.when);
        let mut entries = parsed.entries;
        if let Some((marker_number, marker_entry)) = marker {
            entries.push(NumberedEntry {
                number: marker_number,
                entry: marker_entry,
            });
        }
        entries.push(new_numbered);
        let kept = select_newest(entries, now, true);
        write_entries_atomic(&path, &key, vault_id, project_id, &kept)?;
        let len = fs::metadata(&path).map_or(0, |metadata| metadata.len());
        let last = kept.last().map(|n| n.number).unwrap_or(number);
        let first_when = kept.first().map(|n| n.entry.when).or(first_before);
        return Ok((
            AppendReport { repaired_damage },
            AppendCache {
                len,
                next_number: last.saturating_add(1),
                first_when,
            },
        ));
    }
    let mut options = OpenOptions::new();
    options.create(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    if framing.partial_tail {
        file.set_len(base_len as u64)?;
    }
    file.seek(SeekFrom::Start(base_len as u64))?;
    if let Some((marker_number, marker_entry)) = &marker {
        let record = encode_record(&key, vault_id, project_id, *marker_number, marker_entry)?;
        file.write_all(&record)?;
    }
    let record = encode_record(&key, vault_id, project_id, number, &new_numbered.entry)?;
    file.write_all(&record)?;
    let first_when = framing
        .frames
        .first()
        .and_then(|frame| {
            let bytes = existing.as_ref()?;
            let record = &bytes[frame.offset + 4..frame.offset + 4 + frame.len];
            crypto::decrypt(
                &key,
                &record[8..],
                &record_ad(vault_id, project_id, frame.number),
            )
            .ok()
            .and_then(|plaintext| decode_entry(&plaintext))
            .map(|entry| entry.when)
        })
        .or_else(|| marker.as_ref().map(|_| now))
        .or_else(|| {
            if existing.as_ref().is_none_or(Vec::is_empty) {
                Some(new_numbered.entry.when)
            } else {
                None
            }
        });
    let len = fs::metadata(&path).map_or(0, |metadata| metadata.len());
    Ok((
        AppendReport {
            repaired_damage: changed_from_cache,
        },
        AppendCache {
            len,
            next_number: number.saturating_add(1),
            first_when,
        },
    ))
}

pub fn prepare_rekey(
    state_dir: &Path,
    vault_id: &[u8; 16],
    project_id: &[u8; 16],
    old_project_key: &[u8; KEY_LEN],
    new_project_key: &[u8; KEY_LEN],
    extra_entries: &[ActivityEntry],
    now: u64,
) -> io::Result<RekeyFiles> {
    let dir = ensure_activity_dir(state_dir)?;
    let old_key = derive_log_key(old_project_key);
    let old_path = log_path(state_dir, old_project_key);
    let new_key = derive_log_key(new_project_key);
    let new_path = log_path(state_dir, new_project_key);
    let parsed = match read_file(&old_path)? {
        Some(bytes) => parse_log(&bytes, &old_key, vault_id, project_id),
        None => LoadResult {
            entries: Vec::new(),
            damaged: false,
            partial_tail: false,
            valid_len: 0,
            max_number: 0,
        },
    };
    let mut number = parsed.max_number;
    let mut entries = parsed.entries;
    for entry in extra_entries {
        number = number.saturating_add(1).max(1);
        entries.push(NumberedEntry {
            number,
            entry: entry.clone(),
        });
    }
    let total: usize = entries
        .iter()
        .map(|numbered| encoded_record_len(&numbered.entry))
        .sum();
    let old_too_old = entries
        .iter()
        .any(|numbered| numbered.entry.when <= now.saturating_sub(RETENTION_SECS));
    let force_trim = total > MAX_LOG_BYTES || old_too_old;
    let kept = select_newest(entries, now, force_trim);
    write_entries_atomic(&new_path, &new_key, vault_id, project_id, &kept)
        .map_err(|error| io::Error::new(error.kind(), format!("{error} ({})", dir.display())))?;
    Ok(RekeyFiles {
        old_path,
        new_path,
        damaged: parsed.damaged || parsed.partial_tail,
    })
}

pub fn write_fresh_log(
    state_dir: &Path,
    vault_id: &[u8; 16],
    project_id: &[u8; 16],
    project_key: &[u8; KEY_LEN],
    entries: &[ActivityEntry],
    now: u64,
) -> io::Result<PathBuf> {
    let dir = ensure_activity_dir(state_dir)?;
    let key = derive_log_key(project_key);
    let path = dir.join(format!("{}.log", hex(&derive_log_id(project_key))));
    let numbered: Vec<NumberedEntry> = entries
        .iter()
        .enumerate()
        .map(|(index, entry)| NumberedEntry {
            number: index as u64 + 1,
            entry: entry.clone(),
        })
        .collect();
    let kept = select_newest(numbered, now, false);
    write_entries_atomic(&path, &key, vault_id, project_id, &kept)?;
    Ok(path)
}

pub fn cleanup_old_logs(state_dir: &Path, now: u64) -> io::Result<Vec<PathBuf>> {
    let dir = state_dir.join(ACTIVITY_DIR);
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut deleted = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let metadata = match fs::symlink_metadata(entry.path()) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        let is_file = metadata.file_type().is_file() || metadata.file_type().is_symlink();
        if !is_file {
            continue;
        }
        let leftover = name.starts_with('.') || name.contains(".tmp.");
        let old = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .is_some_and(|modified| now.saturating_sub(modified.as_secs()) >= RETENTION_SECS);
        if (leftover || old) && fs::remove_file(entry.path()).is_ok() {
            deleted.push(entry.path());
        }
    }
    Ok(deleted)
}

#[cfg(test)]
mod tests;
