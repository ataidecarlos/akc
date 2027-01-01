use super::*;
use std::time::{Duration, SystemTime};

fn setup() -> (tempfile::TempDir, [u8; 16], [u8; 16], [u8; KEY_LEN]) {
    let dir = tempfile::tempdir().unwrap();
    (
        dir,
        crypto::random_bytes::<16>(),
        crypto::random_bytes::<16>(),
        *crypto::random_key(),
    )
}

fn entry(when: u64, actor: Actor, action: &str, secret: &str) -> ActivityEntry {
    ActivityEntry::new(when, actor, action, &[secret], Some("C:\\fake\\folder"))
}

fn entries_now(
    dir: &tempfile::TempDir,
    vault_id: &[u8; 16],
    project_id: &[u8; 16],
    key: &[u8; KEY_LEN],
    now: u64,
) -> LoadResult {
    load_for_display(dir.path(), vault_id, project_id, key, now).unwrap()
}

#[test]
fn append_load_and_roundtrip() {
    let (dir, vault_id, project_id, key) = setup();
    let now = 1_000_000;
    append(
        dir.path(),
        &vault_id,
        &project_id,
        &key,
        entry(now, Actor::You, "get", "api_key"),
        now,
    )
    .unwrap();
    append(
        dir.path(),
        &vault_id,
        &project_id,
        &key,
        entry(
            now + 1,
            Actor::Grant {
                name: "agent".into(),
                id: [7u8; 16],
            },
            "refused: read-only grant",
            "api_key",
        ),
        now + 1,
    )
    .unwrap();
    let loaded = entries_now(&dir, &vault_id, &project_id, &key, now + 2);
    assert!(!loaded.damaged);
    assert_eq!(loaded.entries.len(), 2);
    assert_eq!(loaded.entries[0].number, 1);
    assert_eq!(loaded.entries[0].entry.actor, Actor::You);
    assert_eq!(loaded.entries[1].entry.action, "refused: read-only grant");
}

#[test]
fn cached_append_detects_external_tail_and_overwrites_it() {
    let (dir, vault_id, project_id, key) = setup();
    let now = 1_500_000;
    let mut cache = None;
    append_cached(
        dir.path(),
        &vault_id,
        &project_id,
        &key,
        entry(now, Actor::You, "get", "one"),
        now,
        &mut cache,
    )
    .unwrap();
    append_cached(
        dir.path(),
        &vault_id,
        &project_id,
        &key,
        entry(now + 1, Actor::You, "get", "two"),
        now + 1,
        &mut cache,
    )
    .unwrap();
    let path = log_path(dir.path(), &key);
    let mut file = OpenOptions::new().append(true).open(&path).unwrap();
    file.write_all(&[0, 0, 1, 0, 1, 2, 3]).unwrap();
    drop(file);
    append_cached(
        dir.path(),
        &vault_id,
        &project_id,
        &key,
        entry(now + 2, Actor::You, "get", "three"),
        now + 2,
        &mut cache,
    )
    .unwrap();
    let loaded = load(dir.path(), &vault_id, &project_id, &key, now + 3).unwrap();
    assert_eq!(loaded.entries.len(), 4);
    assert!(!loaded.damaged);
    assert!(!loaded.partial_tail);
    assert_eq!(loaded.entries[2].number, 3);
    assert_eq!(loaded.entries[2].entry.action, CHANGED_ACTION);
    assert_eq!(loaded.entries[3].number, 4);
}

#[test]
fn cut_to_zero_bytes_adds_change_marker_and_keeps_numbers() {
    let (dir, vault_id, project_id, key) = setup();
    let now = 1_600_000;
    let mut cache = None;
    for index in 0..4 {
        append_cached(
            dir.path(),
            &vault_id,
            &project_id,
            &key,
            entry(now + index, Actor::You, "get", &format!("name{index}")),
            now + index,
            &mut cache,
        )
        .unwrap();
    }
    let path = log_path(dir.path(), &key);
    fs::write(&path, b"").unwrap();
    let report = append_cached(
        dir.path(),
        &vault_id,
        &project_id,
        &key,
        entry(now + 4, Actor::You, "get", "after"),
        now + 4,
        &mut cache,
    )
    .unwrap();
    assert!(report.repaired_damage);
    let loaded = load(dir.path(), &vault_id, &project_id, &key, now + 5).unwrap();
    assert!(!loaded.damaged);
    assert_eq!(
        loaded.entries.iter().map(|n| n.number).collect::<Vec<_>>(),
        vec![5, 6]
    );
    assert_eq!(loaded.entries[0].entry.action, CHANGED_ACTION);
    let len = fs::metadata(&path).unwrap().len();
    let report = append_cached(
        dir.path(),
        &vault_id,
        &project_id,
        &key,
        entry(now + 5, Actor::You, "get", "next"),
        now + 5,
        &mut cache,
    )
    .unwrap();
    assert!(!report.repaired_damage);
    assert!(fs::metadata(&path).unwrap().len() > len);
    let loaded = load(dir.path(), &vault_id, &project_id, &key, now + 6).unwrap();
    assert_eq!(
        loaded
            .entries
            .iter()
            .filter(|n| n.entry.action == CHANGED_ACTION)
            .count(),
        1
    );
}

#[test]
fn cut_to_one_byte_adds_change_marker() {
    let (dir, vault_id, project_id, key) = setup();
    let now = 1_650_000;
    let mut cache = None;
    for index in 0..4 {
        append_cached(
            dir.path(),
            &vault_id,
            &project_id,
            &key,
            entry(now + index, Actor::You, "get", &format!("name{index}")),
            now + index,
            &mut cache,
        )
        .unwrap();
    }
    let path = log_path(dir.path(), &key);
    let bytes = fs::read(&path).unwrap();
    fs::write(&path, &bytes[..1]).unwrap();
    append_cached(
        dir.path(),
        &vault_id,
        &project_id,
        &key,
        entry(now + 4, Actor::You, "get", "after"),
        now + 4,
        &mut cache,
    )
    .unwrap();
    let loaded = load(dir.path(), &vault_id, &project_id, &key, now + 5).unwrap();
    assert!(!loaded.damaged);
    assert!(!loaded.partial_tail);
    assert_eq!(
        loaded.entries.iter().map(|n| n.number).collect::<Vec<_>>(),
        vec![5, 6]
    );
    assert_eq!(loaded.entries[0].entry.action, CHANGED_ACTION);
}

#[test]
fn cuts_middle_and_end_of_record_and_old_copy_get_markers() {
    let now = 1_700_000;
    for (name, cut_kind) in [("end_of_record", 2usize), ("middle_of_record", 1usize)] {
        let (dir, vault_id, project_id, key) = setup();
        let mut cache = None;
        for index in 0..4 {
            append_cached(
                dir.path(),
                &vault_id,
                &project_id,
                &key,
                entry(now + index, Actor::You, "get", &format!("name{index}")),
                now + index,
                &mut cache,
            )
            .unwrap();
        }
        let path = log_path(dir.path(), &key);
        let bytes = fs::read(&path).unwrap();
        let mut offsets = Vec::new();
        let mut offset = 0usize;
        while offset < bytes.len() {
            offsets.push(offset);
            let len = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
            offset += 4 + len;
        }
        let cut = if cut_kind == 2 {
            offsets[3]
        } else {
            offsets[2] + 10
        };
        fs::write(&path, &bytes[..cut]).unwrap();
        append_cached(
            dir.path(),
            &vault_id,
            &project_id,
            &key,
            entry(now + 4, Actor::You, "get", "after"),
            now + 4,
            &mut cache,
        )
        .unwrap();
        let loaded = load(dir.path(), &vault_id, &project_id, &key, now + 5).unwrap();
        assert!(!loaded.damaged, "{name}: marker should explain gaps");
        assert!(!loaded.partial_tail, "{name}");
        let marker = loaded
            .entries
            .iter()
            .find(|n| n.entry.action == CHANGED_ACTION)
            .unwrap_or_else(|| panic!("{name}: no marker"));
        assert_eq!(marker.number, 5, "{name}");
        assert_eq!(loaded.entries.last().unwrap().number, 6, "{name}");
        let len = fs::metadata(&path).unwrap().len();
        append_cached(
            dir.path(),
            &vault_id,
            &project_id,
            &key,
            entry(now + 5, Actor::You, "get", "next"),
            now + 5,
            &mut cache,
        )
        .unwrap();
        assert!(
            fs::metadata(&path).unwrap().len() > len,
            "{name}: rewritten"
        );
        let loaded = load(dir.path(), &vault_id, &project_id, &key, now + 6).unwrap();
        assert_eq!(
            loaded
                .entries
                .iter()
                .filter(|n| n.entry.action == CHANGED_ACTION)
                .count(),
            1,
            "{name}: marker written again"
        );
    }
    // Replace by an older copy with fewer records (numbers 1 and 2).
    let (dir, vault_id, project_id, key) = setup();
    let mut cache = None;
    for index in 0..2 {
        append_cached(
            dir.path(),
            &vault_id,
            &project_id,
            &key,
            entry(now + index, Actor::You, "get", &format!("name{index}")),
            now + index,
            &mut cache,
        )
        .unwrap();
    }
    let path = log_path(dir.path(), &key);
    let older = fs::read(&path).unwrap();
    for index in 2..4 {
        append_cached(
            dir.path(),
            &vault_id,
            &project_id,
            &key,
            entry(now + index, Actor::You, "get", &format!("name{index}")),
            now + index,
            &mut cache,
        )
        .unwrap();
    }
    fs::write(&path, &older).unwrap();
    append_cached(
        dir.path(),
        &vault_id,
        &project_id,
        &key,
        entry(now + 4, Actor::You, "get", "after"),
        now + 4,
        &mut cache,
    )
    .unwrap();
    let loaded = load(dir.path(), &vault_id, &project_id, &key, now + 5).unwrap();
    assert!(!loaded.damaged);
    assert_eq!(
        loaded.entries.iter().map(|n| n.number).collect::<Vec<_>>(),
        vec![1, 2, 5, 6]
    );
    assert_eq!(loaded.entries[2].entry.action, CHANGED_ACTION);
    let len = fs::metadata(&path).unwrap().len();
    append_cached(
        dir.path(),
        &vault_id,
        &project_id,
        &key,
        entry(now + 5, Actor::You, "get", "next"),
        now + 5,
        &mut cache,
    )
    .unwrap();
    let loaded = load(dir.path(), &vault_id, &project_id, &key, now + 6).unwrap();
    assert_eq!(
        loaded
            .entries
            .iter()
            .filter(|n| n.entry.action == CHANGED_ACTION)
            .count(),
        1
    );
    assert!(fs::metadata(&path).unwrap().len() > len);
}

#[test]
fn key_and_id_are_separate_and_project_bound() {
    let key_a = *crypto::random_key();
    let key_b = *crypto::random_key();
    assert_ne!(derive_log_key(&key_a), derive_log_key(&key_b));
    assert_ne!(derive_log_id(&key_a), derive_log_id(&key_b));
    assert_eq!(*derive_log_key(&key_a), *derive_log_key(&key_a));
    let log_key = derive_log_key(&key_a);
    assert_ne!(&log_key[..16], &derive_log_id(&key_a)[..]);
    let mut bytes = encode_entry(&entry(10, Actor::You, "get", "api_key"));
    bytes[0] ^= 0xff;
    assert!(decode_entry(&bytes).is_none());
}

#[test]
fn half_written_tail_is_dropped_and_overwritten() {
    let (dir, vault_id, project_id, key) = setup();
    let now = 2_000_000;
    append(
        dir.path(),
        &vault_id,
        &project_id,
        &key,
        entry(now, Actor::You, "get", "one"),
        now,
    )
    .unwrap();
    let path = log_path(dir.path(), &key);
    let mut bytes = fs::read(&path).unwrap();
    bytes.extend_from_slice(&[0, 0, 1, 0, 1, 2, 3]);
    fs::write(&path, &bytes).unwrap();
    let loaded = load(dir.path(), &vault_id, &project_id, &key, now).unwrap();
    assert_eq!(loaded.entries.len(), 1);
    assert!(!loaded.damaged);
    assert!(loaded.partial_tail);
    let report = append(
        dir.path(),
        &vault_id,
        &project_id,
        &key,
        entry(now + 1, Actor::You, "get", "two"),
        now + 1,
    )
    .unwrap();
    assert!(!report.repaired_damage);
    let loaded = load(dir.path(), &vault_id, &project_id, &key, now + 2).unwrap();
    assert_eq!(loaded.entries.len(), 2);
    assert_eq!(loaded.entries[1].number, 2);
    assert!(!loaded.partial_tail);
}

#[test]
fn damaged_records_are_flagged_and_readable_ones_kept() {
    let (dir, vault_id, project_id, key) = setup();
    let now = 3_000_000;
    for index in 0..3 {
        append(
            dir.path(),
            &vault_id,
            &project_id,
            &key,
            entry(now + index, Actor::You, "get", &format!("name{index}")),
            now + index,
        )
        .unwrap();
    }
    let path = log_path(dir.path(), &key);
    let mut bytes = fs::read(&path).unwrap();
    bytes[12] ^= 0x80;
    fs::write(&path, &bytes).unwrap();
    let loaded = load(dir.path(), &vault_id, &project_id, &key, now + 3).unwrap();
    assert!(loaded.damaged);
    assert_eq!(loaded.entries.len(), 2);
    assert_eq!(loaded.entries[0].number, 2);
    assert_eq!(loaded.entries[1].number, 3);
    let report = append(
        dir.path(),
        &vault_id,
        &project_id,
        &key,
        entry(now + 4, Actor::You, "get", "new"),
        now + 4,
    )
    .unwrap();
    assert!(!report.repaired_damage);
    let loaded = load(dir.path(), &vault_id, &project_id, &key, now + 5).unwrap();
    assert!(loaded.damaged);
    assert_eq!(loaded.entries.len(), 3);
    assert_eq!(
        loaded.entries.iter().map(|n| n.number).collect::<Vec<_>>(),
        vec![2, 3, 4]
    );
}

#[test]
fn moved_swapped_removed_and_cross_project_records_are_detected() {
    let (dir, vault_id, project_id, key) = setup();
    let now = 4_000_000;
    for index in 0..3 {
        append(
            dir.path(),
            &vault_id,
            &project_id,
            &key,
            entry(now + index, Actor::You, "get", &format!("name{index}")),
            now + index,
        )
        .unwrap();
    }
    let path = log_path(dir.path(), &key);
    let bytes = fs::read(&path).unwrap();
    let mut records = Vec::new();
    let mut offset = 0;
    while offset < bytes.len() {
        let len = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
        records.push(bytes[offset..offset + 4 + len].to_vec());
        offset += 4 + len;
    }
    // Swap records one and two: numbers are out of order and decryption authenticates the number,
    // so a copied or reordered record cannot masquerade as its neighbour.
    let mut swapped = Vec::new();
    swapped.extend_from_slice(&records[1]);
    swapped.extend_from_slice(&records[0]);
    swapped.extend_from_slice(&records[2]);
    fs::write(&path, &swapped).unwrap();
    let loaded = load(dir.path(), &vault_id, &project_id, &key, now + 3).unwrap();
    assert!(loaded.damaged);
    assert_eq!(
        loaded.entries.iter().map(|n| n.number).collect::<Vec<_>>(),
        vec![1, 2, 3]
    );

    // Remove the middle record: readable records remain, the gap is damaged.
    let mut removed = Vec::new();
    removed.extend_from_slice(&records[0]);
    removed.extend_from_slice(&records[2]);
    fs::write(&path, &removed).unwrap();
    let loaded = load(dir.path(), &vault_id, &project_id, &key, now + 3).unwrap();
    assert!(loaded.damaged);
    assert_eq!(
        loaded.entries.iter().map(|n| n.number).collect::<Vec<_>>(),
        vec![1, 3]
    );

    // A record copied from another project does not decrypt.
    let other_vault = crypto::random_bytes::<16>();
    let other_project = crypto::random_bytes::<16>();
    let other_key = *crypto::random_key();
    let foreign = encode_record(
        &derive_log_key(&other_key),
        &other_vault,
        &other_project,
        2,
        &entry(now + 1, Actor::You, "get", "foreign"),
    )
    .unwrap();
    let mut mixed = Vec::new();
    mixed.extend_from_slice(&records[0]);
    mixed.extend_from_slice(&foreign);
    mixed.extend_from_slice(&records[2]);
    fs::write(&path, &mixed).unwrap();
    let loaded = load(dir.path(), &vault_id, &project_id, &key, now + 3).unwrap();
    assert!(loaded.damaged);
    assert_eq!(loaded.entries.len(), 2);
    assert!(
        loaded
            .entries
            .iter()
            .all(|n| n.entry.secrets != vec!["foreign"])
    );

    // Truncating a middle record makes the rest unreadable and is reported as damaged.
    let mut cut = records[0].clone();
    cut.extend_from_slice(&records[1][..10]);
    cut.extend_from_slice(&records[2]);
    fs::write(&path, &cut).unwrap();
    let loaded = load(dir.path(), &vault_id, &project_id, &key, now + 3).unwrap();
    assert!(loaded.damaged);
    assert_eq!(loaded.entries.len(), 1);
    assert_eq!(loaded.entries[0].number, 1);
}

#[test]
fn rotation_keeps_newest_entries_under_half_and_numbers_continue() {
    let (dir, vault_id, project_id, key) = setup();
    let now = 5_000_000;
    let big = "x".repeat(MAX_SECRET_NAME_BYTES);
    let secrets: Vec<&str> = vec![&big; MAX_SECRETS_SHOWN];
    let count = 130u64;
    for index in 1..=count {
        let item = ActivityEntry::new(
            now + index,
            Actor::You,
            "run a-very-long-program-name",
            &secrets,
            Some("C:\\fake\\folder"),
        );
        append(dir.path(), &vault_id, &project_id, &key, item, now + index).unwrap();
    }
    let path = log_path(dir.path(), &key);
    let len = fs::metadata(&path).unwrap().len() as usize;
    assert!(len <= MAX_LOG_BYTES, "size {len}");
    let loaded = load(dir.path(), &vault_id, &project_id, &key, now + count + 1).unwrap();
    assert!(!loaded.damaged);
    assert!(!loaded.entries.is_empty());
    assert!(
        loaded.entries.first().unwrap().number > 1,
        "rotation did not drop old entries"
    );
    assert_eq!(
        loaded.entries.last().unwrap().number,
        count,
        "numbers must continue after rotation"
    );
    let numbers: Vec<u64> = loaded.entries.iter().map(|n| n.number).collect();
    assert!(numbers.windows(2).all(|w| w[1] == w[0] + 1));
    append(
        dir.path(),
        &vault_id,
        &project_id,
        &key,
        entry(now + count + 1, Actor::You, "get", "next"),
        now + count + 1,
    )
    .unwrap();
    let loaded = load(dir.path(), &vault_id, &project_id, &key, now + count + 2).unwrap();
    assert_eq!(loaded.entries.last().unwrap().number, count + 1);
}

#[test]
fn ninety_day_limit_filters_and_rotates_with_fake_clock() {
    let (dir, vault_id, project_id, key) = setup();
    let start = 6_000_000;
    append(
        dir.path(),
        &vault_id,
        &project_id,
        &key,
        entry(start, Actor::You, "get", "old"),
        start,
    )
    .unwrap();
    let before_expiry = start + RETENTION_SECS - 1;
    let loaded = load_for_display(dir.path(), &vault_id, &project_id, &key, before_expiry).unwrap();
    assert_eq!(loaded.entries.len(), 1);

    let after_expiry = start + RETENTION_SECS;
    let loaded = load_for_display(dir.path(), &vault_id, &project_id, &key, after_expiry).unwrap();
    assert!(loaded.entries.is_empty());
    append(
        dir.path(),
        &vault_id,
        &project_id,
        &key,
        entry(after_expiry, Actor::You, "get", "new"),
        after_expiry,
    )
    .unwrap();
    let loaded =
        load_for_display(dir.path(), &vault_id, &project_id, &key, after_expiry + 1).unwrap();
    assert_eq!(loaded.entries.len(), 1);
    assert_eq!(loaded.entries[0].entry.secrets, vec!["new"]);
    assert_eq!(
        loaded.entries[0].number, 2,
        "numbers continue across age rotation"
    );
}

#[test]
fn cleanup_deletes_old_logs_without_keys_and_removes_leftovers() {
    let (dir, vault_id, project_id, key) = setup();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    append(
        dir.path(),
        &vault_id,
        &project_id,
        &key,
        entry(now, Actor::You, "get", "api_key"),
        now,
    )
    .unwrap();
    let log = log_path(dir.path(), &key);
    let leftover = dir.path().join(ACTIVITY_DIR).join(".tmp.leftover");
    fs::write(&leftover, b"junk").unwrap();
    let old = SystemTime::now() - Duration::from_secs(RETENTION_SECS + 10);
    let file = OpenOptions::new().write(true).open(&log).unwrap();
    file.set_modified(old).unwrap();
    cleanup_old_logs(dir.path(), now).unwrap();
    assert!(!log.exists(), "old log was not deleted");
    assert!(!leftover.exists(), "leftover temp file was not deleted");
}

#[test]
fn rekey_writes_new_id_before_old_is_removed_and_old_key_cannot_read() {
    let (dir, vault_id, project_id, old_key) = setup();
    let new_key = *crypto::random_key();
    let now = 8_000_000;
    append(
        dir.path(),
        &vault_id,
        &project_id,
        &old_key,
        entry(now, Actor::You, "get", "api_key"),
        now,
    )
    .unwrap();
    let event = ActivityEntry::new(now + 1, Actor::You, "grant revoked agent", &[], None);
    let files = prepare_rekey(
        dir.path(),
        &vault_id,
        &project_id,
        &old_key,
        &new_key,
        &[event],
        now + 1,
    )
    .unwrap();
    assert!(!files.damaged);
    assert!(files.old_path.exists());
    assert!(files.new_path.exists());
    assert_ne!(files.old_path, files.new_path);
    fs::remove_file(&files.old_path).unwrap();
    let loaded = load(dir.path(), &vault_id, &project_id, &new_key, now + 2).unwrap();
    assert_eq!(loaded.entries.len(), 2);
    assert_eq!(loaded.entries[0].entry.secrets, vec!["api_key"]);
    assert_eq!(loaded.entries[1].entry.action, "grant revoked agent");
    let old_loaded = load(dir.path(), &vault_id, &project_id, &old_key, now + 2).unwrap();
    assert!(old_loaded.entries.is_empty());
    fs::copy(&files.new_path, &files.old_path).unwrap();
    let copied = load(dir.path(), &vault_id, &project_id, &old_key, now + 2).unwrap();
    assert!(copied.entries.is_empty());
    assert!(copied.damaged);
    fs::remove_file(&files.old_path).unwrap();
}
