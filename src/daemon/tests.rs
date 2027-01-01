use super::*;

fn stolen_projects(count: usize, secrets_each: usize) -> Vec<StolenProject> {
    (0..count)
        .map(|index| StolenProject {
            project_id: [index as u8; 16],
            project_name: format!("{index:0>250}"),
            old_project_key: Zeroizing::new([1u8; crypto::KEY_LEN]),
            new_project_key: Zeroizing::new([2u8; crypto::KEY_LEN]),
            secret_names: (0..secrets_each)
                .map(|secret| format!("secret_{index}_{secret}"))
                .collect(),
        })
        .collect()
}

#[test]
fn stolen_report_drops_names_then_projects_and_keeps_totals() {
    let projects = stolen_projects(300, 10);
    let removed: Vec<RemovedGrant> = (0..600)
        .map(|index| RemovedGrant {
            name: format!("grant-{index:05}"),
            project: "project".into(),
        })
        .collect();
    let (removed_names, removed_total, shown, projects_total) =
        bound_stolen_report(&removed, 3, &projects);
    assert_eq!(removed_total, 603);
    assert_eq!(projects_total, 300);
    assert!(removed_names.len() <= 603);
    assert!(shown.len() < 300);
    for project in &shown {
        assert_eq!(project.secret_total, 10);
        assert!(project.secret_names.is_empty());
    }
    let response = Response::PasswordStolen {
        removed_grants: removed_names,
        removed_grants_total: removed_total,
        projects: shown,
        projects_total,
        warnings: Vec::new(),
    };
    let encoded = protocol::encode_response(&response).unwrap();
    assert!(encoded.len() <= protocol::MAX_MESSAGE);
}

#[test]
fn damaged_report_drops_names_then_projects_and_keeps_totals() {
    let projects: Vec<RevokedDamagedProject> = (0..300)
        .map(|index| RevokedDamagedProject {
            project_id: [index as u8; 16],
            project_name: format!("{index:0>250}"),
            old_project_key: Zeroizing::new([1u8; crypto::KEY_LEN]),
            new_project_key: Zeroizing::new([2u8; crypto::KEY_LEN]),
            secret_names: (0..10)
                .map(|secret| format!("secret_{index}_{secret}"))
                .collect(),
        })
        .collect();
    let (shown, total) = bound_damaged_projects(&projects);
    assert_eq!(total, 300);
    assert!(shown.len() < 300);
    for project in &shown {
        assert_eq!(project.secret_total, 10);
        assert!(project.secret_names.is_empty());
    }
    let response = Response::GrantDamagedRevoked {
        removed: 300,
        projects: shown,
        projects_total: total,
        warnings: Vec::new(),
    };
    assert!(protocol::encode_response(&response).is_ok());
}

#[test]
fn full_vault_hint_only_for_limits_it_can_help_with() {
    for reason in [
        "the vault file would be too large (limit is 16 MiB)",
        "too many secrets in a project (limit is 4096)",
    ] {
        let text = save_error_text(VaultError::Limit(reason));
        assert!(text.contains("delete NAME --forever"), "{text}");
    }
    for reason in [
        "too many grants in the vault (limit is 4096)",
        "too many projects in the vault (limit is 4096)",
        "too many old versions for a secret (limit is 20)",
    ] {
        let text = save_error_text(VaultError::Limit(reason));
        assert!(!text.contains("delete NAME --forever"), "{text}");
    }
}

#[test]
fn backup_now_reports_a_busy_worker_as_not_finished() {
    let state_dir = tempfile::tempdir().unwrap();
    let chosen_dir = tempfile::tempdir().unwrap();
    let code = RecoveryCode::generate();
    let created =
        Vault::create_default("test password here", &code, crypto::KdfParams::CHEAP).unwrap();
    fs::write(
        state::vault_path(state_dir.path()),
        created.vault.to_bytes().unwrap(),
    )
    .unwrap();
    let state = DaemonState::new(state_dir.path().to_path_buf(), Arc::new(SystemClock::new()));
    let started = Arc::new(AtomicBool::new(false));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    state.backups.enqueue(BackupJob::Hold {
        started: Arc::clone(&started),
        release: Arc::clone(&release),
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !started.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(started.load(Ordering::SeqCst));
    let chosen = chosen_dir.path().to_string_lossy().into_owned();
    state.backups.set_chosen(Some(chosen.clone()));
    match state.backup_now_with_timeout(Duration::from_millis(50)) {
        Response::BackupDone {
            local,
            local_error,
            chosen: done,
            chosen_error,
            chosen_not_finished,
        } => {
            assert!(local.is_some());
            assert!(local_error.is_none());
            assert!(done.is_none());
            assert!(chosen_error.is_none());
            assert_eq!(chosen_not_finished.as_deref(), Some(chosen.as_str()));
        }
        other => panic!("unexpected response: {other:?}"),
    }
    {
        let mut released = release.0.lock().unwrap();
        *released = true;
        release.1.notify_all();
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while fs::read_dir(chosen_dir.path())
        .map(|entries| entries.flatten().next().is_none())
        .unwrap_or(true)
        && std::time::Instant::now() < deadline
    {
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn held_backup_worker_keeps_only_newest_automatic_job_and_times_out() {
    let dir = tempfile::tempdir().unwrap();
    let service = BackupService::new(dir.path().to_path_buf());
    let started = Arc::new(AtomicBool::new(false));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    service.enqueue(BackupJob::Hold {
        started: Arc::clone(&started),
        release: Arc::clone(&release),
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while !started.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert!(started.load(Ordering::SeqCst), "worker hook not started");
    for marker in 0..3u8 {
        service.enqueue(BackupJob::Chosen(ChosenJob {
            bytes: Some(vec![marker]),
            vault_id: Some([marker; 16]),
            now: u64::from(marker),
            force: false,
            only_if_missing: false,
            expected_chosen: None,
            reply: None,
        }));
    }
    {
        let queue = service.queue.lock().unwrap();
        assert_eq!(queue.len(), 1);
        match &queue[0] {
            BackupJob::Chosen(job) => {
                assert_eq!(job.bytes.as_deref(), Some(&[2u8][..]));
                assert_eq!(job.now, 2);
            }
            _ => panic!("expected chosen job"),
        }
    }
    let (tx, rx) = mpsc::channel::<Result<Option<PathBuf>, String>>();
    let (chosen, error, not_finished) = wait_chosen(
        Some(("C:\\slow-folder".into(), Ok(rx))),
        Duration::from_millis(30),
    );
    assert!(chosen.is_none());
    assert!(error.is_none());
    assert_eq!(not_finished.as_deref(), Some("C:\\slow-folder"));
    drop(tx);
    {
        let mut released = release.0.lock().unwrap();
        *released = true;
        release.1.notify_all();
    }
    thread::sleep(Duration::from_millis(20));
}

#[test]
fn one_failing_connection_does_not_stop_others() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let first = spawn_connection(|| panic!("simulated connection failure"));
    assert!(first.join().is_ok(), "panic escaped the connection wrapper");
    let ran = Arc::new(AtomicBool::new(false));
    let ran_flag = Arc::clone(&ran);
    let second = spawn_connection(move || ran_flag.store(true, Ordering::SeqCst));
    second.join().unwrap();
    assert!(ran.load(Ordering::SeqCst));
}

struct FixedClock(std::time::SystemTime);

impl crate::clock::Clock for FixedClock {
    fn wall_now(&self) -> std::time::SystemTime {
        self.0
    }

    fn monotonic_now(&self) -> Duration {
        Duration::ZERO
    }
}

#[test]
fn cleanup_forgets_deleted_old_log_cache_with_fake_clock() {
    let state = tempfile::tempdir().unwrap();
    let start = std::time::SystemTime::now();
    let now = unix_secs(start);
    let future = start + Duration::from_secs(activity_log::RETENTION_SECS + 20);
    let daemon = DaemonState::new(state.path().to_path_buf(), Arc::new(FixedClock(future)));
    let vault_id = [1u8; 16];
    let project_id = [2u8; 16];
    let key = [3u8; crypto::KEY_LEN];
    daemon
        .append_entry(
            &vault_id,
            &project_id,
            &key,
            ActivityEntry::new(now, Actor::You, "get", &[], None),
            now,
        )
        .unwrap();
    let path = activity_log::log_path(state.path(), &key);
    let old_time = start - Duration::from_secs(activity_log::RETENTION_SECS + 10);
    let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.set_modified(old_time).unwrap();
    drop(file);
    daemon.cleanup_activity();
    assert!(!path.exists());
    daemon
        .append_entry(
            &vault_id,
            &project_id,
            &key,
            ActivityEntry::new(now + 1, Actor::You, "get", &[], None),
            now + 1,
        )
        .unwrap();
    let loaded = activity_log::load(state.path(), &vault_id, &project_id, &key, now + 2).unwrap();
    assert_eq!(loaded.entries.len(), 1);
    assert_ne!(loaded.entries[0].entry.action, activity_log::CHANGED_ACTION);
    assert_eq!(loaded.entries[0].number, 1);
}

#[test]
fn concurrent_appends_and_activity_reads_stay_clean() {
    let state_dir = tempfile::tempdir().unwrap();
    let recovery = RecoveryCode::generate();
    let cheap = KdfParams {
        m_cost: 8,
        t_cost: 1,
        p_cost: 1,
    };
    let created = Vault::create_default("test password here", &recovery, cheap).unwrap();
    let vault_id = created.vault.vault_id;
    let project_id = created.default_project_id;
    let project_key = created.default_project_key.clone();
    fs::write(
        state::vault_path(state_dir.path()),
        created.vault.to_bytes().unwrap(),
    )
    .unwrap();
    let start = std::time::SystemTime::now();
    let clock = Arc::new(FixedClock(start));
    let state = Arc::new(DaemonState::new(
        state_dir.path().to_path_buf(),
        clock.clone(),
    ));
    let generation = state.approvals.generation();
    assert!(state.approvals.grant_if_generation(
        "default".into(),
        project_id,
        created.default_project_key,
        Deadline::after(clock.as_ref(), APPROVAL_DURATION),
        generation,
    ));
    let now = unix_secs(start);
    let stop = Arc::new(AtomicBool::new(false));
    let reader_state = Arc::clone(&state);
    let reader_stop = Arc::clone(&stop);
    let reader = thread::spawn(move || {
        let mut reads = 0usize;
        while !reader_stop.load(Ordering::SeqCst) {
            match reader_state.activity("default", None, None, 1000) {
                Response::Activity {
                    entries,
                    damaged,
                    changed,
                    ..
                } => {
                    assert!(!damaged, "damaged during concurrent append");
                    assert!(!changed, "false changed warning during concurrent append");
                    assert!(entries.len() <= 400);
                }
                other => panic!("unexpected activity response: {other:?}"),
            }
            reads += 1;
        }
        reads
    });
    let mut writers = Vec::new();
    for writer in 0..8u64 {
        let state = Arc::clone(&state);
        let key = project_key.clone();
        writers.push(thread::spawn(move || {
            for index in 0..50u64 {
                let action = format!("event-{writer}-{index}");
                state
                    .append_entry(
                        &vault_id,
                        &project_id,
                        &key,
                        ActivityEntry::new(now + index, Actor::You, &action, &[], None),
                        now + index,
                    )
                    .unwrap();
            }
        }));
    }
    for writer in writers {
        writer.join().unwrap();
    }
    stop.store(true, Ordering::SeqCst);
    let reads = reader.join().unwrap();
    assert!(reads > 0);
    match state.activity("default", None, None, 1000) {
        Response::Activity {
            entries,
            damaged,
            changed,
            ..
        } => {
            assert!(!damaged);
            assert!(!changed);
            assert_eq!(entries.len(), 400);
            for writer in 0..8u64 {
                for index in 0..50u64 {
                    let action = format!("event-{writer}-{index}");
                    assert!(
                        entries.iter().any(|entry| entry.what == action),
                        "missing {action}"
                    );
                }
            }
        }
        other => panic!("unexpected activity response: {other:?}"),
    }
    let loaded =
        activity_log::load(state_dir.path(), &vault_id, &project_id, &project_key, now).unwrap();
    assert!(!loaded.damaged);
    assert_eq!(loaded.entries.len(), 400);
}

struct AdjustableClock {
    mono: Mutex<Duration>,
}

impl Clock for AdjustableClock {
    fn wall_now(&self) -> std::time::SystemTime {
        std::time::SystemTime::UNIX_EPOCH
    }

    fn monotonic_now(&self) -> Duration {
        *self.mono.lock().unwrap()
    }
}

#[test]
fn lock_stays_only_while_password_wait_remains() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(AdjustableClock {
        mono: Mutex::new(Duration::from_secs(10)),
    });
    let state = DaemonState::new(dir.path().to_path_buf(), clock.clone());
    state.backoff.record_failure(clock.monotonic_now());
    assert_eq!(state.lock_now().1, Some(1));
    *clock.mono.lock().unwrap() += Duration::from_secs(1);
    assert_eq!(state.lock_now().1, None);
}
