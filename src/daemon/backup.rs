use super::*;

impl DaemonState {
    pub(super) fn daily_local(&self, now: u64) {
        let path = state::vault_path(&self.state_dir);
        if !path.exists() {
            return;
        }
        match backup_store::daily_before_save(&self.state_dir, &path, now) {
            Ok(_) => self.backups.clear_failure("local"),
            Err(error) => self.backups.set_failure("local", now, &error),
        }
    }

    pub(super) fn run_local_cleanup(&self, now: u64) {
        let path = state::vault_path(&self.state_dir);
        if !path.exists() {
            self.backups.cleanup_succeeded();
            return;
        }
        match backup_store::run_sensitive_cleanup(&self.state_dir, &path, now) {
            Ok(_) => self.backups.cleanup_succeeded(),
            Err(error) => self.backups.cleanup_failed(now, &error),
        }
    }

    pub(super) fn check_unreadable_settings(&self, now: u64) {
        let loaded = backup_store::load_settings_checked(&self.state_dir);
        if loaded.unreadable && self.backups.note_unreadable() {
            let _write = self.gate_write();
            self.run_local_cleanup(now);
        }
    }

    pub(super) fn begin_sensitive_save(&self) -> bool {
        self.backups.mark_cleanup_pending()
    }

    pub(super) fn abort_sensitive_save(&self, newly_pending: bool) {
        if newly_pending {
            self.backups.clear_cleanup_pending();
        }
    }

    pub(super) fn finish_sensitive_save(&self, now: u64) {
        self.run_local_cleanup(now);
    }

    pub(super) fn hourly_backup(&self) {
        self.backup_tick(false);
    }

    pub(super) fn startup_backup(&self) {
        self.backup_tick(true);
    }

    fn backup_tick(&self, startup: bool) {
        let now = unix_secs(self.clock.wall_now());
        self.check_unreadable_settings(now);
        let pending = self.backups.snapshot().0.cleanup_pending;
        if pending {
            let _write = self.gate_write();
            self.run_local_cleanup(now);
        }
        let path = state::vault_path(&self.state_dir);
        let snapshot = {
            let _read = self.gate_read();
            let still_pending = self.backups.snapshot().0.cleanup_pending;
            if !still_pending {
                self.daily_local(now);
            }
            if path.exists() {
                let vault_id = backup_store::vault_id_from_file(&path);
                let bytes = vault_id.and_then(|_| {
                    crate::input::read_regular_file(&path, crate::input::VAULT_FILE_LIMIT).ok()
                });
                bytes.zip(vault_id)
            } else {
                None
            }
        };
        let chosen = self.backups.snapshot().0.chosen;
        if let Some((bytes, vault_id)) = snapshot {
            backup_store::cleanup_local_temp_leftovers(&self.state_dir);
            if chosen.is_some() {
                self.backups.enqueue(BackupJob::Chosen(ChosenJob {
                    bytes: Some(bytes),
                    vault_id: Some(vault_id),
                    now,
                    force: false,
                    only_if_missing: startup,
                    expected_chosen: chosen,
                    reply: None,
                }));
            }
        }
    }

    pub(super) fn local_backup_now(&self, now: u64) -> Result<PathBuf, String> {
        let path = state::vault_path(&self.state_dir);
        let result = backup_store::backup_local_now(&self.state_dir, &path, &[0u8; 16], now);
        match &result {
            Ok(path) => {
                self.backups.clear_failure("local");
                Ok(path.clone())
            }
            Err(error) => {
                self.backups.set_failure("local", now, error);
                Err(error.clone())
            }
        }
    }

    pub(super) fn backup_now(&self) -> Response {
        self.backup_now_with_timeout(BACKUP_WAIT_TIMEOUT)
    }

    pub(super) fn backup_now_with_timeout(&self, timeout: Duration) -> Response {
        let now = unix_secs(self.clock.wall_now());
        self.check_unreadable_settings(now);
        let path = state::vault_path(&self.state_dir);
        if !path.exists() {
            return Response::Error("no vault found; run: akc init".into());
        }
        let (local, local_error, chosen_wait) = {
            let _write = self.gate_write();
            let (local, local_error) = match self.local_backup_now(now) {
                Ok(path) => (Some(path.to_string_lossy().into_owned()), None),
                Err(error) => (None, Some(error)),
            };
            let chosen = self.backups.snapshot().0.chosen;
            let wait = match chosen {
                Some(folder) => {
                    let result = match crate::input::read_regular_file(
                        &path,
                        crate::input::VAULT_FILE_LIMIT,
                    ) {
                        Ok(bytes) => match backup_store::vault_id_from_file(&path) {
                            Some(vault_id) => {
                                let (tx, rx) = mpsc::channel();
                                self.backups.enqueue(BackupJob::Chosen(ChosenJob {
                                    bytes: Some(bytes),
                                    vault_id: Some(vault_id),
                                    now,
                                    force: true,
                                    only_if_missing: false,
                                    expected_chosen: Some(folder.clone()),
                                    reply: Some(tx),
                                }));
                                Ok(rx)
                            }
                            None => Err("vault header is unreadable".to_owned()),
                        },
                        Err(error) => Err(format!("cannot read vault: {error}")),
                    };
                    Some((folder, result))
                }
                None => None,
            };
            (local, local_error, wait)
        };
        let (chosen, chosen_error, chosen_not_finished) = wait_chosen(chosen_wait, timeout);
        Response::BackupDone {
            local,
            local_error,
            chosen,
            chosen_error,
            chosen_not_finished,
        }
    }

    pub(super) fn backup_set_folder(&self, folder: Option<String>) -> Response {
        self.backup_set_folder_with_timeout(folder, BACKUP_WAIT_TIMEOUT)
    }

    pub(super) fn backup_set_folder_with_timeout(
        &self,
        folder: Option<String>,
        timeout: Duration,
    ) -> Response {
        let now = unix_secs(self.clock.wall_now());
        self.check_unreadable_settings(now);
        if folder.is_none() {
            let _write = self.gate_write();
            self.backups.set_chosen(None);
            return Response::Ok;
        }
        let folder = folder.unwrap();
        let path = state::vault_path(&self.state_dir);
        let (local, local_error, chosen_wait) = {
            let _write = self.gate_write();
            self.backups.set_chosen(Some(folder.clone()));
            if !path.exists() {
                (None, Some("no vault found; run: akc init".to_owned()), None)
            } else {
                let (local, local_error) = match self.local_backup_now(now) {
                    Ok(path) => (Some(path.to_string_lossy().into_owned()), None),
                    Err(error) => (None, Some(error)),
                };
                let result =
                    match crate::input::read_regular_file(&path, crate::input::VAULT_FILE_LIMIT) {
                        Ok(bytes) => match backup_store::vault_id_from_file(&path) {
                            Some(vault_id) => {
                                let (tx, rx) = mpsc::channel();
                                self.backups.enqueue(BackupJob::Chosen(ChosenJob {
                                    bytes: Some(bytes),
                                    vault_id: Some(vault_id),
                                    now,
                                    force: true,
                                    only_if_missing: false,
                                    expected_chosen: Some(folder.clone()),
                                    reply: Some(tx),
                                }));
                                Ok(rx)
                            }
                            None => Err("vault header is unreadable".to_owned()),
                        },
                        Err(error) => Err(format!("cannot read vault: {error}")),
                    };
                (local, local_error, Some((folder, result)))
            }
        };
        let (chosen, chosen_error, chosen_not_finished) = wait_chosen(chosen_wait, timeout);
        Response::BackupDone {
            local,
            local_error,
            chosen,
            chosen_error,
            chosen_not_finished,
        }
    }

    pub(super) fn backup_status(&self) -> Response {
        let now = unix_secs(self.clock.wall_now());
        self.check_unreadable_settings(now);
        let (settings, unreadable) = self.backups.snapshot();
        let data = backup_store::status_data(&self.state_dir, &settings, unreadable, now);
        Response::BackupStatus(Box::new(BackupStatusInfo {
            local_dir: data.local_dir,
            local_newest: file_info(data.local_newest),
            chosen: data.chosen,
            chosen_newest: file_info(data.chosen_newest),
            missing_since: data.missing_since,
            failure_target: data.failure.as_ref().map(|failure| failure.target.clone()),
            failure_when: data.failure.as_ref().map_or(0, |failure| failure.when),
            failure_message: data
                .failure
                .as_ref()
                .map(|failure| failure.message.clone())
                .unwrap_or_default(),
            settings_unreadable: data.settings_unreadable,
            advice: data.advice,
            any_chosen_folder: data.any_chosen_folder,
        }))
    }

    pub(super) fn purge_due_vault(&self) {
        let _write = self.gate_write();
        let Ok(mut vault) = Vault::load(&state::vault_path(&self.state_dir)) else {
            return;
        };
        if vault.purge_expired(unix_secs(self.clock.wall_now())) {
            let _ = self.save_vault(&mut vault);
        }
    }

    pub fn purge_expired(&self) {
        self.approvals.purge_expired(self.clock.as_ref());
    }
}
