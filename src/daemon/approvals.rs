use super::*;

impl DaemonState {
    pub(super) fn check_password(
        &self,
        stream: &mut Stream,
        password: &[u8],
    ) -> Result<(Vault, Zeroizing<[u8; crypto::KEY_LEN]>), Response> {
        let initial = self.load_vault().map_err(Response::Error)?;
        let password = String::from_utf8_lossy(password);
        let prepared = match initial.prepare_password(&password, KdfParams::PRODUCTION) {
            Ok(prepared) => prepared,
            Err(_) => return Err(Response::Error("could not check the password".into())),
        };
        let vault_key = match initial.unlock_vault_key_prepared(&prepared) {
            Ok(key) => key,
            Err(VaultError::WrongPassword) => {
                self.backoff.record_failure(self.clock.monotonic_now());
                return Err(Response::WrongPassword);
            }
            Err(_) => {
                self.backoff.record_success();
                return Err(Response::Error("vault cannot be read".into()));
            }
        };
        if !ipc::peer_alive(stream) {
            return Err(Response::Error("client disconnected".into()));
        }
        self.backoff.record_success();
        Ok((initial, vault_key))
    }

    pub(super) fn check_password_only(&self, stream: &mut Stream, password: &[u8]) -> Response {
        let _gate = self
            .attempt_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(response) = self.wait_for_attempt(stream) {
            return response;
        }
        match self.check_password(stream, password) {
            Ok((_vault, key)) => {
                drop(key);
                Response::Ok
            }
            Err(response) => response,
        }
    }

    pub(super) fn check_recovery_only(&self, stream: &mut Stream, code: &str) -> Response {
        let _gate = self
            .attempt_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(response) = self.wait_for_attempt(stream) {
            return response;
        }
        let parsed = match RecoveryCode::parse(code) {
            Ok(code) => code,
            Err(_) => {
                self.backoff.record_failure(self.clock.monotonic_now());
                return Response::WrongRecoveryCode;
            }
        };
        let vault = match self.load_vault() {
            Ok(vault) => vault,
            Err(message) => return Response::Error(message),
        };
        match vault.unlock_vault_key_recovery(&parsed) {
            Ok(key) => {
                drop(key);
                self.backoff.record_success();
                Response::Ok
            }
            Err(VaultError::WrongRecoveryCode) => {
                self.backoff.record_failure(self.clock.monotonic_now());
                Response::WrongRecoveryCode
            }
            Err(_) => {
                self.backoff.record_success();
                Response::Error("vault cannot be read".into())
            }
        }
    }

    pub(super) fn wait_for_attempt(&self, stream: &mut Stream) -> Option<Response> {
        loop {
            let wait = self.backoff.wait_time(self.clock.monotonic_now());
            if wait.is_zero() {
                break;
            }
            thread::sleep(wait.min(WAIT_SLICE));
            if !ipc::peer_alive(stream) {
                return Some(Response::Error("client disconnected".into()));
            }
        }
        if !ipc::peer_alive(stream) {
            return Some(Response::Error("client disconnected".into()));
        }
        None
    }

    pub(super) fn approve(
        &self,
        stream: &mut Stream,
        project: &str,
        password: &[u8],
        folder: Option<(&str, bool)>,
        duration_secs: u64,
        arrival_generation: u64,
    ) -> Response {
        if !(grant_codec::MIN_APPROVAL_SECS..=APPROVAL_DURATION.as_secs()).contains(&duration_secs)
        {
            return Response::Error("approval duration must be from 1 minute to 8 hours".into());
        }
        let _gate = self
            .attempt_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(response) = self.wait_for_attempt(stream) {
            return response;
        }
        let (initial, vault_key) = match self.check_password(stream, password) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let _write = self.gate_write();
        let vault = match self.load_current(&initial) {
            Ok(vault) => vault,
            Err(response) => return response,
        };
        let (opened, damaged_values, damaged_projects) =
            match vault.check_for_approve(&vault_key, project) {
                crate::vault::ApproveCheck::Usable {
                    project,
                    damaged_values,
                    other_damaged_projects,
                } => (project, damaged_values, other_damaged_projects),
                crate::vault::ApproveCheck::Unusable { damaged_projects } => {
                    return self.no_readable_project_error(project, damaged_projects);
                }
                crate::vault::ApproveCheck::NotFound => {
                    return Response::Error(format!("unknown project '{}'", safe_text(project)));
                }
            };
        if !ipc::peer_alive(stream) {
            return Response::Error("client disconnected".into());
        }
        let deadline = Deadline::after(self.clock.as_ref(), Duration::from_secs(duration_secs));
        let project_id = opened.id;
        let project_key = Zeroizing::new(*opened.key);
        if !self.approvals.grant_if_generation(
            project.to_owned(),
            opened.id,
            opened.key,
            deadline,
            arrival_generation,
        ) {
            return Response::Error("approval cancelled by lock".into());
        }
        if let Some((folder, folder_text_shown)) = folder {
            enum StoreResult {
                Allowed { newly_allowed: bool },
                NotShown,
            }
            let result = (|| -> Result<StoreResult, crate::folders::FolderError> {
                let mut store = FolderStore::load(&self.state_dir)?;
                if store.is_allowed(&project_key, &vault.vault_id, &project_id, project, folder) {
                    return Ok(StoreResult::Allowed {
                        newly_allowed: false,
                    });
                }
                if folder_text_shown {
                    let newly_allowed =
                        store.allow(&project_key, &vault.vault_id, &project_id, project, folder)?;
                    if newly_allowed {
                        store.save(&self.state_dir)?;
                    }
                    Ok(StoreResult::Allowed { newly_allowed })
                } else {
                    if store.drop_entry(folder, project) {
                        store.save(&self.state_dir)?;
                    }
                    Ok(StoreResult::NotShown)
                }
            })();
            let newly_allowed = match result {
                Ok(StoreResult::Allowed { newly_allowed }) => newly_allowed,
                Ok(StoreResult::NotShown) => return Response::FolderNotAllowedYet,
                Err(error) => return Response::FolderNotStored(error.to_string()),
            };
            self.log_event(
                &vault.vault_id,
                &project_id,
                &project_key,
                Actor::You,
                "approve",
                &[],
                Some(folder),
            );
            if newly_allowed {
                self.log_event(
                    &vault.vault_id,
                    &project_id,
                    &project_key,
                    Actor::You,
                    "folder allowed",
                    &[],
                    Some(folder),
                );
            }
        } else {
            self.log_event(
                &vault.vault_id,
                &project_id,
                &project_key,
                Actor::You,
                "approve",
                &[],
                None,
            );
        }
        Response::Approved {
            damaged_values,
            damaged_projects,
        }
    }

    pub(super) fn backup_restore_hint(&self) -> String {
        match backup_store::local_newest(&self.state_dir) {
            Some(file) => format!(
                "To go back to a backup, run: akc restore {}",
                crate::text::safe_path(&file.path.to_string_lossy())
            ),
            None => "To go back to a backup, run: akc restore FILE".to_owned(),
        }
    }

    pub(super) fn no_readable_project_error(
        &self,
        project: &str,
        damaged_projects: u32,
    ) -> Response {
        let (noun, verb) = if damaged_projects == 1 {
            ("project", "is")
        } else {
            ("projects", "are")
        };
        Response::Error(format!(
            "There is no readable project '{}', but {damaged_projects} {noun} in this vault {verb} damaged. {}",
            safe_text(project),
            self.backup_restore_hint()
        ))
    }
}
