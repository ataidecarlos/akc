use super::*;

impl DaemonState {
    pub(super) fn add_project(
        &self,
        stream: &mut Stream,
        project: &str,
        password: &[u8],
        arrival_generation: u64,
    ) -> Response {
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
        let mut current = match self.load_current(&initial) {
            Ok(vault) => vault,
            Err(response) => return response,
        };
        let opened = match current.add_project(&vault_key, project) {
            Ok(opened) => opened,
            Err(VaultError::ProjectExists) => return Response::Exists,
            Err(VaultError::NoReadableProject(count)) => {
                return self.no_readable_project_error(project, count);
            }
            Err(VaultError::Format("invalid project name")) => {
                return Response::Error("invalid project name".into());
            }
            Err(_) => return Response::Error("vault cannot be read".into()),
        };
        if let Err(message) = self.save_vault(&mut current) {
            return Response::Error(message);
        }
        let deadline = Deadline::after(self.clock.as_ref(), APPROVAL_DURATION);
        if !self.approvals.grant_if_generation(
            project.to_owned(),
            opened.id,
            opened.key,
            deadline,
            arrival_generation,
        ) {
            return Response::Error("project created, but approval was cancelled by lock".into());
        }
        Response::Ok
    }

    pub(super) fn recover(
        &self,
        stream: &mut Stream,
        code: &str,
        new_password: &[u8],
        new_recovery_code: &str,
    ) -> Response {
        let _gate = self
            .attempt_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(response) = self.wait_for_attempt(stream) {
            return response;
        }
        let new_password = String::from_utf8_lossy(new_password);
        if let Err(reason) = password::validate(&new_password) {
            self.backoff.record_success();
            return Response::Error(format!("password not accepted: {reason}"));
        }
        let old_code = match RecoveryCode::parse(code) {
            Ok(code) => code,
            Err(_) => {
                self.backoff.record_failure(self.clock.monotonic_now());
                return Response::WrongRecoveryCode;
            }
        };
        let new_code = match RecoveryCode::parse(new_recovery_code) {
            Ok(code) => code,
            Err(_) => {
                self.backoff.record_success();
                return Response::Error(
                    "new recovery code is not valid; nothing was changed".into(),
                );
            }
        };
        let (new_salt, new_unlock) =
            match Vault::prepare_new_password(&new_password, KdfParams::PRODUCTION) {
                Ok(value) => value,
                Err(_) => {
                    self.backoff.record_success();
                    return Response::Error("could not prepare the new password".into());
                }
            };
        let _write = self.gate_write();
        let mut vault = match self.load_vault() {
            Ok(vault) => vault,
            Err(message) => return Response::Error(message),
        };
        match vault.recover_prepared(&old_code, new_salt, &new_unlock, &new_code) {
            Ok(()) => {}
            Err(VaultError::WrongRecoveryCode) => {
                self.backoff.record_failure(self.clock.monotonic_now());
                return Response::WrongRecoveryCode;
            }
            Err(_) => {
                self.backoff.record_success();
                return Response::Error("vault cannot be read".into());
            }
        }
        let save_now = unix_secs(self.clock.wall_now());
        let pending_new = self.begin_sensitive_save();
        if let Err(message) = self.save_vault(&mut vault) {
            self.abort_sensitive_save(pending_new);
            self.backoff.record_success();
            return Response::Error(format!("{message}; nothing was changed"));
        }
        self.finish_sensitive_save(save_now);
        let mut warnings = Vec::new();
        match vault
            .unlock_vault_key_recovery(&new_code)
            .and_then(|vault_key| vault.project_keys(&vault_key))
        {
            Ok(projects) => {
                self.log_password_changed_all_projects(&vault.vault_id, &projects, &mut warnings)
            }
            Err(_) => {
                self.mark_log_missing();
                warnings.push(format!(
                    "{}could not record activity: could not read project keys",
                    activity_log::WARNING_PREFIX
                ));
            }
        }
        self.backoff.record_success();
        self.approvals.lock();
        let grants_left = u32::try_from(vault.grants.len()).unwrap_or(u32::MAX);
        Response::Recovered {
            grants_left,
            warnings,
        }
    }

    pub(super) fn init(
        &self,
        password: &[u8],
        recovery_code: &str,
        arrival_generation: u64,
    ) -> Response {
        if state::vault_path(&self.state_dir).exists() {
            return Response::Error("a vault already exists; nothing was changed".into());
        }
        let code = match RecoveryCode::parse(recovery_code) {
            Ok(code) => code,
            Err(_) => return Response::Error("invalid recovery code; nothing was created".into()),
        };
        let password = String::from_utf8_lossy(password);
        if let Err(reason) = password::validate(&password) {
            return Response::Error(format!(
                "password not accepted: {reason}; nothing was created"
            ));
        }
        let (salt, prepared) = match Vault::prepare_new_password(&password, KdfParams::PRODUCTION) {
            Ok(value) => value,
            Err(_) => return Response::Error("could not create the vault".into()),
        };
        let _write = self.gate_write();
        if state::vault_path(&self.state_dir).exists() {
            return Response::Error("a vault already exists; nothing was changed".into());
        }
        if FolderStore::default().save(&self.state_dir).is_err() {
            return Response::Error(
                "could not reset the folder permissions; nothing was created".into(),
            );
        }
        let mut created = match Vault::create_default_prepared(&code, salt, &prepared) {
            Ok(created) => created,
            Err(_) => return Response::Error("could not create the vault".into()),
        };
        if let Err(message) = self.save_vault(&mut created.vault) {
            return Response::Error(format!("{message}; nothing was created"));
        }
        let now = unix_secs(self.clock.wall_now());
        let _ = self.local_backup_now(now);
        let deadline = Deadline::after(self.clock.as_ref(), APPROVAL_DURATION);
        if !self.approvals.grant_if_generation(
            "default".into(),
            created.default_project_id,
            created.default_project_key,
            deadline,
            arrival_generation,
        ) {
            return Response::Error(
                "vault created, but approval was cancelled by lock; run: akc approve default"
                    .into(),
            );
        }
        Response::Ok
    }

    pub(super) fn change_password(
        &self,
        stream: &mut Stream,
        old_password: &[u8],
        new_password: &[u8],
        new_recovery_code: Option<&str>,
    ) -> Response {
        let _gate = self
            .attempt_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(response) = self.wait_for_attempt(stream) {
            return response;
        }
        let new_password = String::from_utf8_lossy(new_password);
        if let Err(reason) = password::validate(&new_password) {
            self.backoff.record_success();
            return Response::Error(format!("password not accepted: {reason}"));
        }
        let new_code = match new_recovery_code {
            Some(code) => match RecoveryCode::parse(code) {
                Ok(code) => Some(code),
                Err(_) => {
                    self.backoff.record_success();
                    return Response::Error(
                        "new recovery code is not valid; nothing was changed".into(),
                    );
                }
            },
            None => None,
        };
        let (initial, vault_key) = match self.check_password(stream, old_password) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let old_password = String::from_utf8_lossy(old_password);
        if password::normalize(&old_password) == password::normalize(&new_password) {
            return Response::Error("the new password is the same as the old one".into());
        }
        let (new_salt, new_unlock) =
            match Vault::prepare_new_password(&new_password, KdfParams::PRODUCTION) {
                Ok(value) => value,
                Err(_) => return Response::Error("could not prepare the new password".into()),
            };
        let _write = self.gate_write();
        let mut vault = match self.load_current(&initial) {
            Ok(vault) => vault,
            Err(response) => return response,
        };
        let Some(code) = new_code else {
            if vault
                .relock_password(&vault_key, new_salt, &new_unlock)
                .is_err()
            {
                return Response::Error("vault cannot be read".into());
            }
            let save_now = unix_secs(self.clock.wall_now());
            let pending_new = self.begin_sensitive_save();
            if let Err(message) = self.save_vault(&mut vault) {
                self.abort_sensitive_save(pending_new);
                return Response::Error(message);
            }
            self.finish_sensitive_save(save_now);
            let mut warnings = Vec::new();
            match vault.project_keys(&vault_key) {
                Ok(projects) => self.log_password_changed_all_projects(
                    &vault.vault_id,
                    &projects,
                    &mut warnings,
                ),
                Err(_) => {
                    self.mark_log_missing();
                    warnings.push(format!(
                        "{}could not record activity: could not read project keys",
                        activity_log::WARNING_PREFIX
                    ));
                }
            }
            return Response::PasswordChanged { warnings };
        };
        let stolen = match vault.change_password_stolen(&vault_key, new_salt, &new_unlock, &code) {
            Ok(stolen) => stolen,
            Err(_) => return Response::Error("vault cannot be read".into()),
        };
        let (removed_grants, removed_grants_total, projects, projects_total) = bound_stolen_report(
            &stolen.removed_grants,
            stolen.damaged_grants,
            &stolen.projects,
        );
        let now = unix_secs(self.clock.wall_now());
        let event = ActivityEntry::new(now, Actor::You, "password changed", &[], None);
        let log_plans: Vec<LogRekeyPlan> = stolen
            .projects
            .iter()
            .map(|project| {
                self.plan_log_rekey(
                    &stolen.vault_id,
                    &project.project_id,
                    &project.old_project_key,
                    &project.new_project_key,
                    event.clone(),
                    now,
                )
            })
            .collect();
        let pending_new = self.begin_sensitive_save();
        if let Err(message) = self.save_vault(&mut vault) {
            self.abort_sensitive_save(pending_new);
            for plan in &log_plans {
                self.abort_log_rekey(plan);
            }
            return Response::Error(message);
        }
        self.finish_sensitive_save(now);
        self.approvals.lock();
        let mut warnings = Vec::new();
        for plan in log_plans {
            self.finish_log_rekey_plan(&stolen.vault_id, plan, now, &mut warnings);
        }
        if !stolen.projects.is_empty() {
            match FolderStore::load(&self.state_dir) {
                Ok(mut store) => {
                    let mut changed = false;
                    for project in &stolen.projects {
                        match store.reseal_project(
                            &project.old_project_key,
                            &project.new_project_key,
                            &stolen.vault_id,
                            &project.project_id,
                            &project.project_name,
                        ) {
                            Ok(updated) => changed |= updated,
                            Err(error) => warnings.push(format!(
                                "could not update the folder permissions for '{}': {error}",
                                safe_text(&project.project_name)
                            )),
                        }
                    }
                    if changed && let Err(error) = store.save(&self.state_dir) {
                        warnings.push(format!("could not save the folder permissions: {error}"));
                    }
                }
                Err(error) => {
                    warnings.push(format!("could not load the folder permissions: {error}"));
                }
            }
        }
        warnings.extend(grant_codec::remove_grant_files_for_ids(
            &self.state_dir,
            &stolen.removed_ids,
        ));
        fit_stolen_warnings(&removed_grants, &projects, &mut warnings);
        Response::PasswordStolen {
            removed_grants,
            removed_grants_total,
            projects,
            projects_total,
            warnings,
        }
    }
}
