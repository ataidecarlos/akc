use super::*;

impl DaemonState {
    pub(super) fn get(&self, project: &str, name: &str, folder: Option<&str>) -> Response {
        let _read = self.gate_read();
        let Some(approved) = self.approvals.get_approval(project, self.clock.as_ref()) else {
            return Response::NotApproved;
        };
        let vault = match self.load_vault() {
            Ok(vault) => vault,
            Err(message) => return Response::Error(message),
        };
        if let Err(response) = self.check_folder(&vault, &approved, project, folder, &[name]) {
            return response;
        }
        match vault.read_secret(&approved.id, &approved.key, name) {
            Ok(SecretRead::Found(value)) => {
                self.log_event(
                    &vault.vault_id,
                    &approved.id,
                    &approved.key,
                    Actor::You,
                    "get",
                    &[name],
                    folder,
                );
                Response::Secret {
                    project: project.to_owned(),
                    value,
                }
            }
            Ok(SecretRead::Deleted) => Response::SecretsDeleted {
                project: project.to_owned(),
                names: vec![name.to_owned()],
            },
            Ok(SecretRead::Missing) => Response::NotFound(format!(
                "secret '{}' not found in project '{}'",
                safe_text(name),
                safe_text(project)
            )),
            Err(error) => secret_error_response(error, name, project),
        }
    }

    pub(super) fn get_many(
        &self,
        project: &str,
        names: &[String],
        folder: &str,
        program: Option<&str>,
    ) -> Response {
        let _read = self.gate_read();
        let Some(approved) = self.approvals.get_approval(project, self.clock.as_ref()) else {
            return Response::NotApproved;
        };
        let vault = match self.load_vault() {
            Ok(vault) => vault,
            Err(message) => return Response::Error(message),
        };
        let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
        if let Err(response) =
            self.check_folder(&vault, &approved, project, Some(folder), &name_refs)
        {
            return response;
        }
        let mut found = Vec::with_capacity(names.len());
        let mut missing = Vec::new();
        let mut deleted = Vec::new();
        for name in names {
            match vault.read_secret(&approved.id, &approved.key, name) {
                Ok(SecretRead::Found(value)) => found.push((name.clone(), value)),
                Ok(SecretRead::Deleted) => {
                    if !deleted.contains(name) {
                        deleted.push(name.clone());
                    }
                }
                Ok(SecretRead::Missing) => {
                    if !missing.contains(name) {
                        missing.push(name.clone());
                    }
                }
                Err(error) => return secret_error_response(error, name, project),
            }
        }
        if !deleted.is_empty() {
            Response::SecretsDeleted {
                project: project.to_owned(),
                names: deleted,
            }
        } else if missing.is_empty() {
            let action = match program {
                Some(program) if !program.is_empty() => format!("run {program}"),
                _ => "run".to_owned(),
            };
            self.log_event(
                &vault.vault_id,
                &approved.id,
                &approved.key,
                Actor::You,
                &action,
                &name_refs,
                Some(folder),
            );
            Response::Secrets(found)
        } else {
            Response::Missing(missing)
        }
    }

    pub(super) fn list(&self, project: &str, folder: Option<&str>) -> Response {
        let _read = self.gate_read();
        let Some(approved) = self.approvals.get_approval(project, self.clock.as_ref()) else {
            return Response::NotApproved;
        };
        let vault = match self.load_vault() {
            Ok(vault) => vault,
            Err(message) => return Response::Error(message),
        };
        if let Err(response) = self.check_folder(&vault, &approved, project, folder, &[]) {
            return response;
        }
        match vault.list_secret_names(&approved.id, &approved.key) {
            Ok(names) => Response::Names(names),
            Err(_) => Response::Error("vault cannot be read".into()),
        }
    }

    pub(super) fn set(
        &self,
        project: &str,
        name: &str,
        value: &[u8],
        replace: bool,
        folder: Option<&str>,
        dry_run: bool,
    ) -> Response {
        let _write = self.gate_write();
        let Some(approved) = self.approvals.get_approval(project, self.clock.as_ref()) else {
            return Response::NotApproved;
        };
        let mut vault = match self.load_vault() {
            Ok(vault) => vault,
            Err(message) => return Response::Error(message),
        };
        if dry_run {
            if let Some(folder) = folder {
                let store = match FolderStore::load(&self.state_dir) {
                    Ok(store) => store,
                    Err(error) => return Response::Error(error.to_string()),
                };
                if !store.is_allowed(
                    &approved.key,
                    &vault.vault_id,
                    &approved.id,
                    project,
                    folder,
                ) {
                    return Response::FolderNotAllowed;
                }
            }
        } else if let Err(response) = self.check_folder(&vault, &approved, project, folder, &[name])
        {
            return response;
        }
        let now = unix_secs(self.clock.wall_now());
        let outcome =
            match vault.set_secret_at(&approved.id, &approved.key, name, value, replace, now) {
                Ok(outcome) => outcome,
                Err(VaultError::SecretExists) => return Response::Exists,
                Err(VaultError::Format("secret value too large")) => {
                    return Response::Error("secret value is too large".into());
                }
                Err(VaultError::Format(message)) if message.starts_with("secret name") => {
                    return Response::Error(message.into());
                }
                Err(_) => return Response::Error("vault cannot be read".into()),
            };
        if matches!(outcome, SetOutcome::Unchanged) {
            return Response::SetUnchanged {
                project: project.to_owned(),
            };
        }
        let created = matches!(outcome, SetOutcome::Created);
        if dry_run {
            return Response::SetSaved { replaced: !created };
        }
        if let Err(message) = self.save_vault(&mut vault) {
            return Response::Error(message);
        }
        self.log_event(
            &vault.vault_id,
            &approved.id,
            &approved.key,
            Actor::You,
            if created {
                "set (new)"
            } else {
                "set (replaced)"
            },
            &[name],
            folder,
        );
        Response::SetSaved { replaced: !created }
    }

    pub(super) fn delete_secret(
        &self,
        project: &str,
        name: &str,
        folder: Option<&str>,
    ) -> Response {
        let _write = self.gate_write();
        let Some(approved) = self.approvals.get_approval(project, self.clock.as_ref()) else {
            return Response::NotApproved;
        };
        let mut vault = match self.load_vault() {
            Ok(vault) => vault,
            Err(message) => return Response::Error(message),
        };
        if let Err(response) = self.check_folder(&vault, &approved, project, folder, &[name]) {
            return response;
        }
        let now = unix_secs(self.clock.wall_now());
        if let Err(error) = vault.delete_secret_at(&approved.id, &approved.key, name, now) {
            return secret_error_response(error, name, project);
        }
        if let Err(message) = self.save_vault(&mut vault) {
            return Response::Error(message);
        }
        self.log_event(
            &vault.vault_id,
            &approved.id,
            &approved.key,
            Actor::You,
            "delete",
            &[name],
            folder,
        );
        Response::Deleted {
            project: project.to_owned(),
            name: name.to_owned(),
        }
    }

    pub(super) fn undo_secret(
        &self,
        project: &str,
        name: &str,
        to: Option<u32>,
        folder: Option<&str>,
    ) -> Response {
        let _write = self.gate_write();
        let Some(approved) = self.approvals.get_approval(project, self.clock.as_ref()) else {
            return Response::NotApproved;
        };
        let mut vault = match self.load_vault() {
            Ok(vault) => vault,
            Err(message) => return Response::Error(message),
        };
        if let Err(response) = self.check_folder(&vault, &approved, project, folder, &[name]) {
            return response;
        }
        let now = unix_secs(self.clock.wall_now());
        let outcome = match vault.undo_secret_at(&approved.id, &approved.key, name, to, now) {
            Ok(outcome) => outcome,
            Err(VaultError::SecretNotFound) => {
                return Response::NotFound(format!(
                    "Nothing to undo: secret '{}' not found in project '{}'",
                    safe_text(name),
                    safe_text(project)
                ));
            }
            Err(error) => return secret_error_response(error, name, project),
        };
        if let Err(message) = self.save_vault(&mut vault) {
            return Response::Error(message);
        }
        self.log_event(
            &vault.vault_id,
            &approved.id,
            &approved.key,
            Actor::You,
            "undo",
            &[name],
            folder,
        );
        undo_response(project, name, outcome)
    }

    pub(super) fn history_secret(
        &self,
        project: &str,
        name: &str,
        folder: Option<&str>,
    ) -> Response {
        let _read = self.gate_read();
        let Some(approved) = self.approvals.get_approval(project, self.clock.as_ref()) else {
            return Response::NotApproved;
        };
        let vault = match self.load_vault() {
            Ok(vault) => vault,
            Err(message) => return Response::Error(message),
        };
        if let Err(response) = self.check_folder(&vault, &approved, project, folder, &[name]) {
            return response;
        }
        let history = match vault.history_secret(&approved.id, &approved.key, name) {
            Ok(history) => history,
            Err(error) => return secret_error_response(error, name, project),
        };
        Response::History {
            project: project.to_owned(),
            name: name.to_owned(),
            current_version: history.current_version,
            deleted_at: history.deleted_at,
            versions: history.versions,
        }
    }

    pub(super) fn trash(&self, project: &str, folder: Option<&str>) -> Response {
        let _read = self.gate_read();
        let Some(approved) = self.approvals.get_approval(project, self.clock.as_ref()) else {
            return Response::NotApproved;
        };
        let vault = match self.load_vault() {
            Ok(vault) => vault,
            Err(message) => return Response::Error(message),
        };
        if let Err(response) = self.check_folder(&vault, &approved, project, folder, &[]) {
            return response;
        }
        let now = unix_secs(self.clock.wall_now());
        let entries = match trash_items(&vault, &approved.id, &approved.key, now) {
            Ok(entries) => entries,
            Err(_) => return Response::Error("vault cannot be read".into()),
        };
        Response::Trash {
            project: project.to_owned(),
            entries,
        }
    }

    pub(super) fn delete_secret_forever(
        &self,
        stream: &mut Stream,
        project: &str,
        name: &str,
        folder: Option<&str>,
        password: &[u8],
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
        let mut vault = match self.load_current(&initial) {
            Ok(vault) => vault,
            Err(response) => return response,
        };
        let opened = match vault.find_project(&vault_key, project) {
            Ok(crate::vault::ProjectLookup::Found(opened)) => opened,
            Ok(crate::vault::ProjectLookup::Missing { damaged_projects })
                if damaged_projects > 0 =>
            {
                return self.no_readable_project_error(project, damaged_projects);
            }
            Ok(crate::vault::ProjectLookup::Missing { .. }) => {
                return Response::Error(format!("unknown project '{}'", safe_text(project)));
            }
            Err(_) => return Response::Error("vault cannot be read".into()),
        };
        if let Err(response) =
            self.check_folder_for_key(&vault, &opened.id, &opened.key, project, folder, &[name])
        {
            return response;
        }
        if let Err(error) = vault.delete_secret_forever(&opened.id, &opened.key, name) {
            return secret_error_response(error, name, project);
        }
        let save_now = unix_secs(self.clock.wall_now());
        let pending_new = self.begin_sensitive_save();
        if let Err(message) = self.save_vault(&mut vault) {
            self.abort_sensitive_save(pending_new);
            return Response::Error(message);
        }
        self.finish_sensitive_save(save_now);
        self.log_event(
            &vault.vault_id,
            &opened.id,
            &opened.key,
            Actor::You,
            "delete --forever",
            &[name],
            folder,
        );
        Response::ForeverDeleted {
            project: project.to_owned(),
            name: name.to_owned(),
        }
    }
}
