use super::*;

impl DaemonState {
    pub(super) fn grant_delete(
        &self,
        credentials: &GrantCredentials,
        grant_name: &str,
        project: Option<&str>,
        name: &str,
    ) -> Response {
        let _write = self.gate_write();
        let mut vault = match self.load_vault() {
            Ok(vault) => vault,
            Err(message) => return Response::Error(message),
        };
        let grant = match self.open_grant(&vault, credentials, grant_name) {
            Ok(grant) => grant,
            Err(response) => return response,
        };
        if let Err(response) = self.check_grant(&vault.vault_id, &grant, project) {
            return response;
        }
        if !grant.details.write {
            self.log_event(
                &vault.vault_id,
                &grant.project_id,
                &grant.details.project_key,
                grant_actor(&grant),
                "refused: read-only grant",
                &[name],
                None,
            );
            return Response::GrantReadOnly;
        }
        let now = unix_secs(self.clock.wall_now());
        if let Err(error) =
            vault.delete_secret_at(&grant.project_id, &grant.details.project_key, name, now)
        {
            return secret_error_response(error, name, &grant.details.project_name);
        }
        if let Err(message) = self.save_vault(&mut vault) {
            return Response::Error(message);
        }
        self.log_event(
            &vault.vault_id,
            &grant.project_id,
            &grant.details.project_key,
            grant_actor(&grant),
            "delete",
            &[name],
            None,
        );
        Response::Deleted {
            project: grant.details.project_name,
            name: name.to_owned(),
        }
    }

    pub(super) fn grant_undo(
        &self,
        credentials: &GrantCredentials,
        grant_name: &str,
        project: Option<&str>,
        name: &str,
        to: Option<u32>,
    ) -> Response {
        let _write = self.gate_write();
        let mut vault = match self.load_vault() {
            Ok(vault) => vault,
            Err(message) => return Response::Error(message),
        };
        let grant = match self.open_grant(&vault, credentials, grant_name) {
            Ok(grant) => grant,
            Err(response) => return response,
        };
        if let Err(response) = self.check_grant(&vault.vault_id, &grant, project) {
            return response;
        }
        if !grant.details.write {
            self.log_event(
                &vault.vault_id,
                &grant.project_id,
                &grant.details.project_key,
                grant_actor(&grant),
                "refused: read-only grant",
                &[name],
                None,
            );
            return Response::GrantReadOnly;
        }
        let now = unix_secs(self.clock.wall_now());
        let outcome = match vault.undo_secret_at(
            &grant.project_id,
            &grant.details.project_key,
            name,
            to,
            now,
        ) {
            Ok(outcome) => outcome,
            Err(VaultError::SecretNotFound) => {
                return Response::NotFound(format!(
                    "Nothing to undo: secret '{}' not found in project '{}'",
                    safe_text(name),
                    safe_text(&grant.details.project_name)
                ));
            }
            Err(error) => {
                return secret_error_response(error, name, &grant.details.project_name);
            }
        };
        if let Err(message) = self.save_vault(&mut vault) {
            return Response::Error(message);
        }
        self.log_event(
            &vault.vault_id,
            &grant.project_id,
            &grant.details.project_key,
            grant_actor(&grant),
            "undo",
            &[name],
            None,
        );
        undo_response(&grant.details.project_name, name, outcome)
    }

    pub(super) fn grant_history(
        &self,
        credentials: &GrantCredentials,
        grant_name: &str,
        project: Option<&str>,
        name: &str,
    ) -> Response {
        let _read = self.gate_read();
        let vault = match self.load_vault() {
            Ok(vault) => vault,
            Err(message) => return Response::Error(message),
        };
        let grant = match self.open_grant(&vault, credentials, grant_name) {
            Ok(grant) => grant,
            Err(response) => return response,
        };
        if let Err(response) = self.check_grant(&vault.vault_id, &grant, project) {
            return response;
        }
        let history =
            match vault.history_secret(&grant.project_id, &grant.details.project_key, name) {
                Ok(history) => history,
                Err(error) => {
                    return secret_error_response(error, name, &grant.details.project_name);
                }
            };
        Response::History {
            project: grant.details.project_name,
            name: name.to_owned(),
            current_version: history.current_version,
            deleted_at: history.deleted_at,
            versions: history.versions,
        }
    }

    pub(super) fn grant_trash(
        &self,
        credentials: &GrantCredentials,
        grant_name: &str,
        project: Option<&str>,
    ) -> Response {
        let _read = self.gate_read();
        let vault = match self.load_vault() {
            Ok(vault) => vault,
            Err(message) => return Response::Error(message),
        };
        let grant = match self.open_grant(&vault, credentials, grant_name) {
            Ok(grant) => grant,
            Err(response) => return response,
        };
        if let Err(response) = self.check_grant(&vault.vault_id, &grant, project) {
            return response;
        }
        let now = unix_secs(self.clock.wall_now());
        let entries = match trash_items(&vault, &grant.project_id, &grant.details.project_key, now)
        {
            Ok(entries) => entries,
            Err(_) => return Response::GrantDamaged,
        };
        Response::Trash {
            project: grant.details.project_name,
            entries,
        }
    }

    pub(super) fn grant_get(
        &self,
        credentials: &GrantCredentials,
        grant_name: &str,
        project: Option<&str>,
        name: &str,
    ) -> Response {
        let _read = self.gate_read();
        let vault = match self.load_vault() {
            Ok(vault) => vault,
            Err(message) => return Response::Error(message),
        };
        let grant = match self.open_grant(&vault, credentials, grant_name) {
            Ok(grant) => grant,
            Err(response) => return response,
        };
        if let Err(response) = self.check_grant(&vault.vault_id, &grant, project) {
            return response;
        }
        match vault.read_secret(&grant.project_id, &grant.details.project_key, name) {
            Ok(SecretRead::Found(value)) => {
                self.log_event(
                    &vault.vault_id,
                    &grant.project_id,
                    &grant.details.project_key,
                    grant_actor(&grant),
                    "get",
                    &[name],
                    None,
                );
                Response::Secret {
                    project: grant.details.project_name.clone(),
                    value,
                }
            }
            Ok(SecretRead::Deleted) => Response::SecretsDeleted {
                project: grant.details.project_name,
                names: vec![name.to_owned()],
            },
            Ok(SecretRead::Missing) => Response::NotFound(format!(
                "secret '{}' not found in project '{}'",
                safe_text(name),
                safe_text(&grant.details.project_name)
            )),
            Err(error) => secret_error_response(error, name, &grant.details.project_name),
        }
    }

    pub(super) fn grant_get_many(
        &self,
        credentials: &GrantCredentials,
        grant_name: &str,
        project: Option<&str>,
        names: &[String],
        program: Option<&str>,
        folder: Option<&str>,
    ) -> Response {
        let _read = self.gate_read();
        let vault = match self.load_vault() {
            Ok(vault) => vault,
            Err(message) => return Response::Error(message),
        };
        let grant = match self.open_grant(&vault, credentials, grant_name) {
            Ok(grant) => grant,
            Err(response) => return response,
        };
        if let Err(response) = self.check_grant(&vault.vault_id, &grant, project) {
            return response;
        }
        let mut found = Vec::with_capacity(names.len());
        let mut missing = Vec::new();
        let mut deleted = Vec::new();
        for name in names {
            match vault.read_secret(&grant.project_id, &grant.details.project_key, name) {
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
                Err(error) => {
                    return secret_error_response(error, name, &grant.details.project_name);
                }
            }
        }
        if !deleted.is_empty() {
            Response::SecretsDeleted {
                project: grant.details.project_name,
                names: deleted,
            }
        } else if missing.is_empty() {
            let name_refs: Vec<&str> = names.iter().map(String::as_str).collect();
            let action = match program {
                Some(program) if !program.is_empty() => format!("run {program}"),
                _ => "run".to_owned(),
            };
            self.log_event(
                &vault.vault_id,
                &grant.project_id,
                &grant.details.project_key,
                grant_actor(&grant),
                &action,
                &name_refs,
                folder,
            );
            Response::Secrets(found)
        } else {
            Response::GrantMissing {
                project: grant.details.project_name,
                names: missing,
            }
        }
    }

    pub(super) fn grant_list(
        &self,
        credentials: &GrantCredentials,
        grant_name: &str,
        project: Option<&str>,
    ) -> Response {
        let _read = self.gate_read();
        let vault = match self.load_vault() {
            Ok(vault) => vault,
            Err(message) => return Response::Error(message),
        };
        let grant = match self.open_grant(&vault, credentials, grant_name) {
            Ok(grant) => grant,
            Err(response) => return response,
        };
        if let Err(response) = self.check_grant(&vault.vault_id, &grant, project) {
            return response;
        }
        match vault.list_secret_names(&grant.project_id, &grant.details.project_key) {
            Ok(names) => Response::GrantNames {
                project: grant.details.project_name,
                names,
            },
            Err(_) => Response::GrantDamaged,
        }
    }

    pub(super) fn grant_set(
        &self,
        credentials: &GrantCredentials,
        grant_name: &str,
        project: Option<&str>,
        name: &str,
        value: &[u8],
        replace: bool,
    ) -> Response {
        let _write = self.gate_write();
        let mut vault = match self.load_vault() {
            Ok(vault) => vault,
            Err(message) => return Response::Error(message),
        };
        let grant = match self.open_grant(&vault, credentials, grant_name) {
            Ok(grant) => grant,
            Err(response) => return response,
        };
        if let Err(response) = self.check_grant(&vault.vault_id, &grant, project) {
            return response;
        }
        if !grant.details.write {
            self.log_event(
                &vault.vault_id,
                &grant.project_id,
                &grant.details.project_key,
                grant_actor(&grant),
                "refused: read-only grant",
                &[name],
                None,
            );
            return Response::GrantReadOnly;
        }
        let now = unix_secs(self.clock.wall_now());
        let outcome = match vault.set_secret_at(
            &grant.project_id,
            &grant.details.project_key,
            name,
            value,
            replace,
            now,
        ) {
            Ok(outcome) => outcome,
            Err(VaultError::SecretExists) => {
                return Response::GrantExists {
                    project: grant.details.project_name,
                };
            }
            Err(VaultError::Format("secret value too large")) => {
                return Response::Error("secret value is too large".into());
            }
            Err(VaultError::Format(message)) if message.starts_with("secret name") => {
                return Response::Error(message.into());
            }
            Err(_) => return Response::GrantDamaged,
        };
        if matches!(outcome, SetOutcome::Unchanged) {
            return Response::SetUnchanged {
                project: grant.details.project_name.clone(),
            };
        }
        let created = matches!(outcome, SetOutcome::Created);
        if let Err(message) = self.save_vault(&mut vault) {
            return Response::Error(message);
        }
        self.log_event(
            &vault.vault_id,
            &grant.project_id,
            &grant.details.project_key,
            grant_actor(&grant),
            if created {
                "set (new)"
            } else {
                "set (replaced)"
            },
            &[name],
            None,
        );
        Response::GrantSaved {
            project: grant.details.project_name,
            replaced: !created,
        }
    }
}
