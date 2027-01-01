use super::*;

impl DaemonState {
    pub(super) fn create_grant(
        &self,
        stream: &mut Stream,
        name: &str,
        project: &str,
        write: bool,
        expires_secs: Option<u64>,
        password: &[u8],
    ) -> Response {
        if !grant_codec::valid_grant_name(name) {
            return Response::Error("invalid grant name".into());
        }
        if let Some(secs) = expires_secs
            && !(grant_codec::MIN_EXPIRY_SECS..=grant_codec::MAX_EXPIRY_SECS).contains(&secs)
        {
            return Response::Error("grant expiry must be between 1 minute and 3650 days".into());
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
        let mut vault = match self.load_current(&initial) {
            Ok(vault) => vault,
            Err(response) => return response,
        };
        let now = unix_secs(self.clock.wall_now());
        let expires_at = expires_secs.map(|secs| now.saturating_add(secs));
        let credentials = GrantCredentials {
            id: crypto::random_bytes::<16>(),
            key: crypto::random_key(),
        };
        match vault.add_grant(
            &vault_key,
            crate::vault::NewGrant {
                name,
                project,
                write,
                created: now,
                expires_at,
                credentials: &credentials,
            },
        ) {
            Ok(()) => {}
            Err(VaultError::GrantNameExists) => {
                return Response::Exists;
            }
            Err(VaultError::NoReadableProject(count)) => {
                return self.no_readable_project_error(project, count);
            }
            Err(VaultError::UnknownProject) => {
                return Response::Error(format!("unknown project '{}'", safe_text(project)));
            }
            Err(VaultError::Format("invalid grant name")) => {
                return Response::Error("invalid grant name".into());
            }
            Err(_) => return Response::Error("vault cannot be read".into()),
        }
        match grant_codec::read_grant_credentials(&self.state_dir, name) {
            Ok(existing) => {
                if vault.grants.iter().any(|record| record.id == existing.id) {
                    return Response::Error(format!(
                        "grant file for '{}' already exists; remove it first",
                        safe_text(name)
                    ));
                }
                if let Err(error) =
                    grant_codec::replace_grant_file(&self.state_dir, name, &credentials)
                {
                    return Response::Error(format!("could not replace the grant file: {error}"));
                }
            }
            Err(grant_codec::GrantFileError::NotFound) => {
                if let Err(error) =
                    grant_codec::create_new_grant_file(&self.state_dir, name, &credentials)
                {
                    if error.kind() == io::ErrorKind::AlreadyExists {
                        return Response::Error(format!(
                            "grant file for '{}' already exists; remove it first",
                            safe_text(name)
                        ));
                    }
                    return Response::Error(format!("could not create the grant file: {error}"));
                }
            }
            Err(_) => {
                if let Err(error) =
                    grant_codec::replace_grant_file(&self.state_dir, name, &credentials)
                {
                    return Response::Error(format!("could not replace the grant file: {error}"));
                }
            }
        }
        if let Err(message) = self.save_vault(&mut vault) {
            let _ = grant_codec::remove_grant_file_if_id(&self.state_dir, name, &credentials.id);
            return Response::Error(message);
        }
        if let Ok(Some(opened)) = vault.open_project(&vault_key, project) {
            let action = format!("grant created {name}");
            self.log_event(
                &vault.vault_id,
                &opened.id,
                &opened.key,
                Actor::You,
                &action,
                &[],
                None,
            );
        }
        Response::Ok
    }

    pub(super) fn list_grants(
        &self,
        stream: &mut Stream,
        password: &[u8],
        offset: u32,
        limit: u32,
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
        let _read = self.gate_read();
        let vault = match self.load_current(&initial) {
            Ok(vault) => vault,
            Err(response) => return response,
        };
        let scan = vault.scan_grants(&vault_key);
        let damaged = u32::try_from(scan.damaged.len()).unwrap_or(u32::MAX);
        let mut healthy = scan.healthy;
        healthy.sort_by(|a, b| {
            a.details
                .grant_name
                .cmp(&b.details.grant_name)
                .then_with(|| a.details.project_name.cmp(&b.details.project_name))
        });
        let total = healthy.len();
        let start = offset as usize;
        let (rows, next) = if start >= total {
            (Vec::new(), None)
        } else {
            let limit = (limit as usize).clamp(1, GRANT_PAGE_MAX);
            let end = (start + limit).min(total);
            let now = unix_secs(self.clock.wall_now());
            let mut cache: HashMap<[u8; 16], Vec<(Actor, u64)>> = HashMap::new();
            let mut rows = Vec::with_capacity(end - start);
            let _log = self.log_lock();
            for owner in &healthy[start..end] {
                let activity = cache.entry(owner.project_id).or_insert_with(|| {
                    activity_log::load_for_display(
                        &self.state_dir,
                        &vault.vault_id,
                        &owner.project_id,
                        &owner.details.project_key,
                        now,
                    )
                    .map(|loaded| {
                        loaded
                            .entries
                            .into_iter()
                            .filter(|numbered| !numbered.entry.action.starts_with("refused:"))
                            .map(|numbered| (numbered.entry.actor, numbered.entry.when))
                            .collect()
                    })
                    .unwrap_or_default()
                });
                let last_used = activity
                    .iter()
                    .filter(|(actor, when)| {
                        matches!(actor, Actor::Grant { id, .. } if *id == owner.id)
                            && *when >= owner.details.created
                    })
                    .map(|(_, when)| *when)
                    .max();
                rows.push(GrantRow {
                    name: owner.details.grant_name.clone(),
                    project: owner.details.project_name.clone(),
                    write: owner.details.write,
                    expires_at: owner.details.expires_at,
                    last_used,
                });
            }
            let next = if end < total {
                Some(u32::try_from(end).unwrap_or(u32::MAX))
            } else {
                None
            };
            (rows, next)
        };
        Response::Grants {
            rows,
            next,
            damaged,
        }
    }

    pub(super) fn revoke_grant(
        &self,
        stream: &mut Stream,
        name: &str,
        password: &[u8],
    ) -> Response {
        if !grant_codec::valid_grant_name(name) {
            return Response::Error("invalid grant name".into());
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
        let mut vault = match self.load_current(&initial) {
            Ok(vault) => vault,
            Err(response) => return response,
        };
        let revoked = match vault.revoke_grant(&vault_key, name) {
            Ok(revoked) => revoked,
            Err(VaultError::UnknownGrant) => {
                return Response::NotFound(format!("no grant named '{}'", safe_text(name)));
            }
            Err(VaultError::GrantUnknownDamaged) => {
                return Response::NotFound(format!(
                    "no healthy grant named '{}'; damaged grants exist, run: akc revoke --damaged",
                    safe_text(name)
                ));
            }
            Err(VaultError::GrantDamaged) => {
                return Response::Error("vault cannot be read".into());
            }
            Err(_) => return Response::Error("vault cannot be read".into()),
        };
        let crate::vault::RevokedGrant {
            grant_id,
            extra_removed_ids,
            project_id,
            project_name,
            old_project_key,
            new_project_key,
            vault_id,
            secret_names: all_secret_names,
        } = revoked;
        let (secret_names, secret_total) = bound_names(&project_name, all_secret_names);
        let now = unix_secs(self.clock.wall_now());
        let event = ActivityEntry::new(
            now,
            Actor::You,
            &format!("grant revoked {}", safe_text(name)),
            &[],
            None,
        );
        let log_plan = self.plan_log_rekey(
            &vault_id,
            &project_id,
            &old_project_key,
            &new_project_key,
            event,
            now,
        );
        let pending_new = self.begin_sensitive_save();
        if let Err(message) = self.save_vault(&mut vault) {
            self.abort_sensitive_save(pending_new);
            self.abort_log_rekey(&log_plan);
            return Response::Error(message);
        }
        self.finish_sensitive_save(now);
        let mut warnings = Vec::new();
        self.finish_log_rekey_plan(&vault_id, log_plan, now, &mut warnings);
        self.approvals.rekey_approval(
            &project_name,
            &project_id,
            &old_project_key,
            Zeroizing::new(*new_project_key),
        );
        match FolderStore::load(&self.state_dir) {
            Ok(mut store) => match store.reseal_project(
                &old_project_key,
                &new_project_key,
                &vault_id,
                &project_id,
                &project_name,
            ) {
                Ok(true) => {
                    if let Err(error) = store.save(&self.state_dir) {
                        warnings.push(format!("could not save the folder permissions: {error}"));
                    }
                }
                Ok(false) => {}
                Err(error) => {
                    warnings.push(format!("could not update the folder permissions: {error}"));
                }
            },
            Err(error) => {
                warnings.push(format!("could not load the folder permissions: {error}"));
            }
        }
        match grant_codec::remove_grant_file_if_id(&self.state_dir, name, &grant_id) {
            Ok(
                grant_codec::GrantFileRemoval::Removed
                | grant_codec::GrantFileRemoval::Missing
                | grant_codec::GrantFileRemoval::NotMatching,
            ) => {}
            Err(error) => warnings.push(format!("could not delete the grant file: {error}")),
        }
        if !extra_removed_ids.is_empty() {
            warnings.extend(grant_codec::remove_grant_files_for_ids(
                &self.state_dir,
                &extra_removed_ids,
            ));
        }
        fit_normal_warnings(&project_name, &secret_names, &mut warnings);
        Response::GrantRevoked {
            project: project_name,
            secret_names,
            secret_total,
            warnings,
        }
    }

    pub(super) fn revoke_damaged(&self, stream: &mut Stream, password: &[u8]) -> Response {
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
        let revoked = match vault.revoke_damaged(&vault_key) {
            Ok(revoked) => revoked,
            Err(_) => return Response::Error("vault cannot be read".into()),
        };
        if revoked.removed_ids.is_empty() {
            return Response::GrantDamagedRevoked {
                removed: 0,
                projects: Vec::new(),
                projects_total: 0,
                warnings: Vec::new(),
            };
        }
        let removed = u32::try_from(revoked.removed_ids.len()).unwrap_or(u32::MAX);
        let (projects, projects_total) = bound_damaged_projects(&revoked.projects);
        let now = unix_secs(self.clock.wall_now());
        let event = ActivityEntry::new(now, Actor::You, "grant revoked", &[], None);
        let log_plans: Vec<LogRekeyPlan> = revoked
            .projects
            .iter()
            .map(|project| {
                self.plan_log_rekey(
                    &revoked.vault_id,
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
        let mut warnings = Vec::new();
        for plan in log_plans {
            self.finish_log_rekey_plan(&revoked.vault_id, plan, now, &mut warnings);
        }
        for project in &revoked.projects {
            self.approvals.rekey_approval(
                &project.project_name,
                &project.project_id,
                &project.old_project_key,
                Zeroizing::new(*project.new_project_key),
            );
        }
        if !revoked.projects.is_empty() {
            match FolderStore::load(&self.state_dir) {
                Ok(mut store) => {
                    let mut changed = false;
                    for project in &revoked.projects {
                        match store.reseal_project(
                            &project.old_project_key,
                            &project.new_project_key,
                            &revoked.vault_id,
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
            &revoked.removed_ids,
        ));
        fit_damaged_warnings(&projects, &mut warnings);
        Response::GrantDamagedRevoked {
            removed,
            projects,
            projects_total,
            warnings,
        }
    }

    pub(super) fn open_grant(
        &self,
        vault: &Vault,
        credentials: &GrantCredentials,
        grant_name: &str,
    ) -> Result<OpenedGrant, Response> {
        match vault.open_grant_box(credentials) {
            Ok(grant) if grant.details.grant_name == grant_name => Ok(grant),
            Ok(_) => Err(Response::GrantUnknown),
            Err(VaultError::GrantUnknown) => Err(Response::GrantUnknown),
            Err(_) => Err(Response::GrantDamaged),
        }
    }

    pub(super) fn check_grant(
        &self,
        vault_id: &[u8; 16],
        grant: &OpenedGrant,
        requested: Option<&str>,
    ) -> Result<(), Response> {
        if let Some(expires_at) = grant.details.expires_at {
            let now = unix_secs(self.clock.wall_now());
            if now >= expires_at {
                self.log_event(
                    vault_id,
                    &grant.project_id,
                    &grant.details.project_key,
                    grant_actor(grant),
                    "refused: grant expired",
                    &[],
                    None,
                );
                return Err(Response::GrantExpired);
            }
        }
        if let Some(requested) = requested
            && requested != grant.details.project_name
        {
            let action = format!(
                "refused: grant used for another project ({})",
                safe_text(requested)
            );
            self.log_event(
                vault_id,
                &grant.project_id,
                &grant.details.project_key,
                grant_actor(grant),
                &action,
                &[],
                None,
            );
            return Err(Response::GrantProjectMismatch {
                grant_project: grant.details.project_name.clone(),
                requested: requested.to_owned(),
            });
        }
        Ok(())
    }
}
