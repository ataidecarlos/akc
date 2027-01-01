use super::*;

pub(super) struct LogRekeyPlan {
    project_id: [u8; 16],
    new_key: Zeroizing<[u8; crypto::KEY_LEN]>,
    old_path: PathBuf,
    prepared: Option<activity_log::RekeyFiles>,
    error: Option<String>,
}

impl DaemonState {
    pub(super) fn log_lock(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<PathBuf, Option<activity_log::AppendCache>>> {
        self.log_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn mark_log_missing(&self) {
        self.log_missing.store(true, Ordering::SeqCst);
    }

    pub(super) fn activity_missing(&self) -> bool {
        self.log_missing.load(Ordering::SeqCst)
    }

    pub(super) fn log_warning(&self, warnings: &mut Vec<String>, detail: String) {
        self.mark_log_missing();
        warnings.push(format!(
            "{}could not record activity: {}",
            activity_log::WARNING_PREFIX,
            safe_text(&detail)
        ));
    }

    pub(super) fn append_entry(
        &self,
        vault_id: &[u8; 16],
        project_id: &[u8; 16],
        project_key: &[u8; crypto::KEY_LEN],
        entry: ActivityEntry,
        now: u64,
    ) -> Result<activity_log::AppendReport, String> {
        let path = activity_log::log_path(&self.state_dir, project_key);
        let mut cache_map = self.log_lock();
        let cache = cache_map.entry(path).or_insert(None);
        activity_log::append_cached(
            &self.state_dir,
            vault_id,
            project_id,
            project_key,
            entry,
            now,
            cache,
        )
        .map_err(|error| error.to_string())
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn log_event(
        &self,
        vault_id: &[u8; 16],
        project_id: &[u8; 16],
        project_key: &[u8; crypto::KEY_LEN],
        actor: Actor,
        action: &str,
        secrets: &[&str],
        folder: Option<&str>,
    ) {
        let now = unix_secs(self.clock.wall_now());
        let entry = ActivityEntry::new(now, actor, action, secrets, folder);
        match self.append_entry(vault_id, project_id, project_key, entry, now) {
            Ok(report) => {
                if report.repaired_damage {
                    self.mark_log_missing();
                }
            }
            Err(_) => self.mark_log_missing(),
        }
    }

    pub(super) fn prepare_log_rekey(
        &self,
        vault_id: &[u8; 16],
        project_id: &[u8; 16],
        old_project_key: &[u8; crypto::KEY_LEN],
        new_project_key: &[u8; crypto::KEY_LEN],
        event: ActivityEntry,
        now: u64,
    ) -> Result<activity_log::RekeyFiles, String> {
        let mut cache_map = self.log_lock();
        let old_path = activity_log::log_path(&self.state_dir, old_project_key);
        let new_path = activity_log::log_path(&self.state_dir, new_project_key);
        cache_map.remove(&old_path);
        cache_map.remove(&new_path);
        activity_log::prepare_rekey(
            &self.state_dir,
            vault_id,
            project_id,
            old_project_key,
            new_project_key,
            &[event],
            now,
        )
        .map_err(|error| error.to_string())
    }

    pub(super) fn remove_rekey_old_log(&self, files: &activity_log::RekeyFiles) -> Option<String> {
        let mut cache_map = self.log_lock();
        cache_map.remove(&files.old_path);
        cache_map.remove(&files.new_path);
        match fs::remove_file(&files.old_path) {
            Ok(()) => None,
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => Some(error.to_string()),
        }
    }

    pub(super) fn start_empty_log(
        &self,
        vault_id: &[u8; 16],
        project_id: &[u8; 16],
        project_key: &[u8; crypto::KEY_LEN],
        now: u64,
    ) -> Result<(), String> {
        let mut cache_map = self.log_lock();
        match activity_log::write_fresh_log(
            &self.state_dir,
            vault_id,
            project_id,
            project_key,
            &[],
            now,
        ) {
            Ok(path) => {
                cache_map.remove(&path);
                Ok(())
            }
            Err(error) => Err(error.to_string()),
        }
    }

    pub(super) fn plan_log_rekey(
        &self,
        vault_id: &[u8; 16],
        project_id: &[u8; 16],
        old_project_key: &[u8; crypto::KEY_LEN],
        new_project_key: &[u8; crypto::KEY_LEN],
        event: ActivityEntry,
        now: u64,
    ) -> LogRekeyPlan {
        let old_path = activity_log::log_path(&self.state_dir, old_project_key);
        match self.prepare_log_rekey(
            vault_id,
            project_id,
            old_project_key,
            new_project_key,
            event.clone(),
            now,
        ) {
            Ok(files) => LogRekeyPlan {
                project_id: *project_id,
                new_key: Zeroizing::new(*new_project_key),
                old_path,
                prepared: Some(files),
                error: None,
            },
            Err(error) => LogRekeyPlan {
                project_id: *project_id,
                new_key: Zeroizing::new(*new_project_key),
                old_path,
                prepared: None,
                error: Some(error),
            },
        }
    }

    pub(super) fn abort_log_rekey(&self, plan: &LogRekeyPlan) {
        if let Some(files) = &plan.prepared {
            let _log = self.log_lock();
            let _ = fs::remove_file(&files.new_path);
        }
    }

    pub(super) fn finish_log_rekey_plan(
        &self,
        vault_id: &[u8; 16],
        plan: LogRekeyPlan,
        now: u64,
        warnings: &mut Vec<String>,
    ) {
        if let Some(files) = plan.prepared {
            if files.damaged {
                self.mark_log_missing();
            }
            if let Some(error) = self.remove_rekey_old_log(&files) {
                self.log_warning(warnings, error);
            }
        } else {
            if let Some(error) = plan.error {
                self.log_warning(warnings, error);
            }
            let mut cache_map = self.log_lock();
            cache_map.remove(&plan.old_path);
            let _ = fs::remove_file(&plan.old_path);
            drop(cache_map);
            if let Err(error) = self.start_empty_log(vault_id, &plan.project_id, &plan.new_key, now)
            {
                self.log_warning(warnings, error);
            }
        }
    }

    pub(super) fn log_password_changed_all_projects(
        &self,
        vault_id: &[u8; 16],
        projects: &[crate::vault::ProjectKey],
        warnings: &mut Vec<String>,
    ) {
        let now = unix_secs(self.clock.wall_now());
        let mut first_error: Option<String> = None;
        for project in projects {
            let entry = ActivityEntry::new(now, Actor::You, "password changed", &[], None);
            match self.append_entry(vault_id, &project.id, &project.key, entry, now) {
                Ok(report) => {
                    if report.repaired_damage {
                        self.mark_log_missing();
                    }
                }
                Err(error) => {
                    self.mark_log_missing();
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
            }
        }
        if let Some(error) = first_error {
            self.log_warning(warnings, error);
        }
    }

    pub(super) fn cleanup_activity(&self) {
        let now = unix_secs(self.clock.wall_now());
        let mut cache_map = self.log_lock();
        if let Ok(deleted) = activity_log::cleanup_old_logs(&self.state_dir, now) {
            for path in deleted {
                cache_map.remove(&path);
            }
        }
    }

    pub(super) fn activity(
        &self,
        project: &str,
        folder: Option<&str>,
        by: Option<&str>,
        limit: u32,
    ) -> Response {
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
        let (changed, loaded) = {
            let mut cache_map = self.log_lock();
            if let Ok(deleted) = activity_log::cleanup_old_logs(&self.state_dir, now) {
                for path in deleted {
                    cache_map.remove(&path);
                }
            }
            let path = activity_log::log_path(&self.state_dir, &approved.key);
            let changed = match cache_map.get(&path).and_then(|entry| entry.as_ref()) {
                Some(cached) => {
                    let current_len = fs::metadata(&path).ok().map(|metadata| metadata.len());
                    current_len != Some(cached.len)
                }
                None => false,
            };
            let loaded = activity_log::load_for_display(
                &self.state_dir,
                &vault.vault_id,
                &approved.id,
                &approved.key,
                now,
            );
            (changed, loaded)
        };
        let missing = self.activity_missing();
        let loaded = match loaded {
            Ok(loaded) => loaded,
            Err(_) => {
                return Response::Activity {
                    project: project.to_owned(),
                    entries: Vec::new(),
                    damaged: true,
                    missing,
                    changed,
                };
            }
        };
        let mut numbered = loaded.entries;
        if let Some(by) = by {
            numbered.retain(|numbered| numbered.entry.actor.matches(by));
        }
        numbered.sort_by(|a, b| {
            b.entry
                .when
                .cmp(&a.entry.when)
                .then_with(|| b.number.cmp(&a.number))
        });
        let limit = (limit as usize).clamp(1, 1000);
        numbered.truncate(limit);
        let mut rows: Vec<ActivityRow> = numbered
            .into_iter()
            .map(|numbered| ActivityRow {
                when: numbered.entry.when,
                who: numbered.entry.actor.display(),
                what: numbered.entry.action,
                secrets: numbered.entry.secrets,
                secrets_omitted: numbered.entry.secrets_omitted,
                folder: numbered.entry.folder,
            })
            .collect();
        let project_chars = project.len();
        while rows.len() > 1
            && activity_response_estimate(project_chars, &rows) > protocol::MAX_MESSAGE - 1024
        {
            rows.pop();
        }
        Response::Activity {
            project: project.to_owned(),
            entries: rows,
            damaged: loaded.damaged,
            missing,
            changed,
        }
    }
}
