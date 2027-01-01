use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Condvar, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use interprocess::local_socket::Stream;
use interprocess::local_socket::traits::Listener as _;
use zeroize::Zeroizing;

use crate::activity as activity_log;
use crate::activity::{ActivityEntry, Actor};
use crate::approval::{APPROVAL_DURATION, ApprovalStore, ApprovedProject, Backoff, Slots};
use crate::backup as backup_store;
use crate::clock::{Clock, Deadline, SystemClock};
use crate::crypto::{self, KdfParams};
use crate::folders::FolderStore;
use crate::grants as grant_codec;
use crate::grants::GrantCredentials;
use crate::ipc;
use crate::password;
use crate::protocol::{
    self, ActivityRow, BackupFileInfo, BackupStatusInfo, GrantRow, ProjectSecrets, Request,
    Response, RestoreAuth, TrashItem,
};
use crate::recovery::RecoveryCode;
use crate::state;
use crate::text::safe_text;
use crate::vault::{
    OpenedGrant, RETENTION_SECS, RemovedGrant, RevokedDamagedProject, SecretRead, SetOutcome,
    StolenProject, UndoOutcome, Vault, VaultError,
};

const CONNECTION_READ_TIMEOUT: Duration = Duration::from_secs(2);
const EXPIRY_TICK: Duration = Duration::from_secs(2);
const PURGE_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// One password attempt is being processed and at most four more may wait behind it.
const MAX_IN_FLIGHT_APPROVALS: usize = 5;
const MAX_CONNECTIONS: usize = 64;
const WAIT_SLICE: Duration = Duration::from_millis(50);
const GRANT_PAGE_MAX: usize = 100;
const MAX_REPORT_NAMES: usize = 500;
const REPORT_BUDGET: usize = protocol::MAX_MESSAGE - 16 * 1024;

struct BackupState {
    settings: backup_store::Settings,
    unreadable: bool,
}

struct ChosenJob {
    bytes: Option<Vec<u8>>,
    vault_id: Option<[u8; 16]>,
    now: u64,
    force: bool,
    only_if_missing: bool,
    expected_chosen: Option<String>,
    reply: Option<Sender<Result<Option<PathBuf>, String>>>,
}

enum BackupJob {
    Chosen(ChosenJob),
    #[cfg(test)]
    Hold {
        started: Arc<AtomicBool>,
        release: Arc<(Mutex<bool>, Condvar)>,
    },
}

const BACKUP_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

struct BackupService {
    state_dir: PathBuf,
    state: Mutex<BackupState>,
    queue: Mutex<VecDeque<BackupJob>>,
    wake: Condvar,
}

impl BackupService {
    fn new(state_dir: PathBuf) -> Arc<Self> {
        let loaded = backup_store::load_settings_checked(&state_dir);
        let mut settings = loaded.settings;
        let unreadable = loaded.unreadable;
        if unreadable {
            settings.cleanup_pending = true;
        }
        let service = Arc::new(Self {
            state_dir,
            state: Mutex::new(BackupState {
                settings,
                unreadable,
            }),
            queue: Mutex::new(VecDeque::new()),
            wake: Condvar::new(),
        });
        let worker = Arc::clone(&service);
        thread::spawn(move || worker.worker_loop());
        service
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, BackupState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn save_locked(&self, state: &BackupState) {
        let _ = backup_store::save_settings(&self.state_dir, &state.settings);
    }

    fn update_settings(
        &self,
        change: impl FnOnce(&mut backup_store::Settings),
    ) -> backup_store::Settings {
        let mut state = self.lock_state();
        change(&mut state.settings);
        self.save_locked(&state);
        state.settings.clone()
    }

    fn snapshot(&self) -> (backup_store::Settings, bool) {
        let state = self.lock_state();
        (state.settings.clone(), state.unreadable)
    }

    fn enqueue(&self, job: BackupJob) {
        let mut queue = self
            .queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let automatic = matches!(&job, BackupJob::Chosen(job) if job.reply.is_none());
        if automatic {
            queue.retain(|queued| !matches!(queued, BackupJob::Chosen(job) if job.reply.is_none()));
        }
        queue.push_back(job);
        self.wake.notify_one();
    }

    fn worker_loop(self: Arc<Self>) {
        loop {
            let job = {
                let mut queue = self
                    .queue
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                while queue.is_empty() {
                    queue = self
                        .wake
                        .wait(queue)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                }
                queue.pop_front()
            };
            if let Some(job) = job {
                self.run_job(job);
            }
        }
    }

    fn run_job(&self, job: BackupJob) {
        match job {
            BackupJob::Chosen(job) => self.run_chosen_job(job),
            #[cfg(test)]
            BackupJob::Hold { started, release } => {
                started.store(true, Ordering::SeqCst);
                let mut released = release
                    .0
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                while !*released {
                    released = release
                        .1
                        .wait(released)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                }
            }
        }
    }

    fn run_chosen_job(&self, job: ChosenJob) {
        let (settings, _) = self.snapshot();
        let Some(folder_text) = settings.chosen.clone() else {
            if let Some(reply) = job.reply {
                let _ = reply.send(Ok(None));
            }
            return;
        };
        if let Some(expected) = &job.expected_chosen
            && expected != &folder_text
        {
            if let Some(reply) = job.reply {
                let _ = reply.send(Ok(None));
            }
            return;
        }
        let folder = PathBuf::from(&folder_text);
        if !fs::metadata(&folder).is_ok_and(|metadata| metadata.is_dir()) {
            self.update_settings(|settings| {
                if settings.missing_since.is_none() {
                    settings.missing_since = Some(job.now);
                }
            });
            if let Some(reply) = job.reply {
                let _ = reply.send(Err(format!("backup folder '{folder_text}' is missing")));
            }
            return;
        }
        let mut written: Option<PathBuf> = None;
        let mut error: Option<String> = None;
        if let (Some(bytes), Some(vault_id)) = (&job.bytes, job.vault_id) {
            backup_store::cleanup_chosen_temp_leftovers(&folder, &vault_id);
            match backup_store::chosen_write_bytes(
                &folder,
                bytes,
                &vault_id,
                job.now,
                job.force,
                job.only_if_missing,
            ) {
                Ok(path) => written = path,
                Err(failure) => error = Some(failure),
            }
            if error.is_none() {
                match backup_store::scan_chosen(&folder, &vault_id) {
                    Ok(newest) => {
                        self.update_settings(|settings| {
                            settings.missing_since = None;
                            if settings
                                .failure
                                .as_ref()
                                .is_some_and(|failure| failure.target == "chosen")
                            {
                                settings.failure = None;
                            }
                            match &newest {
                                Some(file) => {
                                    settings.chosen_newest_name = Some(file.name.clone());
                                    settings.chosen_newest_modified = file.modified;
                                    settings.chosen_newest_size = file.size;
                                }
                                None => {
                                    settings.chosen_newest_name = None;
                                    settings.chosen_newest_modified = 0;
                                    settings.chosen_newest_size = 0;
                                }
                            }
                        });
                    }
                    Err(failure) => error = Some(failure),
                }
            }
        } else {
            self.update_settings(|settings| {
                settings.missing_since = None;
            });
        }
        if let Some(failure) = &error {
            self.update_settings(|settings| {
                settings.failure = Some(backup_store::Failure {
                    target: "chosen".into(),
                    when: job.now,
                    message: safe_text(failure),
                });
            });
        }
        if let Some(reply) = job.reply {
            let _ = reply.send(match error {
                Some(failure) => Err(failure),
                None => Ok(written),
            });
        }
    }

    fn note_unreadable(&self) -> bool {
        let mut state = self.lock_state();
        let was = state.unreadable;
        state.unreadable = true;
        state.settings.cleanup_pending = true;
        !was
    }

    fn set_failure(&self, target: &str, when: u64, message: &str) {
        self.update_settings(|settings| {
            settings.failure = Some(backup_store::Failure {
                target: target.to_owned(),
                when,
                message: safe_text(message),
            });
        });
    }

    fn clear_failure(&self, target: &str) {
        let mut state = self.lock_state();
        if state
            .settings
            .failure
            .as_ref()
            .is_some_and(|failure| failure.target == target)
        {
            state.settings.failure = None;
            self.save_locked(&state);
        }
    }

    fn mark_cleanup_pending(&self) -> bool {
        let loaded = backup_store::load_settings_checked(&self.state_dir);
        let mut state = self.lock_state();
        if loaded.unreadable {
            state.unreadable = true;
        }
        if state.settings.cleanup_pending {
            false
        } else {
            state.settings.cleanup_pending = true;
            self.save_locked(&state);
            true
        }
    }

    fn clear_cleanup_pending(&self) {
        let mut state = self.lock_state();
        if state.settings.cleanup_pending {
            state.settings.cleanup_pending = false;
            self.save_locked(&state);
        }
    }

    fn cleanup_succeeded(&self) {
        let mut state = self.lock_state();
        state.settings.cleanup_pending = false;
        if state
            .settings
            .failure
            .as_ref()
            .is_some_and(|failure| failure.target == "local")
        {
            state.settings.failure = None;
        }
        self.save_locked(&state);
    }

    fn cleanup_failed(&self, now: u64, message: &str) {
        let mut state = self.lock_state();
        state.settings.cleanup_pending = true;
        state.settings.failure = Some(backup_store::Failure {
            target: "local".into(),
            when: now,
            message: safe_text(message),
        });
        self.save_locked(&state);
    }

    fn set_chosen(&self, folder: Option<String>) {
        self.update_settings(|settings| {
            match folder {
                Some(folder) => {
                    settings.last_chosen = Some(folder.clone());
                    settings.chosen = Some(folder);
                    settings.missing_since = None;
                    settings.chosen_newest_name = None;
                    settings.chosen_newest_modified = 0;
                    settings.chosen_newest_size = 0;
                }
                None => {
                    settings.chosen = None;
                    settings.missing_since = None;
                }
            }
            if settings
                .failure
                .as_ref()
                .is_some_and(|failure| failure.target == "chosen")
            {
                settings.failure = None;
            }
        });
    }
}

const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);

struct ShutdownState {
    stopping: bool,
    active: usize,
    done: bool,
}

pub(super) struct RequestGuard {
    state: Arc<DaemonState>,
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        let mut state = self
            .state
            .shutdown
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.active = state.active.saturating_sub(1);
        if state.active == 0 {
            self.state.shutdown_cv.notify_all();
        }
    }
}

/// The vault key is never stored between requests. It exists only in memory while the request
/// that carried the password or recovery code is handled, and is wiped before that request ends.
pub struct DaemonState {
    state_dir: PathBuf,
    clock: Arc<dyn Clock>,
    approvals: ApprovalStore,
    approval_slots: Arc<Slots>,
    attempt_gate: Mutex<()>,
    backoff: Backoff,
    write_gate: RwLock<()>,
    log_gate: Mutex<HashMap<PathBuf, Option<activity_log::AppendCache>>>,
    log_missing: AtomicBool,
    backups: Arc<BackupService>,
    shutdown: Mutex<ShutdownState>,
    shutdown_cv: Condvar,
}

mod activity;
mod approvals;
mod backup;
mod folders;
mod grant_access;
mod grants;
mod keys;
mod responses;
mod restore;
mod secrets;
use activity::LogRekeyPlan;
use responses::*;

impl DaemonState {
    pub fn new(state_dir: PathBuf, clock: Arc<dyn Clock>) -> Self {
        let backups = BackupService::new(state_dir.clone());
        Self {
            state_dir,
            clock,
            approvals: ApprovalStore::new(),
            approval_slots: Slots::new(MAX_IN_FLIGHT_APPROVALS),
            attempt_gate: Mutex::new(()),
            backoff: Backoff::new(),
            write_gate: RwLock::new(()),
            log_gate: Mutex::new(HashMap::new()),
            log_missing: AtomicBool::new(false),
            backups,
            shutdown: Mutex::new(ShutdownState {
                stopping: false,
                active: 0,
                done: false,
            }),
            shutdown_cv: Condvar::new(),
        }
    }

    pub(super) fn is_stopping(&self) -> bool {
        self.shutdown
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .stopping
    }

    fn begin_request(self: &Arc<Self>) -> (RequestGuard, bool) {
        let mut state = self
            .shutdown
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.active += 1;
        let stopping = state.stopping;
        (
            RequestGuard {
                state: Arc::clone(self),
            },
            stopping,
        )
    }

    fn begin_shutdown(&self) {
        let mut state = self
            .shutdown
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.stopping = true;
        self.shutdown_cv.notify_all();
    }

    fn wait_drain(&self, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let mut state = self
            .shutdown
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while state.active > 0 {
            let now = std::time::Instant::now();
            if now >= deadline {
                return false;
            }
            state = self
                .shutdown_cv
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .0;
        }
        true
    }

    fn signal_shutdown_done(&self) {
        let mut state = self
            .shutdown
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.done = true;
        self.shutdown_cv.notify_all();
    }

    fn wait_shutdown_done(&self, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        let mut state = self
            .shutdown
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while !state.done {
            let now = std::time::Instant::now();
            if now >= deadline {
                return false;
            }
            state = self
                .shutdown_cv
                .wait_timeout(state, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .0;
        }
        true
    }

    fn lock_now(&self) -> (u32, Option<u64>) {
        self.approvals.lock();
        let count = self
            .load_vault()
            .map(|vault| vault.grants.len())
            .unwrap_or(0);
        let wait = self.backoff.wait_time(self.clock.monotonic_now());
        let wait_secs = if wait.is_zero() {
            None
        } else {
            Some(wait.as_secs() + u64::from(wait.subsec_nanos() > 0))
        };
        (u32::try_from(count).unwrap_or(u32::MAX), wait_secs)
    }

    pub(super) fn gate_read(&self) -> RwLockReadGuard<'_, ()> {
        self.write_gate
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn gate_write(&self) -> RwLockWriteGuard<'_, ()> {
        self.write_gate
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn load_vault(&self) -> Result<Vault, String> {
        match Vault::load(&state::vault_path(&self.state_dir)) {
            Ok(mut vault) => {
                vault.purge_expired(unix_secs(self.clock.wall_now()));
                Ok(vault)
            }
            Err(VaultError::Io(e)) if e.kind() == io::ErrorKind::NotFound => {
                Err("no vault yet; run: akc init".into())
            }
            Err(error @ VaultError::NewerFormat) => Err(error.to_string()),
            Err(error @ VaultError::PrototypeFormat) => Err(error.to_string()),
            Err(_) => Err("vault cannot be read".into()),
        }
    }

    pub(super) fn save_vault(&self, vault: &mut Vault) -> Result<(), String> {
        let now = unix_secs(self.clock.wall_now());
        vault.purge_expired(now);
        let path = state::vault_path(&self.state_dir);
        self.daily_local(now);
        vault.save_atomic(&path).map_err(save_error_text)
    }

    pub(super) fn load_current(&self, initial: &Vault) -> Result<Vault, Response> {
        let current = self.load_vault().map_err(Response::Error)?;
        if !same_vault(initial, &current) {
            return Err(Response::Error("vault changed; try again".into()));
        }
        Ok(current)
    }

    /// Verifies the password and returns the vault it was checked against plus its key.
    /// The KDF runs outside both the attempt gate's successors and the write gate.
    pub(super) fn handle_request(
        &self,
        stream: &mut Stream,
        request: Request,
        arrival_generation: u64,
    ) -> Response {
        match request {
            Request::Get {
                project,
                name,
                folder,
            } => self.get(&project, &name, folder.as_deref()),
            Request::GetMany {
                project,
                names,
                folder,
                program,
            } => self.get_many(&project, &names, &folder, Some(&program)),
            Request::List { project, folder } => self.list(&project, folder.as_deref()),
            Request::Set {
                project,
                name,
                value,
                replace,
                folder,
                dry_run,
            } => {
                let response =
                    self.set(&project, &name, &value, replace, folder.as_deref(), dry_run);
                drop(value);
                response
            }
            Request::Approve {
                project,
                password,
                folder,
                folder_text_shown,
                duration_secs,
            } => {
                let Some(_slot) = self.approval_slots.try_acquire() else {
                    drop(password);
                    return Response::Error("busy: too many password attempts in progress".into());
                };
                let response = self.approve(
                    stream,
                    &project,
                    &password,
                    folder.as_deref().map(|folder| (folder, folder_text_shown)),
                    duration_secs,
                    arrival_generation,
                );
                drop(password);
                response
            }
            Request::AddProject { project, password } => {
                let Some(_slot) = self.approval_slots.try_acquire() else {
                    drop(password);
                    return Response::Error("busy: too many password attempts in progress".into());
                };
                let response = self.add_project(stream, &project, &password, arrival_generation);
                drop(password);
                response
            }
            Request::Recover {
                code,
                new_password,
                new_recovery_code,
            } => {
                let Some(_slot) = self.approval_slots.try_acquire() else {
                    drop(code);
                    drop(new_password);
                    drop(new_recovery_code);
                    return Response::Error("busy: too many password attempts in progress".into());
                };
                let response = self.recover(stream, &code, &new_password, &new_recovery_code);
                drop(code);
                drop(new_password);
                drop(new_recovery_code);
                response
            }
            Request::Init {
                password,
                recovery_code,
            } => {
                let response = self.init(&password, &recovery_code, arrival_generation);
                drop(password);
                drop(recovery_code);
                response
            }
            Request::CheckAccess { project, folder } => {
                self.check_access(&project, folder.as_deref())
            }
            Request::FolderStatus { folder, project } => self.folder_status(&folder, &project),
            Request::Folders { offset, limit } => self.list_folders(offset, limit),
            Request::FolderRemove { paths } => self.remove_folders(&paths),
            Request::Status => {
                self.cleanup_activity();
                Response::Status {
                    items: self.approvals.status(self.clock.as_ref()),
                    activity_missing: self.activity_missing(),
                }
            }
            Request::Activity {
                project,
                folder,
                by,
                limit,
            } => self.activity(&project, folder.as_deref(), by.as_deref(), limit),
            Request::Restore {
                source,
                auth,
                expected_sha256,
            } => {
                let Some(_slot) = self.approval_slots.try_acquire() else {
                    drop(auth);
                    return Response::Error("busy: too many password attempts in progress".into());
                };
                let response = self.restore_backup(stream, &source, &auth, &expected_sha256);
                drop(auth);
                response
            }
            Request::InspectBackup { source } => self.inspect_backup(&source),
            Request::BackupStatus => self.backup_status(),
            Request::BackupNow => self.backup_now(),
            Request::BackupSetFolder { folder } => self.backup_set_folder(folder),
            Request::Lock => {
                self.approvals.lock();
                let count = self
                    .load_vault()
                    .map(|vault| vault.grants.len())
                    .unwrap_or(0);
                Response::Locked(u32::try_from(count).unwrap_or(u32::MAX))
            }
            Request::CreateGrant {
                name,
                project,
                write,
                expires_secs,
                password,
            } => {
                let Some(_slot) = self.approval_slots.try_acquire() else {
                    drop(password);
                    return Response::Error("busy: too many password attempts in progress".into());
                };
                let response =
                    self.create_grant(stream, &name, &project, write, expires_secs, &password);
                drop(password);
                response
            }
            Request::ListGrants {
                password,
                offset,
                limit,
            } => {
                let Some(_slot) = self.approval_slots.try_acquire() else {
                    drop(password);
                    return Response::Error("busy: too many password attempts in progress".into());
                };
                let response = self.list_grants(stream, &password, offset, limit);
                drop(password);
                response
            }
            Request::RevokeGrant { name, password } => {
                let Some(_slot) = self.approval_slots.try_acquire() else {
                    drop(password);
                    return Response::Error("busy: too many password attempts in progress".into());
                };
                let response = self.revoke_grant(stream, &name, &password);
                drop(password);
                response
            }
            Request::RevokeDamaged { password } => {
                let Some(_slot) = self.approval_slots.try_acquire() else {
                    drop(password);
                    return Response::Error("busy: too many password attempts in progress".into());
                };
                let response = self.revoke_damaged(stream, &password);
                drop(password);
                response
            }
            Request::DeleteSecret {
                project,
                name,
                folder,
            } => self.delete_secret(&project, &name, folder.as_deref()),
            Request::UndoSecret {
                project,
                name,
                to,
                folder,
            } => self.undo_secret(&project, &name, to, folder.as_deref()),
            Request::HistorySecret {
                project,
                name,
                folder,
            } => self.history_secret(&project, &name, folder.as_deref()),
            Request::Trash { project, folder } => self.trash(&project, folder.as_deref()),
            Request::DeleteSecretForever {
                project,
                name,
                folder,
                password,
            } => {
                let Some(_slot) = self.approval_slots.try_acquire() else {
                    drop(password);
                    return Response::Error("busy: too many password attempts in progress".into());
                };
                let response = self.delete_secret_forever(
                    stream,
                    &project,
                    &name,
                    folder.as_deref(),
                    &password,
                );
                drop(password);
                response
            }
            Request::ChangePassword {
                old_password,
                new_password,
                new_recovery_code,
            } => {
                let Some(_slot) = self.approval_slots.try_acquire() else {
                    drop(old_password);
                    drop(new_password);
                    drop(new_recovery_code);
                    return Response::Error("busy: too many password attempts in progress".into());
                };
                let response = self.change_password(
                    stream,
                    &old_password,
                    &new_password,
                    new_recovery_code.as_deref().map(String::as_str),
                );
                drop(old_password);
                drop(new_password);
                drop(new_recovery_code);
                response
            }
            Request::GrantDelete {
                grant,
                grant_name,
                project,
                name,
            } => self.grant_delete(&grant, &grant_name, project.as_deref(), &name),
            Request::GrantUndo {
                grant,
                grant_name,
                project,
                name,
                to,
            } => self.grant_undo(&grant, &grant_name, project.as_deref(), &name, to),
            Request::GrantHistory {
                grant,
                grant_name,
                project,
                name,
            } => self.grant_history(&grant, &grant_name, project.as_deref(), &name),
            Request::GrantTrash {
                grant,
                grant_name,
                project,
            } => self.grant_trash(&grant, &grant_name, project.as_deref()),
            Request::GrantGet {
                grant,
                grant_name,
                project,
                name,
            } => self.grant_get(&grant, &grant_name, project.as_deref(), &name),
            Request::GrantGetMany {
                grant,
                grant_name,
                project,
                names,
                program,
                folder,
            } => self.grant_get_many(
                &grant,
                &grant_name,
                project.as_deref(),
                &names,
                Some(&program),
                folder.as_deref(),
            ),
            Request::GrantList {
                grant,
                grant_name,
                project,
            } => self.grant_list(&grant, &grant_name, project.as_deref()),
            Request::GrantSet {
                grant,
                grant_name,
                project,
                name,
                value,
                replace,
            } => self.grant_set(
                &grant,
                &grant_name,
                project.as_deref(),
                &name,
                &value,
                replace,
            ),
            Request::CheckPassword { password } => {
                let Some(_slot) = self.approval_slots.try_acquire() else {
                    drop(password);
                    return Response::Error("busy: too many password attempts in progress".into());
                };
                let response = self.check_password_only(stream, &password);
                drop(password);
                response
            }
            Request::CheckRecoveryCode { code } => {
                let Some(_slot) = self.approval_slots.try_acquire() else {
                    drop(code);
                    return Response::Error("busy: too many password attempts in progress".into());
                };
                let response = self.check_recovery_only(stream, &code);
                drop(code);
                response
            }
            Request::CheckBackupPassword { source, password } => {
                let Some(_slot) = self.approval_slots.try_acquire() else {
                    drop(password);
                    return Response::Error("busy: too many password attempts in progress".into());
                };
                let response = self.check_backup_password(stream, &source, &password);
                drop(password);
                response
            }
            Request::CheckBackupRecovery { source, code } => {
                let Some(_slot) = self.approval_slots.try_acquire() else {
                    drop(code);
                    return Response::Error("busy: too many password attempts in progress".into());
                };
                let response = self.check_backup_recovery(stream, &source, &code);
                drop(code);
                response
            }
        }
    }
}

fn spawn_connection<F>(task: F) -> thread::JoinHandle<()>
where
    F: FnOnce() + Send + 'static,
{
    thread::spawn(move || {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(task));
    })
}

fn send_response(stream: &mut Stream, response: &Response) {
    if let Ok(body) = protocol::encode_response(response) {
        let _ = ipc::write_frame(stream, &body);
    }
}

fn serve_lock(stream: &mut Stream, state: &Arc<DaemonState>) {
    let (count, wait_secs) = state.lock_now();
    if let Some(wait_secs) = wait_secs {
        send_response(
            stream,
            &Response::LockedWait {
                grants_left: count,
                wait_secs,
            },
        );
        return;
    }
    send_response(stream, &Response::Locked(count));
    state.begin_shutdown();
    let _ = ipc::connect(&state.state_dir);
    let _ = state.wait_shutdown_done(SHUTDOWN_DRAIN_TIMEOUT + Duration::from_secs(1));
}

fn serve_connection(
    mut stream: Stream,
    state: Arc<DaemonState>,
    guard: RequestGuard,
    stopping: bool,
) {
    if !ipc::peer_allowed(&stream) {
        return;
    }
    if stopping {
        send_response(&mut stream, &Response::Stopping);
        return;
    }
    let frame = match ipc::read_frame(&mut stream, CONNECTION_READ_TIMEOUT) {
        Ok(frame) => frame,
        Err(_) => return,
    };
    let decoded = protocol::decode_request_envelope(&frame);
    drop(frame);
    match decoded {
        Ok(protocol::IncomingRequest::OtherVersion) => {
            send_response(
                &mut stream,
                &Response::OtherVersion {
                    version: env!("CARGO_PKG_VERSION").to_owned(),
                },
            );
        }
        Err(_) => send_response(&mut stream, &Response::Error("malformed request".into())),
        Ok(protocol::IncomingRequest::Request(Request::Lock)) => {
            drop(guard);
            serve_lock(&mut stream, &state);
        }
        Ok(protocol::IncomingRequest::Request(request)) => {
            let response = if state.is_stopping() {
                Response::Stopping
            } else {
                // The generation is captured when the request arrives, before waiting or hashing.
                let arrival_generation = state.approvals.generation();
                state.handle_request(&mut stream, request, arrival_generation)
            };
            send_response(&mut stream, &response);
            drop(response);
            drop(guard);
        }
    }
}

#[cfg(unix)]
struct DaemonLock {
    _file: std::fs::File,
}

#[cfg(unix)]
fn acquire_daemon_lock(state_dir: &std::path::Path) -> io::Result<Option<DaemonLock>> {
    use std::fs::OpenOptions;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(state::lock_path(state_dir))?;
    // SAFETY: file descriptor is open and valid; flock has no memory preconditions.
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if result == 0 {
        Ok(Some(DaemonLock { _file: file }))
    } else {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
            Ok(None)
        } else {
            Err(error)
        }
    }
}

#[cfg(windows)]
struct DaemonLock {
    _file: std::fs::File,
}

#[cfg(windows)]
fn acquire_daemon_lock(state_dir: &std::path::Path) -> io::Result<Option<DaemonLock>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(state::lock_path(state_dir))?;
    match file.try_lock() {
        Ok(()) => Ok(Some(DaemonLock { _file: file })),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => Err(error),
    }
}

#[cfg(unix)]
fn remove_stale_socket(state_dir: &std::path::Path) -> io::Result<()> {
    use std::os::unix::fs::FileTypeExt;

    let path = state_dir.join(ipc::SOCKET_FILE);
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_socket() {
                fs::remove_file(&path)?;
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "socket path exists and is not a socket",
                ))
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn write_pid_file(state_dir: &std::path::Path) -> io::Result<()> {
    crate::atomic::write_atomic(
        &state::pid_path(state_dir),
        std::process::id().to_string().as_bytes(),
    )
}

pub fn run() -> io::Result<()> {
    let state_dir = state::state_dir()?;
    state::ensure_state_dir(&state_dir)?;
    std::env::set_current_dir(&state_dir)?;

    #[cfg(unix)]
    let _lock = match acquire_daemon_lock(&state_dir)? {
        Some(lock) => lock,
        None => return Ok(()),
    };
    #[cfg(windows)]
    let _lock = match acquire_daemon_lock(&state_dir)? {
        Some(lock) => lock,
        None => {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "another background process is running",
            ));
        }
    };
    #[cfg(unix)]
    remove_stale_socket(&state_dir)?;

    let state = Arc::new(DaemonState::new(
        state_dir.clone(),
        Arc::new(SystemClock::new()),
    ));
    state.startup_backup();

    let listener = ipc::bind(&state_dir)?;
    write_pid_file(&state_dir)?;

    let connection_slots = Slots::new(MAX_CONNECTIONS);

    let expiry_state = Arc::clone(&state);
    thread::spawn(move || {
        loop {
            thread::sleep(EXPIRY_TICK);
            expiry_state.purge_expired();
        }
    });

    let purge_state = Arc::clone(&state);
    thread::spawn(move || {
        purge_state.purge_due_vault();
        purge_state.cleanup_activity();
        loop {
            thread::sleep(PURGE_INTERVAL);
            purge_state.purge_due_vault();
            purge_state.cleanup_activity();
            purge_state.hourly_backup();
        }
    });

    #[cfg(unix)]
    {
        let signout_state = Arc::clone(&state);
        crate::signout::spawn_watcher(move || {
            signout_state.approvals.lock();
            std::process::exit(0);
        });
    }

    loop {
        if state.is_stopping() {
            break;
        }
        match listener.accept() {
            Ok(stream) => {
                let Some(connection_slot) = connection_slots.try_acquire() else {
                    drop(stream);
                    continue;
                };
                let (guard, stopping) = state.begin_request();
                let state = Arc::clone(&state);
                let _ = spawn_connection(move || {
                    let _connection_slot = connection_slot;
                    serve_connection(stream, state, guard, stopping);
                });
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
            }
        }
    }
    drop(listener);
    if state.wait_drain(SHUTDOWN_DRAIN_TIMEOUT) {
        let _gate = state.gate_write();
        state.signal_shutdown_done();
    } else {
        state.signal_shutdown_done();
    }
    Ok(())
}

#[cfg(test)]
mod tests;
