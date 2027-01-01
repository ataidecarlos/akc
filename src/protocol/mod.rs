use std::fmt;

use zeroize::Zeroizing;

use crate::grants::GrantCredentials;

pub const MAX_MESSAGE: usize = 64 * 1024;
const MAX_NAME: usize = 256;
const MAX_TEXT: usize = 32 * 1024;
const MAX_ITEMS: usize = 4096;

#[derive(Clone)]
pub enum Request {
    Get {
        project: String,
        name: String,
        folder: Option<String>,
    },
    GetMany {
        project: String,
        names: Vec<String>,
        folder: String,
        program: String,
    },
    List {
        project: String,
        folder: Option<String>,
    },
    Set {
        project: String,
        name: String,
        value: Zeroizing<Vec<u8>>,
        replace: bool,
        folder: Option<String>,
        dry_run: bool,
    },
    Approve {
        project: String,
        password: Zeroizing<Vec<u8>>,
        folder: Option<String>,
        folder_text_shown: bool,
        duration_secs: u64,
    },
    AddProject {
        project: String,
        password: Zeroizing<Vec<u8>>,
    },
    Recover {
        code: Zeroizing<String>,
        new_password: Zeroizing<Vec<u8>>,
        new_recovery_code: Zeroizing<String>,
    },
    Init {
        password: Zeroizing<Vec<u8>>,
        recovery_code: Zeroizing<String>,
    },
    CheckAccess {
        project: String,
        folder: Option<String>,
    },
    FolderStatus {
        folder: String,
        project: String,
    },
    Folders {
        offset: u32,
        limit: u32,
    },
    FolderRemove {
        paths: Vec<String>,
    },
    Status,
    Lock,
    CreateGrant {
        name: String,
        project: String,
        write: bool,
        expires_secs: Option<u64>,
        password: Zeroizing<Vec<u8>>,
    },
    ListGrants {
        password: Zeroizing<Vec<u8>>,
        offset: u32,
        limit: u32,
    },
    RevokeGrant {
        name: String,
        password: Zeroizing<Vec<u8>>,
    },
    RevokeDamaged {
        password: Zeroizing<Vec<u8>>,
    },
    DeleteSecret {
        project: String,
        name: String,
        folder: Option<String>,
    },
    UndoSecret {
        project: String,
        name: String,
        to: Option<u32>,
        folder: Option<String>,
    },
    HistorySecret {
        project: String,
        name: String,
        folder: Option<String>,
    },
    Trash {
        project: String,
        folder: Option<String>,
    },
    DeleteSecretForever {
        project: String,
        name: String,
        folder: Option<String>,
        password: Zeroizing<Vec<u8>>,
    },
    ChangePassword {
        old_password: Zeroizing<Vec<u8>>,
        new_password: Zeroizing<Vec<u8>>,
        new_recovery_code: Option<Zeroizing<String>>,
    },
    GrantDelete {
        grant: GrantCredentials,
        grant_name: String,
        project: Option<String>,
        name: String,
    },
    GrantUndo {
        grant: GrantCredentials,
        grant_name: String,
        project: Option<String>,
        name: String,
        to: Option<u32>,
    },
    GrantHistory {
        grant: GrantCredentials,
        grant_name: String,
        project: Option<String>,
        name: String,
    },
    GrantTrash {
        grant: GrantCredentials,
        grant_name: String,
        project: Option<String>,
    },
    GrantGet {
        grant: GrantCredentials,
        grant_name: String,
        project: Option<String>,
        name: String,
    },
    GrantGetMany {
        grant: GrantCredentials,
        grant_name: String,
        project: Option<String>,
        names: Vec<String>,
        program: String,
        folder: Option<String>,
    },
    GrantList {
        grant: GrantCredentials,
        grant_name: String,
        project: Option<String>,
    },
    GrantSet {
        grant: GrantCredentials,
        grant_name: String,
        project: Option<String>,
        name: String,
        value: Zeroizing<Vec<u8>>,
        replace: bool,
    },
    CheckPassword {
        password: Zeroizing<Vec<u8>>,
    },
    CheckRecoveryCode {
        code: Zeroizing<String>,
    },
    CheckBackupPassword {
        source: String,
        password: Zeroizing<Vec<u8>>,
    },
    CheckBackupRecovery {
        source: String,
        code: Zeroizing<String>,
    },
    Activity {
        project: String,
        folder: Option<String>,
        by: Option<String>,
        limit: u32,
    },
    Restore {
        source: String,
        auth: RestoreAuth,
        expected_sha256: [u8; 32],
    },
    InspectBackup {
        source: String,
    },
    BackupStatus,
    BackupNow,
    BackupSetFolder {
        folder: Option<String>,
    },
}

#[derive(Clone)]
pub enum RestoreAuth {
    Password(Zeroizing<Vec<u8>>),
    RecoveryCode(Zeroizing<String>),
}

impl fmt::Debug for RestoreAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password(_) => f.write_str("Password(<redacted>)"),
            Self::RecoveryCode(_) => f.write_str("RecoveryCode(<redacted>)"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupFileInfo {
    pub name: String,
    pub modified: u64,
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupStatusInfo {
    pub local_dir: String,
    pub local_newest: Option<BackupFileInfo>,
    pub chosen: Option<String>,
    pub chosen_newest: Option<BackupFileInfo>,
    pub missing_since: Option<u64>,
    pub failure_target: Option<String>,
    pub failure_when: u64,
    pub failure_message: String,
    pub settings_unreadable: bool,
    pub advice: bool,
    pub any_chosen_folder: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantRow {
    pub name: String,
    pub project: String,
    pub write: bool,
    pub expires_at: Option<u64>,
    pub last_used: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivityRow {
    pub when: u64,
    pub who: String,
    pub what: String,
    pub secrets: Vec<String>,
    pub secrets_omitted: u32,
    pub folder: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectSecrets {
    pub project: String,
    pub secret_names: Vec<String>,
    pub secret_total: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrashItem {
    pub name: String,
    pub deleted_at: u64,
    pub days_left: u32,
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Get {
                project,
                name,
                folder,
            } => f
                .debug_struct("Get")
                .field("project", project)
                .field("name", name)
                .field("folder", folder)
                .finish(),
            Self::GetMany {
                project,
                names,
                folder,
                program,
            } => f
                .debug_struct("GetMany")
                .field("project", project)
                .field("names", names)
                .field("folder", folder)
                .field("program", program)
                .finish(),
            Self::List { project, folder } => f
                .debug_struct("List")
                .field("project", project)
                .field("folder", folder)
                .finish(),
            Self::Set {
                project,
                name,
                replace,
                folder,
                dry_run,
                ..
            } => f
                .debug_struct("Set")
                .field("project", project)
                .field("name", name)
                .field("replace", replace)
                .field("folder", folder)
                .field("dry_run", dry_run)
                .field("value", &"<redacted>")
                .finish(),
            Self::Approve {
                project,
                folder,
                folder_text_shown,
                duration_secs,
                ..
            } => f
                .debug_struct("Approve")
                .field("project", project)
                .field("folder", folder)
                .field("folder_text_shown", folder_text_shown)
                .field("duration_secs", duration_secs)
                .field("password", &"<redacted>")
                .finish(),
            Self::AddProject { project, .. } => f
                .debug_struct("AddProject")
                .field("project", project)
                .field("password", &"<redacted>")
                .finish(),
            Self::Recover { .. } => f
                .debug_struct("Recover")
                .field("code", &"<redacted>")
                .field("new_password", &"<redacted>")
                .field("new_recovery_code", &"<redacted>")
                .finish(),
            Self::Init { .. } => f
                .debug_struct("Init")
                .field("password", &"<redacted>")
                .field("recovery_code", &"<redacted>")
                .finish(),
            Self::CheckAccess { project, folder } => f
                .debug_struct("CheckAccess")
                .field("project", project)
                .field("folder", folder)
                .finish(),
            Self::FolderStatus { folder, project } => f
                .debug_struct("FolderStatus")
                .field("folder", folder)
                .field("project", project)
                .finish(),
            Self::Folders { offset, limit } => f
                .debug_struct("Folders")
                .field("offset", offset)
                .field("limit", limit)
                .finish(),
            Self::FolderRemove { paths } => f
                .debug_struct("FolderRemove")
                .field("paths", paths)
                .finish(),
            Self::Status => f.write_str("Status"),
            Self::Lock => f.write_str("Lock"),
            Self::CreateGrant {
                name,
                project,
                write,
                expires_secs,
                ..
            } => f
                .debug_struct("CreateGrant")
                .field("name", name)
                .field("project", project)
                .field("write", write)
                .field("expires_secs", expires_secs)
                .field("password", &"<redacted>")
                .finish(),
            Self::ListGrants { offset, limit, .. } => f
                .debug_struct("ListGrants")
                .field("offset", offset)
                .field("limit", limit)
                .field("password", &"<redacted>")
                .finish(),
            Self::RevokeGrant { name, .. } => f
                .debug_struct("RevokeGrant")
                .field("name", name)
                .field("password", &"<redacted>")
                .finish(),
            Self::RevokeDamaged { .. } => f
                .debug_struct("RevokeDamaged")
                .field("password", &"<redacted>")
                .finish(),
            Self::DeleteSecret {
                project,
                name,
                folder,
            } => f
                .debug_struct("DeleteSecret")
                .field("project", project)
                .field("name", name)
                .field("folder", folder)
                .finish(),
            Self::UndoSecret {
                project,
                name,
                to,
                folder,
            } => f
                .debug_struct("UndoSecret")
                .field("project", project)
                .field("name", name)
                .field("to", to)
                .field("folder", folder)
                .finish(),
            Self::HistorySecret {
                project,
                name,
                folder,
            } => f
                .debug_struct("HistorySecret")
                .field("project", project)
                .field("name", name)
                .field("folder", folder)
                .finish(),
            Self::Trash { project, folder } => f
                .debug_struct("Trash")
                .field("project", project)
                .field("folder", folder)
                .finish(),
            Self::DeleteSecretForever {
                project,
                name,
                folder,
                ..
            } => f
                .debug_struct("DeleteSecretForever")
                .field("project", project)
                .field("name", name)
                .field("folder", folder)
                .field("password", &"<redacted>")
                .finish(),
            Self::ChangePassword { .. } => f
                .debug_struct("ChangePassword")
                .field("old_password", &"<redacted>")
                .field("new_password", &"<redacted>")
                .field("new_recovery_code", &"<redacted>")
                .finish(),
            Self::GrantDelete {
                grant,
                grant_name,
                project,
                name,
            } => f
                .debug_struct("GrantDelete")
                .field("grant", grant)
                .field("grant_name", grant_name)
                .field("project", project)
                .field("name", name)
                .finish(),
            Self::GrantUndo {
                grant,
                grant_name,
                project,
                name,
                to,
            } => f
                .debug_struct("GrantUndo")
                .field("grant", grant)
                .field("grant_name", grant_name)
                .field("project", project)
                .field("name", name)
                .field("to", to)
                .finish(),
            Self::GrantHistory {
                grant,
                grant_name,
                project,
                name,
            } => f
                .debug_struct("GrantHistory")
                .field("grant", grant)
                .field("grant_name", grant_name)
                .field("project", project)
                .field("name", name)
                .finish(),
            Self::GrantTrash {
                grant,
                grant_name,
                project,
            } => f
                .debug_struct("GrantTrash")
                .field("grant", grant)
                .field("grant_name", grant_name)
                .field("project", project)
                .finish(),
            Self::GrantGet {
                grant,
                grant_name,
                project,
                name,
            } => f
                .debug_struct("GrantGet")
                .field("grant", grant)
                .field("grant_name", grant_name)
                .field("project", project)
                .field("name", name)
                .finish(),
            Self::GrantGetMany {
                grant,
                grant_name,
                project,
                names,
                program,
                folder,
            } => f
                .debug_struct("GrantGetMany")
                .field("grant", grant)
                .field("grant_name", grant_name)
                .field("project", project)
                .field("names", names)
                .field("program", program)
                .field("folder", folder)
                .finish(),
            Self::GrantList {
                grant,
                grant_name,
                project,
            } => f
                .debug_struct("GrantList")
                .field("grant", grant)
                .field("grant_name", grant_name)
                .field("project", project)
                .finish(),
            Self::GrantSet {
                grant,
                grant_name,
                project,
                name,
                replace,
                ..
            } => f
                .debug_struct("GrantSet")
                .field("grant", grant)
                .field("grant_name", grant_name)
                .field("project", project)
                .field("name", name)
                .field("replace", replace)
                .field("value", &"<redacted>")
                .finish(),
            Self::CheckPassword { .. } => f
                .debug_struct("CheckPassword")
                .field("password", &"<redacted>")
                .finish(),
            Self::CheckRecoveryCode { .. } => f
                .debug_struct("CheckRecoveryCode")
                .field("code", &"<redacted>")
                .finish(),
            Self::CheckBackupPassword { source, .. } => f
                .debug_struct("CheckBackupPassword")
                .field("source", source)
                .field("password", &"<redacted>")
                .finish(),
            Self::CheckBackupRecovery { source, .. } => f
                .debug_struct("CheckBackupRecovery")
                .field("source", source)
                .field("code", &"<redacted>")
                .finish(),
            Self::Activity {
                project,
                folder,
                by,
                limit,
            } => f
                .debug_struct("Activity")
                .field("project", project)
                .field("folder", folder)
                .field("by", by)
                .field("limit", limit)
                .finish(),
            Self::Restore {
                source,
                auth,
                expected_sha256,
            } => f
                .debug_struct("Restore")
                .field("source", source)
                .field("auth", auth)
                .field("expected_sha256", expected_sha256)
                .finish(),
            Self::InspectBackup { source } => f
                .debug_struct("InspectBackup")
                .field("source", source)
                .finish(),
            Self::BackupStatus => f.write_str("BackupStatus"),
            Self::BackupNow => f.write_str("BackupNow"),
            Self::BackupSetFolder { folder } => f
                .debug_struct("BackupSetFolder")
                .field("folder", folder)
                .finish(),
        }
    }
}

pub enum Response {
    Ok,
    Secret {
        project: String,
        value: Zeroizing<Vec<u8>>,
    },
    Secrets(Vec<(String, Zeroizing<Vec<u8>>)>),
    Missing(Vec<String>),
    Names(Vec<String>),
    Status {
        items: Vec<(String, u64)>,
        activity_missing: bool,
    },
    Folders {
        entries: Vec<(String, String)>,
        next: Option<u32>,
    },
    FolderStatus(bool),
    FolderRemoved(Vec<(String, String)>),
    FolderNotAllowed,
    FolderNotAllowedYet,
    FolderNotStored(String),
    NotApproved,
    WrongPassword,
    WrongRecoveryCode,
    Exists,
    Error(String),
    Locked(u32),
    Recovered {
        grants_left: u32,
        warnings: Vec<String>,
    },
    Grants {
        rows: Vec<GrantRow>,
        next: Option<u32>,
        damaged: u32,
    },
    GrantRevoked {
        project: String,
        secret_names: Vec<String>,
        secret_total: u32,
        warnings: Vec<String>,
    },
    GrantDamagedRevoked {
        removed: u32,
        projects: Vec<ProjectSecrets>,
        projects_total: u32,
        warnings: Vec<String>,
    },
    SecretsDeleted {
        project: String,
        names: Vec<String>,
    },
    Deleted {
        project: String,
        name: String,
    },
    ForeverDeleted {
        project: String,
        name: String,
    },
    UndoneDeleted {
        project: String,
        name: String,
        version: u32,
    },
    UndoneVersion {
        project: String,
        name: String,
        restored_from: u32,
        new_version: u32,
        replaced_version: u32,
    },
    History {
        project: String,
        name: String,
        current_version: u32,
        deleted_at: Option<u64>,
        versions: Vec<(u32, u64)>,
    },
    Trash {
        project: String,
        entries: Vec<TrashItem>,
    },
    PasswordStolen {
        removed_grants: Vec<String>,
        removed_grants_total: u32,
        projects: Vec<ProjectSecrets>,
        projects_total: u32,
        warnings: Vec<String>,
    },
    GrantMissing {
        project: String,
        names: Vec<String>,
    },
    GrantNames {
        project: String,
        names: Vec<String>,
    },
    GrantSaved {
        project: String,
        replaced: bool,
    },
    SetSaved {
        replaced: bool,
    },
    SetUnchanged {
        project: String,
    },
    Activity {
        project: String,
        entries: Vec<ActivityRow>,
        damaged: bool,
        missing: bool,
        changed: bool,
    },
    BackupChecked {
        projects: u32,
        damaged_values: u32,
        sha256: [u8; 32],
        file_date: u64,
    },
    Approved {
        damaged_values: u32,
        damaged_projects: u32,
    },
    PasswordChanged {
        warnings: Vec<String>,
    },
    Restored {
        missing_grants: Vec<String>,
    },
    BackupStatus(Box<BackupStatusInfo>),
    BackupDone {
        local: Option<String>,
        local_error: Option<String>,
        chosen: Option<String>,
        chosen_error: Option<String>,
        chosen_not_finished: Option<String>,
    },
    GrantExists {
        project: String,
    },
    GrantProjectMismatch {
        grant_project: String,
        requested: String,
    },
    GrantUnknown,
    GrantDamaged,
    GrantExpired,
    GrantReadOnly,
    NotFound(String),
    Stopping,
    LockedWait {
        grants_left: u32,
        wait_secs: u64,
    },
    OtherVersion {
        version: String,
    },
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok => f.write_str("Ok"),
            Self::Secret { project, .. } => f
                .debug_struct("Secret")
                .field("project", project)
                .field("value", &"<redacted>")
                .finish(),
            Self::Secrets(items) => {
                let names: Vec<&str> = items.iter().map(|(name, _)| name.as_str()).collect();
                f.debug_tuple("Secrets").field(&names).finish()
            }
            Self::Missing(names) => f.debug_tuple("Missing").field(names).finish(),
            Self::Names(names) => f.debug_tuple("Names").field(names).finish(),
            Self::Status {
                items,
                activity_missing,
            } => f
                .debug_struct("Status")
                .field("items", items)
                .field("activity_missing", activity_missing)
                .finish(),
            Self::Folders { entries, next } => f
                .debug_struct("Folders")
                .field("entries", entries)
                .field("next", next)
                .finish(),
            Self::FolderStatus(exists) => f.debug_tuple("FolderStatus").field(exists).finish(),
            Self::FolderRemoved(entries) => f.debug_tuple("FolderRemoved").field(entries).finish(),
            Self::FolderNotAllowed => f.write_str("FolderNotAllowed"),
            Self::FolderNotAllowedYet => f.write_str("FolderNotAllowedYet"),
            Self::FolderNotStored(reason) => {
                f.debug_tuple("FolderNotStored").field(reason).finish()
            }
            Self::NotApproved => f.write_str("NotApproved"),
            Self::WrongPassword => f.write_str("WrongPassword"),
            Self::WrongRecoveryCode => f.write_str("WrongRecoveryCode"),
            Self::Exists => f.write_str("Exists"),
            Self::Error(msg) => f.debug_tuple("Error").field(msg).finish(),
            Self::Locked(count) => f.debug_tuple("Locked").field(count).finish(),
            Self::Recovered {
                grants_left,
                warnings,
            } => f
                .debug_struct("Recovered")
                .field("grants_left", grants_left)
                .field("warnings", warnings)
                .finish(),
            Self::Grants {
                rows,
                next,
                damaged,
            } => f
                .debug_struct("Grants")
                .field("rows", rows)
                .field("next", next)
                .field("damaged", damaged)
                .finish(),
            Self::GrantRevoked {
                project,
                secret_names,
                secret_total,
                warnings,
            } => f
                .debug_struct("GrantRevoked")
                .field("project", project)
                .field("secret_names", secret_names)
                .field("secret_total", secret_total)
                .field("warnings", warnings)
                .finish(),
            Self::GrantDamagedRevoked {
                removed,
                projects,
                projects_total,
                warnings,
            } => f
                .debug_struct("GrantDamagedRevoked")
                .field("removed", removed)
                .field("projects", projects)
                .field("projects_total", projects_total)
                .field("warnings", warnings)
                .finish(),
            Self::SecretsDeleted { project, names } => f
                .debug_struct("SecretsDeleted")
                .field("project", project)
                .field("names", names)
                .finish(),
            Self::Deleted { project, name } => f
                .debug_struct("Deleted")
                .field("project", project)
                .field("name", name)
                .finish(),
            Self::ForeverDeleted { project, name } => f
                .debug_struct("ForeverDeleted")
                .field("project", project)
                .field("name", name)
                .finish(),
            Self::UndoneDeleted {
                project,
                name,
                version,
            } => f
                .debug_struct("UndoneDeleted")
                .field("project", project)
                .field("name", name)
                .field("version", version)
                .finish(),
            Self::UndoneVersion {
                project,
                name,
                restored_from,
                new_version,
                replaced_version,
            } => f
                .debug_struct("UndoneVersion")
                .field("project", project)
                .field("name", name)
                .field("restored_from", restored_from)
                .field("new_version", new_version)
                .field("replaced_version", replaced_version)
                .finish(),
            Self::History {
                project,
                name,
                current_version,
                deleted_at,
                versions,
            } => f
                .debug_struct("History")
                .field("project", project)
                .field("name", name)
                .field("current_version", current_version)
                .field("deleted_at", deleted_at)
                .field("versions", versions)
                .finish(),
            Self::Trash { project, entries } => f
                .debug_struct("Trash")
                .field("project", project)
                .field("entries", entries)
                .finish(),
            Self::PasswordStolen {
                removed_grants,
                removed_grants_total,
                projects,
                projects_total,
                warnings,
            } => f
                .debug_struct("PasswordStolen")
                .field("removed_grants", removed_grants)
                .field("removed_grants_total", removed_grants_total)
                .field("projects", projects)
                .field("projects_total", projects_total)
                .field("warnings", warnings)
                .finish(),
            Self::GrantMissing { project, names } => f
                .debug_struct("GrantMissing")
                .field("project", project)
                .field("names", names)
                .finish(),
            Self::GrantNames { project, names } => f
                .debug_struct("GrantNames")
                .field("project", project)
                .field("names", names)
                .finish(),
            Self::GrantSaved { project, replaced } => f
                .debug_struct("GrantSaved")
                .field("project", project)
                .field("replaced", replaced)
                .finish(),
            Self::SetSaved { replaced } => f
                .debug_struct("SetSaved")
                .field("replaced", replaced)
                .finish(),
            Self::SetUnchanged { project } => f
                .debug_struct("SetUnchanged")
                .field("project", project)
                .finish(),
            Self::Activity {
                project,
                entries,
                damaged,
                missing,
                changed,
            } => f
                .debug_struct("Activity")
                .field("project", project)
                .field("entries", entries)
                .field("damaged", damaged)
                .field("missing", missing)
                .field("changed", changed)
                .finish(),
            Self::BackupChecked {
                projects,
                damaged_values,
                sha256,
                file_date,
            } => f
                .debug_struct("BackupChecked")
                .field("projects", projects)
                .field("damaged_values", damaged_values)
                .field("sha256", sha256)
                .field("file_date", file_date)
                .finish(),
            Self::Approved {
                damaged_values,
                damaged_projects,
            } => f
                .debug_struct("Approved")
                .field("damaged_values", damaged_values)
                .field("damaged_projects", damaged_projects)
                .finish(),
            Self::PasswordChanged { warnings } => f
                .debug_struct("PasswordChanged")
                .field("warnings", warnings)
                .finish(),
            Self::Restored { missing_grants } => f
                .debug_struct("Restored")
                .field("missing_grants", missing_grants)
                .finish(),
            Self::BackupStatus(info) => f.debug_tuple("BackupStatus").field(info).finish(),
            Self::BackupDone {
                local,
                local_error,
                chosen,
                chosen_error,
                chosen_not_finished,
            } => f
                .debug_struct("BackupDone")
                .field("local", local)
                .field("local_error", local_error)
                .field("chosen", chosen)
                .field("chosen_error", chosen_error)
                .field("chosen_not_finished", chosen_not_finished)
                .finish(),
            Self::GrantExists { project } => f
                .debug_struct("GrantExists")
                .field("project", project)
                .finish(),
            Self::GrantProjectMismatch {
                grant_project,
                requested,
            } => f
                .debug_struct("GrantProjectMismatch")
                .field("grant_project", grant_project)
                .field("requested", requested)
                .finish(),
            Self::GrantUnknown => f.write_str("GrantUnknown"),
            Self::GrantDamaged => f.write_str("GrantDamaged"),
            Self::GrantExpired => f.write_str("GrantExpired"),
            Self::GrantReadOnly => f.write_str("GrantReadOnly"),
            Self::NotFound(message) => f.debug_tuple("NotFound").field(message).finish(),
            Self::Stopping => f.write_str("Stopping"),
            Self::LockedWait {
                grants_left,
                wait_secs,
            } => f
                .debug_struct("LockedWait")
                .field("grants_left", grants_left)
                .field("wait_secs", wait_secs)
                .finish(),
            Self::OtherVersion { version } => f
                .debug_struct("OtherVersion")
                .field("version", version)
                .finish(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    Malformed,
    TooLarge,
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed => f.write_str("malformed message"),
            Self::TooLarge => f.write_str("message exceeds 64 KiB limit"),
        }
    }
}

impl std::error::Error for ProtocolError {}

mod decode;
mod encode;
pub use decode::{IncomingRequest, decode_request, decode_request_envelope, decode_response};
pub use encode::{encode_request, encode_response, encode_versioned_request};

#[cfg(test)]
mod tests;
