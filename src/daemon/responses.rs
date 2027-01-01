use super::*;

pub(super) fn normal_response_size(project: &str, names: &[String]) -> usize {
    17 + project.len() + names.iter().map(|name| 4 + name.len()).sum::<usize>()
}

pub(super) fn activity_response_estimate(project_bytes: usize, rows: &[ActivityRow]) -> usize {
    1 + 4
        + project_bytes
        + 4
        + rows
            .iter()
            .map(|row| {
                8 + 4
                    + row.who.len()
                    + 4
                    + row.what.len()
                    + 4
                    + row.secrets.iter().map(|name| 4 + name.len()).sum::<usize>()
                    + 4
                    + 1
                    + row.folder.as_ref().map_or(0, |folder| 4 + folder.len())
            })
            .sum::<usize>()
        + 2
}

pub(super) fn damaged_response_size(projects: &[ProjectSecrets]) -> usize {
    17 + projects
        .iter()
        .map(|project| {
            12 + project.project.len()
                + project
                    .secret_names
                    .iter()
                    .map(|name| 4 + name.len())
                    .sum::<usize>()
        })
        .sum::<usize>()
}

pub(super) fn cap_warning(warning: &mut String) {
    const MAX_WARNING: usize = 4096;
    if warning.len() > MAX_WARNING {
        let mut end = MAX_WARNING;
        while !warning.is_char_boundary(end) {
            end -= 1;
        }
        warning.truncate(end);
        warning.push_str("...");
    }
}

pub(super) fn fit_normal_warnings(project: &str, names: &[String], warnings: &mut Vec<String>) {
    for warning in warnings.iter_mut() {
        cap_warning(warning);
    }
    let mut size = normal_response_size(project, names)
        + warnings
            .iter()
            .map(|warning| 4 + warning.len())
            .sum::<usize>();
    while size > protocol::MAX_MESSAGE {
        let Some(warning) = warnings.pop() else {
            break;
        };
        size -= 4 + warning.len();
    }
}

pub(super) fn fit_damaged_warnings(projects: &[ProjectSecrets], warnings: &mut Vec<String>) {
    for warning in warnings.iter_mut() {
        cap_warning(warning);
    }
    let mut size = damaged_response_size(projects)
        + warnings
            .iter()
            .map(|warning| 4 + warning.len())
            .sum::<usize>();
    while size > protocol::MAX_MESSAGE {
        let Some(warning) = warnings.pop() else {
            break;
        };
        size -= 4 + warning.len();
    }
}

pub(super) fn bound_names(project: &str, all: Vec<String>) -> (Vec<String>, u32) {
    let total = u32::try_from(all.len()).unwrap_or(u32::MAX);
    let mut names: Vec<String> = all.into_iter().take(MAX_REPORT_NAMES).collect();
    let mut size = normal_response_size(project, &names);
    while size > REPORT_BUDGET {
        let Some(name) = names.pop() else {
            break;
        };
        size -= 4 + name.len();
    }
    (names, total)
}

pub(super) fn bound_damaged_projects(
    projects: &[RevokedDamagedProject],
) -> (Vec<ProjectSecrets>, u32) {
    let projects_total = u32::try_from(projects.len()).unwrap_or(u32::MAX);
    let mut entries: Vec<ProjectSecrets> = projects
        .iter()
        .map(|project| ProjectSecrets {
            project: project.project_name.clone(),
            secret_names: project
                .secret_names
                .iter()
                .take(MAX_REPORT_NAMES)
                .cloned()
                .collect(),
            secret_total: u32::try_from(project.secret_names.len()).unwrap_or(u32::MAX),
        })
        .collect();
    let mut size = damaged_response_size(&entries);
    let mut cursor = entries.len();
    while size > REPORT_BUDGET {
        while cursor > 0 && entries[cursor - 1].secret_names.is_empty() {
            cursor -= 1;
        }
        if cursor == 0 {
            break;
        }
        let Some(name) = entries[cursor - 1].secret_names.pop() else {
            break;
        };
        size -= 4 + name.len();
    }
    while size > REPORT_BUDGET && !entries.is_empty() {
        let removed = entries.pop().unwrap();
        size -= 12
            + removed.project.len()
            + removed
                .secret_names
                .iter()
                .map(|name| 4 + name.len())
                .sum::<usize>();
    }
    (entries, projects_total)
}

pub(super) fn grant_actor(grant: &OpenedGrant) -> Actor {
    Actor::Grant {
        name: grant.details.grant_name.clone(),
        id: grant.id,
    }
}

pub(super) fn file_info(file: Option<backup_store::BackupFile>) -> Option<BackupFileInfo> {
    file.map(|file| BackupFileInfo {
        name: file.name,
        modified: file.modified,
        size: file.size,
    })
}

type ChosenWait = (
    String,
    Result<mpsc::Receiver<Result<Option<PathBuf>, String>>, String>,
);

pub(super) fn wait_chosen(
    wait: Option<ChosenWait>,
    timeout: Duration,
) -> (Option<String>, Option<String>, Option<String>) {
    match wait {
        None => (None, None, None),
        Some((_, Err(error))) => (None, Some(error), None),
        Some((folder, Ok(receiver))) => match receiver.recv_timeout(timeout) {
            Ok(Ok(Some(path))) => (Some(path.to_string_lossy().into_owned()), None, None),
            Ok(Ok(None)) => (None, None, None),
            Ok(Err(error)) => (None, Some(error), None),
            Err(mpsc::RecvTimeoutError::Timeout) => (None, None, Some(folder)),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                (None, Some("backup worker stopped".into()), None)
            }
        },
    }
}

pub(super) fn secret_error_response(error: VaultError, name: &str, project: &str) -> Response {
    match error {
        VaultError::SecretNotFound => Response::NotFound(format!(
            "secret '{}' not found in project '{}'",
            safe_text(name),
            safe_text(project)
        )),
        VaultError::SecretAlreadyDeleted => Response::Error(format!(
            "secret '{}' in project '{}' is already deleted",
            safe_text(name),
            safe_text(project)
        )),
        VaultError::NothingToUndo => Response::Error(format!(
            "Nothing to undo for '{}' in project '{}'",
            safe_text(name),
            safe_text(project)
        )),
        VaultError::VersionNotFound(number) => Response::Error(format!(
            "Nothing to undo: version {number} is not available for '{}' in project '{}'",
            safe_text(name),
            safe_text(project)
        )),
        VaultError::InvalidVersion(number) => Response::Error(format!(
            "Nothing to undo: version {number} is not a valid version number for '{}' in project '{}'",
            safe_text(name),
            safe_text(project)
        )),
        VaultError::Format("secret value too large") => {
            Response::Error("secret value is too large".into())
        }
        VaultError::Format(message) if message.starts_with("secret name") => {
            Response::Error(message.into())
        }
        _ => Response::Error("vault cannot be read".into()),
    }
}

pub(super) fn undo_response(project: &str, name: &str, outcome: UndoOutcome) -> Response {
    match outcome {
        UndoOutcome::RestoredDeleted { version } => Response::UndoneDeleted {
            project: project.to_owned(),
            name: name.to_owned(),
            version,
        },
        UndoOutcome::RestoredVersion {
            restored_from,
            new_version,
            replaced_version,
        } => Response::UndoneVersion {
            project: project.to_owned(),
            name: name.to_owned(),
            restored_from,
            new_version,
            replaced_version,
        },
    }
}

pub(super) fn trash_items(
    vault: &Vault,
    project_id: &[u8; 16],
    project_key: &[u8; crypto::KEY_LEN],
    now: u64,
) -> Result<Vec<TrashItem>, VaultError> {
    let entries = vault.trash_secrets(project_id, project_key)?;
    Ok(entries
        .into_iter()
        .map(|entry| {
            let remaining = entry
                .deleted_at
                .saturating_add(RETENTION_SECS)
                .saturating_sub(now);
            let days = remaining.div_ceil(86400).max(1);
            TrashItem {
                name: entry.name,
                deleted_at: entry.deleted_at,
                days_left: u32::try_from(days).unwrap_or(u32::MAX),
            }
        })
        .collect())
}

pub(super) fn stolen_response_size(removed: &[String], projects: &[ProjectSecrets]) -> usize {
    21 + removed.iter().map(|name| 4 + name.len()).sum::<usize>()
        + projects
            .iter()
            .map(|project| {
                12 + project.project.len()
                    + project
                        .secret_names
                        .iter()
                        .map(|name| 4 + name.len())
                        .sum::<usize>()
            })
            .sum::<usize>()
}

pub(super) fn bound_stolen_report(
    removed: &[RemovedGrant],
    damaged: usize,
    projects: &[StolenProject],
) -> (Vec<String>, u32, Vec<ProjectSecrets>, u32) {
    let mut removed_names: Vec<String> = removed
        .iter()
        .map(|grant| format!("{} ({})", grant.name, grant.project))
        .collect();
    for _ in 0..damaged {
        removed_names.push("damaged grant".into());
    }
    let removed_total = u32::try_from(removed_names.len()).unwrap_or(u32::MAX);
    removed_names.truncate(MAX_REPORT_NAMES);
    let projects_total = u32::try_from(projects.len()).unwrap_or(u32::MAX);
    let mut entries: Vec<ProjectSecrets> = projects
        .iter()
        .map(|project| ProjectSecrets {
            project: project.project_name.clone(),
            secret_names: project
                .secret_names
                .iter()
                .take(MAX_REPORT_NAMES)
                .cloned()
                .collect(),
            secret_total: u32::try_from(project.secret_names.len()).unwrap_or(u32::MAX),
        })
        .collect();
    let mut size = stolen_response_size(&removed_names, &entries);
    let mut cursor = entries.len();
    while size > REPORT_BUDGET {
        while cursor > 0 && entries[cursor - 1].secret_names.is_empty() {
            cursor -= 1;
        }
        if cursor == 0 {
            break;
        }
        let Some(name) = entries[cursor - 1].secret_names.pop() else {
            break;
        };
        size -= 4 + name.len();
    }
    while size > REPORT_BUDGET && !entries.is_empty() {
        let removed_project = entries.pop().unwrap();
        size -= 12
            + removed_project.project.len()
            + removed_project
                .secret_names
                .iter()
                .map(|name| 4 + name.len())
                .sum::<usize>();
    }
    while size > REPORT_BUDGET {
        let Some(name) = removed_names.pop() else {
            break;
        };
        size -= 4 + name.len();
    }
    (removed_names, removed_total, entries, projects_total)
}

pub(super) fn fit_stolen_warnings(
    removed: &[String],
    projects: &[ProjectSecrets],
    warnings: &mut Vec<String>,
) {
    for warning in warnings.iter_mut() {
        cap_warning(warning);
    }
    let mut size = stolen_response_size(removed, projects)
        + warnings
            .iter()
            .map(|warning| 4 + warning.len())
            .sum::<usize>();
    while size > protocol::MAX_MESSAGE {
        let Some(warning) = warnings.pop() else {
            break;
        };
        size -= 4 + warning.len();
    }
}

pub(super) fn save_error_text(error: VaultError) -> String {
    match error {
        VaultError::Limit(reason)
            if reason.contains("too large") || reason.contains("secrets in a project") =>
        {
            format!(
                "could not save the vault: {reason}; for secrets no longer needed, run: akc delete NAME --forever"
            )
        }
        VaultError::Limit(reason) => format!("could not save the vault: {reason}"),
        _ => "could not save the vault".into(),
    }
}

pub(super) fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

pub(super) fn same_vault(a: &Vault, b: &Vault) -> bool {
    a.vault_id == b.vault_id
        && a.salt == b.salt
        && a.recovery_salt == b.recovery_salt
        && a.encrypted_vault_key == b.encrypted_vault_key
        && a.encrypted_vault_key_recovery == b.encrypted_vault_key_recovery
        && a.projects.len() == b.projects.len()
}
