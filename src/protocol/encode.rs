use super::*;

fn write_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn write_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn write_bytes(out: &mut Vec<u8>, value: &[u8]) -> Result<(), ProtocolError> {
    let len = u32::try_from(value.len()).map_err(|_| ProtocolError::TooLarge)?;
    if out.len().saturating_add(4).saturating_add(value.len()) > MAX_MESSAGE {
        return Err(ProtocolError::TooLarge);
    }
    write_u32(out, len);
    out.extend_from_slice(value);
    Ok(())
}

fn write_name(out: &mut Vec<u8>, value: &str) -> Result<(), ProtocolError> {
    if value.is_empty() || value.len() > MAX_NAME {
        return Err(ProtocolError::Malformed);
    }
    write_bytes(out, value.as_bytes())
}

fn write_text(out: &mut Vec<u8>, value: &str) -> Result<(), ProtocolError> {
    if value.is_empty() || value.len() > MAX_TEXT {
        return Err(ProtocolError::Malformed);
    }
    write_bytes(out, value.as_bytes())
}

fn write_optional_text(out: &mut Vec<u8>, value: &Option<String>) -> Result<(), ProtocolError> {
    match value {
        Some(text) => {
            out.push(1);
            write_text(out, text)
        }
        None => {
            out.push(0);
            Ok(())
        }
    }
}

fn write_optional_u32(out: &mut Vec<u8>, value: &Option<u32>) {
    match value {
        Some(number) => {
            out.push(1);
            write_u32(out, *number);
        }
        None => out.push(0),
    }
}

fn write_names(out: &mut Vec<u8>, names: &[String]) -> Result<(), ProtocolError> {
    if names.len() > MAX_ITEMS {
        return Err(ProtocolError::TooLarge);
    }
    write_u32(out, names.len() as u32);
    for name in names {
        write_name(out, name)?;
    }
    Ok(())
}

fn write_texts(out: &mut Vec<u8>, texts: &[String]) -> Result<(), ProtocolError> {
    if texts.len() > MAX_ITEMS {
        return Err(ProtocolError::TooLarge);
    }
    write_u32(out, texts.len() as u32);
    for text in texts {
        write_text(out, text)?;
    }
    Ok(())
}

fn write_folder_pairs(
    out: &mut Vec<u8>,
    entries: &[(String, String)],
) -> Result<(), ProtocolError> {
    if entries.len() > MAX_ITEMS {
        return Err(ProtocolError::TooLarge);
    }
    write_u32(out, entries.len() as u32);
    for (path, project) in entries {
        write_text(out, path)?;
        write_name(out, project)?;
    }
    Ok(())
}

fn write_grant(out: &mut Vec<u8>, grant: &GrantCredentials) -> Result<(), ProtocolError> {
    out.extend_from_slice(&grant.id);
    write_bytes(out, &grant.key[..])
}

fn write_optional_file_info(
    out: &mut Vec<u8>,
    file: Option<&BackupFileInfo>,
) -> Result<(), ProtocolError> {
    match file {
        Some(file) => {
            out.push(1);
            write_text(out, &file.name)?;
            write_u64(out, file.modified);
            write_u64(out, file.size);
        }
        None => out.push(0),
    }
    Ok(())
}

const ENCODE_CAPACITY: usize = MAX_MESSAGE + 64;

/// Frozen wire bytes: the Lock request is always the single byte 4, Locked is the single
/// byte 18 followed by a big-endian u32 grant count, LockedWait is the single byte 52 followed
/// by a big-endian u32 grant count and a big-endian u64 wait time in seconds, and OtherVersion
/// is the single byte 49 followed by a big-endian u32 length and the UTF-8 version text. Every
/// version understands these bytes: a new program must be able to stop an old background
/// process, an old process's wait answer must be understood by a new one, and an old program
/// must be able to tell a new client which version it runs.
pub fn encode_request(request: &Request) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
    if matches!(request, Request::Lock) {
        return Ok(Zeroizing::new(vec![4]));
    }
    encode_versioned_request(request)
}

/// Every request except the frozen Lock request starts with the program version, a NUL byte,
/// and the request payload in one zeroizing buffer. A background process with another version
/// does not decode the rest.
pub fn encode_versioned_request(request: &Request) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
    let mut out = Zeroizing::new(Vec::with_capacity(ENCODE_CAPACITY));
    out.extend_from_slice(env!("CARGO_PKG_VERSION").as_bytes());
    out.push(0);
    encode_request_payload(&mut out, request)?;
    if out.len() > MAX_MESSAGE {
        return Err(ProtocolError::TooLarge);
    }
    Ok(out)
}

fn encode_request_payload(out: &mut Vec<u8>, request: &Request) -> Result<(), ProtocolError> {
    match request {
        Request::Get {
            project,
            name,
            folder,
        } => {
            out.push(1);
            write_name(out, project)?;
            write_name(out, name)?;
            write_optional_text(out, folder)?;
        }
        Request::Approve {
            project,
            password,
            folder,
            folder_text_shown,
            duration_secs,
        } => {
            out.push(2);
            write_name(out, project)?;
            write_bytes(out, password)?;
            write_optional_text(out, folder)?;
            out.push(u8::from(*folder_text_shown));
            write_u64(out, *duration_secs);
        }
        Request::Status => out.push(3),
        Request::Lock => out.push(4),
        Request::List { project, folder } => {
            out.push(5);
            write_name(out, project)?;
            write_optional_text(out, folder)?;
        }
        Request::Set {
            project,
            name,
            value,
            replace,
            folder,
            dry_run,
        } => {
            out.push(6);
            write_name(out, project)?;
            write_name(out, name)?;
            out.push(u8::from(*replace));
            write_bytes(out, value)?;
            write_optional_text(out, folder)?;
            out.push(u8::from(*dry_run));
        }
        Request::GetMany {
            project,
            names,
            folder,
            program,
        } => {
            out.push(7);
            write_name(out, project)?;
            write_names(out, names)?;
            write_text(out, folder)?;
            write_text(out, program)?;
        }
        Request::AddProject { project, password } => {
            out.push(8);
            write_name(out, project)?;
            write_bytes(out, password)?;
        }
        Request::Recover {
            code,
            new_password,
            new_recovery_code,
        } => {
            out.push(9);
            write_bytes(out, code.as_bytes())?;
            write_bytes(out, new_password)?;
            write_bytes(out, new_recovery_code.as_bytes())?;
        }
        Request::Init {
            password,
            recovery_code,
        } => {
            out.push(10);
            write_bytes(out, password)?;
            write_bytes(out, recovery_code.as_bytes())?;
        }
        Request::CheckAccess { project, folder } => {
            out.push(11);
            write_name(out, project)?;
            write_optional_text(out, folder)?;
        }
        Request::FolderStatus { folder, project } => {
            out.push(14);
            write_text(out, folder)?;
            write_name(out, project)?;
        }
        Request::Folders { offset, limit } => {
            out.push(12);
            write_u32(out, *offset);
            write_u32(out, *limit);
        }
        Request::FolderRemove { paths } => {
            out.push(13);
            write_texts(out, paths)?;
        }
        Request::CreateGrant {
            name,
            project,
            write,
            expires_secs,
            password,
        } => {
            out.push(15);
            write_name(out, name)?;
            write_name(out, project)?;
            out.push(u8::from(*write));
            match expires_secs {
                Some(secs) => {
                    out.push(1);
                    write_u64(out, *secs);
                }
                None => {
                    out.push(0);
                    write_u64(out, 0);
                }
            }
            write_bytes(out, password)?;
        }
        Request::ListGrants {
            password,
            offset,
            limit,
        } => {
            out.push(16);
            write_bytes(out, password)?;
            write_u32(out, *offset);
            write_u32(out, *limit);
        }
        Request::RevokeGrant { name, password } => {
            out.push(17);
            write_name(out, name)?;
            write_bytes(out, password)?;
        }
        Request::RevokeDamaged { password } => {
            out.push(22);
            write_bytes(out, password)?;
        }
        Request::DeleteSecret {
            project,
            name,
            folder,
        } => {
            out.push(23);
            write_name(out, project)?;
            write_name(out, name)?;
            write_optional_text(out, folder)?;
        }
        Request::UndoSecret {
            project,
            name,
            to,
            folder,
        } => {
            out.push(24);
            write_name(out, project)?;
            write_name(out, name)?;
            write_optional_u32(out, to);
            write_optional_text(out, folder)?;
        }
        Request::HistorySecret {
            project,
            name,
            folder,
        } => {
            out.push(25);
            write_name(out, project)?;
            write_name(out, name)?;
            write_optional_text(out, folder)?;
        }
        Request::Trash { project, folder } => {
            out.push(26);
            write_name(out, project)?;
            write_optional_text(out, folder)?;
        }
        Request::DeleteSecretForever {
            project,
            name,
            folder,
            password,
        } => {
            out.push(27);
            write_name(out, project)?;
            write_name(out, name)?;
            write_optional_text(out, folder)?;
            write_bytes(out, password)?;
        }
        Request::ChangePassword {
            old_password,
            new_password,
            new_recovery_code,
        } => {
            out.push(28);
            write_bytes(out, old_password)?;
            write_bytes(out, new_password)?;
            match new_recovery_code {
                Some(code) => {
                    out.push(1);
                    write_text(out, code)?;
                }
                None => out.push(0),
            }
        }
        Request::GrantDelete {
            grant,
            grant_name,
            project,
            name,
        } => {
            out.push(29);
            write_grant(out, grant)?;
            write_name(out, grant_name)?;
            write_optional_text(out, project)?;
            write_name(out, name)?;
        }
        Request::GrantUndo {
            grant,
            grant_name,
            project,
            name,
            to,
        } => {
            out.push(30);
            write_grant(out, grant)?;
            write_name(out, grant_name)?;
            write_optional_text(out, project)?;
            write_name(out, name)?;
            write_optional_u32(out, to);
        }
        Request::GrantHistory {
            grant,
            grant_name,
            project,
            name,
        } => {
            out.push(31);
            write_grant(out, grant)?;
            write_name(out, grant_name)?;
            write_optional_text(out, project)?;
            write_name(out, name)?;
        }
        Request::GrantTrash {
            grant,
            grant_name,
            project,
        } => {
            out.push(32);
            write_grant(out, grant)?;
            write_name(out, grant_name)?;
            write_optional_text(out, project)?;
        }
        Request::GrantGet {
            grant,
            grant_name,
            project,
            name,
        } => {
            out.push(18);
            write_grant(out, grant)?;
            write_name(out, grant_name)?;
            write_optional_text(out, project)?;
            write_name(out, name)?;
        }
        Request::GrantGetMany {
            grant,
            grant_name,
            project,
            names,
            program,
            folder,
        } => {
            out.push(19);
            write_grant(out, grant)?;
            write_name(out, grant_name)?;
            write_optional_text(out, project)?;
            write_names(out, names)?;
            write_text(out, program)?;
            write_optional_text(out, folder)?;
        }
        Request::GrantList {
            grant,
            grant_name,
            project,
        } => {
            out.push(20);
            write_grant(out, grant)?;
            write_name(out, grant_name)?;
            write_optional_text(out, project)?;
        }
        Request::GrantSet {
            grant,
            grant_name,
            project,
            name,
            value,
            replace,
        } => {
            out.push(21);
            write_grant(out, grant)?;
            write_name(out, grant_name)?;
            write_optional_text(out, project)?;
            write_name(out, name)?;
            out.push(u8::from(*replace));
            write_bytes(out, value)?;
        }
        Request::CheckPassword { password } => {
            out.push(33);
            write_bytes(out, password)?;
        }
        Request::CheckRecoveryCode { code } => {
            out.push(34);
            write_bytes(out, code.as_bytes())?;
        }
        Request::CheckBackupPassword { source, password } => {
            out.push(36);
            write_text(out, source)?;
            write_bytes(out, password)?;
        }
        Request::CheckBackupRecovery { source, code } => {
            out.push(37);
            write_text(out, source)?;
            write_bytes(out, code.as_bytes())?;
        }
        Request::Activity {
            project,
            folder,
            by,
            limit,
        } => {
            out.push(35);
            write_name(out, project)?;
            write_optional_text(out, folder)?;
            write_optional_text(out, by)?;
            write_u32(out, *limit);
        }
        Request::Restore {
            source,
            auth,
            expected_sha256,
        } => {
            out.push(40);
            write_text(out, source)?;
            match auth {
                RestoreAuth::Password(password) => {
                    out.push(0);
                    write_bytes(out, password)?;
                }
                RestoreAuth::RecoveryCode(code) => {
                    out.push(1);
                    write_bytes(out, code.as_bytes())?;
                }
            }
            out.extend_from_slice(expected_sha256);
        }
        Request::InspectBackup { source } => {
            out.push(44);
            write_text(out, source)?;
        }
        Request::BackupStatus => out.push(41),
        Request::BackupNow => out.push(42),
        Request::BackupSetFolder { folder } => {
            out.push(43);
            write_optional_text(out, folder)?;
        }
    }
    Ok(())
}

pub fn encode_response(response: &Response) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
    let mut out = Zeroizing::new(Vec::with_capacity(ENCODE_CAPACITY));
    match response {
        Response::Ok => out.push(0),
        Response::Secret { project, value } => {
            out.push(1);
            write_text(&mut out, project)?;
            write_bytes(&mut out, value)?;
        }
        Response::Status {
            items,
            activity_missing,
        } => {
            out.push(2);
            if items.len() > MAX_ITEMS {
                return Err(ProtocolError::TooLarge);
            }
            write_u32(&mut out, items.len() as u32);
            for (project, secs) in items {
                write_name(&mut out, project)?;
                write_u64(&mut out, *secs);
            }
            out.push(u8::from(*activity_missing));
        }
        Response::NotApproved => out.push(3),
        Response::WrongPassword => out.push(4),
        Response::Error(message) => {
            out.push(5);
            write_bytes(&mut out, message.as_bytes())?;
        }
        Response::Secrets(items) => {
            out.push(6);
            if items.len() > MAX_ITEMS {
                return Err(ProtocolError::TooLarge);
            }
            write_u32(&mut out, items.len() as u32);
            for (name, value) in items {
                write_name(&mut out, name)?;
                write_bytes(&mut out, value)?;
            }
        }
        Response::Missing(names) => {
            out.push(7);
            write_names(&mut out, names)?;
        }
        Response::Names(names) => {
            out.push(8);
            write_names(&mut out, names)?;
        }
        Response::FolderNotAllowed => out.push(9),
        Response::WrongRecoveryCode => out.push(10),
        Response::Exists => out.push(11),
        Response::Folders { entries, next } => {
            out.push(12);
            write_folder_pairs(&mut out, entries)?;
            match next {
                Some(offset) => {
                    out.push(1);
                    write_u32(&mut out, *offset);
                }
                None => out.push(0),
            }
        }
        Response::FolderNotStored(reason) => {
            out.push(13);
            write_bytes(&mut out, reason.as_bytes())?;
        }
        Response::FolderRemoved(entries) => {
            out.push(14);
            write_folder_pairs(&mut out, entries)?;
        }
        Response::FolderNotAllowedYet => out.push(15),
        Response::FolderStatus(exists) => out.push(if *exists { 16 } else { 17 }),
        Response::Locked(count) => {
            out.push(18);
            write_u32(&mut out, *count);
        }
        Response::Recovered {
            grants_left,
            warnings,
        } => {
            out.push(19);
            write_u32(&mut out, *grants_left);
            write_texts(&mut out, warnings)?;
        }
        Response::Grants {
            rows,
            next,
            damaged,
        } => {
            out.push(20);
            if rows.len() > MAX_ITEMS {
                return Err(ProtocolError::TooLarge);
            }
            write_u32(&mut out, rows.len() as u32);
            for row in rows {
                write_name(&mut out, &row.name)?;
                write_name(&mut out, &row.project)?;
                out.push(u8::from(row.write));
                match row.expires_at {
                    Some(value) => {
                        out.push(1);
                        write_u64(&mut out, value);
                    }
                    None => {
                        out.push(0);
                        write_u64(&mut out, 0);
                    }
                }
                match row.last_used {
                    Some(value) => {
                        out.push(1);
                        write_u64(&mut out, value);
                    }
                    None => {
                        out.push(0);
                        write_u64(&mut out, 0);
                    }
                }
            }
            match next {
                Some(offset) => {
                    out.push(1);
                    write_u32(&mut out, *offset);
                }
                None => out.push(0),
            }
            write_u32(&mut out, *damaged);
        }
        Response::GrantRevoked {
            project,
            secret_names,
            secret_total,
            warnings,
        } => {
            out.push(21);
            write_text(&mut out, project)?;
            write_names(&mut out, secret_names)?;
            write_u32(&mut out, *secret_total);
            write_texts(&mut out, warnings)?;
        }
        Response::GrantDamagedRevoked {
            removed,
            projects,
            projects_total,
            warnings,
        } => {
            out.push(31);
            write_u32(&mut out, *removed);
            write_u32(&mut out, *projects_total);
            if projects.len() > MAX_ITEMS {
                return Err(ProtocolError::TooLarge);
            }
            write_u32(&mut out, projects.len() as u32);
            for project in projects {
                write_text(&mut out, &project.project)?;
                write_names(&mut out, &project.secret_names)?;
                write_u32(&mut out, project.secret_total);
            }
            write_texts(&mut out, warnings)?;
        }
        Response::GrantMissing { project, names } => {
            out.push(22);
            write_text(&mut out, project)?;
            write_names(&mut out, names)?;
        }
        Response::GrantNames { project, names } => {
            out.push(23);
            write_text(&mut out, project)?;
            write_names(&mut out, names)?;
        }
        Response::GrantSaved { project, replaced } => {
            out.push(24);
            write_text(&mut out, project)?;
            out.push(u8::from(*replaced));
        }
        Response::SetSaved { replaced } => {
            out.push(40);
            out.push(u8::from(*replaced));
        }
        Response::SetUnchanged { project } => {
            out.push(41);
            write_text(&mut out, project)?;
        }
        Response::Activity {
            project,
            entries,
            damaged,
            missing,
            changed,
        } => {
            out.push(42);
            write_text(&mut out, project)?;
            if entries.len() > MAX_ITEMS {
                return Err(ProtocolError::TooLarge);
            }
            write_u32(&mut out, entries.len() as u32);
            for entry in entries {
                write_u64(&mut out, entry.when);
                write_text(&mut out, &entry.who)?;
                write_text(&mut out, &entry.what)?;
                write_names(&mut out, &entry.secrets)?;
                write_u32(&mut out, entry.secrets_omitted);
                write_optional_text(&mut out, &entry.folder)?;
            }
            out.push(u8::from(*damaged));
            out.push(u8::from(*missing));
            out.push(u8::from(*changed));
        }
        Response::BackupChecked {
            projects,
            damaged_values,
            sha256,
            file_date,
        } => {
            out.push(47);
            write_u32(&mut out, *projects);
            write_u32(&mut out, *damaged_values);
            out.extend_from_slice(sha256);
            write_u64(&mut out, *file_date);
        }
        Response::Approved {
            damaged_values,
            damaged_projects,
        } => {
            out.push(48);
            write_u32(&mut out, *damaged_values);
            write_u32(&mut out, *damaged_projects);
        }
        Response::PasswordChanged { warnings } => {
            out.push(45);
            write_texts(&mut out, warnings)?;
        }
        Response::Restored { missing_grants } => {
            out.push(46);
            write_names(&mut out, missing_grants)?;
        }
        Response::BackupStatus(info) => {
            out.push(43);
            write_text(&mut out, &info.local_dir)?;
            write_optional_file_info(&mut out, info.local_newest.as_ref())?;
            write_optional_text(&mut out, &info.chosen)?;
            write_optional_file_info(&mut out, info.chosen_newest.as_ref())?;
            match info.missing_since {
                Some(value) => {
                    out.push(1);
                    write_u64(&mut out, value);
                }
                None => out.push(0),
            }
            write_optional_text(&mut out, &info.failure_target)?;
            write_u64(&mut out, info.failure_when);
            write_bytes(&mut out, info.failure_message.as_bytes())?;
            out.push(u8::from(info.settings_unreadable));
            out.push(u8::from(info.advice));
            write_optional_text(&mut out, &info.any_chosen_folder)?;
        }
        Response::BackupDone {
            local,
            local_error,
            chosen,
            chosen_error,
            chosen_not_finished,
        } => {
            out.push(44);
            write_optional_text(&mut out, local)?;
            write_optional_text(&mut out, local_error)?;
            write_optional_text(&mut out, chosen)?;
            write_optional_text(&mut out, chosen_error)?;
            write_optional_text(&mut out, chosen_not_finished)?;
        }
        Response::GrantExists { project } => {
            out.push(25);
            write_text(&mut out, project)?;
        }
        Response::GrantProjectMismatch {
            grant_project,
            requested,
        } => {
            out.push(26);
            write_text(&mut out, grant_project)?;
            write_text(&mut out, requested)?;
        }
        Response::GrantUnknown => out.push(27),
        Response::GrantDamaged => out.push(28),
        Response::GrantExpired => out.push(29),
        Response::GrantReadOnly => out.push(30),
        Response::SecretsDeleted { project, names } => {
            out.push(32);
            write_text(&mut out, project)?;
            write_names(&mut out, names)?;
        }
        Response::Deleted { project, name } => {
            out.push(33);
            write_text(&mut out, project)?;
            write_name(&mut out, name)?;
        }
        Response::ForeverDeleted { project, name } => {
            out.push(34);
            write_text(&mut out, project)?;
            write_name(&mut out, name)?;
        }
        Response::UndoneDeleted {
            project,
            name,
            version,
        } => {
            out.push(35);
            write_text(&mut out, project)?;
            write_name(&mut out, name)?;
            write_u32(&mut out, *version);
        }
        Response::UndoneVersion {
            project,
            name,
            restored_from,
            new_version,
            replaced_version,
        } => {
            out.push(36);
            write_text(&mut out, project)?;
            write_name(&mut out, name)?;
            write_u32(&mut out, *restored_from);
            write_u32(&mut out, *new_version);
            write_u32(&mut out, *replaced_version);
        }
        Response::History {
            project,
            name,
            current_version,
            deleted_at,
            versions,
        } => {
            out.push(37);
            write_text(&mut out, project)?;
            write_name(&mut out, name)?;
            write_u32(&mut out, *current_version);
            match deleted_at {
                Some(timestamp) => {
                    out.push(1);
                    write_u64(&mut out, *timestamp);
                }
                None => out.push(0),
            }
            if versions.len() > MAX_ITEMS {
                return Err(ProtocolError::TooLarge);
            }
            if out
                .len()
                .saturating_add(4)
                .saturating_add(versions.len().saturating_mul(12))
                > MAX_MESSAGE
            {
                return Err(ProtocolError::TooLarge);
            }
            write_u32(&mut out, versions.len() as u32);
            for (number, replaced_at) in versions {
                write_u32(&mut out, *number);
                write_u64(&mut out, *replaced_at);
            }
        }
        Response::Trash { project, entries } => {
            out.push(38);
            write_text(&mut out, project)?;
            if entries.len() > MAX_ITEMS {
                return Err(ProtocolError::TooLarge);
            }
            write_u32(&mut out, entries.len() as u32);
            for entry in entries {
                write_name(&mut out, &entry.name)?;
                write_u64(&mut out, entry.deleted_at);
                write_u32(&mut out, entry.days_left);
            }
        }
        Response::PasswordStolen {
            removed_grants,
            removed_grants_total,
            projects,
            projects_total,
            warnings,
        } => {
            out.push(39);
            write_names(&mut out, removed_grants)?;
            write_u32(&mut out, *removed_grants_total);
            if projects.len() > MAX_ITEMS {
                return Err(ProtocolError::TooLarge);
            }
            write_u32(&mut out, projects.len() as u32);
            for project in projects {
                write_text(&mut out, &project.project)?;
                write_names(&mut out, &project.secret_names)?;
                write_u32(&mut out, project.secret_total);
            }
            write_u32(&mut out, *projects_total);
            write_texts(&mut out, warnings)?;
        }
        Response::NotFound(message) => {
            out.push(50);
            write_bytes(&mut out, message.as_bytes())?;
        }
        Response::Stopping => out.push(51),
        Response::LockedWait {
            grants_left,
            wait_secs,
        } => {
            out.push(52);
            write_u32(&mut out, *grants_left);
            write_u64(&mut out, *wait_secs);
        }
        Response::OtherVersion { version } => {
            out.push(49);
            write_text(&mut out, version)?;
        }
    }
    if out.len() > MAX_MESSAGE {
        return Err(ProtocolError::TooLarge);
    }
    Ok(out)
}
