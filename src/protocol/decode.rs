use super::*;

fn read_optional_file_info(
    reader: &mut Reader<'_>,
) -> Result<Option<BackupFileInfo>, ProtocolError> {
    match reader.u8()? {
        0 => Ok(None),
        1 => Ok(Some(BackupFileInfo {
            name: reader.text()?,
            modified: reader.u64()?,
            size: reader.u64()?,
        })),
        _ => Err(ProtocolError::Malformed),
    }
}

pub enum IncomingRequest {
    Request(Request),
    OtherVersion,
}

pub fn decode_request_envelope(body: &[u8]) -> Result<IncomingRequest, ProtocolError> {
    if body.is_empty() || body.len() > MAX_MESSAGE {
        return Err(ProtocolError::Malformed);
    }
    if body == [4] {
        return Ok(IncomingRequest::Request(Request::Lock));
    }
    let Some(nul) = body.iter().position(|&byte| byte == 0) else {
        return Err(ProtocolError::Malformed);
    };
    if nul == 0 || nul > 64 {
        return Err(ProtocolError::Malformed);
    }
    let version_bytes = &body[..nul];
    if !version_bytes.iter().all(|byte| byte.is_ascii_graphic()) {
        return Err(ProtocolError::Malformed);
    }
    let version = std::str::from_utf8(version_bytes).map_err(|_| ProtocolError::Malformed)?;
    if version != env!("CARGO_PKG_VERSION") {
        return Ok(IncomingRequest::OtherVersion);
    }
    Ok(IncomingRequest::Request(decode_request_payload(
        &body[nul + 1..],
    )?))
}

pub fn decode_request(body: &[u8]) -> Result<Request, ProtocolError> {
    match decode_request_envelope(body)? {
        IncomingRequest::Request(request) => Ok(request),
        IncomingRequest::OtherVersion => Err(ProtocolError::Malformed),
    }
}

fn decode_request_payload(body: &[u8]) -> Result<Request, ProtocolError> {
    if body.is_empty() || body.len() > MAX_MESSAGE {
        return Err(ProtocolError::Malformed);
    }
    let mut reader = Reader::new(body);
    let tag = reader.u8()?;
    let request = match tag {
        1 => Request::Get {
            project: reader.name()?,
            name: reader.name()?,
            folder: reader.optional_text()?,
        },
        2 => Request::Approve {
            project: reader.name()?,
            password: Zeroizing::new(reader.bytes()?.to_vec()),
            folder: reader.optional_text()?,
            folder_text_shown: match reader.u8()? {
                0 => false,
                1 => true,
                _ => return Err(ProtocolError::Malformed),
            },
            duration_secs: reader.u64()?,
        },
        3 => Request::Status,
        4 => Request::Lock,
        5 => Request::List {
            project: reader.name()?,
            folder: reader.optional_text()?,
        },
        6 => Request::Set {
            project: reader.name()?,
            name: reader.name()?,
            replace: match reader.u8()? {
                0 => false,
                1 => true,
                _ => return Err(ProtocolError::Malformed),
            },
            value: Zeroizing::new(reader.bytes()?.to_vec()),
            folder: reader.optional_text()?,
            dry_run: match reader.u8()? {
                0 => false,
                1 => true,
                _ => return Err(ProtocolError::Malformed),
            },
        },
        7 => Request::GetMany {
            project: reader.name()?,
            names: reader.names()?,
            folder: reader.text()?,
            program: reader.text()?,
        },
        8 => Request::AddProject {
            project: reader.name()?,
            password: Zeroizing::new(reader.bytes()?.to_vec()),
        },
        9 => {
            let code = reader.utf8()?;
            let new_password = Zeroizing::new(reader.bytes()?.to_vec());
            let new_recovery_code = reader.utf8()?;
            Request::Recover {
                code: Zeroizing::new(code),
                new_password,
                new_recovery_code: Zeroizing::new(new_recovery_code),
            }
        }
        10 => {
            let password = Zeroizing::new(reader.bytes()?.to_vec());
            let recovery_code = Zeroizing::new(reader.utf8()?);
            Request::Init {
                password,
                recovery_code,
            }
        }
        11 => Request::CheckAccess {
            project: reader.name()?,
            folder: reader.optional_text()?,
        },
        12 => Request::Folders {
            offset: reader.u32()?,
            limit: reader.u32()?,
        },
        14 => Request::FolderStatus {
            folder: reader.text()?,
            project: reader.name()?,
        },
        13 => Request::FolderRemove {
            paths: reader.texts()?,
        },
        15 => Request::CreateGrant {
            name: reader.name()?,
            project: reader.name()?,
            write: match reader.u8()? {
                0 => false,
                1 => true,
                _ => return Err(ProtocolError::Malformed),
            },
            expires_secs: match reader.u8()? {
                0 => {
                    let _ = reader.u64()?;
                    None
                }
                1 => Some(reader.u64()?),
                _ => return Err(ProtocolError::Malformed),
            },
            password: Zeroizing::new(reader.bytes()?.to_vec()),
        },
        16 => Request::ListGrants {
            password: Zeroizing::new(reader.bytes()?.to_vec()),
            offset: reader.u32()?,
            limit: reader.u32()?,
        },
        17 => Request::RevokeGrant {
            name: reader.name()?,
            password: Zeroizing::new(reader.bytes()?.to_vec()),
        },
        22 => Request::RevokeDamaged {
            password: Zeroizing::new(reader.bytes()?.to_vec()),
        },
        23 => Request::DeleteSecret {
            project: reader.name()?,
            name: reader.name()?,
            folder: reader.optional_text()?,
        },
        24 => Request::UndoSecret {
            project: reader.name()?,
            name: reader.name()?,
            to: reader.optional_u32()?,
            folder: reader.optional_text()?,
        },
        25 => Request::HistorySecret {
            project: reader.name()?,
            name: reader.name()?,
            folder: reader.optional_text()?,
        },
        26 => Request::Trash {
            project: reader.name()?,
            folder: reader.optional_text()?,
        },
        27 => Request::DeleteSecretForever {
            project: reader.name()?,
            name: reader.name()?,
            folder: reader.optional_text()?,
            password: Zeroizing::new(reader.bytes()?.to_vec()),
        },
        28 => Request::ChangePassword {
            old_password: Zeroizing::new(reader.bytes()?.to_vec()),
            new_password: Zeroizing::new(reader.bytes()?.to_vec()),
            new_recovery_code: match reader.u8()? {
                0 => None,
                1 => Some(Zeroizing::new(reader.utf8()?)),
                _ => return Err(ProtocolError::Malformed),
            },
        },
        29 => Request::GrantDelete {
            grant: reader.grant()?,
            grant_name: reader.name()?,
            project: reader.optional_text()?,
            name: reader.name()?,
        },
        30 => Request::GrantUndo {
            grant: reader.grant()?,
            grant_name: reader.name()?,
            project: reader.optional_text()?,
            name: reader.name()?,
            to: reader.optional_u32()?,
        },
        31 => Request::GrantHistory {
            grant: reader.grant()?,
            grant_name: reader.name()?,
            project: reader.optional_text()?,
            name: reader.name()?,
        },
        32 => Request::GrantTrash {
            grant: reader.grant()?,
            grant_name: reader.name()?,
            project: reader.optional_text()?,
        },
        18 => Request::GrantGet {
            grant: reader.grant()?,
            grant_name: reader.name()?,
            project: reader.optional_text()?,
            name: reader.name()?,
        },
        19 => Request::GrantGetMany {
            grant: reader.grant()?,
            grant_name: reader.name()?,
            project: reader.optional_text()?,
            names: reader.names()?,
            program: reader.text()?,
            folder: reader.optional_text()?,
        },
        20 => Request::GrantList {
            grant: reader.grant()?,
            grant_name: reader.name()?,
            project: reader.optional_text()?,
        },
        21 => Request::GrantSet {
            grant: reader.grant()?,
            grant_name: reader.name()?,
            project: reader.optional_text()?,
            name: reader.name()?,
            replace: match reader.u8()? {
                0 => false,
                1 => true,
                _ => return Err(ProtocolError::Malformed),
            },
            value: Zeroizing::new(reader.bytes()?.to_vec()),
        },
        33 => Request::CheckPassword {
            password: Zeroizing::new(reader.bytes()?.to_vec()),
        },
        34 => Request::CheckRecoveryCode {
            code: Zeroizing::new(reader.utf8()?),
        },
        36 => Request::CheckBackupPassword {
            source: reader.text()?,
            password: Zeroizing::new(reader.bytes()?.to_vec()),
        },
        37 => Request::CheckBackupRecovery {
            source: reader.text()?,
            code: Zeroizing::new(reader.utf8()?),
        },
        35 => Request::Activity {
            project: reader.name()?,
            folder: reader.optional_text()?,
            by: reader.optional_text()?,
            limit: reader.u32()?,
        },
        40 => {
            let source = reader.text()?;
            let auth = match reader.u8()? {
                0 => RestoreAuth::Password(Zeroizing::new(reader.bytes()?.to_vec())),
                1 => RestoreAuth::RecoveryCode(Zeroizing::new(reader.utf8()?)),
                _ => return Err(ProtocolError::Malformed),
            };
            let raw = reader.take(32)?;
            let mut expected_sha256 = [0u8; 32];
            expected_sha256.copy_from_slice(raw);
            Request::Restore {
                source,
                auth,
                expected_sha256,
            }
        }
        44 => Request::InspectBackup {
            source: reader.text()?,
        },
        41 => Request::BackupStatus,
        42 => Request::BackupNow,
        43 => Request::BackupSetFolder {
            folder: reader.optional_text()?,
        },
        _ => return Err(ProtocolError::Malformed),
    };
    if !reader.is_empty() {
        return Err(ProtocolError::Malformed);
    }
    Ok(request)
}

pub fn decode_response(body: &[u8]) -> Result<Response, ProtocolError> {
    if body.is_empty() || body.len() > MAX_MESSAGE {
        return Err(ProtocolError::Malformed);
    }
    let mut reader = Reader::new(body);
    let tag = reader.u8()?;
    let response = match tag {
        0 => Response::Ok,
        1 => Response::Secret {
            project: reader.text()?,
            value: Zeroizing::new(reader.bytes()?.to_vec()),
        },
        2 => {
            let count = reader.count()?;
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                let project = reader.name()?;
                let secs = reader.u64()?;
                items.push((project, secs));
            }
            let activity_missing = match reader.u8()? {
                0 => false,
                1 => true,
                _ => return Err(ProtocolError::Malformed),
            };
            Response::Status {
                items,
                activity_missing,
            }
        }
        3 => Response::NotApproved,
        4 => Response::WrongPassword,
        5 => Response::Error(reader.utf8()?),
        6 => {
            let count = reader.count()?;
            let mut items = Vec::with_capacity(count);
            for _ in 0..count {
                let name = reader.name()?;
                let value = Zeroizing::new(reader.bytes()?.to_vec());
                items.push((name, value));
            }
            Response::Secrets(items)
        }
        7 => Response::Missing(reader.names()?),
        8 => Response::Names(reader.names()?),
        9 => Response::FolderNotAllowed,
        10 => Response::WrongRecoveryCode,
        11 => Response::Exists,
        12 => {
            let entries = reader.folder_pairs()?;
            let next = match reader.u8()? {
                0 => None,
                1 => Some(reader.u32()?),
                _ => return Err(ProtocolError::Malformed),
            };
            Response::Folders { entries, next }
        }
        13 => Response::FolderNotStored(reader.utf8()?),
        14 => Response::FolderRemoved(reader.folder_pairs()?),
        15 => Response::FolderNotAllowedYet,
        16 => Response::FolderStatus(true),
        17 => Response::FolderStatus(false),
        18 => Response::Locked(reader.u32()?),
        19 => Response::Recovered {
            grants_left: reader.u32()?,
            warnings: reader.texts()?,
        },
        20 => {
            let count = reader.count()?;
            let mut rows = Vec::with_capacity(count);
            for _ in 0..count {
                let name = reader.name()?;
                let project = reader.name()?;
                let write = match reader.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(ProtocolError::Malformed),
                };
                let expires_at = match reader.u8()? {
                    0 => {
                        let _ = reader.u64()?;
                        None
                    }
                    1 => Some(reader.u64()?),
                    _ => return Err(ProtocolError::Malformed),
                };
                let last_used = match reader.u8()? {
                    0 => {
                        let _ = reader.u64()?;
                        None
                    }
                    1 => Some(reader.u64()?),
                    _ => return Err(ProtocolError::Malformed),
                };
                rows.push(GrantRow {
                    name,
                    project,
                    write,
                    expires_at,
                    last_used,
                });
            }
            let next = match reader.u8()? {
                0 => None,
                1 => Some(reader.u32()?),
                _ => return Err(ProtocolError::Malformed),
            };
            let damaged = reader.u32()?;
            Response::Grants {
                rows,
                next,
                damaged,
            }
        }
        21 => {
            let project = reader.text()?;
            let secret_names = reader.names()?;
            let secret_total = reader.u32()?;
            let warnings = reader.texts()?;
            Response::GrantRevoked {
                project,
                secret_names,
                secret_total,
                warnings,
            }
        }
        31 => {
            let removed = reader.u32()?;
            let projects_total = reader.u32()?;
            let project_count = reader.count()?;
            let mut projects = Vec::with_capacity(project_count);
            for _ in 0..project_count {
                let project = reader.text()?;
                let secret_names = reader.names()?;
                let secret_total = reader.u32()?;
                projects.push(ProjectSecrets {
                    project,
                    secret_names,
                    secret_total,
                });
            }
            let warnings = reader.texts()?;
            Response::GrantDamagedRevoked {
                removed,
                projects,
                projects_total,
                warnings,
            }
        }
        22 => Response::GrantMissing {
            project: reader.text()?,
            names: reader.names()?,
        },
        23 => Response::GrantNames {
            project: reader.text()?,
            names: reader.names()?,
        },
        24 => Response::GrantSaved {
            project: reader.text()?,
            replaced: match reader.u8()? {
                0 => false,
                1 => true,
                _ => return Err(ProtocolError::Malformed),
            },
        },
        25 => Response::GrantExists {
            project: reader.text()?,
        },
        26 => Response::GrantProjectMismatch {
            grant_project: reader.text()?,
            requested: reader.text()?,
        },
        27 => Response::GrantUnknown,
        28 => Response::GrantDamaged,
        29 => Response::GrantExpired,
        30 => Response::GrantReadOnly,
        32 => Response::SecretsDeleted {
            project: reader.text()?,
            names: reader.names()?,
        },
        33 => Response::Deleted {
            project: reader.text()?,
            name: reader.name()?,
        },
        34 => Response::ForeverDeleted {
            project: reader.text()?,
            name: reader.name()?,
        },
        35 => Response::UndoneDeleted {
            project: reader.text()?,
            name: reader.name()?,
            version: reader.u32()?,
        },
        36 => Response::UndoneVersion {
            project: reader.text()?,
            name: reader.name()?,
            restored_from: reader.u32()?,
            new_version: reader.u32()?,
            replaced_version: reader.u32()?,
        },
        37 => {
            let project = reader.text()?;
            let name = reader.name()?;
            let current_version = reader.u32()?;
            let deleted_at = match reader.u8()? {
                0 => None,
                1 => Some(reader.u64()?),
                _ => return Err(ProtocolError::Malformed),
            };
            let count = reader.count()?;
            let mut versions = Vec::with_capacity(count);
            for _ in 0..count {
                let number = reader.u32()?;
                let replaced_at = reader.u64()?;
                versions.push((number, replaced_at));
            }
            Response::History {
                project,
                name,
                current_version,
                deleted_at,
                versions,
            }
        }
        38 => {
            let project = reader.text()?;
            let count = reader.count()?;
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                let name = reader.name()?;
                let deleted_at = reader.u64()?;
                let days_left = reader.u32()?;
                entries.push(TrashItem {
                    name,
                    deleted_at,
                    days_left,
                });
            }
            Response::Trash { project, entries }
        }
        40 => Response::SetSaved {
            replaced: match reader.u8()? {
                0 => false,
                1 => true,
                _ => return Err(ProtocolError::Malformed),
            },
        },
        41 => Response::SetUnchanged {
            project: reader.text()?,
        },
        42 => {
            let project = reader.text()?;
            let count = reader.count()?;
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                let when = reader.u64()?;
                let who = reader.text()?;
                let what = reader.text()?;
                let secrets = reader.names()?;
                let secrets_omitted = reader.u32()?;
                let folder = reader.optional_text()?;
                entries.push(ActivityRow {
                    when,
                    who,
                    what,
                    secrets,
                    secrets_omitted,
                    folder,
                });
            }
            let damaged = match reader.u8()? {
                0 => false,
                1 => true,
                _ => return Err(ProtocolError::Malformed),
            };
            let missing = match reader.u8()? {
                0 => false,
                1 => true,
                _ => return Err(ProtocolError::Malformed),
            };
            let changed = match reader.u8()? {
                0 => false,
                1 => true,
                _ => return Err(ProtocolError::Malformed),
            };
            Response::Activity {
                project,
                entries,
                damaged,
                missing,
                changed,
            }
        }
        47 => {
            let projects = reader.u32()?;
            let damaged_values = reader.u32()?;
            let raw = reader.take(32)?;
            let mut sha256 = [0u8; 32];
            sha256.copy_from_slice(raw);
            let file_date = reader.u64()?;
            Response::BackupChecked {
                projects,
                damaged_values,
                sha256,
                file_date,
            }
        }
        48 => Response::Approved {
            damaged_values: reader.u32()?,
            damaged_projects: reader.u32()?,
        },
        45 => Response::PasswordChanged {
            warnings: reader.texts()?,
        },
        46 => Response::Restored {
            missing_grants: reader.names()?,
        },
        43 => Response::BackupStatus(Box::new(BackupStatusInfo {
            local_dir: reader.text()?,
            local_newest: read_optional_file_info(&mut reader)?,
            chosen: reader.optional_text()?,
            chosen_newest: read_optional_file_info(&mut reader)?,
            missing_since: match reader.u8()? {
                0 => None,
                1 => Some(reader.u64()?),
                _ => return Err(ProtocolError::Malformed),
            },
            failure_target: reader.optional_text()?,
            failure_when: reader.u64()?,
            failure_message: String::from_utf8(reader.bytes()?.to_vec())
                .map_err(|_| ProtocolError::Malformed)?,
            settings_unreadable: match reader.u8()? {
                0 => false,
                1 => true,
                _ => return Err(ProtocolError::Malformed),
            },
            advice: match reader.u8()? {
                0 => false,
                1 => true,
                _ => return Err(ProtocolError::Malformed),
            },
            any_chosen_folder: reader.optional_text()?,
        })),
        44 => Response::BackupDone {
            local: reader.optional_text()?,
            local_error: reader.optional_text()?,
            chosen: reader.optional_text()?,
            chosen_error: reader.optional_text()?,
            chosen_not_finished: reader.optional_text()?,
        },
        39 => {
            let removed_grants = reader.names()?;
            let removed_grants_total = reader.u32()?;
            let project_count = reader.count()?;
            let mut projects = Vec::with_capacity(project_count);
            for _ in 0..project_count {
                let project = reader.text()?;
                let secret_names = reader.names()?;
                let secret_total = reader.u32()?;
                projects.push(ProjectSecrets {
                    project,
                    secret_names,
                    secret_total,
                });
            }
            let projects_total = reader.u32()?;
            let warnings = reader.texts()?;
            Response::PasswordStolen {
                removed_grants,
                removed_grants_total,
                projects,
                projects_total,
                warnings,
            }
        }
        49 => Response::OtherVersion {
            version: reader.text()?,
        },
        50 => Response::NotFound(
            String::from_utf8(reader.bytes()?.to_vec()).map_err(|_| ProtocolError::Malformed)?,
        ),
        51 => Response::Stopping,
        52 => Response::LockedWait {
            grants_left: reader.u32()?,
            wait_secs: reader.u64()?,
        },
        _ => return Err(ProtocolError::Malformed),
    };
    if !reader.is_empty() {
        return Err(ProtocolError::Malformed);
    }
    Ok(response)
}

struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], ProtocolError> {
        if self.bytes.len() < len {
            return Err(ProtocolError::Malformed);
        }
        let (head, tail) = self.bytes.split_at(len);
        self.bytes = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, ProtocolError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, ProtocolError> {
        let bytes = self.take(4)?;
        let mut arr = [0u8; 4];
        arr.copy_from_slice(bytes);
        Ok(u32::from_be_bytes(arr))
    }

    fn u64(&mut self) -> Result<u64, ProtocolError> {
        let bytes = self.take(8)?;
        let mut arr = [0u8; 8];
        arr.copy_from_slice(bytes);
        Ok(u64::from_be_bytes(arr))
    }

    fn count(&mut self) -> Result<usize, ProtocolError> {
        let count = self.u32()? as usize;
        if count > MAX_ITEMS {
            return Err(ProtocolError::Malformed);
        }
        Ok(count)
    }

    fn bytes(&mut self) -> Result<&'a [u8], ProtocolError> {
        let len = self.u32()? as usize;
        if len > MAX_MESSAGE {
            return Err(ProtocolError::Malformed);
        }
        self.take(len)
    }

    fn utf8(&mut self) -> Result<String, ProtocolError> {
        let bytes = self.bytes()?;
        String::from_utf8(bytes.to_vec()).map_err(|_| ProtocolError::Malformed)
    }

    fn name(&mut self) -> Result<String, ProtocolError> {
        let bytes = self.bytes()?;
        if bytes.is_empty() || bytes.len() > MAX_NAME {
            return Err(ProtocolError::Malformed);
        }
        String::from_utf8(bytes.to_vec()).map_err(|_| ProtocolError::Malformed)
    }

    fn text(&mut self) -> Result<String, ProtocolError> {
        let bytes = self.bytes()?;
        if bytes.is_empty() || bytes.len() > MAX_TEXT {
            return Err(ProtocolError::Malformed);
        }
        String::from_utf8(bytes.to_vec()).map_err(|_| ProtocolError::Malformed)
    }

    fn optional_text(&mut self) -> Result<Option<String>, ProtocolError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.text()?)),
            _ => Err(ProtocolError::Malformed),
        }
    }

    fn optional_u32(&mut self) -> Result<Option<u32>, ProtocolError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.u32()?)),
            _ => Err(ProtocolError::Malformed),
        }
    }

    fn grant(&mut self) -> Result<GrantCredentials, ProtocolError> {
        let id_bytes = self.take(16)?;
        let mut id = [0u8; 16];
        id.copy_from_slice(id_bytes);
        let key_bytes = self.bytes()?;
        if key_bytes.len() != crate::crypto::KEY_LEN {
            return Err(ProtocolError::Malformed);
        }
        let mut key = Zeroizing::new([0u8; crate::crypto::KEY_LEN]);
        key.copy_from_slice(key_bytes);
        Ok(GrantCredentials { id, key })
    }

    fn names(&mut self) -> Result<Vec<String>, ProtocolError> {
        let count = self.count()?;
        let mut names = Vec::with_capacity(count);
        for _ in 0..count {
            names.push(self.name()?);
        }
        Ok(names)
    }

    fn texts(&mut self) -> Result<Vec<String>, ProtocolError> {
        let count = self.count()?;
        let mut texts = Vec::with_capacity(count);
        for _ in 0..count {
            texts.push(self.text()?);
        }
        Ok(texts)
    }

    fn folder_pairs(&mut self) -> Result<Vec<(String, String)>, ProtocolError> {
        let count = self.count()?;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let path = self.text()?;
            let project = self.name()?;
            entries.push((path, project));
        }
        Ok(entries)
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}
