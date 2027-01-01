use super::*;

use sha2::{Digest, Sha256};

fn backup_file_date(source: &str) -> u64 {
    std::fs::metadata(source)
        .ok()
        .and_then(|metadata| metadata.modified().ok())
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher.finalize().into()
}

impl DaemonState {
    pub(super) fn read_backup_file(&self, source: &str) -> Result<Vec<u8>, Response> {
        crate::input::read_regular_file(
            std::path::Path::new(source),
            crate::input::VAULT_FILE_LIMIT,
        )
        .map_err(|error| Response::Error(format!("could not read the backup file: {error}")))
    }

    pub(super) fn read_backup_vault(&self, source: &str) -> Result<(Vault, Vec<u8>), Response> {
        let bytes = self.read_backup_file(source)?;
        let vault = Vault::from_bytes(&bytes).map_err(|error| match error {
            VaultError::NewerFormat | VaultError::PrototypeFormat => {
                Response::Error(error.to_string())
            }
            _ => Response::Error("backup file is damaged or not a vault".into()),
        })?;
        Ok((vault, bytes))
    }

    pub(super) fn inspect_backup(&self, source: &str) -> Response {
        match self.read_backup_vault(source) {
            Ok(_) => Response::Ok,
            Err(response) => response,
        }
    }

    fn backup_checked_response(
        &self,
        source: &str,
        bytes: &[u8],
        vault_key: &[u8; crypto::KEY_LEN],
    ) -> Response {
        match Vault::check_backup_bytes(bytes, vault_key) {
            Ok(check) => Response::BackupChecked {
                projects: check.projects,
                damaged_values: check.damaged_values,
                sha256: check.sha256,
                file_date: backup_file_date(source),
            },
            Err(crate::vault::BackupCheckError::Damaged) => {
                Response::Error(crate::vault::BACKUP_DAMAGED_FATAL.into())
            }
            Err(crate::vault::BackupCheckError::Parse(error)) => {
                Response::Error(format!("{error}"))
            }
        }
    }

    pub(super) fn check_backup_password(
        &self,
        stream: &mut Stream,
        source: &str,
        password: &[u8],
    ) -> Response {
        let _gate = self
            .attempt_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(response) = self.wait_for_attempt(stream) {
            return response;
        }
        let (vault, bytes) = match self.read_backup_vault(source) {
            Ok(value) => value,
            Err(response) => return response,
        };
        let password = String::from_utf8_lossy(password);
        let prepared = match vault.prepare_password(&password, KdfParams::PRODUCTION) {
            Ok(prepared) => prepared,
            Err(_) => return Response::Error("could not check the password".into()),
        };
        match vault.unlock_vault_key_prepared(&prepared) {
            Ok(key) => {
                if !ipc::peer_alive(stream) {
                    return Response::Error("client disconnected".into());
                }
                // Success on a user-supplied file never resets the delay.
                let response = self.backup_checked_response(source, &bytes, &key);
                drop(key);
                response
            }
            Err(VaultError::WrongPassword) => {
                self.backoff.record_failure(self.clock.monotonic_now());
                Response::WrongPassword
            }
            Err(_) => Response::Error("backup file is damaged or not a vault".into()),
        }
    }

    pub(super) fn check_backup_recovery(
        &self,
        stream: &mut Stream,
        source: &str,
        code: &str,
    ) -> Response {
        let _gate = self
            .attempt_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(response) = self.wait_for_attempt(stream) {
            return response;
        }
        let parsed = match RecoveryCode::parse(code) {
            Ok(code) => code,
            Err(_) => {
                self.backoff.record_failure(self.clock.monotonic_now());
                return Response::WrongRecoveryCode;
            }
        };
        let (vault, bytes) = match self.read_backup_vault(source) {
            Ok(value) => value,
            Err(response) => return response,
        };
        match vault.unlock_vault_key_recovery(&parsed) {
            Ok(key) => {
                if !ipc::peer_alive(stream) {
                    return Response::Error("client disconnected".into());
                }
                // Success on a user-supplied file never resets the delay.
                let response = self.backup_checked_response(source, &bytes, &key);
                drop(key);
                response
            }
            Err(VaultError::WrongRecoveryCode) => {
                self.backoff.record_failure(self.clock.monotonic_now());
                Response::WrongRecoveryCode
            }
            Err(_) => Response::Error("backup file is damaged or not a vault".into()),
        }
    }

    pub(super) fn verify_restore_auth(
        &self,
        vault: &Vault,
        auth: &RestoreAuth,
    ) -> Result<Zeroizing<[u8; crypto::KEY_LEN]>, Response> {
        match auth {
            RestoreAuth::Password(password) => {
                let password = String::from_utf8_lossy(password);
                let prepared = match vault.prepare_password(&password, KdfParams::PRODUCTION) {
                    Ok(prepared) => prepared,
                    Err(_) => return Err(Response::Error("could not check the password".into())),
                };
                match vault.unlock_vault_key_prepared(&prepared) {
                    Ok(key) => Ok(key),
                    Err(VaultError::WrongPassword) => {
                        self.backoff.record_failure(self.clock.monotonic_now());
                        Err(Response::WrongPassword)
                    }
                    Err(_) => Err(Response::Error(
                        "backup file is damaged or not a vault".into(),
                    )),
                }
            }
            RestoreAuth::RecoveryCode(code) => {
                let parsed = match RecoveryCode::parse(code) {
                    Ok(code) => code,
                    Err(_) => {
                        self.backoff.record_failure(self.clock.monotonic_now());
                        return Err(Response::WrongRecoveryCode);
                    }
                };
                match vault.unlock_vault_key_recovery(&parsed) {
                    Ok(key) => Ok(key),
                    Err(VaultError::WrongRecoveryCode) => {
                        self.backoff.record_failure(self.clock.monotonic_now());
                        Err(Response::WrongRecoveryCode)
                    }
                    Err(_) => Err(Response::Error(
                        "backup file is damaged or not a vault".into(),
                    )),
                }
            }
        }
    }

    pub(super) fn restore_backup(
        &self,
        stream: &mut Stream,
        source: &str,
        auth: &RestoreAuth,
        expected_sha256: &[u8; 32],
    ) -> Response {
        let _gate_attempt = self
            .attempt_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(response) = self.wait_for_attempt(stream) {
            return response;
        }
        let bytes = match self.read_backup_file(source) {
            Ok(bytes) => bytes,
            Err(response) => return response,
        };
        if &sha256_bytes(&bytes) != expected_sha256 {
            return Response::Error(crate::vault::BACKUP_CHANGED.into());
        }
        let vault = match Vault::from_bytes(&bytes) {
            Ok(vault) => vault,
            Err(error @ (VaultError::NewerFormat | VaultError::PrototypeFormat)) => {
                return Response::Error(format!("{error} Nothing was changed."));
            }
            Err(_) => {
                return Response::Error(
                    "backup file is damaged or not a vault. Nothing was changed.".into(),
                );
            }
        };
        let vault_key = match self.verify_restore_auth(&vault, auth) {
            Ok(key) => key,
            Err(Response::WrongPassword) => return Response::WrongPassword,
            Err(Response::WrongRecoveryCode) => return Response::WrongRecoveryCode,
            Err(Response::Error(message)) => {
                return Response::Error(if message.ends_with('.') {
                    format!("{message} Nothing was changed.")
                } else {
                    format!("{message}. Nothing was changed.")
                });
            }
            Err(response) => return response,
        };
        if let Err(error) = Vault::check_backup_bytes(&bytes, &vault_key) {
            return match error {
                crate::vault::BackupCheckError::Damaged => {
                    Response::Error(crate::vault::BACKUP_DAMAGED_FATAL.into())
                }
                crate::vault::BackupCheckError::Parse(_) => Response::Error(
                    "backup file is damaged or not a vault. Nothing was changed.".into(),
                ),
            };
        }
        let _write = self.gate_write();
        let now = unix_secs(self.clock.wall_now());
        let path = state::vault_path(&self.state_dir);
        let had_vault = path.exists();
        if let Err(message) = backup_store::restore_vault_bytes(&self.state_dir, &path, &bytes, now)
        {
            return Response::Error(format!(
                "could not restore the backup: {message}; nothing was changed"
            ));
        }
        if had_vault {
            self.daily_local(now);
        }
        let mut missing_grants = Vec::new();
        for owner in vault.scan_grants(&vault_key).healthy {
            let name = owner.details.grant_name.clone();
            let present = grant_codec::read_grant_credentials(&self.state_dir, &name)
                .is_ok_and(|credentials| credentials.id == owner.id);
            if !present && !missing_grants.contains(&name) {
                missing_grants.push(name);
            }
        }
        missing_grants.sort();
        self.approvals.lock();
        let mut log_cache = self.log_lock();
        log_cache.clear();
        drop(log_cache);
        Response::Restored { missing_grants }
    }
}
