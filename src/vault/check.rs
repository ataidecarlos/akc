use super::*;

use sha2::{Digest, Sha256};

pub const BACKUP_DAMAGED_FATAL: &str =
    "This backup is damaged and cannot be restored. Nothing was changed. Try another backup.";
pub const BACKUP_CHANGED: &str =
    "The backup file changed while you were deciding. Nothing was changed.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupCheck {
    pub projects: u32,
    pub damaged_values: u32,
    pub sha256: [u8; 32],
}

pub enum BackupCheckError {
    Parse(VaultError),
    Damaged,
}

pub enum ApproveCheck {
    Usable {
        project: OpenedProject,
        damaged_values: u32,
        other_damaged_projects: u32,
    },
    Unusable {
        damaged_projects: u32,
    },
    NotFound,
}

struct ProjectScan {
    key: Option<Zeroizing<[u8; KEY_LEN]>>,
    name: Option<String>,
    damaged: bool,
    damaged_values: u32,
}

impl Vault {
    pub fn check_backup_bytes(
        bytes: &[u8],
        vault_key: &[u8; KEY_LEN],
    ) -> Result<BackupCheck, BackupCheckError> {
        let vault = Vault::from_bytes(bytes).map_err(BackupCheckError::Parse)?;
        let damaged_values = vault
            .check_contents(vault_key)
            .map_err(|_| BackupCheckError::Damaged)?;
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        Ok(BackupCheck {
            projects: u32::try_from(vault.projects.len()).unwrap_or(u32::MAX),
            damaged_values,
            sha256: hasher.finalize().into(),
        })
    }

    fn scan_project(&self, vault_key: &[u8; KEY_LEN], project: &ProjectRecord) -> ProjectScan {
        let mut damaged = false;
        let mut damaged_values = 0u32;
        let Ok(project_key) = self.decrypt_project_key(vault_key, project) else {
            return ProjectScan {
                key: None,
                name: None,
                damaged: true,
                damaged_values: 0,
            };
        };
        let name = match self.decrypt_project_name(&project_key, project) {
            Ok(name) if validate_name(&name, "invalid project name").is_ok() => Some(name),
            _ => {
                damaged = true;
                None
            }
        };
        for secret in &project.secrets {
            let name_ok = self
                .decrypt_secret_name(&project_key, &project.id, secret)
                .is_ok_and(|name| validate_secret_name(&name).is_ok());
            if !name_ok {
                damaged = true;
            }
            if self
                .decrypt_secret_value(&project_key, &project.id, secret)
                .is_err()
            {
                damaged_values = damaged_values.saturating_add(1);
            }
            for version in &secret.versions {
                if self
                    .decrypt_version_value(&project_key, &project.id, &secret.id, version)
                    .is_err()
                {
                    damaged_values = damaged_values.saturating_add(1);
                }
            }
        }
        ProjectScan {
            key: Some(project_key),
            name,
            damaged,
            damaged_values,
        }
    }

    /// Checks every readable field; project keys, project names and secret names are fatal,
    /// while bad values, old versions and grant records are counted.
    pub fn check_contents(&self, vault_key: &[u8; KEY_LEN]) -> Result<u32, VaultError> {
        let mut damaged_values = 0u32;
        for project in &self.projects {
            let scan = self.scan_project(vault_key, project);
            if scan.damaged {
                return Err(VaultError::Format("damaged project"));
            }
            damaged_values = damaged_values.saturating_add(scan.damaged_values);
        }
        for record in &self.grants {
            if self.open_healthy_owner(vault_key, record).is_none() {
                damaged_values = damaged_values.saturating_add(1);
            }
        }
        Ok(damaged_values)
    }

    pub fn check_for_approve(&self, vault_key: &[u8; KEY_LEN], target_name: &str) -> ApproveCheck {
        let mut damaged_values = 0u32;
        let mut damaged_projects = 0u32;
        let mut target: Option<(OpenedProject, bool)> = None;
        for project in &self.projects {
            let scan = self.scan_project(vault_key, project);
            damaged_values = damaged_values.saturating_add(scan.damaged_values);
            if scan.damaged {
                damaged_projects = damaged_projects.saturating_add(1);
            }
            if target.is_none()
                && let (Some(name), Some(key)) = (&scan.name, &scan.key)
                && name == target_name
            {
                target = Some((
                    OpenedProject {
                        id: project.id,
                        key: key.clone(),
                    },
                    !scan.damaged,
                ));
            }
        }
        for record in &self.grants {
            if self.open_healthy_owner(vault_key, record).is_none() {
                damaged_values = damaged_values.saturating_add(1);
            }
        }
        match target {
            Some((project, true)) => ApproveCheck::Usable {
                project,
                damaged_values,
                other_damaged_projects: damaged_projects,
            },
            Some((_, false)) => ApproveCheck::Unusable { damaged_projects },
            None if damaged_projects > 0 => ApproveCheck::Unusable { damaged_projects },
            None => ApproveCheck::NotFound,
        }
    }

    pub(super) fn readable_project_parts(
        &self,
        vault_key: &[u8; KEY_LEN],
        project: &ProjectRecord,
    ) -> Option<(String, Zeroizing<[u8; KEY_LEN]>)> {
        let key = self.decrypt_project_key(vault_key, project).ok()?;
        let name = self.decrypt_project_name(&key, project).ok()?;
        validate_name(&name, "invalid project name").ok()?;
        for secret in &project.secrets {
            let secret_name = self.decrypt_secret_name(&key, &project.id, secret).ok()?;
            validate_secret_name(&secret_name).ok()?;
        }
        Some((name, key))
    }
}
