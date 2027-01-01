use super::*;

impl Vault {
    pub(super) fn decrypt_project_key(
        &self,
        vault_key: &[u8; KEY_LEN],
        project: &ProjectRecord,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
        decrypt_key(
            vault_key,
            &project.encrypted_key,
            &ad(
                &self.vault_id,
                Some(&project.id),
                Some(&project.id),
                crate::format::FIELD_PROJECT_KEY,
            ),
        )
        .map_err(VaultError::Crypto)
    }

    pub(super) fn decrypt_project_name(
        &self,
        project_key: &[u8; KEY_LEN],
        project: &ProjectRecord,
    ) -> Result<String, VaultError> {
        decrypt_name(
            project_key,
            &project.encrypted_name,
            &ad(
                &self.vault_id,
                Some(&project.id),
                Some(&project.id),
                crate::format::FIELD_PROJECT_NAME,
            ),
            "invalid project name",
        )
    }

    pub(super) fn decrypt_secret_name(
        &self,
        project_key: &[u8; KEY_LEN],
        project_id: &[u8; 16],
        secret: &SecretRecord,
    ) -> Result<String, VaultError> {
        decrypt_name(
            project_key,
            &secret.encrypted_name,
            &ad(
                &self.vault_id,
                Some(project_id),
                Some(&secret.id),
                crate::format::FIELD_SECRET_NAME,
            ),
            "invalid secret name",
        )
    }

    pub(super) fn decrypt_secret_value(
        &self,
        project_key: &[u8; KEY_LEN],
        project_id: &[u8; 16],
        secret: &SecretRecord,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let current_ad = secret_current_ad(
            &self.vault_id,
            project_id,
            &secret.id,
            secret.current_version,
            secret.deleted_at,
        );
        crypto::decrypt(project_key, &secret.encrypted_value, &current_ad)
            .map_err(VaultError::Crypto)
    }

    pub(super) fn decrypt_version_value(
        &self,
        project_key: &[u8; KEY_LEN],
        project_id: &[u8; 16],
        secret_id: &[u8; 16],
        version: &SecretVersion,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        crypto::decrypt(
            project_key,
            &version.encrypted_value,
            &secret_version_ad(
                &self.vault_id,
                project_id,
                secret_id,
                version.number,
                version.replaced_at,
            ),
        )
        .map_err(VaultError::Crypto)
    }

    pub(super) fn find_secret_index(
        &self,
        project_id: &[u8; 16],
        project_key: &[u8; KEY_LEN],
        name: &str,
    ) -> Result<Option<usize>, VaultError> {
        let project = self.project_by_id(project_id)?;
        for (index, secret) in project.secrets.iter().enumerate() {
            if self.decrypt_secret_name(project_key, project_id, secret)? == name {
                return Ok(Some(index));
            }
        }
        Ok(None)
    }

    pub fn find_project(
        &self,
        vault_key: &[u8; KEY_LEN],
        name: &str,
    ) -> Result<ProjectLookup, VaultError> {
        let mut damaged_projects = 0u32;
        for project in &self.projects {
            let Some((project_name, key)) = self.readable_project_parts(vault_key, project) else {
                damaged_projects = damaged_projects.saturating_add(1);
                continue;
            };
            if project_name == name {
                return Ok(ProjectLookup::Found(OpenedProject {
                    id: project.id,
                    key,
                }));
            }
        }
        Ok(ProjectLookup::Missing { damaged_projects })
    }

    pub fn open_project(
        &self,
        vault_key: &[u8; KEY_LEN],
        name: &str,
    ) -> Result<Option<OpenedProject>, VaultError> {
        match self.find_project(vault_key, name)? {
            ProjectLookup::Found(project) => Ok(Some(project)),
            ProjectLookup::Missing { .. } => Ok(None),
        }
    }

    pub fn project_keys(&self, vault_key: &[u8; KEY_LEN]) -> Result<Vec<ProjectKey>, VaultError> {
        let mut keys = Vec::with_capacity(self.projects.len());
        for project in &self.projects {
            keys.push(ProjectKey {
                id: project.id,
                key: self.decrypt_project_key(vault_key, project)?,
            });
        }
        Ok(keys)
    }

    pub(super) fn project_by_id(&self, id: &[u8; 16]) -> Result<&ProjectRecord, VaultError> {
        self.projects
            .iter()
            .find(|p| &p.id == id)
            .ok_or(VaultError::UnknownProject)
    }

    pub fn list_secret_names(
        &self,
        project_id: &[u8; 16],
        project_key: &[u8; KEY_LEN],
    ) -> Result<Vec<String>, VaultError> {
        let project = self.project_by_id(project_id)?;
        let mut names = Vec::with_capacity(project.secrets.len());
        for secret in &project.secrets {
            if secret.deleted_at.is_none() {
                names.push(self.decrypt_secret_name(project_key, project_id, secret)?);
            }
        }
        names.sort();
        Ok(names)
    }

    pub fn read_secret(
        &self,
        project_id: &[u8; 16],
        project_key: &[u8; KEY_LEN],
        name: &str,
    ) -> Result<SecretRead, VaultError> {
        validate_secret_name(name)?;
        let Some(index) = self.find_secret_index(project_id, project_key, name)? else {
            return Ok(SecretRead::Missing);
        };
        let project = self.project_by_id(project_id)?;
        let secret = &project.secrets[index];
        if secret.deleted_at.is_some() {
            return Ok(SecretRead::Deleted);
        }
        self.decrypt_secret_value(project_key, project_id, secret)
            .map(SecretRead::Found)
    }

    pub fn get_secret(
        &self,
        project_id: &[u8; 16],
        project_key: &[u8; KEY_LEN],
        name: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, VaultError> {
        match self.read_secret(project_id, project_key, name)? {
            SecretRead::Found(value) => Ok(Some(value)),
            SecretRead::Missing | SecretRead::Deleted => Ok(None),
        }
    }

    pub fn set_secret(
        &mut self,
        project_id: &[u8; 16],
        project_key: &[u8; KEY_LEN],
        name: &str,
        value: &[u8],
        replace: bool,
    ) -> Result<(), VaultError> {
        self.set_secret_at(project_id, project_key, name, value, replace, unix_now())
            .map(|_| ())
    }

    pub fn set_secret_at(
        &mut self,
        project_id: &[u8; 16],
        project_key: &[u8; KEY_LEN],
        name: &str,
        value: &[u8],
        replace: bool,
        now: u64,
    ) -> Result<SetOutcome, VaultError> {
        validate_secret_name(name)?;
        if value.len() > MAX_VALUE {
            return Err(VaultError::Format("secret value too large"));
        }
        let project_index = self
            .projects
            .iter()
            .position(|project| &project.id == project_id)
            .ok_or(VaultError::UnknownProject)?;
        let existing = self.find_secret_index(project_id, project_key, name)?;
        if let Some(index) = existing {
            let secret = &self.projects[project_index].secrets[index];
            let was_deleted = secret.deleted_at.is_some();
            let old_version = secret.current_version;
            let old_value = self.decrypt_secret_value(project_key, project_id, secret)?;
            if !was_deleted && old_value.as_slice() == value {
                return Ok(SetOutcome::Unchanged);
            }
            if !was_deleted && !replace {
                return Err(VaultError::SecretExists);
            }
            let new_version = old_version
                .checked_add(1)
                .ok_or(VaultError::Limit("too many versions for a secret"))?;
            let old_encrypted = encrypt(
                project_key,
                &old_value,
                &secret_version_ad(&self.vault_id, project_id, &secret.id, old_version, now),
            )?;
            let new_encrypted = encrypt(
                project_key,
                value,
                &secret_current_ad(&self.vault_id, project_id, &secret.id, new_version, None),
            )?;
            let secret_mut = &mut self.projects[project_index].secrets[index];
            secret_mut.versions.push(SecretVersion {
                number: old_version,
                replaced_at: now,
                encrypted_value: old_encrypted,
            });
            while secret_mut.versions.len() > MAX_VERSIONS {
                secret_mut.versions.remove(0);
            }
            secret_mut.current_version = new_version;
            secret_mut.encrypted_value = new_encrypted;
            secret_mut.deleted_at = None;
            return Ok(if was_deleted {
                SetOutcome::ReplacedDeleted {
                    old_version,
                    new_version,
                }
            } else {
                SetOutcome::Replaced {
                    old_version,
                    new_version,
                }
            });
        }
        let secret_id = crypto::random_bytes::<16>();
        let encrypted_name = encrypt(
            project_key,
            name.as_bytes(),
            &ad(
                &self.vault_id,
                Some(project_id),
                Some(&secret_id),
                crate::format::FIELD_SECRET_NAME,
            ),
        )?;
        let encrypted_value = encrypt(
            project_key,
            value,
            &secret_current_ad(&self.vault_id, project_id, &secret_id, 1, None),
        )?;
        self.projects[project_index].secrets.push(SecretRecord {
            id: secret_id,
            encrypted_name,
            current_version: 1,
            encrypted_value,
            deleted_at: None,
            versions: Vec::new(),
        });
        Ok(SetOutcome::Created)
    }

    pub fn delete_secret_at(
        &mut self,
        project_id: &[u8; 16],
        project_key: &[u8; KEY_LEN],
        name: &str,
        now: u64,
    ) -> Result<u32, VaultError> {
        validate_secret_name(name)?;
        let project_index = self
            .projects
            .iter()
            .position(|project| &project.id == project_id)
            .ok_or(VaultError::UnknownProject)?;
        let index = self
            .find_secret_index(project_id, project_key, name)?
            .ok_or(VaultError::SecretNotFound)?;
        let secret = &self.projects[project_index].secrets[index];
        if secret.deleted_at.is_some() {
            return Err(VaultError::SecretAlreadyDeleted);
        }
        let version = secret.current_version;
        let value = self.decrypt_secret_value(project_key, project_id, secret)?;
        let encrypted = encrypt(
            project_key,
            &value,
            &secret_current_ad(&self.vault_id, project_id, &secret.id, version, Some(now)),
        )?;
        let secret_mut = &mut self.projects[project_index].secrets[index];
        secret_mut.deleted_at = Some(now);
        secret_mut.encrypted_value = encrypted;
        Ok(version)
    }

    pub fn delete_secret_forever(
        &mut self,
        project_id: &[u8; 16],
        project_key: &[u8; KEY_LEN],
        name: &str,
    ) -> Result<(), VaultError> {
        validate_secret_name(name)?;
        let project_index = self
            .projects
            .iter()
            .position(|project| &project.id == project_id)
            .ok_or(VaultError::UnknownProject)?;
        let index = self
            .find_secret_index(project_id, project_key, name)?
            .ok_or(VaultError::SecretNotFound)?;
        self.projects[project_index].secrets.remove(index);
        Ok(())
    }

    pub fn undo_secret_at(
        &mut self,
        project_id: &[u8; 16],
        project_key: &[u8; KEY_LEN],
        name: &str,
        to: Option<u32>,
        now: u64,
    ) -> Result<UndoOutcome, VaultError> {
        validate_secret_name(name)?;
        let project_index = self
            .projects
            .iter()
            .position(|project| &project.id == project_id)
            .ok_or(VaultError::UnknownProject)?;
        let index = self
            .find_secret_index(project_id, project_key, name)?
            .ok_or(VaultError::SecretNotFound)?;
        let secret = &self.projects[project_index].secrets[index];
        if let Some(number) = to
            && (number == 0 || number > secret.current_version)
        {
            return Err(VaultError::InvalidVersion(number));
        }
        if secret.deleted_at.is_some() && (to.is_none() || to == Some(secret.current_version)) {
            let version = secret.current_version;
            let secret_id = secret.id;
            let value = self.decrypt_secret_value(project_key, project_id, secret)?;
            let encrypted = encrypt(
                project_key,
                &value,
                &secret_current_ad(&self.vault_id, project_id, &secret_id, version, None),
            )?;
            let secret_mut = &mut self.projects[project_index].secrets[index];
            secret_mut.deleted_at = None;
            secret_mut.encrypted_value = encrypted;
            return Ok(UndoOutcome::RestoredDeleted { version });
        }
        let target_number = match to {
            Some(number) => {
                if number == secret.current_version {
                    return Err(VaultError::NothingToUndo);
                }
                if !secret.versions.iter().any(|version| {
                    version.number == number
                        && now < version.replaced_at.saturating_add(RETENTION_SECS)
                }) {
                    return Err(VaultError::VersionNotFound(number));
                }
                number
            }
            None => secret
                .versions
                .iter()
                .filter(|version| now < version.replaced_at.saturating_add(RETENTION_SECS))
                .max_by_key(|version| version.number)
                .map(|version| version.number)
                .ok_or(VaultError::NothingToUndo)?,
        };
        let selected = secret
            .versions
            .iter()
            .find(|version| version.number == target_number)
            .ok_or(VaultError::NothingToUndo)?;
        let target_value =
            self.decrypt_version_value(project_key, project_id, &secret.id, selected)?;
        let current_value = self.decrypt_secret_value(project_key, project_id, secret)?;
        let replaced_version = secret.current_version;
        let new_version = replaced_version
            .checked_add(1)
            .ok_or(VaultError::Limit("too many versions for a secret"))?;
        let old_encrypted = encrypt(
            project_key,
            &current_value,
            &secret_version_ad(
                &self.vault_id,
                project_id,
                &secret.id,
                replaced_version,
                now,
            ),
        )?;
        let new_encrypted = encrypt(
            project_key,
            &target_value,
            &secret_current_ad(&self.vault_id, project_id, &secret.id, new_version, None),
        )?;
        let secret_mut = &mut self.projects[project_index].secrets[index];
        secret_mut.versions.push(SecretVersion {
            number: replaced_version,
            replaced_at: now,
            encrypted_value: old_encrypted,
        });
        while secret_mut.versions.len() > MAX_VERSIONS {
            secret_mut.versions.remove(0);
        }
        secret_mut.current_version = new_version;
        secret_mut.encrypted_value = new_encrypted;
        secret_mut.deleted_at = None;
        Ok(UndoOutcome::RestoredVersion {
            restored_from: target_number,
            new_version,
            replaced_version,
        })
    }

    pub fn history_secret(
        &self,
        project_id: &[u8; 16],
        project_key: &[u8; KEY_LEN],
        name: &str,
    ) -> Result<SecretHistory, VaultError> {
        validate_secret_name(name)?;
        let index = self
            .find_secret_index(project_id, project_key, name)?
            .ok_or(VaultError::SecretNotFound)?;
        let project = self.project_by_id(project_id)?;
        let secret = &project.secrets[index];
        let mut versions: Vec<(u32, u64)> = secret
            .versions
            .iter()
            .map(|version| (version.number, version.replaced_at))
            .collect();
        versions.sort_by_key(|(number, _)| *number);
        Ok(SecretHistory {
            current_version: secret.current_version,
            deleted_at: secret.deleted_at,
            versions,
        })
    }

    pub fn trash_secrets(
        &self,
        project_id: &[u8; 16],
        project_key: &[u8; KEY_LEN],
    ) -> Result<Vec<TrashEntry>, VaultError> {
        let project = self.project_by_id(project_id)?;
        let mut entries = Vec::new();
        for secret in &project.secrets {
            if let Some(deleted_at) = secret.deleted_at {
                entries.push(TrashEntry {
                    name: self.decrypt_secret_name(project_key, project_id, secret)?,
                    deleted_at,
                });
            }
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    pub fn purge_expired(&mut self, now: u64) -> bool {
        let mut changed = false;
        for project in &mut self.projects {
            let before = project.secrets.len();
            project.secrets.retain(|secret| {
                !secret
                    .deleted_at
                    .is_some_and(|deleted| now >= deleted.saturating_add(RETENTION_SECS))
            });
            if project.secrets.len() != before {
                changed = true;
            }
            for secret in &mut project.secrets {
                let before = secret.versions.len();
                secret
                    .versions
                    .retain(|version| now < version.replaced_at.saturating_add(RETENTION_SECS));
                if secret.versions.len() != before {
                    changed = true;
                }
                if secret.versions.len() > MAX_VERSIONS {
                    let excess = secret.versions.len() - MAX_VERSIONS;
                    secret.versions.drain(0..excess);
                    changed = true;
                }
            }
        }
        changed
    }

    pub fn add_project(
        &mut self,
        vault_key: &[u8; KEY_LEN],
        name: &str,
    ) -> Result<OpenedProject, VaultError> {
        validate_name(name, "invalid project name")?;
        match self.find_project(vault_key, name)? {
            ProjectLookup::Found(_) => return Err(VaultError::ProjectExists),
            ProjectLookup::Missing { damaged_projects } if damaged_projects > 0 => {
                return Err(VaultError::NoReadableProject(damaged_projects));
            }
            ProjectLookup::Missing { .. } => {}
        }
        let project_id = crypto::random_bytes::<16>();
        let project_key = crypto::random_key();
        let encrypted_name = encrypt(
            &project_key,
            name.as_bytes(),
            &ad(
                &self.vault_id,
                Some(&project_id),
                Some(&project_id),
                crate::format::FIELD_PROJECT_NAME,
            ),
        )?;
        let encrypted_key = encrypt(
            vault_key,
            &project_key[..],
            &ad(
                &self.vault_id,
                Some(&project_id),
                Some(&project_id),
                crate::format::FIELD_PROJECT_KEY,
            ),
        )?;
        self.projects.push(ProjectRecord {
            id: project_id,
            encrypted_name,
            encrypted_key,
            secrets: Vec::new(),
        });
        Ok(OpenedProject {
            id: project_id,
            key: project_key,
        })
    }

    pub(super) fn decrypt_project_contents(
        &self,
        project: &ProjectRecord,
        project_key: &[u8; KEY_LEN],
    ) -> Result<DecryptedProject, VaultError> {
        let name = self.decrypt_project_name(project_key, project)?;
        let mut secrets = Vec::with_capacity(project.secrets.len());
        for secret in &project.secrets {
            let secret_name = self.decrypt_secret_name(project_key, &project.id, secret)?;
            let current_value = self.decrypt_secret_value(project_key, &project.id, secret)?;
            let mut versions = Vec::with_capacity(secret.versions.len());
            for version in &secret.versions {
                let value =
                    self.decrypt_version_value(project_key, &project.id, &secret.id, version)?;
                versions.push((version.number, version.replaced_at, value));
            }
            secrets.push(DecryptedSecret {
                id: secret.id,
                name: secret_name,
                current_version: secret.current_version,
                deleted_at: secret.deleted_at,
                current_value,
                versions,
            });
        }
        Ok(DecryptedProject { name, secrets })
    }

    pub(super) fn encrypt_project_contents(
        &self,
        project_id: &[u8; 16],
        contents: &DecryptedProject,
        project_key: &[u8; KEY_LEN],
        wrapper_vault_key: &[u8; KEY_LEN],
    ) -> Result<EncryptedProjectContents, VaultError> {
        let encrypted_name = encrypt(
            project_key,
            contents.name.as_bytes(),
            &ad(
                &self.vault_id,
                Some(project_id),
                Some(project_id),
                crate::format::FIELD_PROJECT_NAME,
            ),
        )?;
        let encrypted_key = encrypt(
            wrapper_vault_key,
            &project_key[..],
            &ad(
                &self.vault_id,
                Some(project_id),
                Some(project_id),
                crate::format::FIELD_PROJECT_KEY,
            ),
        )?;
        let mut secrets = Vec::with_capacity(contents.secrets.len());
        for secret in &contents.secrets {
            let encrypted_secret_name = encrypt(
                project_key,
                secret.name.as_bytes(),
                &ad(
                    &self.vault_id,
                    Some(project_id),
                    Some(&secret.id),
                    crate::format::FIELD_SECRET_NAME,
                ),
            )?;
            let encrypted_value = encrypt(
                project_key,
                &secret.current_value,
                &secret_current_ad(
                    &self.vault_id,
                    project_id,
                    &secret.id,
                    secret.current_version,
                    secret.deleted_at,
                ),
            )?;
            let mut versions = Vec::with_capacity(secret.versions.len());
            for (number, replaced_at, value) in &secret.versions {
                let encrypted_value = encrypt(
                    project_key,
                    value,
                    &secret_version_ad(
                        &self.vault_id,
                        project_id,
                        &secret.id,
                        *number,
                        *replaced_at,
                    ),
                )?;
                versions.push(SecretVersion {
                    number: *number,
                    replaced_at: *replaced_at,
                    encrypted_value,
                });
            }
            secrets.push(SecretRecord {
                id: secret.id,
                encrypted_name: encrypted_secret_name,
                current_version: secret.current_version,
                encrypted_value,
                deleted_at: secret.deleted_at,
                versions,
            });
        }
        Ok((encrypted_name, encrypted_key, secrets))
    }

    pub(super) fn prepare_project_rekey(
        &self,
        vault_key: &[u8; KEY_LEN],
        project_index: usize,
        owners: &[GrantOwner],
    ) -> Result<PreparedRekey, VaultError> {
        let project = &self.projects[project_index];
        let project_id = project.id;
        let old_project_key = self.decrypt_project_key(vault_key, project)?;
        let contents = self.decrypt_project_contents(project, &old_project_key)?;
        let project_name = contents.name.clone();
        let mut secret_names: Vec<String> = contents
            .secrets
            .iter()
            .map(|secret| display_secret_name(&secret.name, secret.deleted_at))
            .collect();
        secret_names.sort();
        let new_project_key = crypto::random_key();
        let (new_encrypted_name, new_encrypted_key, new_secrets) =
            self.encrypt_project_contents(&project_id, &contents, &new_project_key, vault_key)?;
        let mut grant_updates = Vec::new();
        for owner in owners {
            if owner.project_id != project_id {
                continue;
            }
            if owner.details.project_name != project_name
                || *owner.details.project_key != *old_project_key
            {
                return Err(VaultError::GrantDamaged);
            }
            let mut details = owner.details.clone();
            details.project_key = Zeroizing::new(*new_project_key);
            let box_key = derive_grant_box_key(&owner.grant_key)?;
            let details_bytes =
                grant_codec::encode_details(&details).map_err(VaultError::Format)?;
            let grant_box = encrypt(
                &box_key,
                &details_bytes,
                &grant_ad(
                    &self.vault_id,
                    &project_id,
                    &owner.id,
                    crate::format::FIELD_GRANT_BOX,
                ),
            )?;
            let owner_payload = grant_codec::encode_owner_payload(&owner.grant_key, &details)
                .map_err(VaultError::Format)?;
            let owner_copy = encrypt(
                vault_key,
                &owner_payload,
                &grant_ad(
                    &self.vault_id,
                    &project_id,
                    &owner.id,
                    crate::format::FIELD_GRANT_OWNER,
                ),
            )?;
            grant_updates.push((owner.id, grant_box, owner_copy));
        }
        Ok(PreparedRekey {
            project_index,
            project_id,
            project_name,
            old_project_key,
            new_project_key,
            new_encrypted_name,
            new_encrypted_key,
            new_secrets,
            secret_names,
            grant_updates,
        })
    }
}
