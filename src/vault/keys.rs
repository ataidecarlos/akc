use super::*;

impl Vault {
    pub fn create_default(
        password: &str,
        recovery: &RecoveryCode,
        params: KdfParams,
    ) -> Result<CreatedVault, VaultError> {
        let (salt, prepared) = Self::prepare_new_password(password, params)?;
        Self::create_default_prepared(recovery, salt, &prepared)
    }

    pub fn create_default_prepared(
        recovery: &RecoveryCode,
        salt: [u8; SALT_LEN],
        prepared: &PasswordUnlock,
    ) -> Result<CreatedVault, VaultError> {
        let vault_id = crypto::random_bytes::<16>();
        let recovery_salt = crypto::random_bytes::<SALT_LEN>();
        let vault_key = crypto::random_key();
        let encrypted_vault_key = encrypt(
            &prepared.unlock_key,
            &vault_key[..],
            &ad(&vault_id, None, None, crate::format::FIELD_VAULT_PASSWORD),
        )?;
        let recovery_key = recovery.key(&recovery_salt)?;
        let encrypted_vault_key_recovery = encrypt(
            &recovery_key,
            &vault_key[..],
            &ad(&vault_id, None, None, crate::format::FIELD_VAULT_RECOVERY),
        )?;

        let project_id = crypto::random_bytes::<16>();
        let project_key = crypto::random_key();
        let encrypted_name = encrypt(
            &project_key,
            b"default",
            &ad(
                &vault_id,
                Some(&project_id),
                Some(&project_id),
                crate::format::FIELD_PROJECT_NAME,
            ),
        )?;
        let encrypted_key = encrypt(
            &vault_key,
            &project_key[..],
            &ad(
                &vault_id,
                Some(&project_id),
                Some(&project_id),
                crate::format::FIELD_PROJECT_KEY,
            ),
        )?;
        let default_project = ProjectRecord {
            id: project_id,
            encrypted_name,
            encrypted_key,
            secrets: Vec::new(),
        };
        let vault = Self {
            vault_id,
            salt,
            recovery_salt,
            encrypted_vault_key,
            encrypted_vault_key_recovery,
            projects: vec![default_project],
            grants: Vec::new(),
        };
        Ok(CreatedVault {
            vault,
            default_project_id: project_id,
            default_project_key: project_key,
            vault_key,
        })
    }

    pub fn prepare_password(
        &self,
        password: &str,
        params: KdfParams,
    ) -> Result<PasswordUnlock, VaultError> {
        let normalized = password::normalize(password);
        let unlock_key = derive_unlock_key(normalized.as_bytes(), &self.salt, params)?;
        Ok(PasswordUnlock { unlock_key })
    }

    pub fn unlock_vault_key_prepared(
        &self,
        prepared: &PasswordUnlock,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
        decrypt_key(
            &prepared.unlock_key,
            &self.encrypted_vault_key,
            &ad(
                &self.vault_id,
                None,
                None,
                crate::format::FIELD_VAULT_PASSWORD,
            ),
        )
        .map_err(|_| VaultError::WrongPassword)
    }

    pub fn unlock_vault_key(
        &self,
        password: &str,
        params: KdfParams,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
        let prepared = self.prepare_password(password, params)?;
        self.unlock_vault_key_prepared(&prepared)
    }

    pub fn unlock_vault_key_recovery(
        &self,
        recovery: &RecoveryCode,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
        let recovery_key = recovery.key(&self.recovery_salt)?;
        decrypt_key(
            &recovery_key,
            &self.encrypted_vault_key_recovery,
            &ad(
                &self.vault_id,
                None,
                None,
                crate::format::FIELD_VAULT_RECOVERY,
            ),
        )
        .map_err(|_| VaultError::WrongRecoveryCode)
    }

    pub fn prepare_new_password(
        password: &str,
        params: KdfParams,
    ) -> Result<([u8; SALT_LEN], PasswordUnlock), VaultError> {
        let salt = crypto::random_bytes::<SALT_LEN>();
        let normalized = password::normalize(password);
        let unlock_key = derive_unlock_key(normalized.as_bytes(), &salt, params)?;
        Ok((salt, PasswordUnlock { unlock_key }))
    }

    pub fn recover_prepared(
        &mut self,
        old_recovery: &RecoveryCode,
        new_salt: [u8; SALT_LEN],
        new_unlock: &PasswordUnlock,
        new_recovery: &RecoveryCode,
    ) -> Result<(), VaultError> {
        let old_vault_key = self.unlock_vault_key_recovery(old_recovery)?;
        let mut project_keys = Vec::with_capacity(self.projects.len());
        for project in &self.projects {
            project_keys.push(self.decrypt_project_key(&old_vault_key, project)?);
        }
        let owners = self.scan_grants(&old_vault_key).healthy;

        let new_vault_key = crypto::random_key();
        let new_recovery_salt = crypto::random_bytes::<SALT_LEN>();
        let new_encrypted_vault_key = encrypt(
            &new_unlock.unlock_key,
            &new_vault_key[..],
            &ad(
                &self.vault_id,
                None,
                None,
                crate::format::FIELD_VAULT_PASSWORD,
            ),
        )?;
        let new_recovery_key = new_recovery.key(&new_recovery_salt)?;
        let new_encrypted_vault_key_recovery = encrypt(
            &new_recovery_key,
            &new_vault_key[..],
            &ad(
                &self.vault_id,
                None,
                None,
                crate::format::FIELD_VAULT_RECOVERY,
            ),
        )?;
        let mut new_project_keys = Vec::with_capacity(self.projects.len());
        for (project, project_key) in self.projects.iter().zip(project_keys.iter()) {
            new_project_keys.push(encrypt(
                &new_vault_key,
                &project_key[..],
                &ad(
                    &self.vault_id,
                    Some(&project.id),
                    Some(&project.id),
                    crate::format::FIELD_PROJECT_KEY,
                ),
            )?);
        }
        let mut new_owner_copies = Vec::with_capacity(owners.len());
        for owner in &owners {
            let payload = grant_codec::encode_owner_payload(&owner.grant_key, &owner.details)
                .map_err(VaultError::Format)?;
            let owner_copy = encrypt(
                &new_vault_key,
                &payload,
                &grant_ad(
                    &self.vault_id,
                    &owner.project_id,
                    &owner.id,
                    crate::format::FIELD_GRANT_OWNER,
                ),
            )?;
            new_owner_copies.push((owner.id, owner_copy));
        }

        self.salt = new_salt;
        self.recovery_salt = new_recovery_salt;
        self.encrypted_vault_key = new_encrypted_vault_key;
        self.encrypted_vault_key_recovery = new_encrypted_vault_key_recovery;
        for (project, encrypted_key) in self.projects.iter_mut().zip(new_project_keys) {
            project.encrypted_key = encrypted_key;
        }
        for (id, owner_copy) in new_owner_copies {
            let record = self
                .grants
                .iter_mut()
                .find(|record| record.id == id)
                .ok_or(VaultError::GrantDamaged)?;
            record.owner_copy = owner_copy;
        }
        Ok(())
    }

    pub fn recover(
        &mut self,
        old_recovery: &RecoveryCode,
        new_password: &str,
        params: KdfParams,
        new_recovery: &RecoveryCode,
    ) -> Result<(), VaultError> {
        let (new_salt, prepared) = Self::prepare_new_password(new_password, params)?;
        self.recover_prepared(old_recovery, new_salt, &prepared, new_recovery)
    }

    pub fn relock_password(
        &mut self,
        vault_key: &[u8; KEY_LEN],
        new_salt: [u8; SALT_LEN],
        new_unlock: &PasswordUnlock,
    ) -> Result<(), VaultError> {
        let encrypted_vault_key = encrypt(
            &new_unlock.unlock_key,
            &vault_key[..],
            &ad(
                &self.vault_id,
                None,
                None,
                crate::format::FIELD_VAULT_PASSWORD,
            ),
        )?;
        self.salt = new_salt;
        self.encrypted_vault_key = encrypted_vault_key;
        Ok(())
    }

    pub fn change_password_stolen(
        &mut self,
        old_vault_key: &[u8; KEY_LEN],
        new_salt: [u8; SALT_LEN],
        new_unlock: &PasswordUnlock,
        new_recovery: &RecoveryCode,
    ) -> Result<StolenResult, VaultError> {
        let scan = self.scan_grants(old_vault_key);
        let mut removed_grants: Vec<RemovedGrant> = scan
            .healthy
            .iter()
            .map(|owner| RemovedGrant {
                name: owner.details.grant_name.clone(),
                project: owner.details.project_name.clone(),
            })
            .collect();
        removed_grants.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.project.cmp(&b.project)));
        let removed_ids: Vec<[u8; 16]> = self.grants.iter().map(|grant| grant.id).collect();
        let damaged_grants = scan.damaged.len();

        let new_vault_key = crypto::random_key();
        let new_recovery_salt = crypto::random_bytes::<SALT_LEN>();
        let new_encrypted_vault_key = encrypt(
            &new_unlock.unlock_key,
            &new_vault_key[..],
            &ad(
                &self.vault_id,
                None,
                None,
                crate::format::FIELD_VAULT_PASSWORD,
            ),
        )?;
        let new_recovery_key = new_recovery.key(&new_recovery_salt)?;
        let new_encrypted_vault_key_recovery = encrypt(
            &new_recovery_key,
            &new_vault_key[..],
            &ad(
                &self.vault_id,
                None,
                None,
                crate::format::FIELD_VAULT_RECOVERY,
            ),
        )?;
        let mut projects = Vec::with_capacity(self.projects.len());
        let mut stolen_projects = Vec::with_capacity(self.projects.len());
        for project in &self.projects {
            let old_project_key = self.decrypt_project_key(old_vault_key, project)?;
            let contents = self.decrypt_project_contents(project, &old_project_key)?;
            let new_project_key = crypto::random_key();
            let (encrypted_name, encrypted_key, secrets) = self.encrypt_project_contents(
                &project.id,
                &contents,
                &new_project_key,
                &new_vault_key,
            )?;
            let mut secret_names: Vec<String> = contents
                .secrets
                .iter()
                .map(|secret| display_secret_name(&secret.name, secret.deleted_at))
                .collect();
            secret_names.sort();
            projects.push(ProjectRecord {
                id: project.id,
                encrypted_name,
                encrypted_key,
                secrets,
            });
            stolen_projects.push(StolenProject {
                project_id: project.id,
                project_name: contents.name,
                old_project_key,
                new_project_key,
                secret_names,
            });
        }
        stolen_projects.sort_by(|a, b| a.project_name.cmp(&b.project_name));

        self.salt = new_salt;
        self.recovery_salt = new_recovery_salt;
        self.encrypted_vault_key = new_encrypted_vault_key;
        self.encrypted_vault_key_recovery = new_encrypted_vault_key_recovery;
        self.projects = projects;
        self.grants.clear();
        Ok(StolenResult {
            vault_id: self.vault_id,
            removed_ids,
            removed_grants,
            damaged_grants,
            projects: stolen_projects,
        })
    }
}
