use super::*;

impl Vault {
    pub fn add_grant(
        &mut self,
        vault_key: &[u8; KEY_LEN],
        new_grant: NewGrant<'_>,
    ) -> Result<(), VaultError> {
        let grant_id = new_grant.credentials.id;
        if !grant_codec::valid_grant_name(new_grant.name) {
            return Err(VaultError::Format("invalid grant name"));
        }
        if self.grants.iter().any(|grant| grant.id == grant_id) {
            return Err(VaultError::Format("duplicate grant id"));
        }
        let scan = self.scan_grants(vault_key);
        if scan
            .healthy
            .iter()
            .any(|owner| owner.details.grant_name == new_grant.name)
        {
            return Err(VaultError::GrantNameExists);
        }
        let opened = match self.find_project(vault_key, new_grant.project)? {
            ProjectLookup::Found(opened) => opened,
            ProjectLookup::Missing { damaged_projects } if damaged_projects > 0 => {
                return Err(VaultError::NoReadableProject(damaged_projects));
            }
            ProjectLookup::Missing { .. } => return Err(VaultError::UnknownProject),
        };
        let details = GrantDetails {
            project_key: Zeroizing::new(*opened.key),
            project_name: new_grant.project.to_owned(),
            grant_name: new_grant.name.to_owned(),
            write: new_grant.write,
            created: new_grant.created,
            expires_at: new_grant.expires_at,
        };
        let box_key = derive_grant_box_key(&new_grant.credentials.key)?;
        let details_bytes = grant_codec::encode_details(&details).map_err(VaultError::Format)?;
        let grant_box = encrypt(
            &box_key,
            &details_bytes,
            &grant_ad(
                &self.vault_id,
                &opened.id,
                &grant_id,
                crate::format::FIELD_GRANT_BOX,
            ),
        )?;
        let owner_payload = grant_codec::encode_owner_payload(&new_grant.credentials.key, &details)
            .map_err(VaultError::Format)?;
        let owner_copy = encrypt(
            vault_key,
            &owner_payload,
            &grant_ad(
                &self.vault_id,
                &opened.id,
                &grant_id,
                crate::format::FIELD_GRANT_OWNER,
            ),
        )?;
        self.grants.push(GrantRecord {
            id: grant_id,
            project_id: opened.id,
            grant_box,
            owner_copy,
        });
        Ok(())
    }

    pub fn open_grant_box(
        &self,
        credentials: &GrantCredentials,
    ) -> Result<OpenedGrant, VaultError> {
        let record = self
            .grants
            .iter()
            .find(|grant| grant.id == credentials.id)
            .ok_or(VaultError::GrantUnknown)?;
        let box_key =
            derive_grant_box_key(&credentials.key).map_err(|_| VaultError::GrantDamaged)?;
        let plaintext = crypto::decrypt(
            &box_key,
            &record.grant_box,
            &grant_ad(
                &self.vault_id,
                &record.project_id,
                &record.id,
                crate::format::FIELD_GRANT_BOX,
            ),
        )
        .map_err(|_| VaultError::GrantDamaged)?;
        let details =
            grant_codec::decode_details(&plaintext).map_err(|_| VaultError::GrantDamaged)?;
        Ok(OpenedGrant {
            id: record.id,
            project_id: record.project_id,
            details,
        })
    }

    pub(super) fn open_healthy_owner(
        &self,
        vault_key: &[u8; KEY_LEN],
        record: &GrantRecord,
    ) -> Option<GrantOwner> {
        let owner_plain = crypto::decrypt(
            vault_key,
            &record.owner_copy,
            &grant_ad(
                &self.vault_id,
                &record.project_id,
                &record.id,
                crate::format::FIELD_GRANT_OWNER,
            ),
        )
        .ok()?;
        let (grant_key, details) = grant_codec::decode_owner_payload(&owner_plain).ok()?;
        let box_key = derive_grant_box_key(&grant_key).ok()?;
        let box_plain = crypto::decrypt(
            &box_key,
            &record.grant_box,
            &grant_ad(
                &self.vault_id,
                &record.project_id,
                &record.id,
                crate::format::FIELD_GRANT_BOX,
            ),
        )
        .ok()?;
        let box_details = grant_codec::decode_details(&box_plain).ok()?;
        if box_details != details {
            return None;
        }
        let project = self
            .projects
            .iter()
            .find(|project| project.id == record.project_id)?;
        let project_key = decrypt_key(
            vault_key,
            &project.encrypted_key,
            &ad(
                &self.vault_id,
                Some(&project.id),
                Some(&project.id),
                crate::format::FIELD_PROJECT_KEY,
            ),
        )
        .ok()?;
        if *project_key != *details.project_key {
            return None;
        }
        let project_name = decrypt_name(
            &project_key,
            &project.encrypted_name,
            &ad(
                &self.vault_id,
                Some(&project.id),
                Some(&project.id),
                crate::format::FIELD_PROJECT_NAME,
            ),
            "invalid project name",
        )
        .ok()?;
        if project_name != details.project_name {
            return None;
        }
        Some(GrantOwner {
            id: record.id,
            project_id: record.project_id,
            grant_key,
            details,
        })
    }

    pub fn scan_grants(&self, vault_key: &[u8; KEY_LEN]) -> GrantScan {
        let mut healthy = Vec::with_capacity(self.grants.len());
        let mut damaged = Vec::new();
        for record in &self.grants {
            match self.open_healthy_owner(vault_key, record) {
                Some(owner) => healthy.push(owner),
                None => damaged.push(DamagedGrant {
                    id: record.id,
                    project_id: record.project_id,
                }),
            }
        }
        GrantScan { healthy, damaged }
    }

    pub fn list_grants(&self, vault_key: &[u8; KEY_LEN]) -> GrantList {
        let scan = self.scan_grants(vault_key);
        let mut grants: Vec<GrantSummary> = scan
            .healthy
            .into_iter()
            .map(|owner| GrantSummary {
                name: owner.details.grant_name,
                project: owner.details.project_name,
                write: owner.details.write,
                expires_at: owner.details.expires_at,
            })
            .collect();
        grants.sort_by(|a, b| a.name.cmp(&b.name));
        GrantList {
            grants,
            damaged: scan.damaged.len(),
        }
    }

    pub(super) fn apply_grant_updates(
        &mut self,
        updates: Vec<([u8; 16], Vec<u8>, Vec<u8>)>,
    ) -> Result<(), VaultError> {
        for (id, grant_box, owner_copy) in updates {
            let record = self
                .grants
                .iter_mut()
                .find(|record| record.id == id)
                .ok_or(VaultError::GrantDamaged)?;
            record.grant_box = grant_box;
            record.owner_copy = owner_copy;
        }
        Ok(())
    }

    pub fn revoke_grant(
        &mut self,
        vault_key: &[u8; KEY_LEN],
        grant_name: &str,
    ) -> Result<RevokedGrant, VaultError> {
        let scan = self.scan_grants(vault_key);
        let target = match scan
            .healthy
            .iter()
            .find(|owner| owner.details.grant_name == grant_name)
        {
            Some(owner) => owner.clone(),
            None if !scan.damaged.is_empty() => return Err(VaultError::GrantUnknownDamaged),
            None => return Err(VaultError::UnknownGrant),
        };
        let project_index = self
            .projects
            .iter()
            .position(|project| project.id == target.project_id)
            .ok_or(VaultError::GrantDamaged)?;
        let rekey = self.prepare_project_rekey(vault_key, project_index, &scan.healthy)?;
        let extra_removed_ids: Vec<[u8; 16]> = scan
            .damaged
            .iter()
            .filter(|grant| grant.project_id == target.project_id)
            .map(|grant| grant.id)
            .collect();
        let PreparedRekey {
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
        } = rekey;
        self.apply_grant_updates(grant_updates)?;
        self.grants
            .retain(|record| record.id != target.id && !extra_removed_ids.contains(&record.id));
        let project = &mut self.projects[project_index];
        project.encrypted_name = new_encrypted_name;
        project.encrypted_key = new_encrypted_key;
        project.secrets = new_secrets;
        Ok(RevokedGrant {
            grant_id: target.id,
            extra_removed_ids,
            project_id,
            project_name,
            old_project_key,
            new_project_key,
            vault_id: self.vault_id,
            secret_names,
        })
    }

    pub fn revoke_damaged(
        &mut self,
        vault_key: &[u8; KEY_LEN],
    ) -> Result<RevokedDamaged, VaultError> {
        let scan = self.scan_grants(vault_key);
        if scan.damaged.is_empty() {
            return Ok(RevokedDamaged {
                vault_id: self.vault_id,
                removed_ids: Vec::new(),
                projects: Vec::new(),
            });
        }
        let mut project_ids: Vec<[u8; 16]> =
            scan.damaged.iter().map(|grant| grant.project_id).collect();
        project_ids.sort();
        project_ids.dedup();
        let mut rekeys = Vec::new();
        for project_id in project_ids {
            if let Some(index) = self
                .projects
                .iter()
                .position(|project| project.id == project_id)
            {
                rekeys.push(self.prepare_project_rekey(vault_key, index, &scan.healthy)?);
            }
        }
        for rekey in &rekeys {
            for (id, grant_box, owner_copy) in &rekey.grant_updates {
                if let Some(record) = self.grants.iter_mut().find(|record| record.id == *id) {
                    record.grant_box = grant_box.clone();
                    record.owner_copy = owner_copy.clone();
                }
            }
        }
        let removed_ids: Vec<[u8; 16]> = scan.damaged.iter().map(|grant| grant.id).collect();
        self.grants
            .retain(|record| !removed_ids.contains(&record.id));
        let mut projects = Vec::with_capacity(rekeys.len());
        for rekey in rekeys {
            let project = &mut self.projects[rekey.project_index];
            project.encrypted_name = rekey.new_encrypted_name;
            project.encrypted_key = rekey.new_encrypted_key;
            project.secrets = rekey.new_secrets;
            projects.push(RevokedDamagedProject {
                project_id: rekey.project_id,
                project_name: rekey.project_name,
                old_project_key: rekey.old_project_key,
                new_project_key: rekey.new_project_key,
                secret_names: rekey.secret_names,
            });
        }
        projects.sort_by(|a, b| a.project_name.cmp(&b.project_name));
        Ok(RevokedDamaged {
            vault_id: self.vault_id,
            removed_ids,
            projects,
        })
    }
}
