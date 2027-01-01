use super::*;

impl Vault {
    pub fn to_bytes(&self) -> Result<Vec<u8>, VaultError> {
        if self.projects.len() > MAX_ITEMS {
            return Err(VaultError::Limit(
                "too many projects in the vault (limit is 4096)",
            ));
        }
        if self.grants.len() > MAX_ITEMS {
            return Err(VaultError::Limit(
                "too many grants in the vault (limit is 4096)",
            ));
        }
        for project in &self.projects {
            if project.secrets.len() > MAX_ITEMS {
                return Err(VaultError::Limit(
                    "too many secrets in a project (limit is 4096)",
                ));
            }
            for secret in &project.secrets {
                if secret.versions.len() > MAX_VERSIONS {
                    return Err(VaultError::Limit(
                        "too many old versions for a secret (limit is 20)",
                    ));
                }
            }
        }
        let mut out = Vec::new();
        out.extend_from_slice(crate::format::VAULT_MAGIC);
        out.extend_from_slice(&self.vault_id);
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.recovery_salt);
        push_bytes(&mut out, &self.encrypted_vault_key);
        push_bytes(&mut out, &self.encrypted_vault_key_recovery);
        push_u32(&mut out, self.projects.len())?;
        for project in &self.projects {
            out.extend_from_slice(&project.id);
            push_bytes(&mut out, &project.encrypted_name);
            push_bytes(&mut out, &project.encrypted_key);
            push_u32(&mut out, project.secrets.len())?;
            for secret in &project.secrets {
                out.extend_from_slice(&secret.id);
                push_bytes(&mut out, &secret.encrypted_name);
                out.extend_from_slice(&secret.current_version.to_be_bytes());
                match secret.deleted_at {
                    Some(timestamp) => {
                        out.push(1);
                        out.extend_from_slice(&timestamp.to_be_bytes());
                    }
                    None => {
                        out.push(0);
                        out.extend_from_slice(&0u64.to_be_bytes());
                    }
                }
                push_bytes(&mut out, &secret.encrypted_value);
                push_u32(&mut out, secret.versions.len())?;
                for version in &secret.versions {
                    out.extend_from_slice(&version.number.to_be_bytes());
                    out.extend_from_slice(&version.replaced_at.to_be_bytes());
                    push_bytes(&mut out, &version.encrypted_value);
                }
            }
        }
        push_u32(&mut out, self.grants.len())?;
        for grant in &self.grants {
            out.extend_from_slice(&grant.id);
            out.extend_from_slice(&grant.project_id);
            push_bytes(&mut out, &grant.grant_box);
            push_bytes(&mut out, &grant.owner_copy);
        }
        if out.len() > MAX_VAULT_SIZE {
            return Err(VaultError::Limit(
                "the vault file would be too large (limit is 16 MiB)",
            ));
        }
        Ok(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() > MAX_VAULT_SIZE {
            return Err(VaultError::Format("file too large"));
        }
        let mut reader = Reader::new(bytes);
        let magic = reader.take(8)?;
        if magic != crate::format::VAULT_MAGIC {
            if magic.starts_with(crate::format::PROTOTYPE_VAULT_PREFIX) {
                return Err(VaultError::PrototypeFormat);
            }
            if magic.starts_with(crate::format::VAULT_MAGIC_PREFIX)
                && magic[4].is_ascii_digit()
                && magic[4] > b'1'
            {
                return Err(VaultError::NewerFormat);
            }
            return Err(VaultError::Format("bad magic"));
        }
        let vault_id = reader.id()?;
        let salt_slice = reader.take(SALT_LEN)?;
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(salt_slice);
        let recovery_slice = reader.take(SALT_LEN)?;
        let mut recovery_salt = [0u8; SALT_LEN];
        recovery_salt.copy_from_slice(recovery_slice);
        let encrypted_vault_key = reader.bytes()?.to_vec();
        let encrypted_vault_key_recovery = reader.bytes()?.to_vec();
        let project_count = reader.count()?;
        let mut projects = Vec::with_capacity(project_count);
        for _ in 0..project_count {
            let id = reader.id()?;
            let encrypted_name = reader.bytes()?.to_vec();
            let encrypted_key = reader.bytes()?.to_vec();
            let secret_count = reader.count()?;
            let mut secrets = Vec::with_capacity(secret_count);
            for _ in 0..secret_count {
                let secret_id = reader.id()?;
                let encrypted_name = reader.bytes()?.to_vec();
                let current_version = reader.u32()?;
                if current_version == 0 {
                    return Err(VaultError::Format("invalid secret version"));
                }
                let deleted = match reader.u8()? {
                    0 => {
                        if reader.u64()? != 0 {
                            return Err(VaultError::Format("invalid deleted time"));
                        }
                        None
                    }
                    1 => Some(reader.u64()?),
                    _ => return Err(VaultError::Format("invalid deleted time")),
                };
                let encrypted_value = reader.bytes()?.to_vec();
                let version_count = reader.count()?;
                if version_count > MAX_VERSIONS {
                    return Err(VaultError::Format("too many secret versions"));
                }
                let mut versions = Vec::with_capacity(version_count);
                let mut previous = 0u32;
                for _ in 0..version_count {
                    let number = reader.u32()?;
                    if number == 0 || number >= current_version || number <= previous {
                        return Err(VaultError::Format("invalid secret version number"));
                    }
                    previous = number;
                    let replaced_at = reader.u64()?;
                    let encrypted_value = reader.bytes()?.to_vec();
                    versions.push(SecretVersion {
                        number,
                        replaced_at,
                        encrypted_value,
                    });
                }
                secrets.push(SecretRecord {
                    id: secret_id,
                    encrypted_name,
                    current_version,
                    encrypted_value,
                    deleted_at: deleted,
                    versions,
                });
            }
            projects.push(ProjectRecord {
                id,
                encrypted_name,
                encrypted_key,
                secrets,
            });
        }
        let grant_count = reader.count()?;
        let mut grants = Vec::with_capacity(grant_count.min(256));
        for _ in 0..grant_count {
            let id = reader.id()?;
            let project_id = reader.id()?;
            let grant_box = reader.blob(MAX_GRANT_BLOB)?.to_vec();
            let owner_copy = reader.blob(MAX_GRANT_BLOB)?.to_vec();
            if grant_box.is_empty() || owner_copy.is_empty() {
                return Err(VaultError::Format("empty grant data"));
            }
            grants.push(GrantRecord {
                id,
                project_id,
                grant_box,
                owner_copy,
            });
        }
        if !reader.is_empty() {
            return Err(VaultError::Format("trailing bytes"));
        }
        Ok(Self {
            vault_id,
            salt,
            recovery_salt,
            encrypted_vault_key,
            encrypted_vault_key_recovery,
            projects,
            grants,
        })
    }

    pub fn load(path: &Path) -> Result<Self, VaultError> {
        let bytes = fs::read(path)?;
        Self::from_bytes(&bytes)
    }

    pub fn save_new(&self, path: &Path) -> Result<(), VaultError> {
        if path.exists() {
            return Err(VaultError::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "vault already exists",
            )));
        }
        self.save_atomic(path)
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), VaultError> {
        let bytes = self.to_bytes()?;
        crate::atomic::write_atomic(path, &bytes)?;
        Ok(())
    }
}

fn push_u32(out: &mut Vec<u8>, value: usize) -> Result<(), VaultError> {
    let value = u32::try_from(value).map_err(|_| VaultError::Format("value too large"))?;
    out.extend_from_slice(&value.to_be_bytes());
    Ok(())
}

fn push_bytes(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], VaultError> {
        if self.bytes.len() < len {
            return Err(VaultError::Format("truncated"));
        }
        let (head, tail) = self.bytes.split_at(len);
        self.bytes = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, VaultError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, VaultError> {
        let bytes = self.take(4)?;
        let mut arr = [0u8; 4];
        arr.copy_from_slice(bytes);
        Ok(u32::from_be_bytes(arr))
    }

    fn u64(&mut self) -> Result<u64, VaultError> {
        let bytes = self.take(8)?;
        let mut arr = [0u8; 8];
        arr.copy_from_slice(bytes);
        Ok(u64::from_be_bytes(arr))
    }

    fn count(&mut self) -> Result<usize, VaultError> {
        let n = self.u32()? as usize;
        if n > MAX_ITEMS {
            return Err(VaultError::Format("too many items"));
        }
        Ok(n)
    }

    fn id(&mut self) -> Result<[u8; 16], VaultError> {
        let bytes = self.take(16)?;
        let mut id = [0u8; 16];
        id.copy_from_slice(bytes);
        Ok(id)
    }

    fn bytes(&mut self) -> Result<&'a [u8], VaultError> {
        self.blob(MAX_VAULT_SIZE)
    }

    fn blob(&mut self, max: usize) -> Result<&'a [u8], VaultError> {
        let len = self.u32()? as usize;
        if len > max {
            return Err(VaultError::Format("field too large"));
        }
        self.take(len)
    }

    fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
}
