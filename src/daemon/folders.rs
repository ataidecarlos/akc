use super::*;

impl DaemonState {
    pub(super) fn check_folder(
        &self,
        vault: &Vault,
        approved: &ApprovedProject,
        project: &str,
        folder: Option<&str>,
        secrets: &[&str],
    ) -> Result<(), Response> {
        let Some(folder) = folder else {
            return Ok(());
        };
        self.check_folder_for_key(
            vault,
            &approved.id,
            &approved.key,
            project,
            Some(folder),
            secrets,
        )
    }

    pub(super) fn check_folder_for_key(
        &self,
        vault: &Vault,
        project_id: &[u8; 16],
        project_key: &[u8; crypto::KEY_LEN],
        project: &str,
        folder: Option<&str>,
        secrets: &[&str],
    ) -> Result<(), Response> {
        let Some(folder) = folder else {
            return Ok(());
        };
        let store = match FolderStore::load(&self.state_dir) {
            Ok(store) => store,
            Err(error) => return Err(Response::Error(error.to_string())),
        };
        if store.is_allowed(project_key, &vault.vault_id, project_id, project, folder) {
            Ok(())
        } else {
            self.log_event(
                &vault.vault_id,
                project_id,
                project_key,
                Actor::You,
                "refused: folder not allowed",
                secrets,
                Some(folder),
            );
            Err(Response::FolderNotAllowed)
        }
    }

    pub(super) fn check_access(&self, project: &str, folder: Option<&str>) -> Response {
        let _read = self.gate_read();
        let Some(approved) = self.approvals.get_approval(project, self.clock.as_ref()) else {
            return Response::NotApproved;
        };
        let vault = match self.load_vault() {
            Ok(vault) => vault,
            Err(message) => return Response::Error(message),
        };
        match self.check_folder(&vault, &approved, project, folder, &[]) {
            Ok(()) => Response::Ok,
            Err(response) => response,
        }
    }

    pub(super) fn folder_status(&self, folder: &str, project: &str) -> Response {
        let _read = self.gate_read();
        let store = match FolderStore::load(&self.state_dir) {
            Ok(store) => store,
            Err(error) => return Response::Error(error.to_string()),
        };
        Response::FolderStatus(store.contains_raw(folder, project))
    }

    pub(super) fn list_folders(&self, offset: u32, limit: u32) -> Response {
        let _read = self.gate_read();
        let store = match FolderStore::load(&self.state_dir) {
            Ok(store) => store,
            Err(error) => return Response::Error(error.to_string()),
        };
        let mut all: Vec<(String, String)> = store
            .entries
            .into_iter()
            .map(|entry| (entry.path, entry.project))
            .collect();
        all.sort();
        let start = offset as usize;
        if start >= all.len() {
            return Response::Folders {
                entries: Vec::new(),
                next: None,
            };
        }
        let limit = (limit as usize).clamp(1, 200);
        let end = (start + limit).min(all.len());
        let next = if end < all.len() {
            Some(u32::try_from(end).unwrap_or(u32::MAX))
        } else {
            None
        };
        Response::Folders {
            entries: all[start..end].to_vec(),
            next,
        }
    }

    pub(super) fn remove_folders(&self, paths: &[String]) -> Response {
        let _write = self.gate_write();
        let mut store = match FolderStore::load(&self.state_dir) {
            Ok(store) => store,
            Err(error) => return Response::Error(error.to_string()),
        };
        let removed = store.remove_paths(paths);
        if !removed.is_empty() && store.save(&self.state_dir).is_err() {
            return Response::Error(
                "could not save the folder permissions; nothing was changed".into(),
            );
        }
        Response::FolderRemoved(removed)
    }
}
