use super::*;

#[test]
fn request_and_response_roundtrip_redacts_secrets() {
    let request = Request::Approve {
        project: "web".into(),
        password: Zeroizing::new(b"secret password".to_vec()),
        folder: Some("/tmp/project".into()),
        folder_text_shown: true,
        duration_secs: 120,
    };
    let encoded = encode_request(&request).unwrap();
    let decoded = decode_request(&encoded).unwrap();
    match decoded {
        Request::Approve {
            project,
            password,
            folder,
            folder_text_shown,
            duration_secs,
        } => {
            assert_eq!(project, "web");
            assert_eq!(&password[..], b"secret password");
            assert_eq!(folder.as_deref(), Some("/tmp/project"));
            assert!(folder_text_shown);
            assert_eq!(duration_secs, 120);
        }
        other => panic!("unexpected {other:?}"),
    }
    let debug = format!("{request:?}");
    assert!(!debug.contains("secret password"));

    let set = Request::Set {
        project: "default".into(),
        name: "API_KEY".into(),
        value: Zeroizing::new(b"fake value".to_vec()),
        replace: true,
        folder: None,
        dry_run: true,
    };
    match decode_request(&encode_request(&set).unwrap()).unwrap() {
        Request::Set {
            project,
            name,
            value,
            replace,
            folder,
            dry_run,
        } => {
            assert_eq!(project, "default");
            assert_eq!(name, "API_KEY");
            assert_eq!(&value[..], b"fake value");
            assert!(replace);
            assert!(folder.is_none());
            assert!(dry_run);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(!format!("{set:?}").contains("fake value"));

    let many = Request::GetMany {
        project: "default".into(),
        names: vec!["A".into(), "B".into()],
        folder: "/tmp/project".into(),
        program: "npm".into(),
    };
    match decode_request(&encode_request(&many).unwrap()).unwrap() {
        Request::GetMany {
            project,
            names,
            folder,
            program,
        } => {
            assert_eq!(project, "default");
            assert_eq!(names, vec!["A".to_owned(), "B".to_owned()]);
            assert_eq!(folder, "/tmp/project");
            assert_eq!(program, "npm");
        }
        other => panic!("unexpected {other:?}"),
    }

    for request in [
        Request::Folders {
            offset: 0,
            limit: 100,
        },
        Request::FolderStatus {
            folder: "/tmp/x".into(),
            project: "default".into(),
        },
        Request::FolderRemove {
            paths: vec!["/tmp/a".into(), "/tmp/b".into()],
        },
        Request::CheckAccess {
            project: "default".into(),
            folder: Some("/tmp/x".into()),
        },
    ] {
        let decoded = decode_request(&encode_request(&request).unwrap()).unwrap();
        assert_eq!(format!("{decoded:?}"), format!("{request:?}"));
    }

    let response = Response::Secret {
        project: "web".into(),
        value: Zeroizing::new(b"fake value".to_vec()),
    };
    let encoded = encode_response(&response).unwrap();
    let decoded = decode_response(&encoded).unwrap();
    match decoded {
        Response::Secret { project, value } => {
            assert_eq!(project, "web");
            assert_eq!(&value[..], b"fake value");
        }
        other => panic!("unexpected {other:?}"),
    }
    let debug = format!("{response:?}");
    assert!(!debug.contains("fake value"));

    let secrets = Response::Secrets(vec![("A".into(), Zeroizing::new(b"fake-value".to_vec()))]);
    match decode_response(&encode_response(&secrets).unwrap()).unwrap() {
        Response::Secrets(items) => {
            assert_eq!(items[0].0, "A");
            assert_eq!(&items[0].1[..], b"fake-value");
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(!format!("{secrets:?}").contains("fake-value"));
    match decode_response(
        &encode_response(&Response::Missing(vec!["A".into(), "B".into()])).unwrap(),
    )
    .unwrap()
    {
        Response::Missing(names) => assert_eq!(names, vec!["A".to_owned(), "B".to_owned()]),
        other => panic!("unexpected {other:?}"),
    }
    match decode_response(&encode_response(&Response::Names(vec!["X".into()])).unwrap()).unwrap() {
        Response::Names(names) => assert_eq!(names, vec!["X".to_owned()]),
        other => panic!("unexpected {other:?}"),
    }
    for response in [
        Response::FolderNotAllowed,
        Response::FolderNotAllowedYet,
        Response::FolderNotStored("full".into()),
        Response::FolderStatus(true),
        Response::FolderStatus(false),
        Response::Folders {
            entries: vec![("/tmp/a".into(), "work".into())],
            next: Some(100),
        },
        Response::FolderRemoved(vec![("/tmp/a".into(), "work".into())]),
    ] {
        let decoded = decode_response(&encode_response(&response).unwrap()).unwrap();
        assert_eq!(format!("{decoded:?}"), format!("{response:?}"));
    }
    let recover = Request::Recover {
        code: Zeroizing::new("OLD-CODE".into()),
        new_password: Zeroizing::new(b"new password".to_vec()),
        new_recovery_code: Zeroizing::new("NEW-CODE".into()),
    };
    match decode_request(&encode_request(&recover).unwrap()).unwrap() {
        Request::Recover {
            code,
            new_password,
            new_recovery_code,
        } => {
            assert_eq!(&*code, "OLD-CODE");
            assert_eq!(&new_password[..], b"new password");
            assert_eq!(&*new_recovery_code, "NEW-CODE");
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(!format!("{recover:?}").contains("new password"));
}

#[test]
fn grant_requests_and_responses_roundtrip_and_redact_keys() {
    let grant = GrantCredentials {
        id: [7u8; 16],
        key: Zeroizing::new([9u8; 32]),
    };
    let requests = [
        Request::CreateGrant {
            name: "agent-1".into(),
            project: "web".into(),
            write: true,
            expires_secs: Some(3600),
            password: Zeroizing::new(b"fake password".to_vec()),
        },
        Request::ListGrants {
            password: Zeroizing::new(b"fake password".to_vec()),
            offset: 100,
            limit: 50,
        },
        Request::RevokeGrant {
            name: "agent-1".into(),
            password: Zeroizing::new(b"fake password".to_vec()),
        },
        Request::RevokeDamaged {
            password: Zeroizing::new(b"fake password".to_vec()),
        },
        Request::DeleteSecret {
            project: "default".into(),
            name: "api_key".into(),
            folder: None,
        },
        Request::UndoSecret {
            project: "default".into(),
            name: "api_key".into(),
            to: Some(2),
            folder: None,
        },
        Request::HistorySecret {
            project: "default".into(),
            name: "api_key".into(),
            folder: None,
        },
        Request::Trash {
            project: "default".into(),
            folder: None,
        },
        Request::DeleteSecretForever {
            project: "default".into(),
            name: "api_key".into(),
            folder: None,
            password: Zeroizing::new(b"fake password".to_vec()),
        },
        Request::ChangePassword {
            old_password: Zeroizing::new(b"fake password".to_vec()),
            new_password: Zeroizing::new(b"fake password".to_vec()),
            new_recovery_code: Some(Zeroizing::new("CODE-1".into())),
        },
        Request::GrantDelete {
            grant: grant.clone(),
            grant_name: "agent".into(),
            project: Some("default".into()),
            name: "api_key".into(),
        },
        Request::GrantUndo {
            grant: grant.clone(),
            grant_name: "agent".into(),
            project: Some("default".into()),
            name: "api_key".into(),
            to: Some(2),
        },
        Request::GrantHistory {
            grant: grant.clone(),
            grant_name: "agent".into(),
            project: Some("default".into()),
            name: "api_key".into(),
        },
        Request::GrantTrash {
            grant: grant.clone(),
            grant_name: "agent".into(),
            project: Some("default".into()),
        },
        Request::GrantGet {
            grant: grant.clone(),
            grant_name: "agent".into(),
            project: Some("web".into()),
            name: "api_key".into(),
        },
        Request::GrantGetMany {
            grant: grant.clone(),
            grant_name: "agent".into(),
            project: None,
            names: vec!["api_key".into()],
            program: "npm".into(),
            folder: Some("C:\\fake".into()),
        },
        Request::GrantList {
            grant: grant.clone(),
            grant_name: "agent".into(),
            project: Some("default".into()),
        },
        Request::GrantSet {
            grant: grant.clone(),
            grant_name: "agent".into(),
            project: None,
            name: "api_key".into(),
            value: Zeroizing::new(b"fake secret value".to_vec()),
            replace: true,
        },
        Request::CheckPassword {
            password: Zeroizing::new(b"fake password".to_vec()),
        },
        Request::CheckRecoveryCode {
            code: Zeroizing::new("fake recovery code".into()),
        },
        Request::Activity {
            project: "default".into(),
            folder: Some("C:\\fake".into()),
            by: Some("agent".into()),
            limit: 20,
        },
        Request::Restore {
            source: "C:\\fake\\backup.akcbak".into(),
            auth: RestoreAuth::Password(Zeroizing::new(b"fake password".to_vec())),
            expected_sha256: [0u8; 32],
        },
        Request::Restore {
            source: "C:\\fake\\backup.akcbak".into(),
            auth: RestoreAuth::RecoveryCode(Zeroizing::new("fake recovery code".into())),
            expected_sha256: [0u8; 32],
        },
        Request::InspectBackup {
            source: "C:\\fake\\backup.akcbak".into(),
        },
        Request::BackupStatus,
        Request::BackupNow,
        Request::BackupSetFolder {
            folder: Some("C:\\fake".into()),
        },
    ];
    for request in requests {
        let debug = format!("{request:?}");
        assert!(!debug.contains("fake password"));
        assert!(!debug.contains("fake secret value"));
        assert!(!debug.contains('9'));
        let decoded = decode_request(&encode_request(&request).unwrap()).unwrap();
        assert_eq!(format!("{decoded:?}"), debug);
    }
    let rows = vec![
        GrantRow {
            name: "agent-1".into(),
            project: "web".into(),
            write: true,
            expires_at: Some(12345),
            last_used: Some(1000),
        },
        GrantRow {
            name: "agent-2".into(),
            project: "default".into(),
            write: false,
            expires_at: None,
            last_used: None,
        },
    ];
    let responses = [
        Response::Status {
            items: vec![("default".into(), 10)],
            activity_missing: true,
        },
        Response::Locked(2),
        Response::Recovered {
            grants_left: 1,
            warnings: vec!["activity log: fake".into()],
        },
        Response::Grants {
            rows,
            next: Some(50),
            damaged: 2,
        },
        Response::GrantRevoked {
            project: "web".into(),
            secret_names: vec!["api_key".into()],
            secret_total: 2,
            warnings: vec!["could not update folders".into()],
        },
        Response::GrantDamagedRevoked {
            removed: 2,
            projects: vec![ProjectSecrets {
                project: "web".into(),
                secret_names: vec!["api_key".into()],
                secret_total: 3,
            }],
            projects_total: 4,
            warnings: vec!["could not delete a grant file".into()],
        },
        Response::SecretsDeleted {
            project: "default".into(),
            names: vec!["old_secret".into()],
        },
        Response::Deleted {
            project: "default".into(),
            name: "api_key".into(),
        },
        Response::ForeverDeleted {
            project: "default".into(),
            name: "api_key".into(),
        },
        Response::UndoneDeleted {
            project: "default".into(),
            name: "api_key".into(),
            version: 2,
        },
        Response::UndoneVersion {
            project: "default".into(),
            name: "api_key".into(),
            restored_from: 1,
            new_version: 4,
            replaced_version: 3,
        },
        Response::History {
            project: "default".into(),
            name: "api_key".into(),
            current_version: 3,
            deleted_at: None,
            versions: vec![(1, 100), (2, 200)],
        },
        Response::History {
            project: "default".into(),
            name: "api_key".into(),
            current_version: 3,
            deleted_at: Some(1000),
            versions: vec![(1, 100), (2, 200)],
        },
        Response::SetUnchanged {
            project: "default".into(),
        },
        Response::Activity {
            project: "default".into(),
            entries: vec![ActivityRow {
                when: 1000,
                who: "grant agent".into(),
                what: "run npm".into(),
                secrets: vec!["api_key".into()],
                secrets_omitted: 3,
                folder: Some("C:\\fake".into()),
            }],
            damaged: false,
            missing: true,
            changed: false,
        },
        Response::BackupChecked {
            projects: 2,
            damaged_values: 3,
            sha256: [7u8; 32],
            file_date: 1_767_225_600,
        },
        Response::Approved {
            damaged_values: 2,
            damaged_projects: 1,
        },
        Response::PasswordChanged {
            warnings: vec!["activity log: fake".into()],
        },
        Response::Trash {
            project: "default".into(),
            entries: vec![TrashItem {
                name: "old_secret".into(),
                deleted_at: 1000,
                days_left: 29,
            }],
        },
        Response::PasswordStolen {
            removed_grants: vec!["agent (default)".into()],
            removed_grants_total: 2,
            projects: vec![ProjectSecrets {
                project: "default".into(),
                secret_names: vec!["api_key".into()],
                secret_total: 2,
            }],
            projects_total: 3,
            warnings: vec!["could not delete a grant file".into()],
        },
        Response::SetSaved { replaced: true },
        Response::GrantMissing {
            project: "web".into(),
            names: vec!["missing".into()],
        },
        Response::GrantNames {
            project: "web".into(),
            names: vec!["api_key".into()],
        },
        Response::GrantSaved {
            project: "web".into(),
            replaced: true,
        },
        Response::GrantExists {
            project: "web".into(),
        },
        Response::GrantProjectMismatch {
            grant_project: "web".into(),
            requested: "default".into(),
        },
        Response::GrantUnknown,
        Response::GrantDamaged,
        Response::GrantExpired,
        Response::GrantReadOnly,
        Response::NotFound("secret not found".into()),
        Response::Stopping,
        Response::LockedWait {
            grants_left: 3,
            wait_secs: 12,
        },
        Response::OtherVersion {
            version: "7.0.0".into(),
        },
    ];
    for response in responses {
        let decoded = decode_response(&encode_response(&response).unwrap()).unwrap();
        assert_eq!(format!("{decoded:?}"), format!("{response:?}"));
    }
}

#[test]
fn backup_status_and_done_roundtrip() {
    let responses = vec![
        Response::BackupStatus(Box::new(BackupStatusInfo {
            local_dir: "C:\\state\\backups".into(),
            local_newest: Some(BackupFileInfo {
                name: "vault-2026-01-01.akcbak".into(),
                modified: 1_767_225_600,
                size: 1234,
            }),
            chosen: Some("C:\\usb".into()),
            chosen_newest: None,
            missing_since: Some(1_767_225_700),
            failure_target: Some("chosen".into()),
            failure_when: 1_767_225_800,
            failure_message: "disk full".into(),
            settings_unreadable: false,
            advice: true,
            any_chosen_folder: Some("C:\\usb".into()),
        })),
        Response::BackupStatus(Box::new(BackupStatusInfo {
            local_dir: "C:\\state\\backups".into(),
            local_newest: Some(BackupFileInfo {
                name: "vault-2026-01-01.akcbak".into(),
                modified: 1_767_225_600,
                size: 1234,
            }),
            chosen: Some("C:\\usb".into()),
            chosen_newest: Some(BackupFileInfo {
                name: "akc-12345678-2026-01-01.akcbak".into(),
                modified: 1_767_225_600,
                size: 1234,
            }),
            missing_since: None,
            failure_target: None,
            failure_when: 0,
            failure_message: String::new(),
            settings_unreadable: false,
            advice: false,
            any_chosen_folder: Some("C:\\usb".into()),
        })),
        Response::BackupDone {
            local: Some("path".into()),
            local_error: None,
            chosen: None,
            chosen_error: Some("missing".into()),
            chosen_not_finished: Some("C:\\slow".into()),
        },
        Response::Restored {
            missing_grants: vec!["agent".into()],
        },
        Response::BackupChecked {
            projects: 2,
            damaged_values: 0,
            sha256: [3u8; 32],
            file_date: 1_767_225_600,
        },
    ];
    for response in responses {
        let encoded = encode_response(&response).unwrap();
        let decoded = decode_response(&encoded).unwrap();
        assert_eq!(format!("{decoded:?}"), format!("{response:?}"));
    }
}

#[test]
fn frozen_wire_bytes_and_version_prefix() {
    // These bytes must never change: every akc version must understand them.
    assert_eq!(encode_request(&Request::Lock).unwrap().as_slice(), &[4]);
    assert_eq!(
        encode_response(&Response::Locked(7)).unwrap().as_slice(),
        &[18, 0, 0, 0, 7]
    );
    assert_eq!(
        encode_response(&Response::LockedWait {
            grants_left: 3,
            wait_secs: 12,
        })
        .unwrap()
        .as_slice(),
        &[52, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 12]
    );
    assert_eq!(
        encode_response(&Response::OtherVersion {
            version: "7.0.0".into(),
        })
        .unwrap()
        .as_slice(),
        &[49, 0, 0, 0, 5, b'7', b'.', b'0', b'.', b'0']
    );
    assert!(matches!(decode_request(&[4]).unwrap(), Request::Lock));
    assert!(matches!(
        decode_response(&[18, 0, 0, 0, 7]).unwrap(),
        Response::Locked(7)
    ));
    match decode_response(&[52, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 12]).unwrap() {
        Response::LockedWait {
            grants_left: 3,
            wait_secs: 12,
        } => {}
        other => panic!("unexpected {other:?}"),
    }
    match decode_response(&[49, 0, 0, 0, 5, b'7', b'.', b'0', b'.', b'0']).unwrap() {
        Response::OtherVersion { version } => assert_eq!(version, "7.0.0"),
        other => panic!("unexpected {other:?}"),
    }

    let versioned = encode_versioned_request(&Request::Status).unwrap();
    let mut expected = env!("CARGO_PKG_VERSION").as_bytes().to_vec();
    expected.push(0);
    expected.push(3);
    assert_eq!(versioned.as_slice(), expected.as_slice());
    let other = encode_versioned_request(&Request::Lock).unwrap();
    assert_eq!(&other[..expected.len() - 1], {
        let mut prefix = env!("CARGO_PKG_VERSION").as_bytes().to_vec();
        prefix.push(0);
        prefix
    });
    assert_eq!(other.last(), Some(&4));

    let mut wrong = b"0.0.1\0".to_vec();
    wrong.push(3);
    assert!(matches!(
        decode_request_envelope(&wrong).unwrap(),
        IncomingRequest::OtherVersion
    ));
    assert!(decode_request(&wrong).is_err());
}

#[test]
fn malformed_messages_are_rejected() {
    assert!(decode_request(&[]).is_err());
    assert!(decode_request(&[255]).is_err());
    assert!(decode_request(&[1, 0, 0, 0, 10, b'w']).is_err());
    assert!(decode_request(&[3, 0]).is_err());
    assert!(decode_request(&[2, 0, 0, 0, 1, b'w']).is_err());
    assert!(decode_response(&[255]).is_err());
    assert!(decode_response(&[2, 255, 255, 255, 255]).is_err());
    assert!(decode_response(&[6, 255, 255, 255, 255]).is_err());
    assert!(decode_response(&[8, 255, 255, 255, 255]).is_err());
}
