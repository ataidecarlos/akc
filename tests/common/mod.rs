#![allow(dead_code, unused_imports)]

pub use std::ffi::{OsStr, OsString};
pub use std::fs;
pub use std::io::{BufRead, BufReader, Read, Write};
pub use std::path::{Path, PathBuf};
pub use std::process::{Command, Output, Stdio};
pub use std::sync::{Arc, Barrier, Mutex, OnceLock};
pub use std::thread;
pub use std::time::{Duration, Instant};

pub use akc::crypto::{self, KdfParams};
pub use akc::folders;
pub use akc::grants;
pub use akc::password;
pub use akc::protocol::{Request, Response};
pub use akc::recovery::RecoveryCode;
pub use akc::vault::{GrantRecord, SecretRecord, Vault};
pub use hkdf::Hkdf;
pub use portable_pty::{Child as PtyChild, CommandBuilder, MasterPty, PtySize, native_pty_system};
pub use sha2::Sha256;
pub use tempfile::TempDir;
pub use zeroize::Zeroizing;

mod env;
mod fixtures;
mod helpers;
mod pty;
pub use env::*;
pub use fixtures::*;
pub use helpers::*;
pub use pty::*;
