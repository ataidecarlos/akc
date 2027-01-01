use super::*;

pub(super) fn no_project_file_message() -> i32 {
    eprintln!("Error: no .akc.toml found in this folder or its parents. Nothing was started.");
    eprintln!();
    eprintln!(
        "Create .akc.toml next to your project that lists the environment variables and secret names:"
    );
    eprintln!();
    eprintln!("    project = \"default\"");
    eprintln!("    [env]");
    eprintln!("    GITHUB_TOKEN = \"GITHUB_TOKEN\"");
    eprintln!();
    eprintln!("Then run: {BIN_NAME} run -- <command>");
    1
}

#[cfg(unix)]
struct SigintGuard {
    previous: libc::sighandler_t,
}

#[cfg(unix)]
impl SigintGuard {
    fn new() -> Self {
        // SAFETY: signal is async-signal-safe and we only install SIG_IGN.
        let previous = unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
        Self { previous }
    }
}

#[cfg(unix)]
impl Drop for SigintGuard {
    fn drop(&mut self) {
        // SAFETY: restores the previous SIGINT handler.
        unsafe {
            libc::signal(libc::SIGINT, self.previous);
        }
    }
}

#[cfg(unix)]
pub(super) fn prepare_child(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    // SAFETY: pre_exec only calls async-signal-safe signal().
    unsafe {
        command.pre_exec(|| {
            libc::signal(libc::SIGINT, libc::SIG_DFL);
            Ok(())
        });
    }
}

#[cfg(windows)]
pub(super) fn prepare_child(_command: &mut Command) {}

#[cfg(windows)]
unsafe extern "system" fn ignore_ctrl_c(ctrl_type: u32) -> i32 {
    use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT};
    if ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT {
        1
    } else {
        0
    }
}

#[cfg(windows)]
struct CtrlCGuard;

#[cfg(windows)]
impl CtrlCGuard {
    fn new() -> Self {
        // SAFETY: the handler has no preconditions and stays valid for the guard's lifetime.
        unsafe {
            windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(ignore_ctrl_c), 1);
        }
        Self
    }
}

#[cfg(windows)]
impl Drop for CtrlCGuard {
    fn drop(&mut self) {
        // SAFETY: removes the handler registered in new.
        unsafe {
            windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(ignore_ctrl_c), 0);
        }
    }
}

pub(super) fn bytes_to_os_string(bytes: &[u8]) -> OsString {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        OsString::from(std::ffi::OsStr::from_bytes(bytes))
    }
    #[cfg(windows)]
    {
        OsString::from(String::from_utf8_lossy(bytes).into_owned())
    }
}

#[cfg(windows)]
pub(super) fn resolve_windows_program(program: &OsStr) -> Result<OsString, String> {
    let Some(program) = program.to_str() else {
        return Ok(program.to_os_string());
    };
    if program.is_empty() {
        return Err("the command name is empty".into());
    }
    if program.contains('\\') || program.contains('/') || program.contains(':') {
        return Ok(OsString::from(program));
    }
    let Some(path_var) = env::var_os("PATH") else {
        return Err(format!("cannot find '{program}' because PATH is not set"));
    };
    let pathext = env::var_os("PATHEXT")
        .map(|value| value.to_string_lossy().into_owned())
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| ".COM;.EXE;.BAT;.CMD".into());
    let mut extensions: Vec<String> = pathext
        .split(';')
        .map(str::trim)
        .filter(|ext| !ext.is_empty())
        .map(|ext| {
            if ext.starts_with('.') {
                ext.to_owned()
            } else {
                format!(".{ext}")
            }
        })
        .collect();
    if extensions.is_empty() {
        extensions = vec![".COM".into(), ".EXE".into(), ".BAT".into(), ".CMD".into()];
    }
    let has_extension = program.contains('.');
    for dir in env::split_paths(&path_var) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        if has_extension {
            let candidate = dir.join(program);
            if candidate.is_file() {
                return Ok(candidate.into_os_string());
            }
        }
        for ext in &extensions {
            let candidate = dir.join(format!("{program}{ext}"));
            if candidate.is_file() {
                return Ok(candidate.into_os_string());
            }
        }
    }
    Err(format!(
        "could not find '{program}' on PATH using PATHEXT extensions"
    ))
}

#[cfg(windows)]
pub(super) fn is_batch_program(program: &OsString) -> bool {
    Path::new(program)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat"))
}

pub(super) fn program_display_name(program: &OsStr) -> String {
    let name = Path::new(program)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| program.to_string_lossy().into_owned());
    if name.is_empty() {
        "command".to_owned()
    } else {
        name
    }
}

pub(super) fn cmd_run(args: RunArgs, command_args: &[OsString], grant: Option<&str>) -> i32 {
    if command_args.is_empty() {
        return usage_error_for(Some("run"), "run needs a command after --");
    }
    let program = program_display_name(&command_args[0]);
    let state_dir = match state_dir_or_error() {
        Ok(dir) => dir,
        Err(code) => return code,
    };
    if let Err(code) = require_vault_exists(&state_dir, "started") {
        return code;
    }
    let file = match project_file::find_nearest(&current_dir()) {
        Ok(Some(file)) => file,
        Ok(None) => return no_project_file_message(),
        Err(e) => {
            eprintln!(
                "Error: {}. Nothing was started.",
                safe_text(&clean_os_error(&e.to_string()))
            );
            return 1;
        }
    };

    let mut names: Vec<String> = Vec::new();
    for (_, secret_name) in &file.env {
        if !names.contains(secret_name) {
            names.push(secret_name.clone());
        }
    }
    let requested_project = args.project.clone().or_else(|| file.project.clone());
    let values: HashMap<String, zeroize::Zeroizing<Vec<u8>>> = if let Some(grant_name) = grant {
        let credentials = match load_grant_credentials_or_refusal(&state_dir, grant_name) {
            Ok(credentials) => credentials,
            Err(code) => return code,
        };
        let request = Request::GrantGetMany {
            grant: credentials,
            grant_name: grant_name.to_owned(),
            project: requested_project.clone(),
            names: names.clone(),
            program: program.clone(),
            folder: folder_of_project_file(&file).ok(),
        };
        let response = match send_grant(
            &state_dir,
            request,
            grant_name,
            "Nothing was started.",
            None,
        ) {
            Ok(response) => response,
            Err(code) => return code,
        };
        match response {
            Response::Secrets(items) => items.into_iter().collect(),
            Response::SecretsDeleted { project, names } => {
                return print_deleted_secrets(&project, &names, "Nothing was started.");
            }
            Response::GrantMissing { project, names } => {
                let shown: Vec<String> = names.iter().map(|name| safe_text(name)).collect();
                eprintln!(
                    "Missing secrets in project '{}': {}. Nothing was started.",
                    safe_text(&project),
                    shown.join(", ")
                );
                for name in &names {
                    eprintln!(
                        "  Add it with: {BIN_NAME} set {} --project {}",
                        safe_text(name),
                        safe_text(&project)
                    );
                }
                return 1;
            }
            Response::Missing(missing) => {
                let project = requested_project.unwrap_or_else(|| "default".to_owned());
                let shown: Vec<String> = missing.iter().map(|name| safe_text(name)).collect();
                eprintln!(
                    "Missing secrets in project '{}': {}. Nothing was started.",
                    safe_text(&project),
                    shown.join(", ")
                );
                for name in &missing {
                    eprintln!(
                        "  Add it with: {BIN_NAME} set {} --project {}",
                        safe_text(name),
                        safe_text(&project)
                    );
                }
                return 1;
            }
            other => return unexpected(&other),
        }
    } else {
        let folder = match folder_of_project_file(&file) {
            Ok(folder) => folder,
            Err(message) => {
                eprintln!("Error: {}. Nothing was started.", safe_text(&message));
                return 1;
            }
        };
        let project_from_cli = args.project.is_some();
        let project = requested_project.unwrap_or_else(|| "default".to_owned());
        let request = Request::GetMany {
            project: project.clone(),
            names: names.clone(),
            folder: folder.clone(),
            program: program.clone(),
        };
        match send(&state_dir, request, "Nothing was started.") {
            Ok(Response::NotApproved) => {
                return print_not_approved(&project, "Nothing was started.");
            }
            Ok(Response::FolderNotAllowed) => {
                return print_folder_not_allowed(
                    &project,
                    &folder,
                    "Nothing was started.",
                    project_from_cli,
                );
            }
            Ok(Response::SecretsDeleted { project, names }) => {
                return print_deleted_secrets(&project, &names, "Nothing was started.");
            }
            Ok(Response::Missing(missing)) => {
                let shown: Vec<String> = missing.iter().map(|name| safe_text(name)).collect();
                eprintln!(
                    "Missing secrets in project '{}': {}. Nothing was started.",
                    safe_text(&project),
                    shown.join(", ")
                );
                for name in &missing {
                    eprintln!(
                        "  Add it with: {BIN_NAME} set {} --project {}",
                        safe_text(name),
                        safe_text(&project)
                    );
                }
                return 1;
            }
            Ok(Response::Secrets(items)) => items.into_iter().collect(),
            Ok(other) => return unexpected(&other),
            Err(code) => return code,
        }
    };

    #[cfg(windows)]
    let program: OsString = match resolve_windows_program(&command_args[0]) {
        Ok(program) => program,
        Err(message) => {
            eprintln!("Error: {message}. Nothing was started.");
            return 1;
        }
    };
    #[cfg(not(windows))]
    let program = command_args[0].clone();
    #[cfg(windows)]
    let batch_program = is_batch_program(&program);
    #[cfg(not(windows))]
    let batch_program = false;
    let mut command = Command::new(&program);
    command.args(&command_args[1..]);
    for (var, secret_name) in &file.env {
        let Some(value) = values.get(secret_name) else {
            continue;
        };
        command.env(var, bytes_to_os_string(value));
    }
    let stdout_tty = io::stdout().is_terminal();
    let stderr_tty = io::stderr().is_terminal();
    if stdout_tty {
        command.stdout(Stdio::inherit());
    } else {
        command.stdout(Stdio::piped());
    }
    if stderr_tty {
        command.stderr(Stdio::inherit());
    } else {
        command.stderr(Stdio::piped());
    }
    prepare_child(&mut command);
    #[cfg(unix)]
    let _sigint_guard = SigintGuard::new();
    #[cfg(windows)]
    let _ctrl_c_guard = CtrlCGuard::new();
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(e) => {
            if batch_program && e.kind() == io::ErrorKind::InvalidInput {
                eprintln!(
                    "Error: could not pass an argument safely to batch file '{}': {}. Nothing was started.",
                    program_display_name(&program),
                    clean_os_error(&e.to_string())
                );
            } else {
                eprintln!(
                    "Error: could not start '{}': {}. Nothing was started.",
                    program_display_name(&program),
                    clean_os_error(&e.to_string())
                );
            }
            return 1;
        }
    };

    let mask_entries: Vec<(String, zeroize::Zeroizing<Vec<u8>>)> = names
        .iter()
        .filter_map(|name| values.get(name).map(|value| (name.clone(), value.clone())))
        .collect();

    let stdout_thread = if stdout_tty {
        None
    } else {
        let reader = child.stdout.take();
        let masker = Masker::new(&mask_entries);
        reader.map(|reader| {
            thread::spawn(move || {
                let _ = crate::run::copy_masked(reader, io::stdout(), masker);
            })
        })
    };
    let stderr_thread = if stderr_tty {
        None
    } else {
        let reader = child.stderr.take();
        let masker = Masker::new(&mask_entries);
        reader.map(|reader| {
            thread::spawn(move || {
                let _ = crate::run::copy_masked(reader, io::stderr(), masker);
            })
        })
    };

    let status = child.wait();
    if let Some(handle) = stdout_thread {
        let _ = handle.join();
    }
    if let Some(handle) = stderr_thread {
        let _ = handle.join();
    }
    match status {
        Ok(status) => {
            if let Some(code) = status.code() {
                if cfg!(windows) && code as u32 == 0xC000_013A {
                    130
                } else {
                    code
                }
            } else {
                #[cfg(unix)]
                {
                    use std::os::unix::process::ExitStatusExt;
                    status.signal().map(|sig| 128 + sig).unwrap_or(1)
                }
                #[cfg(windows)]
                {
                    1
                }
            }
        }
        Err(e) => {
            eprintln!(
                "Error: could not wait for the command: {}",
                clean_os_error(&e.to_string())
            );
            1
        }
    }
}

pub(super) fn format_duration(duration: Duration) -> String {
    let total = duration.as_secs();
    if total >= 3600 {
        format!(
            "{}h {}m {}s remaining",
            total / 3600,
            (total % 3600) / 60,
            total % 60
        )
    } else if total >= 60 {
        format!("{}m {}s remaining", total / 60, total % 60)
    } else {
        format!("{total}s remaining")
    }
}
