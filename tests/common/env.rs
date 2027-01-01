use super::*;

pub struct TestEnv {
    pub dir: TempDir,
}

impl TestEnv {
    pub fn empty() -> Self {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self { dir }
    }

    pub fn new() -> Self {
        let env = Self::empty();
        fs::write(env.path().join("vault.bin"), &template_vault().bytes).unwrap();
        env
    }

    pub fn from_vault_bytes(bytes: &[u8]) -> Self {
        let env = Self::empty();
        fs::write(env.path().join("vault.bin"), bytes).unwrap();
        env
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    pub fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(BIN);
        command.args(args);
        command.env("AKC_STATE_DIR", self.path());
        command.env("AKC_CONFIG_DIR", self.path().join("config"));
        command.stdin(Stdio::null());
        command
    }

    pub fn command_os(&self, args: &[OsString]) -> Command {
        let mut command = Command::new(BIN);
        command.args(args);
        command.env("AKC_STATE_DIR", self.path());
        command.env("AKC_CONFIG_DIR", self.path().join("config"));
        command.stdin(Stdio::null());
        command
    }

    pub fn run(&self, args: &[&str]) -> Output {
        self.run_with_timeout(args, Duration::from_secs(30))
            .unwrap_or_else(|| panic!("timed out running {args:?}"))
    }

    pub fn run_in(&self, cwd: &Path, args: &[&str]) -> Output {
        let mut command = self.command(args);
        command.current_dir(cwd);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        run_child_with_timeout(command, Duration::from_secs(30))
            .unwrap_or_else(|| panic!("timed out running {args:?}"))
    }

    pub fn run_with_timeout(&self, args: &[&str], timeout: Duration) -> Option<Output> {
        let mut command = self.command(args);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        run_child_with_timeout(command, timeout)
    }

    pub fn run_with_input(&self, args: &[&str], input: Option<&[u8]>) -> Output {
        self.run_with_input_in(None, args, input)
    }

    pub fn run_in_with_input(&self, cwd: &Path, args: &[&str], input: Option<&[u8]>) -> Output {
        self.run_with_input_in(Some(cwd), args, input)
    }

    pub fn run_with_input_in(
        &self,
        cwd: Option<&Path>,
        args: &[&str],
        input: Option<&[u8]>,
    ) -> Output {
        let mut command = self.command(args);
        if let Some(cwd) = cwd {
            command.current_dir(cwd);
        }
        command
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = command.spawn().unwrap();
        if let Some(input) = input {
            let mut child = child;
            child.stdin.take().unwrap().write_all(input).unwrap();
            let deadline = Instant::now() + Duration::from_secs(30);
            loop {
                if child.try_wait().unwrap().is_some() {
                    return child.wait_with_output().unwrap();
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("timed out running {args:?} with input");
                }
                thread::sleep(Duration::from_millis(10));
            }
        } else {
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut child = child;
            loop {
                if child.try_wait().unwrap().is_some() {
                    return child.wait_with_output().unwrap();
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("timed out running {args:?}");
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
    }

    pub fn approve_in_terminal(&self, project: &str, password: &str) {
        self.approve_in_dir_output(project, password, None);
    }

    pub fn approve_in_dir(&self, project: &str, password: &str, cwd: &Path) -> String {
        self.approve_in_dir_output(project, password, Some(cwd))
    }

    pub fn approve_in_dir_output(
        &self,
        project: &str,
        password: &str,
        cwd: Option<&Path>,
    ) -> String {
        let mut session = PtySession::spawn(self, &["approve", project], cwd);
        assert!(
            session.wait_for("Vault password:", Duration::from_secs(10)),
            "no prompt: {}",
            session.output_string()
        );
        session.write_line(password);
        let status = session
            .wait_exit(Duration::from_secs(30))
            .unwrap_or_else(|| panic!("approve timed out: {}", session.output_string()));
        assert!(
            status.success(),
            "approve exit {:?}: {}",
            status.exit_code(),
            session.output_string()
        );
        session.wait_for("8 hours", Duration::from_secs(5));
        plain_output(&session.output_string())
    }

    pub fn kill_daemon(&self) {
        let Ok(text) = fs::read_to_string(self.pid_file()) else {
            return;
        };
        let Ok(pid) = text.trim().parse::<u32>() else {
            return;
        };
        #[cfg(windows)]
        {
            let _ = Command::new("taskkill")
                .args(["/PID", &pid.to_string(), "/F"])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        #[cfg(unix)]
        {
            // SAFETY: kill has no memory preconditions and pid came from our pid file.
            unsafe {
                libc::kill(pid as i32, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                // SAFETY: signal 0 only checks whether the process exists.
                let alive = unsafe { libc::kill(pid as i32, 0) } == 0;
                if !alive {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            // SAFETY: best-effort force kill if SIGTERM did not finish.
            unsafe {
                libc::kill(pid as i32, libc::SIGKILL);
            }
        }
    }

    pub fn pid_file(&self) -> PathBuf {
        self.path().join("daemon.pid")
    }

    pub fn wait_for_pid(&self) -> u32 {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(text) = fs::read_to_string(self.pid_file())
                && let Ok(pid) = text.trim().parse::<u32>()
            {
                return pid;
            }
            assert!(Instant::now() < deadline, "daemon pid file not written");
            thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        self.kill_daemon();
    }
}

fn pipe_reader(mut reader: impl Read + Send + 'static) -> std::sync::mpsc::Receiver<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = reader.read_to_end(&mut bytes);
        let _ = tx.send(bytes);
    });
    rx
}

pub fn run_child_with_timeout(mut command: Command, timeout: Duration) -> Option<Output> {
    let mut child = command.spawn().unwrap();
    let stdout_reader = child.stdout.take().map(pipe_reader);
    let stderr_reader = child.stderr.take().map(pipe_reader);
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait().unwrap() {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            None => thread::sleep(Duration::from_millis(10)),
        }
    };
    let read_pipe = |reader: Option<std::sync::mpsc::Receiver<Vec<u8>>>, name: &str| -> Vec<u8> {
        let Some(reader) = reader else {
            return Vec::new();
        };
        reader
            .recv_timeout(Duration::from_secs(5))
            .unwrap_or_else(|_| {
                panic!("the child ended but its {name} pipe stayed open for 5 seconds")
            })
    };
    let stdout = read_pipe(stdout_reader, "stdout");
    let stderr = read_pipe(stderr_reader, "stderr");
    Some(Output {
        status,
        stdout,
        stderr,
    })
}
