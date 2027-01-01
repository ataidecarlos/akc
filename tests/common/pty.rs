use super::*;

pub struct PtySession {
    pub child: Box<dyn PtyChild + Send + Sync>,
    pub writer: Option<Arc<Mutex<Box<dyn Write + Send>>>>,
    pub output: Arc<Mutex<Vec<u8>>>,
    pub reader: Option<thread::JoinHandle<()>>,
    pub master: Option<Box<dyn MasterPty + Send>>,
    pub exited: Option<portable_pty::ExitStatus>,
}

impl PtySession {
    pub fn spawn(env: &TestEnv, args: &[&str], cwd: Option<&Path>) -> Self {
        let mut command = CommandBuilder::new(BIN);
        command.args(args);
        command.env("AKC_STATE_DIR", env.path());
        command.env("AKC_CONFIG_DIR", env.path().join("config"));
        Self::spawn_builder(env, command, cwd)
    }

    pub fn spawn_program(env: &TestEnv, program: &str, args: &[&str], cwd: Option<&Path>) -> Self {
        let mut command = CommandBuilder::new(program);
        command.args(args);
        Self::spawn_builder(env, command, cwd)
    }

    fn spawn_builder(env: &TestEnv, mut command: CommandBuilder, cwd: Option<&Path>) -> Self {
        let pty = native_pty_system();
        let pair = pty
            .openpty(PtySize {
                rows: 24,
                cols: 200,
                pixel_width: 0,
                pixel_height: 0,
            })
            .unwrap();
        command.env("AKC_STATE_DIR", env.path());
        command.env("AKC_CONFIG_DIR", env.path().join("config"));
        if let Some(cwd) = cwd {
            command.cwd(cwd);
        }
        let child = pair.slave.spawn_command(command).unwrap();
        drop(pair.slave);
        let mut reader = pair.master.try_clone_reader().unwrap();
        let writer: Arc<Mutex<Box<dyn Write + Send>>> =
            Arc::new(Mutex::new(pair.master.take_writer().unwrap()));
        let output = Arc::new(Mutex::new(Vec::new()));
        let thread_output = Arc::clone(&output);
        let thread_writer = Arc::clone(&writer);
        let reader_thread = thread::spawn(move || {
            let mut buffer = [0u8; 1024];
            let mut responded = 0usize;
            loop {
                match reader.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut data = thread_output.lock().unwrap();
                        data.extend_from_slice(&buffer[..n]);
                        // ConPTY asks the terminal for cursor position and waits for an answer.
                        let queries = data.windows(4).filter(|w| *w == b"\x1b[6n").count();
                        if queries > responded {
                            responded = queries;
                            drop(data);
                            let mut writer = thread_writer.lock().unwrap();
                            let _ = writer.write_all(b"\x1b[1;1R");
                            let _ = writer.flush();
                        }
                    }
                }
            }
        });
        Self {
            child,
            writer: Some(writer),
            output,
            reader: Some(reader_thread),
            master: Some(pair.master),
            exited: None,
        }
    }

    pub fn output_bytes(&self) -> Vec<u8> {
        self.output.lock().unwrap().clone()
    }

    pub fn output_string(&self) -> String {
        String::from_utf8_lossy(&self.output_bytes()).into_owned()
    }

    fn finish_reading(&mut self) {
        self.master.take();
        self.writer.take();
        if let Some(handle) = self.reader.take() {
            let _ = handle.join();
        }
    }

    pub fn finish_output(&mut self) -> String {
        self.finish_reading();
        plain_output(&self.output_string())
    }

    pub fn wait_for(&self, needle: &str, timeout: Duration) -> bool {
        self.wait_until(|output| output.contains(needle), timeout)
    }

    pub fn wait_for_count(&self, needle: &str, count: usize, timeout: Duration) -> bool {
        self.wait_until(|output| output.matches(needle).count() >= count, timeout)
    }

    pub fn wait_until<F: Fn(&str) -> bool>(&self, predicate: F, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if predicate(&self.output_string()) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    pub fn write_line(&mut self, line: &str) {
        let mut writer = self.writer.as_ref().unwrap().lock().unwrap();
        writer.write_all(line.as_bytes()).unwrap();
        writer.write_all(b"\r").unwrap();
        writer.flush().unwrap();
    }

    pub fn write_raw(&mut self, bytes: &[u8]) {
        let mut writer = self.writer.as_ref().unwrap().lock().unwrap();
        writer.write_all(bytes).unwrap();
        writer.flush().unwrap();
    }

    pub fn wait_exit(&mut self, timeout: Duration) -> Option<portable_pty::ExitStatus> {
        if let Some(status) = &self.exited {
            return Some(status.clone());
        }
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                self.exited = Some(status.clone());
                self.finish_reading();
                return Some(status);
            }
            if Instant::now() >= deadline {
                return None;
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for PtySession {
    fn drop(&mut self) {
        if self.exited.is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
        self.finish_reading();
    }
}

pub fn plain_output(output: &str) -> String {
    let mut out = String::with_capacity(output.len());
    let mut chars = output.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            let mut final_char = ' ';
            if chars.peek() == Some(&'[') {
                chars.next();
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        final_char = next;
                        break;
                    }
                }
            } else if let Some(next) = chars.next() {
                final_char = next;
            }
            // Cursor visibility, erase and style sequences do not separate words; cursor motion does.
            if !matches!(final_char, 'h' | 'l' | 'K' | 'm' | 'n') {
                out.push(' ');
            }
        } else if c.is_control() && c != '\n' && c != '\r' && c != '\t' {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out
}

pub fn is_five_words(
    token: &str,
    words: &std::collections::HashSet<&str>,
    remaining: usize,
) -> bool {
    if remaining == 0 {
        return token.is_empty();
    }
    for end in 1..=token.len() {
        if !token.is_char_boundary(end) {
            continue;
        }
        let (word, rest) = token.split_at(end);
        if !words.contains(word) {
            continue;
        }
        if remaining == 1 {
            if rest.is_empty() {
                return true;
            }
        } else if let Some(rest) = rest.strip_prefix('-')
            && is_five_words(rest, words, remaining - 1)
        {
            return true;
        }
    }
    false
}

pub fn extract_suggestions(output: &str) -> Vec<String> {
    let words: std::collections::HashSet<&str> = password::wordlist().iter().copied().collect();
    let cleaned = plain_output(output);
    let mut found = Vec::new();
    for raw in cleaned.split_whitespace() {
        let token: String = raw
            .chars()
            .filter(|c| c.is_ascii_lowercase() || *c == '-')
            .collect();
        if is_five_words(&token, &words, 5) {
            found.push(token);
        }
    }
    found
}

pub fn extract_recovery(output: &str) -> Option<String> {
    let cleaned = plain_output(output);
    for raw in cleaned.split_whitespace() {
        let token: String = raw
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect();
        if let Ok(code) = RecoveryCode::parse(&token) {
            return Some(code.formatted());
        }
    }
    None
}

pub fn assert_alt_screen_balanced(output: &str, final_marker: &str) {
    let enters = output.matches("\x1b[?1049h").count();
    let leaves = output.matches("\x1b[?1049l").count();
    assert!(
        enters >= 2,
        "expected alternate screen sessions in output: {output:?}"
    );
    assert_eq!(enters, leaves, "alternate screen not balanced: {output:?}");
    let last_leave = output.rfind("\x1b[?1049l").unwrap();
    assert!(
        output[last_leave..].contains(final_marker),
        "final message not on normal screen: {output:?}"
    );
}

pub fn drive_init_accept(
    env: &TestEnv,
    choose_another: bool,
    confirm_mismatch: bool,
) -> (String, String) {
    let mut session = PtySession::spawn(env, &["init"], None);
    assert!(
        session.wait_for("[Enter] use this", Duration::from_secs(10)),
        "no init choice: {}",
        session.output_string()
    );
    let first = extract_suggestions(&session.output_string())
        .last()
        .cloned()
        .unwrap_or_else(|| panic!("no suggested words shown: {:?}", session.output_string()));
    let suggestion = if choose_another {
        session.write_line("r");
        assert!(
            session.wait_until(
                |output| extract_suggestions(output)
                    .iter()
                    .any(|suggestion| suggestion != &first),
                Duration::from_secs(10)
            ),
            "no second suggestion: {}",
            session.output_string()
        );
        let suggestions = extract_suggestions(&session.output_string());
        suggestions.last().cloned().unwrap()
    } else {
        first
    };
    assert!(password::validate(&suggestion).is_ok());
    session.write_line("");
    assert!(
        session.wait_for("Type it once more to confirm:", Duration::from_secs(10)),
        "no confirm prompt: {}",
        session.output_string()
    );
    if confirm_mismatch {
        session.write_line("wrong confirmation passphrase 123");
        assert!(
            session.wait_for("did not match", Duration::from_secs(10)),
            "no mismatch message: {}",
            session.output_string()
        );
        assert!(
            session.wait_for_count("[Enter] use this", 2, Duration::from_secs(10)),
            "no retry prompt: {}",
            session.output_string()
        );
        let suggestions = extract_suggestions(&session.output_string());
        assert_eq!(
            suggestions.last(),
            Some(&suggestion),
            "typing slip changed the suggested words: {:?}",
            suggestions
        );
        session.write_line("");
        assert!(
            session.wait_for_count("Type it once more to confirm:", 2, Duration::from_secs(10)),
            "no second confirm prompt: {}",
            session.output_string()
        );
    }
    session.write_line(&suggestion);
    assert!(
        session.wait_for("Type the last 4 characters", Duration::from_secs(10)),
        "no recovery prompt: {}",
        session.output_string()
    );
    let recovery = extract_recovery(&session.output_string()).expect("no recovery code shown");
    let last_four = RecoveryCode::parse(&recovery).unwrap().last_four();
    session.write_line(&last_four);
    let status = session.wait_exit(Duration::from_secs(20)).unwrap();
    assert!(status.success(), "init failed: {}", session.output_string());
    assert!(
        session.wait_for("Your vault is ready", Duration::from_secs(5)),
        "no final init message: {}",
        session.output_string()
    );
    assert_alt_screen_balanced(&session.output_string(), "Your vault is ready");
    (recovery, suggestion)
}

pub fn drive_init_own(
    env: &TestEnv,
    password: &str,
    weak_first: Option<&str>,
    confirm_mismatch: bool,
) -> String {
    let mut session = PtySession::spawn(env, &["init"], None);
    assert!(
        session.wait_for("[Enter] use this", Duration::from_secs(10)),
        "no init choice: {}",
        session.output_string()
    );
    session.write_line("t");
    assert!(
        session.wait_for("Type your password:", Duration::from_secs(10)),
        "no own password prompt: {}",
        session.output_string()
    );
    if let Some(weak) = weak_first {
        session.write_line(weak);
        assert!(
            session.wait_for_count("Type your password:", 2, Duration::from_secs(10)),
            "weak password not refused with retry: {}",
            session.output_string()
        );
        assert!(session.output_string().contains("not accepted"));
    }
    session.write_line(password);
    assert!(
        session.wait_for("Type it once more to confirm:", Duration::from_secs(10)),
        "no confirm prompt: {}",
        session.output_string()
    );
    if confirm_mismatch {
        session.write_line("wrong confirmation passphrase 123");
        assert!(
            session.wait_for("did not match", Duration::from_secs(10)),
            "no mismatch message: {}",
            session.output_string()
        );
        assert!(
            session.wait_for_count("Type your password:", 2, Duration::from_secs(10)),
            "own password slip did not ask for the password again: {}",
            session.output_string()
        );
        session.write_line(password);
        assert!(
            session.wait_for_count("Type it once more to confirm:", 2, Duration::from_secs(10)),
            "no second confirm prompt: {}",
            session.output_string()
        );
    }
    session.write_line(password);
    assert!(
        session.wait_for("Type the last 4 characters", Duration::from_secs(10)),
        "no recovery prompt: {}",
        session.output_string()
    );
    let recovery = extract_recovery(&session.output_string()).expect("no recovery code shown");
    let last_four = RecoveryCode::parse(&recovery).unwrap().last_four();
    session.write_line(&last_four);
    let status = session.wait_exit(Duration::from_secs(20)).unwrap();
    assert!(status.success(), "init failed: {}", session.output_string());
    assert!(
        session.wait_for("Your vault is ready", Duration::from_secs(5)),
        "no final init message: {}",
        session.output_string()
    );
    assert_alt_screen_balanced(&session.output_string(), "Your vault is ready");
    recovery
}
