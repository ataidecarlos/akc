#![cfg(unix)]

mod common;
use common::*;

#[test]
fn background_process_does_not_keep_inherited_files_open() {
    let env = TestEnv::new();
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: fds is a valid array of two descriptors; pipe fills both.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let (read_fd, write_fd) = (fds[0], fds[1]);

    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut buf = [0u8; 64];
        let result = loop {
            // SAFETY: read_fd is the pipe read end owned by this thread and buf is valid.
            let n = unsafe { libc::read(read_fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n == 0 {
                break Ok(());
            }
            if n < 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                break Err(error);
            }
        };
        // SAFETY: read_fd is owned by this thread.
        unsafe { libc::close(read_fd) };
        let _ = tx.send(result);
    });

    let mut command = env.command(&["status"]);
    command.stdout(Stdio::null()).stderr(Stdio::null());
    let mut child = command.spawn().unwrap();
    // SAFETY: write_fd is our copy; the child command inherited copies.
    unsafe { libc::close(write_fd) };
    let deadline = Instant::now() + Duration::from_secs(20);
    let status = loop {
        match child.try_wait().unwrap() {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("akc status did not finish within 20 seconds");
            }
            None => thread::sleep(Duration::from_millis(10)),
        }
    };
    assert!(status.success(), "akc status failed: {status:?}");
    let remaining = deadline.saturating_duration_since(Instant::now());
    match rx.recv_timeout(remaining) {
        Ok(Ok(())) => {}
        Ok(Err(error)) => panic!("reading the pipe failed: {error}"),
        Err(_) => panic!(
            "the pipe did not reach end of file within 20 seconds; the background process kept an inherited file open"
        ),
    }
    let pid = env.wait_for_pid();
    // SAFETY: signal 0 only checks whether the process exists.
    assert_eq!(
        unsafe { libc::kill(pid as i32, 0) },
        0,
        "background process ended"
    );
}
