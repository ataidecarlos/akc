use std::env;
use std::ffi::OsString;

fn broken_pipe_panic(payload: &(dyn std::any::Any + Send)) -> bool {
    let message = payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("");
    if !(message.contains("failed printing to stdout")
        || message.contains("failed printing to stderr"))
    {
        return false;
    }
    message.contains("Broken pipe")
        || message.contains("pipe is being closed")
        || message.contains("os error 32")
        || message.contains("os error 109")
        || message.contains("os error 232")
}

fn main() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if broken_pipe_panic(info.payload()) {
            std::process::exit(if cfg!(unix) { 141 } else { 0 });
        }
        default_hook(info);
    }));
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    if akc::cli::is_new_command(&args) {
        #[cfg(target_os = "macos")]
        {
            eprintln!("Error: the new commands are not available on macOS yet.");
            std::process::exit(1);
        }
        #[cfg(not(target_os = "macos"))]
        {
            std::process::exit(akc::cli::run());
        }
    } else {
        std::process::exit(akc::legacy::cli::run_cli());
    }
}
