//! holdshort-hook: the hook command a coding agent runs before each action, on macOS and Linux.
//!
//! It is written in front of the plain hook command, which it receives as its arguments:
//!
//!     holdshort-hook /path/to/python -P -m holdshort hook claude-code
//!
//! It sends the call to Holdshort's background checker (holdshort/fastpath.py), which has everything loaded already
//! and answers in a few milliseconds, then prints that answer exactly as the plain hook would have. Whenever anything
//! is off, it runs the plain hook command instead, with the same input: so the worst this program can do is be as
//! slow as before. It never makes a decision of its own.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{exit, Command, Stdio};
use std::time::Duration;

const AGENTS: [&str; 12] = [
    "claude-code", "codex", "cursor", "gemini", "copilot", "droid", "windsurf", "augment", "qwen", "kiro", "kimi", "grok",
];
/// Longer than the longest wait for a person to answer an approval card that a policy allows (hooks.TIMEOUT).
const ANSWER_WAIT: Duration = Duration::from_secs(3760);
const MAX_ITEM: u32 = 64 * 1024 * 1024;

extern "C" {
    fn getuid() -> u32;
    fn setsid() -> i32;
}

fn main() {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let start = env::current_dir().ok();
    if args.is_empty() {
        eprintln!("holdshort-hook: expected the plain hook command after it, e.g. holdshort-hook python3 -P -m holdshort hook claude-code");
        exit(2);
    }
    let mut input = Vec::new();
    if io::stdin().read_to_end(&mut input).is_err() {
        input.clear(); // the plain hook gets nothing either and reports that itself
    }
    if let Some(agent) = fast_agent(&args) {
        // A bug here must never decide anything: a panic just means "run the plain hook".
        if let Ok(Some((code, out, err))) = std::panic::catch_unwind(|| ask_checker(agent, &input, &args[0])) {
            let mut o = io::stdout().lock();
            let mut e = io::stderr().lock();
            let wrote = o.write_all(&out).and_then(|_| o.flush()).is_ok();
            let _ = e.write_all(&err).and_then(|_| e.flush());
            exit(if wrote { code } else { 1 });
        }
    }
    exit(run_plain(&args, &input, start.as_deref()));
}

/// The app name, if the arguments are the usual plain hook command and nothing asks for the full start-up.
fn fast_agent(args: &[OsString]) -> Option<&str> {
    if args.len() != 6 {
        return None;
    }
    let want = ["-P", "-m", "holdshort", "hook"];
    if args[1..5].iter().zip(want).any(|(a, w)| a != OsStr::new(w)) {
        return None;
    }
    let agent = args[5].to_str()?;
    if !AGENTS.contains(&agent) {
        return None;
    }
    // Custom Holdshort settings (another data folder, a test setup): the plain hook handles those, with all the
    // checks it does on them. HOLDSHORT_PLUGIN_ROOT only says where a plugin was installed from.
    for (k, _) in env::vars_os() {
        let k = k.as_bytes();
        if (k.starts_with(b"HOLDSHORT_") && k != b"HOLDSHORT_PLUGIN_ROOT") || k == b"BELAY_HOME" {
            return None;
        }
    }
    Some(agent)
}

/// Holdshort's data folder, chosen the same way as store.default_home() when no setting names one.
fn data_home() -> Option<PathBuf> {
    let home = PathBuf::from(env::var_os("HOME")?);
    if !home.is_absolute() {
        return None;
    }
    let new = home.join(".holdshort");
    let old = home.join(".belay");
    Some(if old.is_dir() && fs::symlink_metadata(&new).is_err() { old } else { new })
}

/// Is this path ours alone? The checker's folder and socket must belong to this user and be closed to others,
/// so nobody else on the computer can stand in for the checker.
fn private(meta: &fs::Metadata, uid: u32) -> bool {
    meta.uid() == uid && meta.permissions().mode() & 0o077 == 0
}

/// Ask the background checker. None means "run the plain hook": no checker, or anything at all went wrong.
fn ask_checker(agent: &str, input: &[u8], python: &OsStr) -> Option<(i32, Vec<u8>, Vec<u8>)> {
    let home = data_home()?;
    let run = home.join("run");
    let sock = run.join("hook.sock");
    let uid = unsafe { getuid() };
    match fs::symlink_metadata(&run) {
        Ok(m) if m.is_dir() && private(&m, uid) => {}
        Ok(_) => return None, // not a folder we trust: never start or use a checker there
        Err(_) => {
            start_checker(python, &home);
            return None;
        }
    }
    match fs::symlink_metadata(&sock) {
        Ok(m) if m.file_type().is_socket() && m.uid() == uid => {}
        Ok(_) => return None,
        Err(_) => {
            start_checker(python, &home);
            return None;
        }
    }
    let folder = env::current_dir().ok()?;
    // macOS allows socket paths of only 104 characters: past that, connect by name from inside the folder (the
    // checker binds it the same way), then come straight back.
    let connected = if sock.as_os_str().len() > 100 {
        env::set_current_dir(&run).ok()?;
        let c = UnixStream::connect("hook.sock");
        env::set_current_dir(&folder).ok()?;
        c
    } else {
        UnixStream::connect(&sock)
    };
    let mut conn = match connected {
        Ok(c) => c,
        Err(_) => {
            start_checker(python, &home); // a checker that left without tidying up
            return None;
        }
    };
    conn.set_write_timeout(Some(Duration::from_secs(10))).ok()?;
    conn.set_read_timeout(Some(ANSWER_WAIT)).ok()?;

    let mut environment = Vec::new();
    for (k, v) in env::vars_os() {
        if !environment.is_empty() {
            environment.push(0);
        }
        environment.extend_from_slice(k.as_bytes());
        environment.push(b'=');
        environment.extend_from_slice(v.as_bytes());
    }
    let mut request = b"HSK1".to_vec();
    for item in [agent.as_bytes(), folder.as_os_str().as_bytes(), &environment, input] {
        request.extend_from_slice(&u32::try_from(item.len()).ok()?.to_be_bytes());
        request.extend_from_slice(item);
    }
    conn.write_all(&request).ok()?;
    conn.flush().ok()?;

    let mut tag = [0u8; 4];
    conn.read_exact(&mut tag).ok()?;
    if &tag != b"OK  " {
        return None; // STAL (Holdshort was updated) or FALL: the plain hook answers this one
    }
    let mut code = [0u8; 4];
    conn.read_exact(&mut code).ok()?;
    let out = read_item(&mut conn)?;
    let err = read_item(&mut conn)?;
    Some((i32::from_be_bytes(code), out, err))
}

fn read_item(conn: &mut UnixStream) -> Option<Vec<u8>> {
    let mut len = [0u8; 4];
    conn.read_exact(&mut len).ok()?;
    let n = u32::from_be_bytes(len);
    if n > MAX_ITEM {
        return None;
    }
    let mut buf = vec![0u8; n as usize];
    conn.read_exact(&mut buf).ok()?;
    Some(buf)
}

/// Start the background checker for the next call, without waiting for it. If one is already starting, the new one
/// sees the lock and leaves at once.
fn start_checker(python: &OsStr, home: &Path) {
    if fs::create_dir_all(home).is_err() {
        return;
    }
    let mut cmd = Command::new(python);
    cmd.args(["-P", "-m", "holdshort", "hook-server"])
        .current_dir(home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            setsid(); // its own session, so it outlives this call and the app's process group
            Ok(())
        });
    }
    let _ = cmd.spawn(); // not waited for: it keeps running in the background
}

/// Run the plain hook command with the same input, and pass on its exit code.
fn run_plain(args: &[OsString], input: &[u8], folder: Option<&Path>) -> i32 {
    let mut cmd = Command::new(&args[0]);
    cmd.args(&args[1..]).stdin(Stdio::piped());
    if let Some(f) = folder {
        cmd.current_dir(f); // the folder the app started us in, whatever happened above
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("holdshort-hook: could not run {}: {e}", args[0].to_string_lossy());
            return 127;
        }
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input); // a hook that stops reading early answers anyway
    }
    match child.wait() {
        Ok(status) => status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(1)),
        Err(_) => 1,
    }
}
