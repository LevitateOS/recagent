//! Becoming a program, as a shell starts one, with exactly the given arguments and
//! environment.

use std::ffi::{c_char, CStr, CString, OsStr};
use std::io;
use std::os::unix::ffi::OsStrExt;

/// Where a program without a slash is looked for when the environment has no PATH.
const DEFAULT_PATH: &[u8] = b"/usr/local/bin:/usr/bin:/bin";

/// Replaces this process with `args`, whose first is the program, a path or a name in the
/// PATH of `env`. It returns only when that failed: the exit code a shell gives (127 not
/// found, 126 found but not started) and a sentence.
pub fn become_program(args: &[CString], env: &[CString]) -> (u8, String) {
    let Some(program) = args.first() else {
        return (127, "no program was named".to_owned());
    };
    let name = program.to_string_lossy();
    let mut error = io::Error::from_raw_os_error(libc::ENOENT);
    for path in candidates(program, env) {
        let tried = execve(&path, args, env);
        match tried.raw_os_error() {
            Some(libc::ENOENT | libc::ENOTDIR) => {}
            // A later folder of PATH may have one that can be run.
            Some(libc::EACCES) => error = tried,
            // A script without a `#!` line: the shell runs it, as execvp has it.
            Some(libc::ENOEXEC) => {
                let mut shell = vec![c"/bin/sh".to_owned(), path];
                shell.extend_from_slice(&args[1..]);
                return (126, format!("{name}: {}", execve(c"/bin/sh", &shell, env)));
            }
            _ => return (126, format!("{name}: {tried}")),
        }
    }
    match error.raw_os_error() {
        Some(libc::EACCES) => (126, format!("{name}: {error}")),
        _ => (127, format!("{name}: there is no such program")),
    }
}

/// Whether [`become_program`] would find a file to run, with the rights of this process.
pub fn is_there(program: &CStr, env: &[CString]) -> bool {
    candidates(program, env).iter().any(|path| {
        let file = std::fs::metadata(OsStr::from_bytes(path.to_bytes())).is_ok_and(|about| about.is_file());
        // SAFETY: `path` is a C string.
        file && unsafe { libc::access(path.as_ptr(), libc::X_OK) } == 0
    })
}

/// The files `program` can mean.
fn candidates(program: &CStr, env: &[CString]) -> Vec<CString> {
    let name = program.to_bytes();
    if name.is_empty() {
        return Vec::new();
    }
    if name.contains(&b'/') {
        return vec![program.to_owned()];
    }
    let path = env.iter().find_map(|entry| entry.to_bytes().strip_prefix(b"PATH="));
    path.unwrap_or(DEFAULT_PATH)
        .split(|&byte| byte == b':')
        .filter_map(|folder| {
            // An empty entry is the current folder.
            let folder = if folder.is_empty() { b".".as_slice() } else { folder };
            CString::new([folder, b"/", name].concat()).ok()
        })
        .collect()
}

fn execve(path: &CStr, args: &[CString], env: &[CString]) -> io::Error {
    let args = pointers(args);
    let env = pointers(env);
    // SAFETY: `path` is a C string, and both arrays hold pointers to C strings that outlive
    // the call, with a null at the end. It returns only on failure.
    unsafe { libc::execve(path.as_ptr(), args.as_ptr(), env.as_ptr()) };
    io::Error::last_os_error()
}

fn pointers(strings: &[CString]) -> Vec<*const c_char> {
    strings.iter().map(|text| text.as_ptr()).chain([std::ptr::null()]).collect()
}
