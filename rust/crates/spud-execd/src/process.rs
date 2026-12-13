//! Fixed nft transport. Nonblocking bounded pipe pumping avoids writer/reader deadlocks.
use crate::cmd::{CommandBackend, CommandSpec, Program};
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use spud_proto::Rejected;
use std::{
    io::{Read, Write},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

pub struct NftProcess;
impl CommandBackend for NftProcess {
    fn execute(&mut self, spec: &CommandSpec) -> Result<Vec<u8>, Rejected> {
        validate(spec)?;
        run(std::path::Path::new(crate::paths::NFT), spec)
    }
}
fn validate(s: &CommandSpec) -> Result<(), Rejected> {
    if s.program != Program::Nft
        || !(1..=10_000).contains(&s.timeout_ms)
        || s.max_output == 0
        || s.max_output > 1_048_576
        || s.stdin.len() > 262_144
        || !(s.argv == ["-f", "-"] || s.argv == ["-j", "list", "table", "bridge", "spudguard_contain"])
        || (s.argv.first().is_some_and(|a| a == "-j") && !s.stdin.is_empty())
    {
        return Err(Rejected::new("process_spec_refused"));
    }
    Ok(())
}
struct Reap(Child);
impl Drop for Reap {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn nonblock(fd: &impl std::os::fd::AsFd) -> Result<(), Rejected> {
    let f = fcntl(fd, FcntlArg::F_GETFL).map_err(|_| Rejected::new("process_io"))?;
    fcntl(fd, FcntlArg::F_SETFL(OFlag::from_bits_truncate(f) | OFlag::O_NONBLOCK))
        .map_err(|_| Rejected::new("process_io"))?;
    Ok(())
}
fn drain(r: &mut impl Read, out: &mut Vec<u8>, cap: usize) -> Result<bool, Rejected> {
    let mut buf = [0; 8192];
    match r.read(&mut buf) {
        Ok(0) => Ok(true),
        Ok(n) => {
            if out.len().saturating_add(n) > cap {
                return Err(Rejected::new("process_output_limit"));
            }
            out.extend_from_slice(buf.get(..n).ok_or(Rejected::new("process_io"))?);
            Ok(false)
        }
        Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted) => Ok(false),
        Err(_) => Err(Rejected::new("process_io")),
    }
}
pub(crate) fn run(path: &std::path::Path, s: &CommandSpec) -> Result<Vec<u8>, Rejected> {
    let start = Instant::now();
    let mut child = Reap(
        Command::new(path)
            .args(&s.argv)
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| Rejected::new("process_spawn"))?,
    );
    let fail = Rejected::new("process_io");
    let mut input = Some(child.0.stdin.take().ok_or(fail)?);
    let mut output = child.0.stdout.take().ok_or(fail)?;
    let mut error = child.0.stderr.take().ok_or(fail)?;
    if let Some(i) = &input {
        nonblock(i)?;
    }
    nonblock(&output)?;
    nonblock(&error)?;
    let (mut sent, mut out, mut err) = (0, Vec::new(), Vec::new());
    let (mut out_end, mut err_end, mut status) = (false, false, None);
    loop {
        if start.elapsed() >= Duration::from_millis(u64::from(s.timeout_ms)) {
            return Err(Rejected::new("process_timeout"));
        }
        if let Some(i) = &mut input {
            if sent == s.stdin.len() {
                input = None;
            } else {
                let end = sent.saturating_add(8192).min(s.stdin.len());
                match i.write(s.stdin.get(sent..end).ok_or(fail)?) {
                    Ok(0) => return Err(fail),
                    Ok(n) => sent += n,
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted) => {}
                    Err(_) => return Err(fail),
                }
            }
        }
        if !out_end {
            out_end = drain(&mut output, &mut out, s.max_output)?;
        }
        if !err_end {
            err_end = drain(&mut error, &mut err, s.max_output)?;
        }
        if status.is_none() {
            status = child.0.try_wait().map_err(|_| fail)?;
        }
        if let Some(exit) = status
            && out_end
            && err_end
        {
            if !exit.success() || sent != s.stdin.len() {
                return Err(Rejected::new("process_failed"));
            }
            return Ok(out);
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
/// Fixed read-only supervision probes; uses the same bounded/reaped transport.
pub(crate) fn supervision_probe(timer: bool) -> Result<Vec<u8>, Rejected> {
    let (path, args): (&str, &[&str]) = if timer {
        ("/usr/bin/systemctl", &["show", "spudguard-guardian.timer", "--property=ActiveState", "--value"])
    } else {
        (
            "/usr/bin/systemctl",
            &[
                "show",
                "spudguard-guardian.service",
                "--property=Result",
                "--property=ExecMainCode",
                "--property=ExecMainStatus",
                "--property=ExecMainExitTimestampMonotonic",
            ],
        )
    };
    observation(path, args)
}
pub(crate) fn chrony_probe(sources: bool) -> Result<Vec<u8>, Rejected> {
    observation(
        "/usr/bin/chronyc",
        &["-h", "/run/chrony/chronyd.sock", "-n", "-c", if sources { "sources" } else { "tracking" }],
    )
}
pub(crate) fn timesync_probe(synced: bool) -> Result<Vec<u8>, Rejected> {
    if synced {
        observation("/usr/bin/timedatectl", &["show", "--property=NTPSynchronized", "--value"])
    } else {
        observation(
            "/usr/bin/busctl",
            &[
                "--system",
                "--json=short",
                "get-property",
                "org.freedesktop.timesync1",
                "/org/freedesktop/timesync1",
                "org.freedesktop.timesync1.Manager",
                "NTPMessage",
            ],
        )
    }
}
fn observation(path: &str, args: &[&str]) -> Result<Vec<u8>, Rejected> {
    run(
        std::path::Path::new(path),
        &CommandSpec {
            program: Program::Nft,
            argv: args.iter().map(|s| (*s).into()).collect(),
            stdin: vec![],
            timeout_ms: 1000,
            max_output: 16384,
        },
    )
}
/// Dedicated network adapter, never used by nft or release. No redirects/retries.
pub(crate) fn curl(input: &[u8]) -> Result<Vec<u8>, Rejected> {
    let spec = CommandSpec {
        program: Program::Nft,
        argv: [
            "--disable",
            "--config",
            "-",
            "--proto",
            "=https",
            "--request",
            "POST",
            "--connect-timeout",
            "8",
            "--max-time",
            "10",
            "--max-filesize",
            "65536",
            "--silent",
            "--write-out",
            "\\n%{http_code}",
        ]
        .iter()
        .map(|s| (*s).into())
        .collect(),
        stdin: input.to_vec(),
        timeout_ms: 10000,
        max_output: 65540,
    };
    run(std::path::Path::new("/usr/bin/curl"), &spec)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn spec() -> CommandSpec {
        CommandSpec {
            program: Program::Nft,
            argv: vec!["-f".into(), "-".into()],
            stdin: vec![],
            timeout_ms: 100,
            max_output: 1024,
        }
    }
    #[test]
    fn fixed_argv_and_budgets() {
        spud_response::denylist::enable_test_site();
        let mut s = spec();
        s.argv = vec!["delete".into()];
        assert!(validate(&s).is_err());
        s = spec();
        s.timeout_ms = 10001;
        assert!(validate(&s).is_err());
        s = spec();
        s.max_output = 1048577;
        assert!(validate(&s).is_err());
    }
    // Harmless real executables only. No test has access to NftProcess.execute.
    #[test]
    fn real_child_success_and_nonzero_are_reaped() {
        spud_response::denylist::enable_test_site();
        assert_eq!(run(std::path::Path::new("/usr/bin/true"), &spec()).unwrap(), b"");
        assert_eq!(run(std::path::Path::new("/usr/bin/false"), &spec()).unwrap_err().code(), "process_failed");
    }
    #[test]
    fn output_is_bounded() {
        spud_response::denylist::enable_test_site();
        let mut s = spec();
        s.max_output = 1;
        assert_eq!(run(std::path::Path::new("/usr/bin/yes"), &s).unwrap_err().code(), "process_output_limit");
    }
    fn fixture(code: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let path = dir.path().join("stand-in");
        std::fs::write(&path, format!("#!/usr/bin/python3\n{code}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        (dir, path)
    }
    #[test]
    fn timeout_kills_and_reaps_a_stalled_child() {
        spud_response::denylist::enable_test_site();
        let (_dir, path) = fixture("while True: pass");
        let mut s = spec();
        s.timeout_ms = 20;
        s.argv = vec![path.to_string_lossy().into_owned()];
        assert_eq!(run(std::path::Path::new("/usr/bin/python3"), &s).unwrap_err().code(), "process_timeout");
    }
    #[test]
    fn concurrent_pipes_do_not_deadlock_before_stdin_is_consumed() {
        spud_response::denylist::enable_test_site();
        let (_dir, path) = fixture(
            "import os, sys\nos.write(1, b'x' * 65536)\nos.write(2, b'e' * 65536)\ndata = sys.stdin.buffer.read()\nsys.exit(0 if len(data) == 200000 else 1)",
        );
        let mut s = spec();
        s.timeout_ms = 2000;
        s.max_output = 100000;
        s.stdin = vec![0; 200000];
        s.argv = vec![path.to_string_lossy().into_owned()];
        assert_eq!(run(std::path::Path::new("/usr/bin/python3"), &s).unwrap().len(), 65536);
    }
}
