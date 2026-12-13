//! Host effects. Every effect spudctl has on a host (systemd jobs, drop-ins,
//! the release symlink, staging copies, child processes, the dead-man timer)
//! goes through [`Runner`]. Three implementations:
//!
//! - [`SystemRunner`]: the real host (`--apply`);
//! - [`DryRunRunner`]: the default. Reads the real host, simulates every
//!   mutation in an in-memory overlay and never changes anything;
//! - [`crate::sim::FakeRunner`]: a deterministic simulated host for tests.
//!
//! There is deliberately **no kill verb**: spudctl never signals a service
//! itself, and the drain drop-in sets `SendSIGKILL=no` (never SIGKILL).

use crate::error::{Result, ensure, rej};
use crate::fsops;
use crate::inventory::Inventory;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::{Duration, Instant};

/// `systemctl`, by absolute path (no PATH lookup).
pub const SYSTEMCTL: &str = "/usr/bin/systemctl";
/// `systemd-run`, by absolute path.
pub const SYSTEMD_RUN: &str = "/usr/bin/systemd-run";
/// Directory for runtime (non-persistent) unit drop-ins.
pub const RUNTIME_UNIT_DIR: &str = "/run/systemd/system";
/// Maximum argv elements for any child command.
pub const MAX_ARGS: usize = 128;
/// Maximum bytes of any one argument.
pub const MAX_ARG_BYTES: usize = 4096;
/// Default cap on captured stdout and stderr (each).
pub const DEFAULT_MAX_OUTPUT: usize = 1024 * 1024;
/// Hard cap on captured stdout and stderr (each).
pub const HARD_MAX_OUTPUT: usize = 64 * 1024 * 1024;
/// Maximum units examined by [`Runner::units_referencing`].
pub const MAX_UNITS_SCANNED: usize = 4096;

/// A validated systemd unit name (`[A-Za-z0-9:_.@\\-]`, a known suffix, no leading `-`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UnitName(String);

impl UnitName {
    /// Validate a unit name.
    pub fn parse(s: &str) -> Result<Self> {
        let ok_chars =
            s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'@' | b'-' | b'\\'));
        let suffix = [".service", ".timer", ".target", ".socket", ".path"].iter().any(|x| s.ends_with(x));
        ensure(
            !s.is_empty() && s.len() <= 200 && ok_chars && suffix && !s.starts_with('-') && !s.starts_with('.'),
            "invalid_unit_name",
        )?;
        Ok(UnitName(s.to_owned()))
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The same unit name with another suffix (`foo.service` -> `foo.timer`).
    pub fn with_suffix(&self, suffix: &str) -> Result<Self> {
        let stem = self.0.rsplit_once('.').map(|(a, _)| a).unwrap_or(&self.0);
        UnitName::parse(&format!("{stem}{suffix}"))
    }
}

impl std::fmt::Display for UnitName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Unit properties spudctl reads (`systemctl show`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnitStatus {
    /// `LoadState` (`loaded`, `not-found`, ...).
    pub load_state: String,
    /// `ActiveState` (`active`, `inactive`, `failed`, `activating`, `deactivating`, ...).
    pub active_state: String,
    /// `SubState`.
    pub sub_state: String,
    /// `MainPID` (0 when none).
    pub main_pid: u32,
    /// `TasksCurrent`; `None` when not accounted.
    pub tasks_current: Option<u64>,
    /// `NRestarts`.
    pub n_restarts: u64,
}

impl UnitStatus {
    /// Stopped with no process left in its cgroup.
    pub fn is_fully_stopped(&self) -> bool {
        matches!(self.active_state.as_str(), "inactive" | "failed")
            && self.main_pid == 0
            && self.tasks_current.unwrap_or(0) == 0
    }

    /// Running.
    pub fn is_active(&self) -> bool {
        self.active_state == "active"
    }

    /// Parse `systemctl show` `Key=Value` output (unknown keys ignored).
    pub fn parse_show(out: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(out).map_err(|_| rej("systemctl_output"))?;
        let mut st = UnitStatus::default();
        for line in text.lines().take(256) {
            let Some((k, v)) = line.split_once('=') else { continue };
            match k {
                "LoadState" => st.load_state = bounded_token(v)?,
                "ActiveState" => st.active_state = bounded_token(v)?,
                "SubState" => st.sub_state = bounded_token(v)?,
                "MainPID" => st.main_pid = v.trim().parse().map_err(|_| rej("systemctl_output"))?,
                "TasksCurrent" => {
                    // systemd prints `[not set]` or 2^64-1 when accounting is off.
                    st.tasks_current = v.trim().parse::<u64>().ok().filter(|n| *n != u64::MAX);
                }
                "NRestarts" => st.n_restarts = v.trim().parse().unwrap_or(0),
                _ => {}
            }
        }
        ensure(!st.load_state.is_empty() && !st.active_state.is_empty(), "systemctl_output")?;
        Ok(st)
    }
}

fn bounded_token(v: &str) -> Result<String> {
    let v = v.trim();
    ensure(v.len() <= 64 && v.bytes().all(|b| b.is_ascii_graphic()), "systemctl_output")?;
    Ok(v.to_owned())
}

/// Job verbs. No kill: spudctl never signals services itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnitVerb {
    /// `systemctl --no-block start`.
    Start,
    /// `systemctl --no-block stop` (SIGTERM; the drain drop-in disables SIGKILL).
    Stop,
}

impl UnitVerb {
    fn as_str(self) -> &'static str {
        match self {
            UnitVerb::Start => "start",
            UnitVerb::Stop => "stop",
        }
    }
}

/// A child process: absolute program, fixed argv, cleared environment, bounded output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandSpec {
    /// Absolute program path.
    pub program: PathBuf,
    /// Arguments (no shell, ever).
    pub args: Vec<String>,
    /// Wall-clock bound.
    pub timeout: Duration,
    /// Cap on captured stdout and stderr, each.
    pub max_output: usize,
}

impl CommandSpec {
    /// Validated constructor.
    pub fn new(program: impl Into<PathBuf>, args: Vec<String>, timeout: Duration) -> Result<Self> {
        let spec = CommandSpec { program: program.into(), args, timeout, max_output: DEFAULT_MAX_OUTPUT };
        spec.validate()?;
        Ok(spec)
    }

    /// Check bounds: absolute program, bounded argv, no NUL bytes.
    pub fn validate(&self) -> Result<()> {
        let prog = self.program.to_str().ok_or_else(|| rej("command_program"))?;
        ensure(self.program.is_absolute() && !prog.contains('\0') && prog.len() <= MAX_ARG_BYTES, "command_program")?;
        ensure(self.args.len() <= MAX_ARGS, "command_args")?;
        ensure(self.args.iter().all(|a| a.len() <= MAX_ARG_BYTES && !a.contains('\0')), "command_args")?;
        ensure(self.max_output <= HARD_MAX_OUTPUT, "command_output_budget")?;
        ensure(!self.timeout.is_zero() && self.timeout <= Duration::from_secs(4 * 3600), "command_timeout_budget")?;
        Ok(())
    }

    /// `program arg...` for receipts (arguments are spudctl-built, never secrets).
    pub fn argv(&self) -> Vec<String> {
        let mut v = vec![self.program.to_string_lossy().into_owned()];
        v.extend(self.args.iter().cloned());
        v
    }
}

/// Captured result of a child process.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CommandOutput {
    /// Exit code; `None` if killed by a signal or timed out.
    pub status: Option<i32>,
    /// Captured stdout (at most `max_output` bytes).
    pub stdout: Vec<u8>,
    /// Captured stderr (at most `max_output` bytes).
    pub stderr: Vec<u8>,
    /// The wall-clock bound expired.
    pub timed_out: bool,
    /// Output exceeded the cap and was truncated.
    pub truncated: bool,
    /// Elapsed milliseconds.
    pub elapsed_ms: u64,
}

impl CommandOutput {
    /// Exit status 0 within bounds.
    pub fn success(&self) -> bool {
        self.status == Some(0) && !self.timed_out
    }
}

/// Whether effects are real.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Effects are applied to the host.
    Apply,
    /// Effects are simulated; nothing on the host changes.
    DryRun,
}

/// The host-effect boundary.
pub trait Runner {
    /// Apply or dry run.
    fn mode(&self) -> Mode;
    /// Wall clock, Unix seconds.
    fn now_unix(&self) -> f64;
    /// Monotonic milliseconds (for bounded waits).
    fn monotonic_ms(&self) -> u64;
    /// Wait (simulated runners advance a virtual clock instead).
    fn sleep_ms(&mut self, ms: u64);
    /// Read unit properties.
    fn unit_status(&mut self, unit: &UnitName) -> Result<UnitStatus>;
    /// Queue a start/stop job without blocking.
    fn unit_job(&mut self, verb: UnitVerb, unit: &UnitName) -> Result<()>;
    /// `systemctl daemon-reload`.
    fn daemon_reload(&mut self) -> Result<()>;
    /// Service units whose ExecStart/WorkingDirectory/... mention any of `needles`.
    fn units_referencing(&mut self, needles: &[String]) -> Result<Vec<UnitName>>;
    /// Create `/run/systemd/system/<unit>.d/<name>.conf` (refuses to overwrite).
    fn put_runtime_dropin(&mut self, unit: &UnitName, name: &str, body: &str) -> Result<()>;
    /// Remove that drop-in (missing is fine).
    fn remove_runtime_dropin(&mut self, unit: &UnitName, name: &str) -> Result<()>;
    /// Target of the release symlink; `None` if absent. Refuses non-symlinks.
    fn read_link(&mut self, link: &Path) -> Result<Option<PathBuf>>;
    /// Atomically point `link` at `target` (temporary symlink + rename).
    fn swap_symlink(&mut self, link: &Path, target: &Path) -> Result<()>;
    /// Copy the files of `inv` from `src` into the new directory `dest`.
    fn stage_tree(&mut self, src: &Path, inv: &Inventory, dest: &Path) -> Result<()>;
    /// Hash a directory tree (read-only; dry runs read the real host).
    fn inventory(&mut self, root: &Path, strict: bool) -> Result<Inventory>;
    /// Read bounded private health JSON as the role user (simulation uses fixture files).
    fn health_record(&mut self, file: &Path, _user: &str) -> Result<spud_proto::Value> {
        crate::release_cli::read_health(file)
    }
    /// Run a child process.
    fn run(&mut self, spec: &CommandSpec) -> Result<CommandOutput>;
    /// Arm a `systemd-run --on-active` dead-man timer running `argv`.
    fn arm_deadman(&mut self, unit: &UnitName, delay_secs: u64, argv: &[String]) -> Result<()>;
    /// Stop the dead-man timer.
    fn disarm_deadman(&mut self, unit: &UnitName) -> Result<()>;
}

// ---------------------------------------------------------------------------
// Real host
// ---------------------------------------------------------------------------

/// The real host.
#[derive(Debug)]
pub struct SystemRunner {
    start: Instant,
}

impl Default for SystemRunner {
    fn default() -> Self {
        SystemRunner { start: Instant::now() }
    }
}

impl SystemRunner {
    /// New runner.
    pub fn new() -> Self {
        Self::default()
    }

    fn systemctl(&mut self, args: &[&str]) -> Result<CommandOutput> {
        let spec =
            CommandSpec::new(SYSTEMCTL, args.iter().map(|s| (*s).to_owned()).collect(), Duration::from_secs(60))?;
        run_command(&spec)
    }

    fn systemctl_ok(&mut self, args: &[&str], code: &'static str) -> Result<()> {
        let out = self.systemctl(args)?;
        ensure(out.success(), code)
    }
}

impl Runner for SystemRunner {
    fn health_record(&mut self, file: &Path, user: &str) -> Result<spud_proto::Value> {
        let exe = std::env::current_exe()?;
        let spec = CommandSpec::new("/usr/sbin/runuser", vec!["--user".into(), user.into(), "--".into(), exe.to_string_lossy().into_owned(), "release-health-read".into(), file.to_string_lossy().into_owned()], Duration::from_secs(5))?;
        let out = run_command(&spec)?;
        ensure(out.success(), "health_read_failed")?;
        spud_proto::strict::parse(&out.stdout, &spud_proto::strict::Limits::with_max_bytes(256 * 1024)).map_err(Into::into)
    }

    fn mode(&self) -> Mode {
        Mode::Apply
    }

    fn now_unix(&self) -> f64 {
        wall_now()
    }

    fn monotonic_ms(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn sleep_ms(&mut self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms.min(60_000)));
    }

    fn unit_status(&mut self, unit: &UnitName) -> Result<UnitStatus> {
        let out = self.systemctl(&[
            "show",
            "--property=LoadState,ActiveState,SubState,MainPID,TasksCurrent,NRestarts",
            "--",
            unit.as_str(),
        ])?;
        ensure(out.success(), "systemctl_show_failed")?;
        UnitStatus::parse_show(&out.stdout)
    }

    fn unit_job(&mut self, verb: UnitVerb, unit: &UnitName) -> Result<()> {
        let code = match verb {
            UnitVerb::Start => "unit_start_job_failed",
            UnitVerb::Stop => "unit_stop_job_failed",
        };
        self.systemctl_ok(&["--no-block", verb.as_str(), "--", unit.as_str()], code)
    }

    fn daemon_reload(&mut self) -> Result<()> {
        self.systemctl_ok(&["daemon-reload"], "daemon_reload_failed")
    }

    fn units_referencing(&mut self, needles: &[String]) -> Result<Vec<UnitName>> {
        let out = self.systemctl(&["list-units", "--all", "--type=service", "--plain", "--no-legend", "--no-pager"])?;
        ensure(out.success(), "systemctl_list_failed")?;
        let text = std::str::from_utf8(&out.stdout).map_err(|_| rej("systemctl_output"))?;
        let mut units = Vec::new();
        for line in text.lines() {
            if let Some(first) = line.split_whitespace().next()
                && let Ok(u) = UnitName::parse(first)
            {
                units.push(u);
            }
            ensure(units.len() <= MAX_UNITS_SCANNED, "too_many_units")?;
        }
        let mut hits = Vec::new();
        for chunk in units.chunks(64) {
            let mut args: Vec<String> = vec![
                "show".into(),
                "--property=Id,ExecStart,ExecStartPre,ExecStartPost,ExecReload,WorkingDirectory,RootDirectory,Environment".into(),
                "--".into(),
            ];
            args.extend(chunk.iter().map(|u| u.as_str().to_owned()));
            let spec = CommandSpec {
                max_output: 16 * 1024 * 1024,
                ..CommandSpec::new(SYSTEMCTL, args, Duration::from_secs(60))?
            };
            let out = run_command(&spec)?;
            ensure(out.success() && !out.truncated, "systemctl_show_failed")?;
            hits.extend(units_mentioning(&out.stdout, needles)?);
        }
        hits.sort();
        hits.dedup();
        Ok(hits)
    }

    fn put_runtime_dropin(&mut self, unit: &UnitName, name: &str, body: &str) -> Result<()> {
        fsops::put_dropin(Path::new(RUNTIME_UNIT_DIR), unit, name, body)
    }

    fn remove_runtime_dropin(&mut self, unit: &UnitName, name: &str) -> Result<()> {
        fsops::remove_dropin(Path::new(RUNTIME_UNIT_DIR), unit, name)
    }

    fn read_link(&mut self, link: &Path) -> Result<Option<PathBuf>> {
        fsops::read_link(link)
    }

    fn swap_symlink(&mut self, link: &Path, target: &Path) -> Result<()> {
        fsops::swap_symlink(link, target)
    }

    fn stage_tree(&mut self, src: &Path, inv: &Inventory, dest: &Path) -> Result<()> {
        fsops::stage_tree(src, inv, dest)
    }

    fn inventory(&mut self, root: &Path, strict: bool) -> Result<Inventory> {
        crate::inventory::inventory(root, &crate::inventory::InventoryLimits::default_for(strict))
    }

    fn run(&mut self, spec: &CommandSpec) -> Result<CommandOutput> {
        run_command(spec)
    }

    fn arm_deadman(&mut self, unit: &UnitName, delay_secs: u64, argv: &[String]) -> Result<()> {
        let spec = deadman_spec(unit, delay_secs, argv)?;
        let out = run_command(&spec)?;
        ensure(out.success(), "deadman_arm_failed")
    }

    fn disarm_deadman(&mut self, unit: &UnitName) -> Result<()> {
        let timer = unit.with_suffix(".timer")?;
        self.systemctl_ok(&["stop", "--", timer.as_str()], "deadman_disarm_failed")
    }
}

/// The `systemd-run` invocation that arms a dead-man rollback timer.
pub fn deadman_spec(unit: &UnitName, delay_secs: u64, argv: &[String]) -> Result<CommandSpec> {
    ensure((10..=3600).contains(&delay_secs), "deadman_delay")?;
    let prog = argv.first().ok_or_else(|| rej("deadman_argv"))?;
    ensure(prog.starts_with('/'), "deadman_argv")?;
    let stem = unit.as_str().strip_suffix(".service").ok_or_else(|| rej("deadman_unit"))?;
    let mut args = vec![
        format!("--unit={stem}"),
        format!("--on-active={delay_secs}s"),
        "--timer-property=AccuracySec=1s".into(),
        "--collect".into(),
        "--property=Type=oneshot".into(),
        "--property=TimeoutStartSec=infinity".into(),
    ];
    args.extend(argv.iter().cloned());
    CommandSpec::new(SYSTEMD_RUN, args, Duration::from_secs(60))
}

/// Parse `systemctl show -p Id,...` blocks and return the units whose values mention a needle.
pub fn units_mentioning(out: &[u8], needles: &[String]) -> Result<Vec<UnitName>> {
    let text = std::str::from_utf8(out).map_err(|_| rej("systemctl_output"))?;
    let mut hits = Vec::new();
    let mut current: Option<UnitName> = None;
    let mut hit = false;
    let flush = |current: &mut Option<UnitName>, hit: &mut bool, hits: &mut Vec<UnitName>| {
        if let Some(u) = current.take()
            && *hit
        {
            hits.push(u);
        }
        *hit = false;
    };
    for line in text.lines() {
        if line.is_empty() {
            flush(&mut current, &mut hit, &mut hits);
            continue;
        }
        if let Some(id) = line.strip_prefix("Id=") {
            flush(&mut current, &mut hit, &mut hits);
            current = UnitName::parse(id.trim()).ok();
            continue;
        }
        if needles.iter().any(|n| !n.is_empty() && line.contains(n.as_str())) {
            hit = true;
        }
    }
    flush(&mut current, &mut hit, &mut hits);
    Ok(hits)
}

/// Wall clock as Unix seconds.
pub fn wall_now() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

/// How long a child's output is waited for at least, once the child itself has ended.
pub(crate) const PIPE_GRACE: Duration = Duration::from_secs(2);

/// Until when to wait for the output of a child that has ended: the end of its time, or
/// [`PIPE_GRACE`] from now when that is later (always, when it ran out of time).
pub(crate) fn pipes_until(started: Instant, timeout: Duration) -> Instant {
    let grace = Instant::now() + PIPE_GRACE;
    started.checked_add(timeout).map_or(grace, |t| t.max(grace))
}

/// One output of a child, read up to a cap on a thread of its own.
///
/// The output ends only when every process holding the pipe has closed it, and that may be one
/// the child started and left behind: killing the child does not end it. So the reader is
/// waited for up to a time ([`Capture::finish`]), never joined without one. One still reading
/// then, or when the capture is dropped, keeps nothing more, and closes the pipe at the next
/// output.
pub(crate) struct Capture {
    read: Arc<Mutex<CaptureState>>,
    /// Never sent on: the reader drops its end when the output ended.
    ended: mpsc::Receiver<()>,
}

/// What the reader of a [`Capture`] shares with it.
#[derive(Default)]
struct CaptureState {
    bytes: Vec<u8>,
    /// There was more than the cap.
    truncated: bool,
    /// [`Capture::finish`] has taken `bytes`, or the [`Capture`] was dropped: nothing more is wanted.
    done: bool,
}

/// What [`Capture::finish`] got.
#[derive(Default)]
pub(crate) struct Captured {
    pub bytes: Vec<u8>,
    /// There was more than the cap.
    pub truncated: bool,
    /// The pipe was still held open when the time was up, so `bytes` may not be all of it.
    pub open: bool,
}

impl Capture {
    pub(crate) fn start<R: Read + Send + 'static>(mut r: R, cap: usize) -> Capture {
        let read = Arc::new(Mutex::new(CaptureState::default()));
        let (tx, ended) = mpsc::channel::<()>();
        let shared = Arc::clone(&read);
        std::thread::spawn(move || {
            let _ended_when_dropped = tx;
            let mut buf = [0u8; 8192];
            loop {
                match r.read(&mut buf) {
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        let mut state = shared.lock().unwrap_or_else(PoisonError::into_inner);
                        if state.done {
                            break; // ends the thread, which closes the pipe
                        }
                        let take = n.min(cap.saturating_sub(state.bytes.len()));
                        state.bytes.extend_from_slice(buf.get(..take).unwrap_or(&[]));
                        if take < n {
                            state.truncated = true; // keep draining so the child never blocks
                        }
                    }
                }
            }
        });
        Capture { read, ended }
    }

    /// What was read, once the output ended or `until` has come, whichever is first.
    pub(crate) fn finish(self, until: Instant) -> Captured {
        let open = self.ended.recv_timeout(until.saturating_duration_since(Instant::now())) == Err(mpsc::RecvTimeoutError::Timeout);
        let mut state = self.read.lock().unwrap_or_else(PoisonError::into_inner);
        state.done = true;
        Captured { bytes: std::mem::take(&mut state.bytes), truncated: state.truncated, open }
    }
}

/// A capture given up on without [`Capture::finish`] (an early error return, a panic) keeps
/// nothing more either, and its reader closes the pipe at the next output.
impl Drop for Capture {
    fn drop(&mut self) {
        let mut state = self.read.lock().unwrap_or_else(PoisonError::into_inner);
        state.done = true;
        drop(std::mem::take(&mut state.bytes));
    }
}

/// Run a child: absolute program, cleared environment (fixed PATH and LANG), stdin
/// closed, stdout/stderr captured up to the cap, bounded wall time. On timeout the
/// child is sent SIGTERM, then SIGKILL after 5 s (children are spudctl's own helper
/// processes, never services). Output still held open past the time by a process the child
/// left behind is a timeout too: what was read until then, and no status.
pub fn run_command(spec: &CommandSpec) -> Result<CommandOutput> {
    spec.validate()?;
    let started = Instant::now();
    let mut child = Command::new(&spec.program)
        .args(&spec.args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LANG", "C.UTF-8")
        .env("SYSTEMD_PAGER", "")
        .env("SYSTEMD_COLORS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let out_h = child.stdout.take().map(|s| Capture::start(s, spec.max_output));
    let err_h = child.stderr.take().map(|s| Capture::start(s, spec.max_output));
    let mut timed_out = false;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if started.elapsed() >= spec.timeout {
            timed_out = true;
            if let Ok(pid) = i32::try_from(child.id()) {
                let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), nix::sys::signal::Signal::SIGTERM);
            }
            let grace = Instant::now();
            let st = loop {
                if let Some(st) = child.try_wait()? {
                    break st;
                }
                if grace.elapsed() >= Duration::from_secs(5) {
                    let _ = child.kill();
                    break child.wait()?;
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            break st;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let until = pipes_until(started, spec.timeout);
    let out = out_h.map(|h| h.finish(until)).unwrap_or_default();
    let err = err_h.map(|h| h.finish(until)).unwrap_or_default();
    let timed_out = timed_out || out.open || err.open;
    Ok(CommandOutput {
        status: if timed_out { None } else { status.code() },
        stdout: out.bytes,
        stderr: err.bytes,
        timed_out,
        truncated: out.truncated || err.truncated,
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

// ---------------------------------------------------------------------------
// Dry run
// ---------------------------------------------------------------------------

/// Default mode: reads go to the inner (real) runner, mutations are simulated
/// in an overlay, and the virtual clock advances instead of sleeping.
pub struct DryRunRunner<R: Runner> {
    inner: R,
    links: BTreeMap<PathBuf, Option<PathBuf>>,
    units: BTreeMap<UnitName, UnitStatus>,
    virtual_ms: u64,
    next_pid: u32,
}

impl<R: Runner> DryRunRunner<R> {
    /// Wrap a reader.
    pub fn new(inner: R) -> Self {
        DryRunRunner { inner, links: BTreeMap::new(), units: BTreeMap::new(), virtual_ms: 0, next_pid: 900_000 }
    }

    fn status_or_assumed(&mut self, unit: &UnitName) -> UnitStatus {
        if let Some(s) = self.units.get(unit) {
            return s.clone();
        }
        // A dry run without systemd access assumes a running unit.
        self.inner.unit_status(unit).unwrap_or_else(|_| UnitStatus {
            load_state: "loaded".into(),
            active_state: "active".into(),
            sub_state: "running".into(),
            main_pid: 1,
            tasks_current: Some(1),
            n_restarts: 0,
        })
    }
}

impl<R: Runner> Runner for DryRunRunner<R> {
    fn mode(&self) -> Mode {
        Mode::DryRun
    }
    fn now_unix(&self) -> f64 {
        self.inner.now_unix()
    }
    fn monotonic_ms(&self) -> u64 {
        self.inner.monotonic_ms().saturating_add(self.virtual_ms)
    }
    fn sleep_ms(&mut self, ms: u64) {
        self.virtual_ms = self.virtual_ms.saturating_add(ms);
    }
    fn unit_status(&mut self, unit: &UnitName) -> Result<UnitStatus> {
        Ok(self.status_or_assumed(unit))
    }
    fn unit_job(&mut self, verb: UnitVerb, unit: &UnitName) -> Result<()> {
        let mut st = self.status_or_assumed(unit);
        match verb {
            UnitVerb::Stop => {
                st.active_state = "inactive".into();
                st.sub_state = "dead".into();
                st.main_pid = 0;
                st.tasks_current = Some(0);
            }
            UnitVerb::Start => {
                self.next_pid = self.next_pid.saturating_add(1);
                st.active_state = "active".into();
                st.sub_state = "running".into();
                st.main_pid = self.next_pid;
                st.tasks_current = Some(1);
            }
        }
        self.units.insert(unit.clone(), st);
        Ok(())
    }
    fn daemon_reload(&mut self) -> Result<()> {
        Ok(())
    }
    fn units_referencing(&mut self, needles: &[String]) -> Result<Vec<UnitName>> {
        self.inner.units_referencing(needles)
    }
    fn put_runtime_dropin(&mut self, _unit: &UnitName, _name: &str, _body: &str) -> Result<()> {
        Ok(())
    }
    fn remove_runtime_dropin(&mut self, _unit: &UnitName, _name: &str) -> Result<()> {
        Ok(())
    }
    fn read_link(&mut self, link: &Path) -> Result<Option<PathBuf>> {
        match self.links.get(link) {
            Some(t) => Ok(t.clone()),
            None => self.inner.read_link(link),
        }
    }
    fn swap_symlink(&mut self, link: &Path, target: &Path) -> Result<()> {
        self.links.insert(link.to_path_buf(), Some(target.to_path_buf()));
        Ok(())
    }
    fn stage_tree(&mut self, _src: &Path, _inv: &Inventory, _dest: &Path) -> Result<()> {
        Ok(())
    }
    fn inventory(&mut self, root: &Path, strict: bool) -> Result<Inventory> {
        self.inner.inventory(root, strict)
    }
    fn run(&mut self, spec: &CommandSpec) -> Result<CommandOutput> {
        spec.validate()?;
        Ok(CommandOutput { status: Some(0), ..CommandOutput::default() })
    }
    fn arm_deadman(&mut self, unit: &UnitName, delay_secs: u64, argv: &[String]) -> Result<()> {
        deadman_spec(unit, delay_secs, argv).map(|_| ())
    }
    fn disarm_deadman(&mut self, _unit: &UnitName) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::io::Write;

    #[test]
    fn unit_names_are_validated() {
        assert!(UnitName::parse("sg-investigate.service").is_ok());
        assert!(UnitName::parse("getty@tty1.service").is_ok());
        for bad in ["", "-x.service", "x", "a b.service", "x.service;rm", "../x.service", ".service"] {
            assert!(UnitName::parse(bad).is_err(), "{bad} accepted");
        }
        assert_eq!(UnitName::parse("a.service").unwrap().with_suffix(".timer").unwrap().as_str(), "a.timer");
    }

    #[test]
    fn show_output_parses_and_tolerates_unset_tasks() {
        let st = UnitStatus::parse_show(
            b"LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\nTasksCurrent=[not set]\nNRestarts=0\n",
        )
        .unwrap();
        assert!(st.is_fully_stopped());
        let st = UnitStatus::parse_show(
            b"LoadState=loaded\nActiveState=failed\nSubState=failed\nMainPID=0\nTasksCurrent=2\n",
        )
        .unwrap();
        assert!(!st.is_fully_stopped(), "leftover processes must not count as stopped");
        assert!(UnitStatus::parse_show(b"garbage").is_err());
    }

    #[test]
    fn units_mentioning_finds_release_importers() {
        let out = b"Id=a.service\nExecStart={ path=/opt/spudguard/current/bin/sg-a ; argv[]=x }\nWorkingDirectory=/\n\nId=b.service\nExecStart={ path=/usr/bin/b }\n\nId=c.service\nWorkingDirectory=/opt/spudguard/releases/abc\n";
        let hits =
            units_mentioning(out, &["/opt/spudguard/current".into(), "/opt/spudguard/releases/".into()]).unwrap();
        let names: Vec<_> = hits.iter().map(|u| u.as_str()).collect();
        assert_eq!(names, ["a.service", "c.service"]);
    }

    #[test]
    fn command_spec_requires_absolute_program_and_bounds() {
        assert!(CommandSpec::new("true", vec![], Duration::from_secs(1)).is_err());
        assert!(CommandSpec::new("/bin/true", vec!["a\0b".into()], Duration::from_secs(1)).is_err());
        assert!(CommandSpec::new("/bin/true", vec![], Duration::ZERO).is_err());
        assert!(CommandSpec::new("/bin/true", vec![], Duration::from_secs(1)).is_ok());
    }

    #[test]
    fn run_command_bounds_output_and_time() {
        // Uses /usr/bin coreutils only; the sandbox mounts /usr read-only.
        let spec = CommandSpec {
            max_output: 10,
            ..CommandSpec::new("/usr/bin/yes", vec![], Duration::from_millis(300)).unwrap()
        };
        let out = run_command(&spec).unwrap();
        assert!(out.timed_out && out.truncated && out.stdout.len() == 10 && !out.success());
        let out = run_command(&CommandSpec::new("/usr/bin/true", vec![], Duration::from_secs(5)).unwrap()).unwrap();
        assert!(out.success());
        let out = run_command(&CommandSpec::new("/usr/bin/env", vec![], Duration::from_secs(5)).unwrap()).unwrap();
        let env = String::from_utf8(out.stdout).unwrap();
        assert!(!env.contains("HOME="), "environment must be cleared");
    }

    /// A process the child left behind holds its output open long after the child ended.
    #[test]
    fn run_command_never_waits_for_a_process_the_child_left_behind() {
        for (script, why) in [
            ("echo said; sleep 60 & wait", "the child runs out of time"),
            ("echo said; sleep 60 &", "the child ends at once"),
        ] {
            let spec = CommandSpec::new("/bin/sh", vec!["-c".into(), script.into()], Duration::from_secs(2)).unwrap();
            let started = Instant::now();
            let out = run_command(&spec).unwrap();
            assert!(started.elapsed() < Duration::from_secs(30), "{why}: {:?}", started.elapsed());
            assert!(out.timed_out && out.status.is_none() && !out.success(), "{why}");
            assert_eq!(out.stdout, b"said\n", "{why}");
        }
    }

    /// Poll `ok` for up to 10 s.
    fn within_10s(mut ok: impl FnMut() -> bool) -> bool {
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            if ok() {
                return true;
            }
            if Instant::now() >= until {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// A process the child left behind writes on after its output was given up on.
    #[test]
    fn capture_keeps_nothing_and_closes_the_pipe_after_finish() {
        // The writer ends by itself after 30 s at least, so a failure here leaves nothing for good.
        let script = "(i=0; while [ $i -lt 600 ]; do echo more; i=$((i+1)); sleep 0.05; done) &";
        let mut child = Command::new("/bin/sh")
            .args(["-c", script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // The writer holds stderr too and writes nothing to it: it ends when the writer does.
        let mut alive = child.stderr.take().unwrap();
        let (writer_ended, writer_end) = mpsc::channel();
        std::thread::spawn(move || writer_ended.send(alive.read(&mut [0u8; 1]).unwrap()));

        let capture = Capture::start(child.stdout.take().unwrap(), 1024);
        let state = Arc::clone(&capture.read);
        assert!(child.wait().unwrap().success());
        assert!(within_10s(|| !state.lock().unwrap().bytes.is_empty()), "nothing was read");
        let got = capture.finish(Instant::now());
        assert!(got.open && got.bytes.starts_with(b"more\n"));

        // Its next output finds the pipe closed (SIGPIPE), and the reader is gone.
        assert_eq!(writer_end.recv_timeout(Duration::from_secs(10)), Ok(0), "the pipe was not closed");
        assert!(within_10s(|| Arc::strong_count(&state) == 1), "the reader did not end");
        let state = state.lock().unwrap();
        assert!(state.done && !state.truncated && state.bytes.capacity() == 0, "kept {} bytes", state.bytes.len());
    }

    /// An early return or a panic drops the capture without [`Capture::finish`].
    #[test]
    fn capture_dropped_unfinished_keeps_nothing_and_closes_the_pipe() {
        let (mut writer, reader) = std::os::unix::net::UnixStream::pair().unwrap();
        writer.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let capture = Capture::start(reader, 1024);
        let state = Arc::clone(&capture.read);
        writer.write_all(b"before").unwrap();
        assert!(within_10s(|| state.lock().unwrap().bytes == b"before"), "nothing was read");

        drop(capture);
        {
            let state = state.lock().unwrap();
            assert!(state.done && state.bytes.capacity() == 0, "kept {} bytes", state.bytes.len());
        }
        // The next output is thrown away, and the pipe is closed.
        writer.write_all(b"after").unwrap();
        assert_eq!(writer.read(&mut [0u8; 1]).expect("the pipe was not closed"), 0);
        assert!(within_10s(|| Arc::strong_count(&state) == 1), "the reader did not end");
        let state = state.lock().unwrap();
        assert!(!state.truncated && state.bytes.capacity() == 0, "kept {} bytes", state.bytes.len());
    }

    #[test]
    fn capture_reads_on_after_an_interrupted_read() {
        struct Interrupted(std::vec::IntoIter<std::io::Result<&'static [u8]>>);
        impl Read for Interrupted {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let Some(next) = self.0.next() else { return Ok(0) };
                let bytes = next?;
                buf[..bytes.len()].copy_from_slice(bytes);
                Ok(bytes.len())
            }
        }
        let eintr = || Err(std::io::ErrorKind::Interrupted.into());
        let reads = vec![eintr(), Ok(b"one ".as_slice()), eintr(), eintr(), Ok(b"two".as_slice())];
        let got = Capture::start(Interrupted(reads.into_iter()), 64).finish(Instant::now() + Duration::from_secs(10));
        assert!(!got.open && !got.truncated);
        assert_eq!(got.bytes, b"one two");
    }

    #[test]
    fn deadman_spec_is_a_systemd_run_timer() {
        let u = UnitName::parse("spudctl-deadman-1.service").unwrap();
        let spec = deadman_spec(&u, 120, &["/usr/local/sbin/spudctl".into(), "deadman-rollback".into()]).unwrap();
        assert_eq!(spec.program, PathBuf::from(SYSTEMD_RUN));
        assert!(spec.args.contains(&"--on-active=120s".to_string()));
        assert!(spec.args.contains(&"--unit=spudctl-deadman-1".to_string()));
        assert!(deadman_spec(&u, 5, &["/x".into()]).is_err());
        assert!(deadman_spec(&u, 60, &["relative".into()]).is_err());
    }

    proptest! {
        #[test]
        fn parse_show_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = UnitStatus::parse_show(&bytes);
        }

        #[test]
        fn unit_name_parse_never_panics(s in ".{0,64}") {
            if let Ok(u) = UnitName::parse(&s) {
                prop_assert!(!u.as_str().starts_with('-'));
            }
        }
    }
}
