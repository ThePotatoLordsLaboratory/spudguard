//! Owner-approved, host/operation scoped SSH custody. No client-controlled SSH options.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing))]
use serde::{Deserialize, Serialize};
use spud_store::fs;
use std::{
    collections::BTreeMap,
    io::Write,
    os::unix::fs::{FileExt, MetadataExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct Error(pub &'static str);
impl Error {
    pub fn code(&self) -> &'static str {
        self.0
    }
}
pub type Result<T> = std::result::Result<T, Error>;
fn fault<T>(_: T) -> Error {
    Error("custody_fault")
}
pub fn now() -> Result<i64> {
    SystemTime::now().duration_since(UNIX_EPOCH).map_err(fault)?.as_secs().try_into().map_err(fault)
}
fn encode<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    spud_proto::canonical::to_vec_serialize(v).map_err(fault)
}
pub fn decode<T: serde::de::DeserializeOwned>(v: &[u8]) -> Result<T> {
    if v.len() > 65536 {
        return Err(Error("input_limit"));
    }
    spud_proto::from_slice(v, &spud_proto::strict::Limits::default()).map_err(|_| Error("invalid_request"))
}
fn atom(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && !s.starts_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"._".contains(&b) || b == b'-')
}
fn argument(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 4096
        && !s.starts_with('-')
        && !s.to_ascii_lowercase().contains("proxycommand")
        && !s.to_ascii_lowercase().contains("proxyjump")
        && !s.chars().any(|c| c.is_control())
}
/// Programs a profile may never start: shells, interpreters, generic wrappers, container/guest
/// executors and file/transfer tools. A fixed operation must be a reviewed remote helper that
/// encapsulates its own privileged flags (OD-8 census rule: never "python on stdin as root").
#[rustfmt::skip]
const DENIED_PROGRAMS: &[&str] = &[
    "sh", "bash", "dash", "zsh", "ksh", "mksh", "fish", "csh", "tcsh", "busybox", "toybox", "env", "xargs", "nice",
    "nohup", "setsid", "stdbuf", "ionice", "timeout", "chroot", "nsenter", "unshare", "flock", "runuser", "su",
    "sudo", "doas", "pkexec", "systemd-run", "script", "expect", "find", "watch", "docker", "podman", "kubectl", "ctr",
    "crictl", "nerdctl", "lxc-attach", "lxc", "pct", "qm", "virsh", "ssh", "scp", "sftp", "sftp-server", "rsync",
    "socat", "nc", "ncat", "netcat", "curl", "wget", "awk", "gawk", "mawk", "nawk", "sed", "ed", "vi", "vim", "nvim",
    "emacs", "less", "more", "man", "git", "tar", "dd", "tee", "cp", "mv", "rm", "install", "chmod", "chown", "ln",
    "make", "gdb", "strace", "tclsh", "wish", "jshell", "deno", "bun", "osascript",
];
/// Interpreter families, matched as a name prefix (python3.12, perl5.38, node20, ...).
#[rustfmt::skip]
const DENIED_PREFIXES: &[&str] = &["python", "pypy", "perl", "ruby", "irb", "php", "lua", "node", "java", "guile", "rscript"];
/// Folders a remote helper may not live in: writable or per-user locations.
/// `/var/run` and `/var/lock` are links into `/run`, so each such folder is listed under every name.
#[rustfmt::skip]
const DENIED_DIRS: &[&str] = &[
    "/tmp/", "/var/tmp/", "/dev/", "/proc/", "/run/user/", "/home/", "/root/", "/run/lock/", "/run/shm/", "/var/lock/",
    "/var/run/user/", "/var/run/lock/", "/var/run/shm/",
];
/// Arguments that would turn a fixed helper into a reader of the (empty) session input.
const STDIN_ALIASES: &[&str] = &["/dev/stdin", "/dev/fd/0", "/proc/self/fd/0"];

fn program_allowed(path: &str) -> bool {
    let p = Path::new(path);
    let Some(name) = p.file_name().and_then(|n| n.to_str()) else { return false };
    let lower = name.to_ascii_lowercase();
    p.is_absolute()
        // Literal canonical form: Path::components() silently drops "." and "//", so check the text.
        && !path.split('/').skip(1).any(|c| c.is_empty() || c == "." || c == "..")
        && !DENIED_DIRS.iter().any(|d| path.starts_with(d))
        && !DENIED_PROGRAMS.contains(&lower.as_str())
        && !DENIED_PREFIXES.iter().any(|d| lower.starts_with(d))
}
/// Helper folders a config gets when it names none: the conventional root-owned home of local helpers.
pub const DEFAULT_HELPER_PREFIXES: &[&str] = &["/usr/local/libexec/"];
/// System program and library folders a helper prefix may not equal, contain or sit under: a prefix
/// there would re-admit every stock tool (systemctl, usermod, cat, bwrap, the dynamic loader, ...).
#[rustfmt::skip]
const SYSTEM_DIRS: &[&str] = &[
    "/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libx32/", "/etc/", "/usr/bin/", "/usr/sbin/", "/usr/lib/",
    "/usr/lib32/", "/usr/lib64/", "/usr/libx32/", "/usr/libexec/", "/usr/local/bin/", "/usr/local/sbin/",
    "/usr/local/lib/", "/usr/share/", "/opt/",
];
fn default_helper_prefixes() -> Vec<String> {
    DEFAULT_HELPER_PREFIXES.iter().map(|s| String::from(*s)).collect()
}
/// An allowed helper folder: absolute, literal canonical form ending in `/`, at least two levels deep,
/// outside the writable/per-user folders and not equal to, above or below a system program folder.
pub fn helper_prefix_allowed(prefix: &str) -> bool {
    let Some(inner) = prefix.strip_prefix('/').and_then(|p| p.strip_suffix('/')) else { return false };
    let parts: Vec<&str> = inner.split('/').collect();
    parts.len() >= 2
        && prefix.len() <= 256
        && parts.iter().all(|c| !c.is_empty() && *c != "." && *c != ".." && !c.chars().any(|ch| ch.is_control()))
        && !DENIED_DIRS.iter().any(|d| prefix.starts_with(d))
        && !SYSTEM_DIRS.iter().any(|d| prefix.starts_with(d) || d.starts_with(prefix))
}
/// A profile's fixed vector: an allowed absolute helper strictly under one of `helper_prefixes`
/// (allow-list), that also passes the deny lists (defence in depth), at most one leading `sudo`/`doas`
/// (which then needs its own exact NOPASSWD rule on the far side: `-n` is refused as an option),
/// and literal arguments that never name the session input.
pub fn operation_allowed(command: &[String], helper_prefixes: &[String]) -> bool {
    let helper = match command.first().map(String::as_str) {
        Some("/usr/bin/sudo" | "/usr/bin/doas") => command.get(1),
        _ => command.first(),
    };
    helper.is_some_and(|h| {
        program_allowed(h)
            && helper_prefixes
                .iter()
                .any(|p| helper_prefix_allowed(p) && h.len() > p.len() && h.starts_with(p.as_str()))
    }) && command.iter().all(|s| argument(s) && !STDIN_ALIASES.contains(&s.as_str()))
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Host {
    pub address: String,
    pub user: String,
    pub port: u16,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub host: String,
    pub command: Vec<String>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub socket: PathBuf,
    pub state_dir: PathBuf,
    pub key: PathBuf,
    pub known_hosts: PathBuf,
    pub secret: PathBuf,
    pub allowed_uids: Vec<u32>,
    pub max_sessions: usize,
    /// Folders every profile helper must live strictly under (allow-list; default `/usr/local/libexec/`).
    #[serde(default = "default_helper_prefixes")]
    pub allowed_helper_prefixes: Vec<String>,
    pub hosts: BTreeMap<String, Host>,
    pub profiles: BTreeMap<String, Profile>,
}
impl Config {
    pub fn load(path: &Path) -> Result<(Self, String)> {
        // Root ownership is mandatory, even though the general helper also trusts self.
        root_path(path)?;
        let (raw, digest) = fs::read_trusted_config(path, 65536).map_err(fault)?;
        let c: Self = toml::from_slice(&raw).map_err(fault)?;
        c.validate()?;
        c.separation(fs::current_uid(), nix::unistd::geteuid().as_raw())?;
        Ok((c, digest))
    }
    /// The broker's own account (real or effective) and root may never be an allowed peer.
    fn separation(&self, uid: u32, euid: u32) -> Result<()> {
        if [uid, euid, 0].iter().any(|u| self.allowed_uids.contains(u)) {
            return Err(Error("account_separation"));
        }
        Ok(())
    }
    pub fn validate(&self) -> Result<()> {
        if self.allowed_uids.is_empty()
            || self.allowed_uids.len() > 32
            || self.allowed_uids.contains(&65534)
            || self.max_sessions == 0
            || self.max_sessions > 16
            || self.hosts.len() > 256
            || self.profiles.len() > 256
            || self.hosts.is_empty()
            || self.profiles.is_empty()
        {
            return Err(Error("config_scope"));
        }
        for p in [&self.socket, &self.state_dir, &self.key, &self.known_hosts, &self.secret] {
            if !p.is_absolute() || p.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
                return Err(Error("config_path"));
            }
        }
        if ![&self.key, &self.known_hosts].into_iter().all(|p| ssh_literal(p)) {
            return Err(Error("config_path"));
        }
        if self.allowed_helper_prefixes.is_empty()
            || self.allowed_helper_prefixes.len() > 16
            || !self.allowed_helper_prefixes.iter().all(|p| helper_prefix_allowed(p))
        {
            return Err(Error("config_helper_prefix"));
        }
        for (name, h) in &self.hosts {
            if !atom(name) || !atom(&h.address) || !atom(&h.user) || h.port == 0 {
                return Err(Error("config_host"));
            }
        }
        for (name, p) in &self.profiles {
            if !atom(name)
                || !self.hosts.contains_key(&p.host)
                || p.command.is_empty()
                || p.command.len() > 64
                || !operation_allowed(&p.command, &self.allowed_helper_prefixes)
            {
                return Err(Error("config_profile"));
            }
        }
        Ok(())
    }
}
/// Whether ssh reads this path exactly as written. ssh splits option values at spaces, strips quotes
/// and backslashes, and expands `%` and `${}`: such a path would name another file than the one
/// whose custody the broker checks, or a list of them.
fn ssh_literal(path: &Path) -> bool {
    path.to_str()
        .is_some_and(|p| !p.chars().any(|c| c.is_whitespace() || c.is_control() || "%$\"'\\".contains(c)))
}
fn root_path(path: &Path) -> Result<()> {
    for p in path.ancestors() {
        let m = std::fs::symlink_metadata(p).map_err(fault)?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 || m.file_type().is_symlink() {
            return Err(Error("root_config_custody"));
        }
    }
    Ok(())
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    Approve {
        code: String,
        hosts: Vec<String>,
        profiles: Vec<String>,
        #[serde(default = "default_seconds")]
        seconds: u32,
    },
    Run {
        host: String,
        profile: String,
        command: Vec<String>,
    },
}
fn default_seconds() -> u32 {
    1800
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub code: String,
    pub expires: Option<i64>,
    pub status: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}
impl Reply {
    fn ok(code: &str) -> Self {
        Self { code: code.into(), expires: None, status: None, stdout: vec![], stderr: vec![] }
    }
    pub fn error(e: Error) -> Self {
        Self::ok(e.code())
    }
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    last_now: i64,
    used: Vec<u64>,
    failures: Vec<i64>,
    sequence: u64,
}
struct Window {
    uid: u32,
    hosts: Vec<String>,
    profiles: Vec<String>,
    expires: i64,
    deadline: Instant,
    id: u64,
}
/// Durable queueing is required before admission. Delivery/retry belongs to the phone adapter.
pub trait Notifier: Send {
    fn enqueue(&mut self, event: &[u8]) -> Result<()>;
}
pub struct FileNotifier(pub PathBuf);
impl Notifier for FileNotifier {
    fn enqueue(&mut self, event: &[u8]) -> Result<()> {
        append(&self.0, event)
    }
}
fn append(path: &Path, raw: &[u8]) -> Result<()> {
    let mut f = fs::open_private_append(path).map_err(fault)?;
    let mut line = Vec::with_capacity(raw.len().saturating_add(2));
    // A crash or a full disk can leave the last line cut. Close it, so that it stays as it is and
    // this event does not become part of it.
    if !ends_whole(path, f.metadata().map_err(fault)?.len())? {
        line.push(b'\n');
    }
    line.extend_from_slice(raw);
    line.push(b'\n');
    f.write_all(&line).and_then(|_| f.sync_all()).map_err(fault)
}
/// Whether a line log of `len` bytes is empty or ends with a whole line.
fn ends_whole(path: &Path, len: u64) -> Result<bool> {
    let Some(last) = len.checked_sub(1) else { return Ok(true) };
    let mut byte = [0];
    fs::open_regular_reader(path).map_err(fault)?.read_exact_at(&mut byte, last).map_err(fault)?;
    Ok(byte == *b"\n")
}
pub struct Broker {
    pub config: Config,
    state: State,
    window: Option<Window>,
    active: usize,
    poisoned: bool,
    notifier: Box<dyn Notifier>,
    /// Recorded refusals in the last 600 s (memory only) and how many were not recorded since.
    refusals: Vec<i64>,
    suppressed: u64,
    _lock: nix::fcntl::Flock<std::fs::File>,
}
/// A refused approval; `audited` is true when the refusal already wrote its own audit event.
struct Refusal {
    error: Error,
    audited: bool,
}
impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        Self { error, audited: false }
    }
}
/// Refusals recorded per 600 s; beyond it they are counted, not written (an allowed peer cannot
/// fill the disk or the phone outbox with refused requests).
const REFUSAL_BUDGET: usize = 32;
impl Broker {
    pub fn open(config: Config, notifier: Box<dyn Notifier>) -> Result<Self> {
        // The key-holding account must not be root: root custody would also hold every other secret.
        if fs::current_uid() == 0 || nix::unistd::geteuid().is_root() {
            return Err(Error("broker_is_root"));
        }
        config.validate()?;
        fs::check_private_dir(&config.state_dir).map_err(fault)?;
        // Key and secret folders must be broker-owned and owner-only, so no other account can
        // list, replace or hard-link them (a 0600 file in a shared folder can still be swapped).
        for file in [&config.key, &config.secret] {
            fs::check_private_dir(file.parent().ok_or(Error("config_path"))?).map_err(|_| Error("key_custody"))?;
        }
        let lock_path = config.state_dir.join("writer.lock");
        if !lock_path.try_exists().map_err(fault)? {
            fs::create_private_file_excl(&lock_path).map_err(fault)?;
        }
        fs::read_private_file_bounded(&lock_path, 0, fs::ModeRule::OwnerOnly).map_err(fault)?;
        let file = std::fs::File::open(lock_path).map_err(fault)?;
        let lock = nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusiveNonblock).map_err(fault)?;
        // Custody helpers require broker-owned, owner-only regular single-link files.
        let _key =
            Zeroizing::new(fs::read_private_file_bounded(&config.key, 65536, fs::ModeRule::OwnerOnly).map_err(fault)?);
        let secret =
            Zeroizing::new(fs::read_private_file_bounded(&config.secret, 64, fs::ModeRule::OwnerOnly).map_err(fault)?);
        if secret.len() != 20 {
            return Err(Error("secret_custody"));
        }
        fs::read_trusted_config(&config.known_hosts, 1048576).map_err(fault)?;
        let p = config.state_dir.join("state.json");
        let state = if p.try_exists().map_err(fault)? {
            decode(&fs::read_private_file_bounded(&p, 65536, fs::ModeRule::OwnerOnly).map_err(fault)?)?
        } else {
            // The audit only ever follows a saved state. An audit without one means that the used
            // codes and the lockout were lost: starting over would accept a used code again.
            if config.state_dir.join("audit.jsonl").try_exists().map_err(fault)? {
                return Err(Error("state_missing"));
            }
            let state = State::default();
            fs::write_private_file_atomic(&p, &encode(&state)?).map_err(fault)?;
            state
        };
        let mut b = Self {
            config,
            state,
            window: None,
            active: 0,
            poisoned: false,
            notifier,
            refusals: vec![],
            suppressed: 0,
            _lock: lock,
        };
        b.event("broker_start", 0, now()?, None)?;
        Ok(b)
    }
    fn save(&mut self) -> Result<()> {
        let result = fs::write_private_file_atomic(&self.config.state_dir.join("state.json"), &encode(&self.state)?)
            .map_err(fault);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    fn event(&mut self, kind: &str, uid: u32, at: i64, window: Option<u64>) -> Result<()> {
        self.event_full(kind, uid, at, window, None, None)
    }
    fn event_session(
        &mut self,
        kind: &str,
        uid: u32,
        at: i64,
        window: Option<u64>,
        session: Option<&Session>,
    ) -> Result<()> {
        self.event_full(kind, uid, at, window, session, None)
    }
    /// Record a refused request of an admitted peer: kind, peer UID and refusal code only (never the
    /// code, the requested command or output), within REFUSAL_BUDGET per 600 s.
    fn refused(&mut self, kind: &str, uid: u32, at: i64, reason: &'static str) -> Result<()> {
        self.refusals.retain(|t| at.saturating_sub(*t) < 600);
        if self.refusals.len() >= REFUSAL_BUDGET {
            self.suppressed = self.suppressed.saturating_add(1);
            return Ok(());
        }
        self.refusals.push(at);
        let window = self.window.as_ref().map(|w| w.id);
        self.event_full(kind, uid, at, window, None, Some(reason))
    }
    fn event_full(
        &mut self,
        kind: &str,
        uid: u32,
        at: i64,
        window: Option<u64>,
        session: Option<&Session>,
        reason: Option<&str>,
    ) -> Result<()> {
        self.state.sequence = self.state.sequence.checked_add(1).ok_or(Error("capacity"))?;
        self.save()?;
        let raw = encode(
            &serde_json::json!({"schema":"spudguard.labgate.audit.v1","event":kind,"uid":uid,"at":at,"window":window,"sequence":self.state.sequence,
            "config_digest":spud_proto::digest::sha256_hex(&encode(&self.config)?).as_str(),
            "hosts":self.window.as_ref().map(|w| &w.hosts), "profiles":self.window.as_ref().map(|w| &w.profiles),
            "expires":self.window.as_ref().map(|w| w.expires),
            "session_id":session.map(|s| s.id), "host":session.map(|s| &s.host), "profile":session.map(|s| &s.profile),
            "reason":reason, "suppressed_refusals":self.suppressed}),
        )?;
        let result = append(&self.config.state_dir.join("audit.jsonl"), &raw).and_then(|_| self.notifier.enqueue(&raw));
        if result.is_err() {
            self.poisoned = true;
            self.window = None;
        } else {
            self.suppressed = 0;
        }
        result
    }
    fn check(&mut self, uid: u32, at: i64) -> Result<()> {
        if self.poisoned {
            return Err(Error("custody_fault"));
        }
        if !self.config.allowed_uids.contains(&uid) {
            return Err(Error("unauthorised_peer"));
        }
        if at < self.state.last_now {
            return Err(Error("clock_rollback"));
        }
        self.expire(at)?;
        self.state.last_now = at;
        Ok(())
    }
    pub fn expire(&mut self, at: i64) -> Result<()> {
        if self.window.as_ref().is_some_and(|w| at >= w.expires || Instant::now() >= w.deadline) {
            let w = self.window.take().ok_or(Error("window_required"))?;
            self.event("window_expired", w.uid, at, Some(w.id))?;
        }
        Ok(())
    }
    pub fn approve(
        &mut self,
        uid: u32,
        code: &str,
        hosts: Vec<String>,
        profiles: Vec<String>,
        seconds: u32,
        at: i64,
    ) -> Result<Reply> {
        self.check(uid, at)?;
        match self.approve_checked(uid, code, hosts, profiles, seconds, at) {
            Ok(reply) => Ok(reply),
            // A wrong code (and the lockout it causes) is already its own audit event; faults poison instead.
            Err(Refusal { error, audited }) => {
                if !audited && !["custody_fault", "capacity"].contains(&error.code()) && !self.poisoned {
                    self.refused("approve_refused", uid, at, error.code())?;
                }
                Err(error)
            }
        }
    }
    fn approve_checked(
        &mut self,
        uid: u32,
        code: &str,
        hosts: Vec<String>,
        profiles: Vec<String>,
        seconds: u32,
        at: i64,
    ) -> std::result::Result<Reply, Refusal> {
        if seconds == 0
            || seconds > 3600
            || hosts.is_empty()
            || hosts.len() > 256
            || profiles.is_empty()
            || profiles.len() > 256
            || hosts.iter().any(|h| !self.config.hosts.contains_key(h))
            || profiles.iter().any(|p| !self.config.profiles.get(p).is_some_and(|p| hosts.contains(&p.host)))
        {
            return Err(Error("window_scope").into());
        }
        if self.active != 0 {
            return Err(Error("sessions_active").into());
        }
        self.state.failures.retain(|t| at.saturating_sub(*t) < 600);
        if self.state.failures.len() >= 5 {
            return Err(Error("totp_locked").into());
        }
        // Port of spud-execd/totp.rs: SHA1, six digits, 30s, ±1 step, constant-time.
        let secret = Zeroizing::new(
            fs::read_private_file_bounded(&self.config.secret, 64, fs::ModeRule::OwnerOnly).map_err(fault)?,
        );
        if secret.len() != 20 {
            return Err(Error("secret_custody").into());
        }
        let step = u64::try_from(at).map_err(fault)? / 30;
        let mut matched = None;
        use subtle::ConstantTimeEq;
        for counter in [step.saturating_sub(1), step, step.saturating_add(1)] {
            let candidate = Zeroizing::new(otp(&secret, counter)?);
            if bool::from(candidate.as_bytes().ct_eq(code.as_bytes())) {
                matched = Some(counter);
            }
        }
        let Some(counter) = matched else {
            self.state.failures.push(at);
            let lockout = self.state.failures.len() == 5;
            self.event(if lockout { "totp_lockout" } else { "totp_wrong" }, uid, at, None)?;
            // The audit names the lockout; the wire keeps spud-execd's `totp_locked` code. Already
            // recorded above, so the caller does not record it again as a refusal.
            return Err(Refusal { error: Error(if lockout { "totp_locked" } else { "totp_wrong" }), audited: true });
        };
        if self.state.used.contains(&counter) {
            return Err(Error("totp_replay").into());
        }
        if self.state.used.len() >= 4096 {
            return Err(Error("totp_capacity").into());
        }
        if let Some(w) = self.window.take() {
            self.event("window_replaced", w.uid, at, Some(w.id))?;
        }
        self.state.used.push(counter);
        let expires = at.checked_add(i64::from(seconds)).ok_or(Error("clock_overflow"))?;
        let id = self.state.sequence.checked_add(1).ok_or(Error("capacity"))?;
        self.window = Some(Window {
            uid,
            hosts,
            profiles,
            expires,
            deadline: Instant::now() + Duration::from_secs(seconds.into()),
            id,
        });
        self.event("window_open", uid, at, Some(id))?;
        let mut r = Reply::ok("window_open");
        r.expires = Some(expires);
        Ok(r)
    }
    pub fn admit(&mut self, uid: u32, host: &str, profile: &str, command: &[String], at: i64) -> Result<Session> {
        self.check(uid, at)?;
        match self.admit_checked(uid, host, profile, command, at) {
            Err(e) if !["custody_fault", "capacity"].contains(&e.code()) && !self.poisoned => {
                self.refused("run_refused", uid, at, e.code())?;
                Err(e)
            }
            other => other,
        }
    }
    fn admit_checked(&mut self, uid: u32, host: &str, profile: &str, command: &[String], at: i64) -> Result<Session> {
        if !atom(host)
            || !atom(profile)
            || command.is_empty()
            || command.len() > 64
            || !command.iter().all(|s| argument(s))
        {
            return Err(Error("option_injection"));
        }
        let w = self.window.as_ref().ok_or(Error("window_required"))?;
        if at >= w.expires || Instant::now() >= w.deadline {
            return Err(Error("window_expired"));
        }
        if w.uid != uid || !w.hosts.iter().any(|h| h == host) || !w.profiles.iter().any(|p| p == profile) {
            return Err(Error("outside_scope"));
        }
        let p = self.config.profiles.get(profile).ok_or(Error("outside_scope"))?;
        if p.host != host || p.command != command {
            return Err(Error("operation_scope"));
        }
        if self.active >= self.config.max_sessions {
            return Err(Error("session_limit"));
        }
        let session = Session {
            id: self.state.sequence.checked_add(1).ok_or(Error("capacity"))?,
            host: host.into(),
            profile: profile.into(),
            argv: ssh_args(&self.config, host, command)?,
            expires: w.expires,
            deadline: w.deadline,
            window: w.id,
            uid,
        };
        self.event_session("session_start", uid, at, Some(session.window), Some(&session))?;
        self.active += 1;
        Ok(session)
    }
    fn finish(&mut self, session: &Session, code: &str) -> Result<()> {
        self.active = self.active.saturating_sub(1);
        self.event_session(code, session.uid, now()?, Some(session.window), Some(session))
    }
}
/// RFC6238 SHA1 primitive ported from spud-execd/totp.rs; no changes to executor.
fn otp(secret: &[u8], counter: u64) -> Result<String> {
    use hmac::{Hmac, Mac};
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(secret).map_err(fault)?;
    mac.update(&counter.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = usize::from(*hash.get(19).ok_or(Error("totp_fault"))? & 15);
    let n = u32::from_be_bytes(hash.get(offset..offset + 4).ok_or(Error("totp_fault"))?.try_into().map_err(fault)?)
        & 0x7fff_ffff;
    Ok(format!("{:06}", n % 1_000_000))
}
pub struct Session {
    id: u64,
    host: String,
    profile: String,
    argv: Vec<String>,
    expires: i64,
    deadline: Instant,
    window: u64,
    uid: u32,
}
pub fn ssh_args(c: &Config, host: &str, command: &[String]) -> Result<Vec<String>> {
    if !atom(host) || command.is_empty() || !command.iter().all(|s| argument(s)) {
        return Err(Error("option_injection"));
    }
    let h = c.hosts.get(host).ok_or(Error("outside_scope"))?;
    let mut args: Vec<String> = [
        "-F",
        "/dev/null",
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "IdentityAgent=none",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "UpdateHostKeys=no",
        "-o",
        "GlobalKnownHostsFile=/dev/null",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ClearAllForwardings=yes",
        "-o",
        "PermitLocalCommand=no",
        "-o",
        "ProxyCommand=none",
        "-o",
        "ProxyJump=none",
        "-o",
        "ControlMaster=no",
        "-o",
        "ControlPath=none",
        "-o",
        "ConnectionAttempts=1",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=2",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    args.extend([
        // Not `-i`: with that, ssh falls back to its default keys (~/.ssh/id_*) when the file is gone.
        "-o".into(),
        format!("IdentityFile={}", c.key.to_str().ok_or(Error("config_path"))?),
        "-o".into(),
        format!("UserKnownHostsFile={}", c.known_hosts.to_str().ok_or(Error("config_path"))?),
        "-o".into(),
        format!("HostKeyAlias={host}"),
        "-p".into(),
        h.port.to_string(),
        "-l".into(),
        h.user.clone(),
        "--".into(),
        h.address.clone(),
    ]);
    // OpenSSH joins argv into a remote shell command. Quote each literal argument,
    // so spaces, quotes and shell metacharacters cannot alter the fixed operation.
    args.extend(command.iter().map(|s| format!("'{}'", s.replace(char::from(39), "'\\''"))));
    Ok(args)
}
struct ProcessGroup(u32);
impl Drop for ProcessGroup {
    fn drop(&mut self) {
        if let Ok(pid) = i32::try_from(self.0) {
            let _ = nix::sys::signal::killpg(nix::unistd::Pid::from_raw(pid), nix::sys::signal::Signal::SIGKILL);
        }
    }
}
async fn capture<R: tokio::io::AsyncRead + Unpin>(reader: R) -> Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut bytes = vec![];
    reader.take(1048577).read_to_end(&mut bytes).await.map_err(fault)?;
    if bytes.len() > 1048576 {
        return Err(Error("output_limit"));
    }
    Ok(bytes)
}
/// Arguments of the `/usr/bin/timeout` watchdog. A bound of zero turns `timeout` off, so a wait that
/// rounds down to zero is written as the shortest bound there is.
fn watchdog_args(remaining: Duration) -> [String; 3] {
    let bound = remaining.max(Duration::from_millis(1));
    ["--foreground".into(), "--signal=KILL".into(), format!("{:.3}s", bound.as_secs_f64())]
}
/// Public runner is always /usr/bin/ssh; executable injection exists only in unit tests.
pub async fn execute(session: &Session) -> Result<Reply> {
    execute_program(session, Path::new("/usr/bin/ssh")).await
}
async fn execute_program(s: &Session, program: &Path) -> Result<Reply> {
    use std::process::Stdio;
    let remaining = s
        .deadline
        .saturating_duration_since(Instant::now())
        .min(Duration::from_secs(u64::try_from(s.expires.saturating_sub(now()?)).unwrap_or(0)));
    if remaining.is_zero() {
        return Err(Error("session_expired"));
    }
    // Independent watchdog survives broker death and kills SSH at the monotonic bound.
    let mut cmd = tokio::process::Command::new("/usr/bin/timeout");
    cmd.args(watchdog_args(remaining))
        .arg(program)
        .args(&s.argv)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    cmd.process_group(0);
    let mut child = cmd.spawn().map_err(fault)?;
    let _group = ProcessGroup(child.id().ok_or(Error("spawn_fault"))?);
    let out = child.stdout.take().ok_or(Error("spawn_fault"))?;
    let err = child.stderr.take().ok_or(Error("spawn_fault"))?;
    let work = async {
        let (status, stdout, stderr) =
            tokio::try_join!(async { child.wait().await.map_err(fault) }, capture(out), capture(err))?;
        let mut reply = Reply::ok("session_end");
        reply.status = status.code();
        reply.stdout = stdout;
        reply.stderr = stderr;
        Ok(reply)
    };
    tokio::pin!(work);
    loop {
        tokio::select! {
            result = &mut work => return result,
            _ = tokio::time::sleep(Duration::from_millis(100)) => {
                if now()? >= s.expires || Instant::now() >= s.deadline { return Err(Error("session_expired")); }
            }
        }
    }
}
pub type SharedBroker = Arc<Mutex<Broker>>;
pub async fn handle(stream: std::os::unix::net::UnixStream, broker: SharedBroker) -> Result<()> {
    let uid = spud_sys::unix_peer_credentials(&stream).map_err(fault)?.uid;
    // Authenticate before reading any client bytes. Refused peers go to the journal (rate-limited
    // there), not to the durable audit/outbox: any local account may connect to a 0666 socket.
    if let Err(e) = broker.lock().map_err(fault)?.check(uid, now()?) {
        tracing::warn!(peer_uid = uid, code = e.code());
        return Err(e);
    }
    stream.set_nonblocking(true).map_err(fault)?;
    let mut stream = tokio::net::UnixStream::from_std(stream).map_err(fault)?;
    let result = handle_request(&mut stream, &broker, uid).await;
    let reply = result.unwrap_or_else(Reply::error);
    use tokio::io::AsyncWriteExt;
    let raw = encode(&reply)?;
    tokio::time::timeout(Duration::from_secs(10), stream.write_all(&raw)).await.map_err(fault)?.map_err(fault)
}
/// Accept connections until the listener itself fails. At most 32 are served at once.
pub async fn serve(listener: tokio::net::UnixListener, broker: SharedBroker) -> Result<()> {
    use nix::errno::Errno;
    let limit = Arc::new(tokio::sync::Semaphore::new(32));
    loop {
        let permit = limit.clone().acquire_owned().await.map_err(|_| Error("connection_limit"))?;
        let accepted = listener.accept().await.and_then(|(stream, _)| stream.into_std());
        let stream = match accepted {
            Ok(stream) => stream,
            // Short of descriptors or memory, which passes: ending the broker here would discard the
            // window and every running session. The connection waits in the queue.
            Err(e)
                if e.raw_os_error().map(Errno::from_raw).is_some_and(|e| {
                    [Errno::EMFILE, Errno::ENFILE, Errno::ENOBUFS, Errno::ENOMEM, Errno::ECONNABORTED].contains(&e)
                }) =>
            {
                tracing::warn!(code = "socket_accept");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
            Err(_) => return Err(Error("socket_accept")),
        };
        let broker = broker.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(e) = handle(stream, broker).await {
                tracing::warn!(code = e.code());
            }
        });
    }
}
async fn handle_request(stream: &mut tokio::net::UnixStream, broker: &SharedBroker, uid: u32) -> Result<Reply> {
    use tokio::io::AsyncReadExt;
    let mut raw = vec![];
    tokio::time::timeout(Duration::from_secs(10), stream.take(65537).read_to_end(&mut raw))
        .await
        .map_err(fault)?
        .map_err(fault)?;
    let request: Request = decode(&raw)?;
    match request {
        Request::Approve { code, hosts, profiles, seconds } => {
            let code = Zeroizing::new(code);
            broker.lock().map_err(fault)?.approve(uid, &code, hosts, profiles, seconds, now()?)
        }
        Request::Run { host, profile, command } => {
            let s = broker.lock().map_err(fault)?.admit(uid, &host, &profile, &command, now()?)?;
            let result = execute(&s).await;
            broker
                .lock()
                .map_err(fault)?
                .finish(&s, result.as_ref().map(|r| r.code.as_str()).unwrap_or_else(|e| e.code()))?;
            result
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::PermissionsExt,
        process::{Command, Stdio},
    };
    fn fixture() -> (tempfile::TempDir, Config) {
        let d = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        for (name, raw) in
            [("key", b"throwaway".as_slice()), ("secret", &[7; 20]), ("known_hosts", b"example.test pin")]
        {
            fs::write_private_file_atomic(&d.path().join(name), raw).unwrap();
        }
        let c = Config {
            socket: d.path().join("socket"),
            state_dir: d.path().into(),
            key: d.path().join("key"),
            known_hosts: d.path().join("known_hosts"),
            secret: d.path().join("secret"),
            allowed_uids: vec![fs::current_uid()],
            max_sessions: 1,
            allowed_helper_prefixes: default_helper_prefixes(),
            hosts: BTreeMap::from([(
                "example.test".into(),
                Host { address: "example.test".into(), user: "operator".into(), port: 22 },
            )]),
            profiles: BTreeMap::from([(
                "defense-console".into(),
                Profile {
                    host: "example.test".into(),
                    command: vec![
                        "/usr/local/libexec/spudguard/broker/sg-health".into(),
                        "literal ; $HOME ' quote".into(),
                    ],
                },
            )]),
        };
        (d, c)
    }
    fn open(c: Config) -> Broker {
        let q = c.state_dir.join("phone-outbox.jsonl");
        Broker::open(c, Box::new(FileNotifier(q))).unwrap()
    }
    fn approval(b: &mut Broker, at: i64, seconds: u32) -> Result<Reply> {
        b.approve(
            fs::current_uid(),
            &otp(&[7; 20], at as u64 / 30).unwrap(),
            vec!["example.test".into()],
            vec!["defense-console".into()],
            seconds,
            at,
        )
    }
    #[test]
    fn scope_replay_lockout_restart_and_capacity() {
        let (_d, c) = fixture();
        let mut b = open(c.clone());
        let uid = fs::current_uid();
        let at = now().unwrap();
        let cmd = c.profiles["defense-console"].command.clone();
        assert_eq!(b.admit(uid, "example.test", "defense-console", &cmd, at).err().unwrap().code(), "window_required");
        approval(&mut b, at, 1800).unwrap();
        assert_eq!(approval(&mut b, at, 1800).unwrap_err().code(), "totp_replay");
        assert!(b.admit(uid + 1, "example.test", "defense-console", &cmd, at).is_err());
        assert!(b.admit(uid, "other.example.test", "defense-console", &cmd, at).is_err());
        assert!(b.admit(uid, "-oProxyCommand=bad", "defense-console", &cmd, at).is_err());
        for arg in ["-V", "ProxyCommand=bad", "proxyjump=bad"] {
            assert!(b.admit(uid, "example.test", "defense-console", &[arg.into()], at).is_err());
        }
        let s = b.admit(uid, "example.test", "defense-console", &cmd, at).unwrap();
        assert!(b.admit(uid, "example.test", "defense-console", &cmd, at).is_err());
        b.finish(&s, "session_end").unwrap();
        assert!(b.admit(uid, "example.test", "defense-console", &cmd, at + 1800).is_err());
        drop(b);
        let mut b = open(c.clone());
        assert!(b.admit(uid, "example.test", "defense-console", &cmd, at + 1800).is_err());
        for _ in 0..5 {
            assert!(
                b.approve(uid, "bad", vec!["example.test".into()], vec!["defense-console".into()], 1800, at + 1800)
                    .is_err()
            );
        }
        drop(b);
        let mut b = open(c);
        assert_eq!(approval(&mut b, at + 1800, 1800).unwrap_err().code(), "totp_locked");
        assert!(approval(&mut b, at + 1799, 1800).is_err());
    }
    #[test]
    fn rfc_totp_and_strict_parser() {
        assert_eq!(otp(b"12345678901234567890", 59 / 30).unwrap(), "287082");
        assert!(
            decode::<Request>(br#"{"op":"run","host":"example.test","host":"other","profile":"x","command":[]}"#)
                .is_err()
        );
        assert!(decode::<Request>(&vec![b' '; 65537]).is_err());
    }
    struct Broken;
    impl Notifier for Broken {
        fn enqueue(&mut self, _: &[u8]) -> Result<()> {
            Err(Error("alert_failed"))
        }
    }
    #[test]
    fn notifier_failure_and_single_writer_fail_closed() {
        let (_d, c) = fixture();
        let b = open(c.clone());
        assert!(Broker::open(c.clone(), Box::new(Broken)).is_err());
        drop(b);
        assert!(Broker::open(c, Box::new(Broken)).is_err());
    }
    #[tokio::test]
    async fn kernel_peer_rejected_before_input() {
        let (_d, mut c) = fixture();
        c.allowed_uids = vec![fs::current_uid() + 1];
        let b = Arc::new(Mutex::new(open(c)));
        let (a, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        assert_eq!(handle(a, b).await.unwrap_err().code(), "unauthorised_peer");
    }
    fn audit_lines(c: &Config) -> Vec<serde_json::Value> {
        std::fs::read_to_string(c.state_dir.join("audit.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }
    fn v(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| String::from(*s)).collect()
    }
    #[test]
    fn profiles_refuse_shells_interpreters_wrappers_and_stdin() {
        let any = default_helper_prefixes();
        for ok in [
            v(&["/usr/local/libexec/spudguard/sensor-look"]),
            v(&["/usr/local/libexec/spudguard/sensor-box", "on"]),
            v(&["/usr/bin/sudo", "/usr/local/libexec/spudguard/sensor-look", "box"]),
            v(&["/usr/local/libexec/spudguard/broker/sg-health", "literal ; $HOME"]),
        ] {
            assert!(operation_allowed(&ok, &any), "{ok:?}");
        }
        for bad in [
            v(&[]),
            v(&["bash"]),
            v(&["/bin/bash", "/opt/step.sh"]),
            v(&["/usr/bin/python3", "/opt/step.py"]),
            v(&["/usr/bin/python3.12"]),
            v(&["/usr/bin/perl5.38", "x"]),
            v(&["/usr/bin/env", "helper"]),
            v(&["/usr/bin/sudo"]),
            v(&["/usr/bin/sudo", "/usr/bin/python3", "/opt/x.py"]),
            v(&["/usr/bin/sudo", "/usr/bin/sudo", "/usr/local/libexec/x"]),
            v(&["/usr/bin/doas", "/usr/bin/bash"]),
            v(&["/usr/sbin/qm", "guest", "exec"]),
            v(&["/usr/sbin/pct", "exec"]),
            v(&["/usr/bin/docker", "exec"]),
            v(&["/usr/lib/openssh/sftp-server"]),
            v(&["/usr/bin/ssh", "other"]),
            v(&["/tmp/helper"]),
            v(&["/home/example/helper"]),
            v(&["relative/helper"]),
            v(&["/usr/local/libexec/../../bin/bash"]),
            v(&["/usr/local/libexec/./helper"]),
            v(&["/usr/local//libexec/helper"]),
            v(&["/usr/local/libexec/helper/"]),
            v(&["/usr/local/libexec/helper", "/dev/stdin"]),
            v(&["/usr/local/libexec/helper", "-n"]),
            v(&["/usr/local/libexec/helper", "ProxyCommand=x"]),
            // Allow-list: stock programs that pass every deny list are still outside the helper folders.
            v(&["/usr/bin/printf", "literal ; $HOME"]),
            v(&["/usr/bin/systemctl", "restart", "sshd"]),
            v(&["/usr/bin/bwrap", "--bind", "/", "/"]),
            v(&["/usr/sbin/usermod", "root"]),
            v(&["/usr/bin/cat", "/etc/shadow"]),
            v(&["/usr/bin/sudo", "/usr/bin/cat", "/etc/shadow"]),
            v(&["/usr/lib64/ld-linux-x86-64.so.2", "/usr/local/libexec/x"]),
            v(&["/usr/local/libexec/"]),
            v(&["/usr/local/libexecx/helper"]),
        ] {
            assert!(!operation_allowed(&bad, &any), "{bad:?}");
        }
        let (_d, mut c) = fixture();
        c.profiles.get_mut("defense-console").unwrap().command = v(&["/usr/bin/python3", "/opt/x.py"]);
        assert_eq!(c.validate().unwrap_err().code(), "config_profile");
        c.profiles.get_mut("defense-console").unwrap().command = v(&["/usr/bin/systemctl", "status"]);
        assert_eq!(c.validate().unwrap_err().code(), "config_profile");
    }
    #[test]
    fn helper_prefix_allow_list() {
        let broker = v(&["/usr/local/libexec/spudguard/broker/"]);
        assert!(operation_allowed(&v(&["/usr/local/libexec/spudguard/broker/sg-health"]), &broker));
        assert!(operation_allowed(&v(&["/usr/bin/sudo", "/usr/local/libexec/spudguard/broker/sg-health"]), &broker));
        for bad in [
            "/usr/local/libexec/spudguard/sg-health",
            "/usr/local/libexec/spudguard/brokerx/sg-health",
            "/usr/local/libexec/spudguard/broker/",
            "/usr/bin/systemctl",
            "/usr/bin/bwrap",
            "/usr/sbin/usermod",
            "/usr/bin/cat",
            "/usr/local/libexec/spudguard/broker/bash",
            "/usr/local/libexec/spudguard/broker/python3",
            "/usr/local/libexec/spudguard/broker/../../../../bin/sh",
        ] {
            assert!(!operation_allowed(&v(&[bad]), &broker), "{bad}");
        }
        // No prefix configured: nothing is allowed.
        assert!(!operation_allowed(&v(&["/usr/local/libexec/spudguard/broker/sg-health"]), &[]));
        for ok in ["/usr/local/libexec/", "/usr/local/libexec/spudguard/broker/", "/srv/helpers/"] {
            assert!(helper_prefix_allowed(ok), "{ok}");
        }
        for bad in [
            "/",
            "/usr/",
            "/usr/bin/",
            "/usr/sbin/",
            "/bin/",
            "/sbin/",
            "/usr/lib/",
            "/usr/lib/x/",
            "/usr/lib64/",
            "/lib64/",
            "/usr/libexec/",
            "/usr/local/",
            "/usr/local/bin/",
            "/usr/local/sbin/",
            "/etc/",
            "/etc/x/",
            "/tmp/x/",
            "/home/example/",
            "/root/x/",
            "/run/user/1000/",
            "/dev/shm/",
            "/proc/self/",
            "/usr/local/libexec",
            "usr/local/libexec/",
            "/usr/local//libexec/",
            "/usr/local/./libexec/",
            "/usr/local/libexec/../bin/",
            "/opt/",
            "/opt/x/",
        ] {
            assert!(!helper_prefix_allowed(bad), "{bad}");
        }
        let (_d, mut c) = fixture();
        c.allowed_helper_prefixes = v(&["/usr/bin/"]);
        assert_eq!(c.validate().unwrap_err().code(), "config_helper_prefix");
        c.allowed_helper_prefixes = vec![];
        assert_eq!(c.validate().unwrap_err().code(), "config_helper_prefix");
        c.allowed_helper_prefixes = v(&["/usr/local/libexec/spudguard/broker/"]);
        c.validate().unwrap();
        c.allowed_helper_prefixes = v(&["/usr/local/libexec/other/"]);
        assert_eq!(c.validate().unwrap_err().code(), "config_profile");
        // A config without the key loads with the default prefix.
        let raw = r#"socket = "/s"
state_dir = "/d"
key = "/d/k"
known_hosts = "/k"
secret = "/d/s"
allowed_uids = [2001]
max_sessions = 1
[hosts."example.test"]
address = "example.test"
user = "operator"
port = 22
[profiles.p]
host = "example.test"
command = ["/usr/local/libexec/example-inventory"]
"#;
        let parsed: Config = toml::from_str(raw).unwrap();
        assert_eq!(parsed.allowed_helper_prefixes, default_helper_prefixes());
        parsed.validate().unwrap();
    }
    #[test]
    fn fifth_wrong_code_answers_totp_locked_with_one_lockout_event() {
        let (_d, c) = fixture();
        let me = fs::current_uid();
        let mut b = open(c.clone());
        let at = now().unwrap();
        let wrong = |b: &mut Broker| {
            b.approve(me, "000000x", v(&["example.test"]), v(&["defense-console"]), 1800, at).unwrap_err().code()
        };
        let codes: Vec<&str> = (0..5).map(|_| wrong(&mut b)).collect();
        assert_eq!(codes, ["totp_wrong", "totp_wrong", "totp_wrong", "totp_wrong", "totp_locked"]);
        let audit = audit_lines(&c);
        let count = |k: &str| audit.iter().filter(|e| e["event"] == k).count();
        assert_eq!((count("totp_wrong"), count("totp_lockout"), count("approve_refused")), (4, 1, 0));
        // Later attempts while locked: same wire code, recorded once each as a budgeted refusal.
        assert_eq!(wrong(&mut b), "totp_locked");
        let audit = audit_lines(&c);
        let refused: Vec<_> = audit.iter().filter(|e| e["event"] == "approve_refused").collect();
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0]["reason"], "totp_locked");
        assert_eq!(audit.iter().filter(|e| e["event"] == "totp_lockout").count(), 1);
    }
    #[test]
    fn account_separation_refuses_own_and_root_uids() {
        let (_d, mut c) = fixture();
        c.allowed_uids = vec![2001];
        c.separation(3001, 3001).unwrap();
        assert_eq!(c.separation(2001, 3001).unwrap_err().code(), "account_separation");
        assert_eq!(c.separation(3001, 2001).unwrap_err().code(), "account_separation");
        c.allowed_uids = vec![2001, 0];
        assert_eq!(c.separation(3001, 3001).unwrap_err().code(), "account_separation");
    }
    #[test]
    fn second_allowed_uid_cannot_use_or_replay_another_peers_window() {
        let (_d, mut c) = fixture();
        let me = fs::current_uid();
        c.allowed_uids = vec![me, me + 1];
        let mut b = open(c.clone());
        let at = now().unwrap();
        let code = otp(&[7; 20], at as u64 / 30).unwrap();
        let cmd = c.profiles["defense-console"].command.clone();
        b.approve(me, &code, v(&["example.test"]), v(&["defense-console"]), 1800, at).unwrap();
        assert_eq!(b.admit(me + 1, "example.test", "defense-console", &cmd, at).err().unwrap().code(), "outside_scope");
        let replay = b.approve(me + 1, &code, v(&["example.test"]), v(&["defense-console"]), 1800, at);
        assert_eq!(replay.unwrap_err().code(), "totp_replay");
        // The window is still the first peer's, untouched by the refused attempts.
        let s = b.admit(me, "example.test", "defense-console", &cmd, at).unwrap();
        b.finish(&s, "session_end").unwrap();
        let audit = audit_lines(&c);
        let refused: Vec<_> = audit
            .iter()
            .filter(|e| e["event"].as_str().is_some_and(|k| k.ends_with("_refused")))
            .map(|e| (e["event"].as_str().unwrap(), e["uid"].as_u64().unwrap(), e["reason"].as_str().unwrap()))
            .collect();
        assert_eq!(
            refused,
            [
                ("run_refused", u64::from(me) + 1, "outside_scope"),
                ("approve_refused", u64::from(me) + 1, "totp_replay")
            ]
        );
        // Neither the audit nor the phone outbox ever holds the code or the command text.
        for f in ["audit.jsonl", "phone-outbox.jsonl"] {
            let raw = std::fs::read_to_string(c.state_dir.join(f)).unwrap();
            assert!(!raw.contains(&format!("\"{code}\"")) && !raw.contains("literal ;"), "{f}");
        }
    }
    #[test]
    fn refusal_records_are_budgeted_and_counted() {
        let (_d, c) = fixture();
        let me = fs::current_uid();
        let mut b = open(c.clone());
        let at = now().unwrap();
        for _ in 0..40 {
            assert!(b.admit(me, "example.test", "defense-console", &v(&["/usr/bin/printf"]), at).is_err());
        }
        let audit = audit_lines(&c);
        assert_eq!(audit.iter().filter(|e| e["event"] == "run_refused").count(), REFUSAL_BUDGET);
        // After the 600 s budget window the next record carries the count it skipped.
        assert!(b.admit(me, "example.test", "defense-console", &v(&["/usr/bin/printf"]), at + 601).is_err());
        let last = audit_lines(&c).pop().unwrap();
        assert_eq!((last["event"].as_str(), last["suppressed_refusals"].as_u64()), (Some("run_refused"), Some(8)));
    }
    #[test]
    fn key_and_secret_custody_refusals() {
        let attempt = |change: &dyn Fn(&Config)| {
            let (_d, c) = fixture();
            change(&c);
            Broker::open(c.clone(), Box::new(FileNotifier(c.state_dir.join("outbox")))).err().map(|e| e.code())
        };
        let mode = |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        assert_eq!(attempt(&|_| {}), None);
        assert!(attempt(&|c| mode(&c.key, 0o640)).is_some());
        assert!(attempt(&|c| mode(&c.secret, 0o604)).is_some());
        assert_eq!(attempt(&|c| mode(&c.key, 0o400)), None);
        assert!(attempt(&|c| mode(&c.state_dir, 0o750)).is_some());
        assert!(
            attempt(&|c| {
                std::fs::hard_link(&c.key, c.state_dir.join("copy")).unwrap();
            })
            .is_some()
        );
        assert!(
            attempt(&|c| {
                std::fs::rename(&c.key, c.state_dir.join("real")).unwrap();
                std::os::unix::fs::symlink(c.state_dir.join("real"), &c.key).unwrap();
            })
            .is_some()
        );
        assert_eq!(attempt(&|c| fs::write_private_file_atomic(&c.secret, &[7; 19]).unwrap()), Some("secret_custody"));
        // A 0600 key in a folder other accounts can list or enter is refused (it could be swapped).
        let (_d, mut c) = fixture();
        let shared = c.state_dir.join("shared");
        std::fs::create_dir(&shared).unwrap();
        mode(&shared, 0o755);
        std::fs::rename(&c.key, shared.join("key")).unwrap();
        c.key = shared.join("key");
        let r = Broker::open(c.clone(), Box::new(FileNotifier(c.state_dir.join("outbox"))));
        assert_eq!(r.err().map(|e| e.code()), Some("key_custody"));
    }
    #[test]
    fn key_custody_permissions_and_uid_mapping_gate() {
        let (_d, c) = fixture();
        let m = std::fs::symlink_metadata(&c.key).unwrap();
        assert_eq!(m.mode() & 0o777, 0o600);
        assert_eq!(m.uid(), fs::current_uid());
        std::fs::set_permissions(&c.key, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Broker::open(c.clone(), Box::new(FileNotifier(c.state_dir.join("outbox")))).is_err());
        // The unprivileged cargo sandbox maps only the caller. A second kernel
        // identity cannot be manufactured by changing a peer UID in a request.
        let mapping = std::fs::read_to_string("/proc/self/uid_map").unwrap();
        let multiple = mapping
            .lines()
            .any(|l| l.split_whitespace().nth(2).and_then(|v| v.parse::<u64>().ok()).is_some_and(|n| n > 1));
        eprintln!(
            "cross_uid_key_read_gate: {} (permission hardening tested)",
            if multiple { "requires dedicated broker/client integration" } else { "unqualified: only one UID mapped" }
        );
    }
    /// The watchdog must also hold for a session that starts in the last instant of its window:
    /// `timeout 0.000s` would supervise nothing.
    #[test]
    fn the_watchdog_is_never_turned_off_by_a_rounded_bound() {
        for remaining in [Duration::from_nanos(1), Duration::from_micros(499), Duration::from_millis(1)] {
            let started = Instant::now();
            let status = Command::new("/usr/bin/timeout")
                .args(watchdog_args(remaining))
                .args(["/usr/bin/sleep", "5"])
                .status()
                .unwrap();
            assert!(!status.success() && started.elapsed() < Duration::from_secs(4), "{remaining:?}: {status}");
        }
        assert_eq!(watchdog_args(Duration::from_millis(1800))[2], "1.800s");
    }
    /// A crash or a full disk can cut the last line of a log short.
    #[test]
    fn an_event_after_a_cut_line_is_a_line_of_its_own() {
        for log in ["audit.jsonl", "phone-outbox.jsonl"] {
            // Cut in the middle, and cut only of its newline.
            for keep_all in [false, true] {
                let (_d, c) = fixture();
                drop(open(c.clone()));
                let path = c.state_dir.join(log);
                let whole = std::fs::read(&path).unwrap();
                let cut = if keep_all { whole.len() - 1 } else { 40 };
                std::fs::write(&path, &whole[..cut]).unwrap();
                drop(open(c.clone()));
                let text = std::fs::read_to_string(&path).unwrap();
                let lines: Vec<&str> = text.lines().collect();
                assert_eq!(lines.len(), 2, "{log} cut at {cut}");
                assert_eq!(lines[0].as_bytes(), &whole[..cut], "{log}: what was there stays");
                let event: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
                assert_eq!(event["event"], "broker_start");
            }
        }
    }
    /// Losing the state file must not forget which codes were used, or a lockout.
    #[test]
    fn a_lost_state_file_is_refused_and_never_resets_replay() {
        let (_d, c) = fixture();
        let mut b = open(c.clone());
        let at = now().unwrap();
        approval(&mut b, at, 1800).unwrap();
        drop(b);
        let (state, kept) = (c.state_dir.join("state.json"), c.state_dir.join("kept.json"));
        std::fs::rename(&state, &kept).unwrap();
        let outbox = || Box::new(FileNotifier(c.state_dir.join("phone-outbox.jsonl")));
        assert_eq!(Broker::open(c.clone(), outbox()).err().map(|e| e.code()), Some("state_missing"));
        assert!(!state.exists());
        // With the state put back, the code is still spent.
        std::fs::rename(&kept, &state).unwrap();
        assert_eq!(approval(&mut open(c.clone()), at, 1800).unwrap_err().code(), "totp_replay");
    }
    /// ssh expands or splits these, and would then read another file than the checked one.
    #[test]
    fn key_and_pin_paths_that_ssh_would_rewrite_are_refused() {
        let (_d, good) = fixture();
        good.validate().unwrap();
        for bad in ["/k/a b", "/k/a\tb", "/k/%h", "/k/${HOME}", "/k/\"a\"", "/k/'a'", "/k/a\\b", "/k/a\nb"] {
            for field in 0..2 {
                let mut c = good.clone();
                *[&mut c.key, &mut c.known_hosts][field] = bad.into();
                assert_eq!(c.validate().err().map(|e| e.code()), Some("config_path"), "{bad:?} field {field}");
            }
        }
    }
    /// What ssh itself makes of the arguments: one key and one pin file, also when the key is gone.
    #[test]
    fn ssh_never_falls_back_to_a_key_outside_custody() {
        let (_d, c) = fixture();
        std::fs::remove_file(&c.key).unwrap();
        let args = ssh_args(&c, "example.test", &v(&["/usr/local/libexec/x"])).unwrap();
        let out = Command::new("/usr/bin/ssh").arg("-G").args(args).env_clear().output().unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        let values = |name: &str| -> Vec<String> {
            text.lines().filter_map(|l| l.strip_prefix(name)?.strip_prefix(' ')).map(String::from).collect()
        };
        assert_eq!(values("identityfile"), [c.key.to_str().unwrap()]);
        assert_eq!(values("userknownhostsfile"), [c.known_hosts.to_str().unwrap()]);
    }
    /// `/var/run` and `/var/lock` are links into `/run`: the same folders, so the same refusal.
    #[test]
    fn a_writable_folder_is_refused_under_every_name() {
        for bad in [
            "/run/user/1000/", "/var/run/user/1000/", "/run/lock/x/", "/var/lock/x/", "/var/run/lock/x/", "/run/shm/x/",
            "/var/run/shm/x/",
        ] {
            assert!(!helper_prefix_allowed(bad), "{bad}");
            assert!(!operation_allowed(&[format!("{bad}helper")], &[bad.into()]), "{bad}");
        }
        assert!(helper_prefix_allowed("/var/run/sg-helpers/"));
    }
    /// Running out of descriptors for a moment must not end the broker. Re-exec under a low limit.
    #[test]
    fn a_shortage_of_descriptors_does_not_end_the_broker() {
        if std::env::var_os("LABGATE_FDS").is_none() {
            let out = Command::new("/usr/bin/prlimit")
                .arg("--nofile=64:64")
                .arg(std::env::current_exe().unwrap())
                .args(["a_shortage_of_descriptors_does_not_end_the_broker", "--nocapture", "--test-threads=1"])
                .env("LABGATE_FDS", "1")
                .output()
                .unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            return;
        }
        let (_d, c) = fixture();
        let path = c.socket.clone();
        let broker = Arc::new(Mutex::new(open(c)));
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let listener = tokio::net::UnixListener::bind(&path).unwrap();
            let mut peer = tokio::net::UnixStream::connect(&path).await.unwrap();
            let mut hoard = vec![];
            while let Ok(file) = std::fs::File::open("/dev/null") {
                hoard.push(file);
            }
            let broker = tokio::spawn(serve(listener, broker));
            tokio::time::sleep(Duration::from_millis(250)).await;
            assert!(!broker.is_finished(), "the broker ended");
            drop(hoard);
            // The connection that waited is served.
            peer.write_all(b"{}").await.unwrap();
            peer.shutdown().await.unwrap();
            let mut raw = vec![];
            let read = tokio::time::timeout(Duration::from_secs(10), peer.read_to_end(&mut raw)).await;
            read.expect("no reply").unwrap();
            assert_eq!(decode::<Reply>(&raw).unwrap().code, "invalid_request");
            broker.abort();
        });
    }
    proptest::proptest! {
        #[test]
        fn parser_never_panics(raw in proptest::collection::vec(proptest::num::u8::ANY, 0..70000)) { let _ = decode::<Request>(&raw); }
        #[test]
        fn request_roundtrip(host in "[a-z]{1,24}\\.example\\.test") {
            let req=Request::Run{host,profile:"defense-console".into(),command:vec!["true".into()]};
            let raw=encode(&req).unwrap(); let decoded: Request=decode(&raw).unwrap();
            proptest::prop_assert_eq!(encode(&decoded).unwrap(),raw);
        }
    }

    /// Re-exec in nested user/mount/network namespaces: no changes to the host.
    #[test]
    fn real_sshd_namespace() {
        if std::env::var_os("LABGATE_NETNS").is_none() {
            let exe = std::env::current_exe().unwrap();
            let script = r#"
import os,subprocess,sys
subprocess.run(['/usr/bin/mount','-t','tmpfs','tmpfs','/run'],check=True)
os.mkdir('/run/sshd',0o755)
subprocess.run(['/usr/bin/ip','link','set','lo','up'],check=True)
os.environ['LABGATE_NETNS']='1'
os.environ['LABGATE_TEST_USER']=__import__('pwd').getpwuid(1000).pw_name
os.execv('/usr/bin/unshare',['unshare','-U','--map-user=1000','--map-group=1000',sys.argv[1],'real_sshd_namespace','--nocapture'])
"#;
            let out = Command::new("/usr/bin/unshare")
                .args(["-Urnm", "/usr/bin/python3", "-c", script])
                .arg(exe)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "namespace SSH test failed: {} {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let (d, mut c) = fixture();
        // Replace the placeholder with a genuinely generated, disposable identity.
        std::fs::remove_file(&c.key).unwrap();
        assert!(
            Command::new("/usr/bin/ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(&c.key)
                .status()
                .unwrap()
                .success()
        );
        let hostkey = d.path().join("hostkey");
        assert!(
            Command::new("/usr/bin/ssh-keygen")
                .args(["-q", "-t", "ed25519", "-N", "", "-f"])
                .arg(&hostkey)
                .status()
                .unwrap()
                .success()
        );
        let public = std::fs::read_to_string(hostkey.with_extension("pub")).unwrap();
        fs::write_private_file_atomic(&c.known_hosts, format!("example.test {public}").as_bytes()).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let conf = d.path().join("sshd_config");
        // Namespace-local root maps to the unprivileged test UID on the host.
        std::fs::write(&conf,format!("Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile {}/pid\nAuthorizedKeysFile {}.pub\nStrictModes no\nUsePAM no\nPermitRootLogin yes\nPasswordAuthentication no\nKbdInteractiveAuthentication no\n",hostkey.display(),d.path().display(),c.key.display())).unwrap();
        let host = c.hosts.get_mut("example.test").unwrap();
        host.address = "127.0.0.1".into();
        host.user = std::env::var("LABGATE_TEST_USER").unwrap();
        host.port = port;
        // The helper lives under an allowed prefix on the namespace-private /run tmpfs (a copy of printf).
        let helpers = Path::new("/run/sg-labgate-helpers");
        std::fs::create_dir(helpers).unwrap();
        std::fs::copy("/usr/bin/printf", helpers.join("sg-print")).unwrap();
        std::fs::set_permissions(helpers.join("sg-print"), std::fs::Permissions::from_mode(0o755)).unwrap();
        c.allowed_helper_prefixes = v(&["/run/sg-labgate-helpers/"]);
        let command = vec!["/run/sg-labgate-helpers/sg-print".into(), "%s".into(), "literal ; $HOME ' quote".into()];
        c.profiles.get_mut("defense-console").unwrap().command = command.clone();
        c.validate().unwrap();
        // sshd insists on its own absolute path; where a distribution keeps it differs.
        let sshd = ["/usr/sbin/sshd", "/usr/bin/sshd"].into_iter().find(|p| Path::new(p).exists()).unwrap();
        let mut daemon = Command::new(sshd)
            .args(["-D", "-e", "-f"])
            .arg(&conf)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Bounded readiness via active connection, no sleep-based correctness assertion.
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            if daemon.try_wait().unwrap().is_some() || Instant::now() > until {
                let out = daemon.wait_with_output().unwrap();
                panic!("sshd startup: {}", String::from_utf8_lossy(&out.stderr));
            }
            std::thread::yield_now();
        }
        let mut b = open(c);
        let at = now().unwrap();
        approval(&mut b, at, 30).unwrap();
        let s = b.admit(fs::current_uid(), "example.test", "defense-console", &command, at).unwrap();
        let reply = rt.block_on(execute(&s)).unwrap();
        b.finish(&s, "session_end").unwrap();
        // Exercise the actual Unix protocol and kernel SO_PEERCRED with real SSH.
        let broker = Arc::new(Mutex::new(b));
        let wire_reply = rt.block_on(async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let (a, peer) = std::os::unix::net::UnixStream::pair().unwrap();
            peer.set_nonblocking(true).unwrap();
            let mut peer = tokio::net::UnixStream::from_std(peer).unwrap();
            let task = tokio::spawn(handle(a, broker.clone()));
            peer.write_all(
                &encode(&Request::Run {
                    host: "example.test".into(),
                    profile: "defense-console".into(),
                    command: command.clone(),
                })
                .unwrap(),
            )
            .await
            .unwrap();
            peer.shutdown().await.unwrap();
            let mut raw = vec![];
            peer.read_to_end(&mut raw).await.unwrap();
            task.await.unwrap().unwrap();
            decode::<Reply>(&raw).unwrap()
        });
        assert_eq!(wire_reply.status, Some(0));
        assert_eq!(wire_reply.stdout, b"literal ; $HOME ' quote");
        // A long-running SSH session is killed at expiry, independent of remote completion.
        let mut expiring = Session {
            id: s.id,
            host: s.host.clone(),
            profile: s.profile.clone(),
            argv: s.argv.clone(),
            expires: now().unwrap() + 30,
            deadline: Instant::now() + Duration::from_millis(300),
            window: s.window,
            uid: s.uid,
        };
        let destination = expiring.argv.iter().position(|a| a == "127.0.0.1").unwrap();
        expiring.argv.truncate(destination + 1);
        expiring.argv.extend(["'/usr/bin/sleep'".into(), "'30'".into()]);
        let result = rt.block_on(execute(&expiring));
        assert!(
            result.as_ref().err().is_some_and(|e| e.code() == "session_expired")
                || result.as_ref().is_ok_and(|r| r.status == Some(137))
        );
        let _ = daemon.kill();
        let _ = daemon.wait();
        assert_eq!(reply.status, Some(0), "{}", String::from_utf8_lossy(&reply.stderr));
        assert_eq!(reply.stdout, b"literal ; $HOME ' quote");
    }

    // ---- OD-8 step-3 gate: two (three) real kernel UIDs -------------------------------------
    const NS_BROKER: u32 = 1001;
    const NS_AGENT: u32 = 1002;
    const NS_OTHER_AGENT: u32 = 1003;
    const NS_DIR: &str = "/mnt";

    /// The caller's first subordinate uid and gid range starts (at least 3 ids each), if usable.
    fn subordinate_starts() -> Option<(u64, u64)> {
        if !Path::new("/usr/bin/newuidmap").exists() || !Path::new("/usr/bin/newgidmap").exists() {
            return None;
        }
        let uid = fs::current_uid().to_string();
        let name = std::fs::read_to_string("/etc/passwd").ok()?.lines().find_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            (f.get(2) == Some(&uid.as_str())).then(|| f.first().map(|s| s.to_string())).flatten()
        })?;
        let start = |file: &str| {
            std::fs::read_to_string(file).ok()?.lines().find_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                let owner = *f.first()?;
                let count: u64 = f.get(2)?.parse().ok()?;
                ((owner == name || owner == uid) && count >= 3).then(|| f.get(1)?.parse().ok()).flatten()
            })
        };
        let (uids, gids) = (start("/etc/subuid")?, start("/etc/subgid")?);
        // The ranges must exist in this namespace (true on the host; false inside the cargo
        // sandbox, which maps only the caller): otherwise this run cannot qualify the gate.
        let mapped = |file: &str, from: u64| {
            std::fs::read_to_string(file).ok().is_some_and(|m| {
                m.lines().any(|l| {
                    let n: Vec<u64> = l.split_whitespace().filter_map(|x| x.parse().ok()).collect();
                    matches!(n.as_slice(), [inside, _, count] if *inside <= from && from + 3 <= inside + count)
                })
            })
        };
        (mapped("/proc/self/uid_map", uids) && mapped("/proc/self/gid_map", gids)).then_some((uids, gids))
    }
    /// Two mapped UIDs: the broker account cannot be read, replaced or impersonated by allowed agent
    /// accounts, and a never-allowed peer (namespace root) is refused before input. Unprivileged
    /// user+mount+net namespace from the caller's /etc/subuid range, tmpfs on /mnt inside it:
    /// nothing on the host changes. Prints UNQUALIFIED (and does not claim the gate) where the
    /// host has no subordinate range or newuidmap.
    #[test]
    fn two_uid_custody_namespace() {
        match std::env::var("LABGATE_TWO_UID").as_deref() {
            Ok("orchestrate") => return two_uid_orchestrate(),
            Ok("broker") => return two_uid_broker(),
            Ok("peer") => return two_uid_peer(),
            _ => {}
        }
        let Some((uids, gids)) = subordinate_starts() else {
            eprintln!(
                "two_uid_custody_gate: UNQUALIFIED (no subordinate uid/gid range mapped in this namespace, or no newuidmap)"
            );
            return;
        };
        let out = Command::new("/usr/bin/unshare")
            .args([
                "--map-root-user".to_string(),
                format!("--map-users={NS_BROKER}:{uids}:3"),
                format!("--map-groups={NS_BROKER}:{gids}:3"),
                "--mount".into(),
                "--net".into(),
            ])
            .arg(std::env::current_exe().unwrap())
            .args(["two_uid_custody_namespace", "--nocapture", "--test-threads=1"])
            .env("LABGATE_TWO_UID", "orchestrate")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        let root_refused = "two_uid_custody_gate: broker_is_root refused as namespace uid 0";
        assert!(
            out.status.success() && text.contains("two_uid_custody_gate: QUALIFIED") && text.contains(root_refused),
            "{text}"
        );
        eprintln!("{root_refused}");
        eprintln!("two_uid_custody_gate: QUALIFIED (uids {NS_BROKER}/{NS_AGENT}/{NS_OTHER_AGENT} mapped)");
    }
    fn ns_config() -> Config {
        let d = Path::new(NS_DIR);
        Config {
            socket: d.join("sock/control.sock"),
            state_dir: d.join("state"),
            key: d.join("state/key"),
            known_hosts: d.join("known_hosts"),
            secret: d.join("state/secret"),
            allowed_uids: vec![NS_AGENT, NS_OTHER_AGENT],
            max_sessions: 1,
            allowed_helper_prefixes: default_helper_prefixes(),
            hosts: BTreeMap::from([(
                "example.test".into(),
                Host { address: "example.test".into(), user: "operator".into(), port: 22 },
            )]),
            profiles: BTreeMap::from([(
                "inventory".into(),
                Profile { host: "example.test".into(), command: v(&["/usr/local/libexec/example-inventory"]) },
            )]),
        }
    }
    fn two_uid_broker() {
        let c = ns_config();
        let socket = c.socket.clone();
        let b = match Broker::open(c, Box::new(FileNotifier(Path::new(NS_DIR).join("state/phone-outbox.jsonl")))) {
            Ok(b) => b,
            Err(e) => {
                println!("broker_open_refused:{}", e.code());
                std::process::exit(3);
            }
        };
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o666)).unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        let broker = Arc::new(Mutex::new(b));
        for stream in listener.incoming() {
            let _ = rt.block_on(handle(stream.unwrap(), broker.clone()));
        }
    }
    fn ns_send(raw: &[u8]) -> String {
        use std::io::{Read, Write};
        let mut s = std::os::unix::net::UnixStream::connect(Path::new(NS_DIR).join("sock/control.sock")).unwrap();
        s.write_all(raw).unwrap();
        s.shutdown(std::net::Shutdown::Write).unwrap();
        let mut reply = vec![];
        let _ = s.read_to_end(&mut reply);
        if reply.is_empty() { "closed".into() } else { decode::<Reply>(&reply).unwrap().code }
    }
    fn two_uid_peer() {
        let state = Path::new(NS_DIR).join("state");
        let kind = |r: std::io::Result<()>| match r {
            Ok(()) => "allowed".to_string(),
            Err(e) => format!("{:?}", e.kind()),
        };
        let mut out = serde_json::Map::new();
        if std::env::var("LABGATE_ACTION").as_deref() == Ok("custody") {
            for f in ["key", "secret", "state.json", "audit.jsonl", "phone-outbox.jsonl", "writer.lock"] {
                out.insert(format!("read:{f}"), kind(std::fs::read(state.join(f)).map(|_| ())).into());
            }
            out.insert("list:state".into(), kind(std::fs::read_dir(&state).map(|_| ())).into());
            out.insert(
                "write:key".into(),
                kind(std::fs::OpenOptions::new().write(true).open(state.join("key")).map(|_| ())).into(),
            );
            out.insert("create:state/x".into(), kind(std::fs::write(state.join("x"), b"x")).into());
            out.insert(
                "link:key".into(),
                kind(std::fs::hard_link(state.join("key"), Path::new(NS_DIR).join("k2"))).into(),
            );
        } else {
            let raw = std::env::var("LABGATE_REQUEST").unwrap();
            out.insert("reply".into(), ns_send(raw.as_bytes()).into());
        }
        println!("PEER {}", serde_json::Value::Object(out));
    }
    fn ns_run(exe: &Path, role: &str, uid: u32, env: &[(&str, &str)]) -> std::process::Output {
        use std::os::unix::process::CommandExt;
        let mut cmd = Command::new(exe);
        cmd.args(["two_uid_custody_namespace", "--nocapture", "--test-threads=1"])
            .env_clear()
            .env("LABGATE_TWO_UID", role)
            .uid(uid)
            .gid(uid);
        for (k, val) in env {
            cmd.env(k, val);
        }
        cmd.output().unwrap()
    }
    fn ns_peer(exe: &Path, uid: u32, env: &[(&str, &str)]) -> serde_json::Value {
        let out = ns_run(exe, "peer", uid, env);
        let text = String::from_utf8_lossy(&out.stdout);
        let line = text
            .lines()
            .find_map(|l| l.split_once("PEER ").map(|(_, json)| json))
            .unwrap_or_else(|| panic!("peer: {text} {}", String::from_utf8_lossy(&out.stderr)));
        serde_json::from_str(line).unwrap()
    }
    fn two_uid_orchestrate() {
        use std::os::unix::{fs::chown, process::CommandExt};
        assert_eq!(fs::current_uid(), 0, "orchestrator runs as namespace root");
        let st = Command::new("/usr/bin/mount").args(["-t", "tmpfs", "-o", "mode=0755", "tmpfs", NS_DIR]).status();
        assert!(st.unwrap().success(), "namespace-private tmpfs on {NS_DIR}");
        let d = Path::new(NS_DIR);
        let exe = d.join("labgate-test");
        std::fs::copy(std::env::current_exe().unwrap(), &exe).unwrap();
        std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
        // Hide the owner's trees from every process below (namespace-private mounts).
        for hidden in ["/home", "/srv", "/root"] {
            if Path::new(hidden).is_dir() {
                let st =
                    Command::new("/usr/bin/mount").args(["-t", "tmpfs", "-o", "mode=0755", "tmpfs", hidden]).status();
                assert!(st.unwrap().success(), "hide {hidden}");
            }
        }
        let state = d.join("state");
        let sock = d.join("sock");
        for dir in [&state, &sock] {
            std::fs::create_dir(dir).unwrap();
            chown(dir, Some(NS_BROKER), Some(NS_BROKER)).unwrap();
        }
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o755)).unwrap();
        let key_bytes = b"throwaway-two-uid-custody-key";
        for (f, raw) in [("key", key_bytes.as_slice()), ("secret", &[9u8; 20])] {
            std::fs::write(state.join(f), raw).unwrap();
            std::fs::set_permissions(state.join(f), std::fs::Permissions::from_mode(0o600)).unwrap();
            chown(state.join(f), Some(NS_BROKER), Some(NS_BROKER)).unwrap();
        }
        std::fs::write(d.join("known_hosts"), b"example.test ssh-ed25519 AAAA\n").unwrap();
        std::fs::set_permissions(d.join("known_hosts"), std::fs::Permissions::from_mode(0o644)).unwrap();

        // 0. The broker refuses to run as (namespace) root before touching any custody file.
        assert!(nix::unistd::geteuid().is_root());
        let root = Broker::open(ns_config(), Box::new(FileNotifier(state.join("phone-outbox.jsonl"))));
        assert_eq!(root.err().map(|e| e.code()), Some("broker_is_root"));
        assert!(!state.join("writer.lock").exists() && !state.join("state.json").exists());
        // Config::load as root: "/" belongs to an unmapped host UID here, so the root-ownership walk
        // refuses before account separation is reached (separation itself: unit test above).
        let cfg = d.join("labgate.toml");
        std::fs::write(&cfg, toml::to_string(&ns_config()).unwrap()).unwrap();
        assert_eq!(Config::load(&cfg).err().map(|e| e.code()), Some("root_config_custody"));
        std::fs::remove_file(&cfg).unwrap();
        println!("two_uid_custody_gate: broker_is_root refused as namespace uid 0");

        // 1. Custody the broker itself refuses: key owned by an agent account, or group-readable.
        chown(state.join("key"), Some(NS_AGENT), None).unwrap();
        let o = ns_run(&exe, "broker", NS_BROKER, &[]);
        assert!(!o.status.success() && String::from_utf8_lossy(&o.stdout).contains("broker_open_refused"));
        chown(state.join("key"), Some(NS_BROKER), None).unwrap();
        std::fs::set_permissions(state.join("key"), std::fs::Permissions::from_mode(0o640)).unwrap();
        let o = ns_run(&exe, "broker", NS_BROKER, &[]);
        assert!(!o.status.success() && String::from_utf8_lossy(&o.stdout).contains("broker_open_refused"));
        std::fs::set_permissions(state.join("key"), std::fs::Permissions::from_mode(0o600)).unwrap();

        // 2. The real broker, as its own account.
        let mut broker = Command::new(&exe);
        broker
            .args(["two_uid_custody_namespace", "--nocapture", "--test-threads=1"])
            .env_clear()
            .env("LABGATE_TWO_UID", "broker")
            .uid(NS_BROKER)
            .gid(NS_BROKER)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut broker = broker.spawn().unwrap();
        let until = Instant::now() + Duration::from_secs(10);
        while !d.join("sock/control.sock").exists() {
            assert!(Instant::now() < until && broker.try_wait().unwrap().is_none(), "broker did not start");
            std::thread::sleep(Duration::from_millis(20));
        }

        // 3. An allowed agent account cannot read, list, replace or link anything in custody.
        let custody = ns_peer(&exe, NS_AGENT, &[("LABGATE_ACTION", "custody")]);
        for (what, result) in custody.as_object().unwrap() {
            assert_eq!(result, "PermissionDenied", "{what}");
        }

        // 4. Peer binding: the other agent opens a window with the owner's code; the first agent can
        //    neither use it nor replay the code; namespace root (never allowed) gets no reply at all.
        let code = otp(&[9; 20], now().unwrap() as u64 / 30).unwrap();
        let approve = format!(
            r#"{{"op":"approve","code":"{code}","hosts":["example.test"],"profiles":["inventory"],"seconds":600}}"#
        );
        let run = r#"{"op":"run","host":"example.test","profile":"inventory","command":["/usr/local/libexec/example-inventory"]}"#;
        let reply = |uid: u32, raw: &str| ns_peer(&exe, uid, &[("LABGATE_REQUEST", raw)])["reply"].clone();
        assert_eq!(reply(NS_OTHER_AGENT, &approve), "window_open");
        assert_eq!(reply(NS_AGENT, run), "outside_scope");
        assert_eq!(reply(NS_AGENT, &approve), "totp_replay");
        assert_eq!(ns_send(run.as_bytes()), "closed");
        let _ = broker.kill();
        let _ = broker.wait();

        // 5. The audit names each refused peer by kernel UID and never holds the code or key bytes.
        let audit: Vec<serde_json::Value> = std::fs::read_to_string(state.join("audit.jsonl"))
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let seen: Vec<(String, u64)> =
            audit.iter().map(|e| (e["event"].as_str().unwrap().to_string(), e["uid"].as_u64().unwrap())).collect();
        for want in [("window_open", NS_OTHER_AGENT), ("run_refused", NS_AGENT), ("approve_refused", NS_AGENT)] {
            assert!(seen.contains(&(want.0.to_string(), u64::from(want.1))), "{want:?} in {seen:?}");
        }
        let raw = std::fs::read_to_string(state.join("audit.jsonl")).unwrap()
            + &std::fs::read_to_string(state.join("phone-outbox.jsonl")).unwrap();
        assert!(!raw.contains(&format!("\"{code}\"")) && !raw.contains("throwaway-two-uid"));
        println!("two_uid_custody_gate: QUALIFIED");
    }
}
