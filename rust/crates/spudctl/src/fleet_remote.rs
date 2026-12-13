//! Reaching a fleet machine, and the fixed steps run there.
//!
//! A [`Transport`] runs one script with `/bin/sh -s` on a machine and returns what
//! the script printed. Two exist: [`Local`] (this machine) and [`CommandTransport`]
//! (a command the operator configures in the fleet list, such as `ssh host /bin/sh -s`
//! or a hypervisor's guest-exec wrapper). The command line is the same constant for
//! every step: nothing from the fleet list or a step is ever added to it. The script
//! and all its data go to the command's standard input.
//!
//! Every script is one of the fixed step bodies below, compiled into this program.
//! The only thing that varies is a block of variable assignments in front of it,
//! each value checked here (printable, no line break, bounded; a number; or base64)
//! and written as a quoted here-document, which the shell never expands. Inside the
//! bodies every variable is used in double quotes; only numbers set by [`Script::num`]
//! appear in arithmetic. Each step prints `SPUDCTL key=value` lines; [`Reply::parse`]
//! bounds and checks them.
//!
//! **Did anything run.** The first thing a step prints, once it is running as the
//! right account, is `SPUDCTL started=<step>`. A reply without it means nothing of
//! the step ran on the far side; [`Reply::not_started_cause`] says why (cannot
//! connect, cannot become root, timed out, the transport failed).
//!
//! **Files the agent watches.** Steps never leave a temporary file or a dated copy
//! inside a folder (`/etc/spudguard`, `/etc/systemd/system`): new content is staged in
//! the tool's own folder on the machine (`/var/lib/spudctl-remote`, see
//! [`crate::fleet_list::Layout`]) and renamed into place when both are on one
//! filesystem (otherwise written in place, and the reply says so); the old content
//! is kept in `/var/lib/spudctl-remote/kept`, and the reply names each copy.
use crate::error::{Result, ensure, rej};
use crate::runner::{Capture, pipes_until};
use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Largest script sent (a program piece plus the step).
pub const MAX_SCRIPT_BYTES: usize = 8 * 1024 * 1024;
/// Largest reply read back; anything beyond is refused.
pub const MAX_REPLY_BYTES: usize = 4 * 1024 * 1024;
/// At most this many `SPUDCTL` lines in a reply.
pub const MAX_REPLY_FIELDS: usize = 64;
/// Exit status `ssh` uses when it could not connect or log in.
pub const SSH_CONNECT_FAILED: i32 = 255;

/// What a step printed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reply {
    pub status: Option<i32>,
    pub fields: BTreeMap<String, String>,
    /// The far side's own failure code, when it stopped with `fail`.
    pub failed: Option<String>,
    /// Last bytes of standard error, made printable.
    pub stderr_tail: String,
    /// The step did not finish within its time; `fields` holds what it printed until then.
    pub timed_out: bool,
}

fn printable(s: &str) -> String {
    s.chars().map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' }).collect()
}

impl Reply {
    /// Parse a step's output: `SPUDCTL key=value` lines (other lines, such as a login
    /// banner, are ignored), keys `[a-z0-9_]{1,48}`, values printable, no repeats.
    pub fn parse(status: Option<i32>, stdout: &[u8], stderr: &[u8]) -> Result<Self> {
        ensure(stdout.len() <= MAX_REPLY_BYTES, "remote_reply_too_large")?;
        let text = std::str::from_utf8(stdout).map_err(|_| rej("remote_reply_encoding"))?;
        let mut fields = BTreeMap::new();
        for line in text.lines() {
            let Some(rest) = line.strip_prefix("SPUDCTL ") else { continue };
            let (k, v) = rest.split_once('=').ok_or(rej("remote_reply_shape"))?;
            ensure(!k.is_empty() && k.len() <= 48 && k.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'), "remote_reply_shape")?;
            ensure(v.bytes().all(|b| (0x20..0x7f).contains(&b)), "remote_reply_shape")?;
            ensure(fields.insert(k.to_owned(), v.to_owned()).is_none(), "remote_reply_repeated_key")?;
            ensure(fields.len() <= MAX_REPLY_FIELDS, "remote_reply_too_many_fields")?;
        }
        let failed = fields.get("failed").cloned().map(|c| printable(&c).chars().take(80).collect());
        let tail_from = stderr.len().saturating_sub(400);
        let stderr_tail = printable(&String::from_utf8_lossy(stderr.get(tail_from..).unwrap_or_default()));
        Ok(Reply { status, fields, failed, stderr_tail, timed_out: false })
    }

    pub fn get(&self, k: &str) -> Option<&str> {
        self.fields.get(k).map(String::as_str)
    }

    pub fn need(&self, k: &str) -> Result<&str> {
        self.get(k).ok_or(rej("remote_reply_missing_field"))
    }

    /// A base64 field, decoded, at most `max` bytes.
    pub fn blob(&self, k: &str, max: usize) -> Result<Vec<u8>> {
        use base64::Engine;
        let v = self.need(k)?;
        ensure(v.len() <= max.saturating_mul(4) / 3 + 8, "remote_reply_too_large")?;
        let b = base64::engine::general_purpose::STANDARD.decode(v.as_bytes()).map_err(|_| rej("remote_reply_base64"))?;
        ensure(b.len() <= max, "remote_reply_too_large")?;
        Ok(b)
    }

    /// A base64 field holding text from the machine: UTF-8, lines and tabs allowed, and no
    /// other control character and no character that hides text or changes its reading order
    /// (`remote_reply_text`), because it goes into results and receipts an operator reads.
    pub fn text(&self, k: &str, max: usize) -> Result<String> {
        let t = String::from_utf8(self.blob(k, max)?).map_err(|_| rej("remote_reply_encoding"))?;
        ensure(
            t.chars().all(|c| c == '\n' || c == '\t' || (!c.is_control() && !crate::text::is_format_char(c))),
            "remote_reply_text",
        )?;
        Ok(t)
    }

    /// The step began on the far side (it printed its start marker).
    pub fn started(&self) -> bool {
        self.fields.contains_key("started")
    }

    /// The step finished: exit 0, no failure code, and its own `done` marker.
    pub fn ok(&self, step: &str) -> bool {
        self.status == Some(0) && !self.timed_out && self.failed.is_none() && self.get("done") == Some(step)
    }

    /// Why nothing ran, for a reply without the start marker: `cannot_become_root`,
    /// `timed_out`, `cannot_connect` (ssh's own status 255) or `transport_failed`.
    pub fn not_started_cause(&self) -> Option<&'static str> {
        if self.started() {
            return None;
        }
        Some(if self.failed.as_deref() == Some("not_root") {
            "cannot_become_root"
        } else if self.timed_out {
            "timed_out"
        } else if self.status == Some(SSH_CONNECT_FAILED) {
            "cannot_connect"
        } else {
            "transport_failed"
        })
    }

    /// Paths of the old copies the step kept (in the tool's own folder).
    pub fn kept(&self) -> Vec<String> {
        self.get("kept").map(|k| k.split_whitespace().map(str::to_owned).collect()).unwrap_or_default()
    }
}

/// How a machine is reached.
pub trait Transport {
    /// In words, for plans and receipts.
    fn describe(&self) -> String;
    /// Run one script with `/bin/sh -s` there.
    fn run(&self, script: &str, timeout: Duration) -> Result<Reply>;
}

/// This machine: `/bin/sh -s`, cleared environment.
pub struct Local;

/// A command from the fleet list, run without a shell; the script goes to its standard input.
pub struct CommandTransport {
    pub argv: Vec<String>,
}

impl Transport for Local {
    fn describe(&self) -> String {
        "this machine (/bin/sh -s)".to_owned()
    }
    fn run(&self, script: &str, timeout: Duration) -> Result<Reply> {
        run_with_stdin("/bin/sh", &["-s".to_owned()], script, timeout, false)
    }
}

impl Transport for CommandTransport {
    fn describe(&self) -> String {
        format!("command: {}", self.argv.join(" "))
    }
    fn run(&self, script: &str, timeout: Duration) -> Result<Reply> {
        let (prog, args) = self.argv.split_first().ok_or(rej("fleet_reach_command_missing"))?;
        run_with_stdin(prog, args, script, timeout, true)
    }
}

/// Run `prog args` with `script` on standard input, bounded in time and output. A
/// timed-out step is a reply with `timed_out` set and what it printed until then,
/// so the caller can tell whether it had started; so is one whose output a process it left
/// behind still holds open when the time is up. A command that cannot be started at all is
/// the error `transport_cannot_start`.
pub fn run_with_stdin(prog: &str, args: &[String], script: &str, timeout: Duration, keep_login_env: bool) -> Result<Reply> {
    ensure(prog.starts_with('/'), "command_program")?;
    ensure(script.len() <= MAX_SCRIPT_BYTES, "remote_script_too_large")?;
    let mut cmd = Command::new(prog);
    cmd.args(args).env_clear().env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin").env("LANG", "C.UTF-8");
    if keep_login_env {
        // What a remote command such as ssh needs to find its own identity; nothing else.
        for k in ["HOME", "USER", "LOGNAME", "SSH_AUTH_SOCK"] {
            if let Some(v) = std::env::var_os(k) {
                cmd.env(k, v);
            }
        }
    }
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().map_err(|_| rej("transport_cannot_start"))?;
    let mut stdin = child.stdin.take().ok_or(rej("remote_spawn"))?;
    let body = script.as_bytes().to_vec();
    let (wrote_tx, wrote_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let r = stdin.write_all(&body);
        drop(stdin);
        let _ = wrote_tx.send(r.is_ok());
    });
    let out = child.stdout.take().map(|s| Capture::start(s, MAX_REPLY_BYTES + 1));
    let err = child.stderr.take().map(|s| Capture::start(s, 64 * 1024));
    let started = Instant::now();
    let mut timed_out = false;
    let status = loop {
        if let Some(st) = child.try_wait()? {
            break Some(st);
        }
        if started.elapsed() >= timeout {
            timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    // A process the command left behind may hold any of the three pipes open.
    let until = pipes_until(started, timeout);
    let wrote = wrote_rx.recv_timeout(until.saturating_duration_since(Instant::now())).unwrap_or(false);
    let out = out.map(|h| h.finish(until)).unwrap_or_default();
    let err = err.map(|h| h.finish(until)).unwrap_or_default();
    ensure(!out.truncated, "remote_reply_too_large")?;
    let timed_out = timed_out || out.open || err.open;
    let (stdout, stderr) = (out.bytes, err.bytes);
    let code = status.and_then(|s| s.code());
    if timed_out {
        // Only complete lines: the last one may have been cut by the kill.
        let upto = stdout.iter().rposition(|b| *b == b'\n').map_or(0, |p| p + 1);
        let mut r = Reply::parse(None, stdout.get(..upto).unwrap_or_default(), &stderr)?;
        r.timed_out = true;
        return Ok(r);
    }
    if !wrote && code == Some(0) {
        return Err(rej("remote_script_not_delivered"));
    }
    Reply::parse(code, &stdout, &stderr)
}

/// A step: its fixed bodies and the checked values in front of them.
pub struct Script {
    pub step: &'static str,
    bodies: Vec<&'static str>,
    vars: Vec<(&'static str, String)>,
}

/// A value that may go in front of a script: printable ASCII, no line break, bounded.
pub fn plain_value(v: &str) -> bool {
    v.len() <= 4096 && v.bytes().all(|b| (0x20..0x7f).contains(&b)) && !v.contains("SPUDCTL_EOF")
}

impl Script {
    pub fn new(step: &'static str, body: &'static str) -> Self {
        Script { step, bodies: vec![body], vars: Vec::new() }
    }

    /// One step made of several fixed bodies, run in order.
    pub fn joined(step: &'static str, bodies: &[&'static str]) -> Self {
        Script { step, bodies: bodies.to_vec(), vars: Vec::new() }
    }

    fn push_var(mut self, name: &'static str, v: String) -> Result<Self> {
        ensure(name.starts_with("P_") && name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'), "remote_value_refused")?;
        ensure(!self.vars.iter().any(|(n, _)| *n == name), "remote_value_repeated")?;
        self.vars.push((name, v));
        Ok(self)
    }

    /// A plain value (paths, ids, names): checked by [`plain_value`].
    pub fn var(self, name: &'static str, v: impl Into<String>) -> Result<Self> {
        let v = v.into();
        ensure(plain_value(&v), "remote_value_refused")?;
        self.push_var(name, v)
    }

    /// A number: the only kind of value a body may use in shell arithmetic.
    pub fn num(self, name: &'static str, v: u64) -> Result<Self> {
        self.push_var(name, v.to_string())
    }

    /// File content, sent as base64.
    pub fn blob(self, name: &'static str, data: &[u8]) -> Result<Self> {
        use base64::Engine;
        ensure(data.len() <= MAX_SCRIPT_BYTES / 2, "remote_value_refused")?;
        self.push_var(name, base64::engine::general_purpose::STANDARD.encode(data))
    }

    /// The text sent to `/bin/sh -s`.
    pub fn render(&self) -> Result<String> {
        let mut nonce = [0u8; 8];
        getrandom::getrandom(&mut nonce).map_err(|_| rej("pki_random"))?;
        let delim = format!("SPUDCTL_EOF_{}", hex::encode(nonce));
        let mut out = String::from("set -eu\n");
        let step = [("P_STEP", self.step.to_owned())];
        for (name, v) in step.iter().chain(self.vars.iter()) {
            out.push_str(&format!("{name}=$(cat <<'{delim}'\n{v}\n{delim}\n)\n"));
        }
        out.push_str(PRELUDE);
        for b in &self.bodies {
            out.push_str(b);
            out.push('\n');
        }
        out.push_str(&format!("kept_say\nsay done {}\n", self.step));
        ensure(out.len() <= MAX_SCRIPT_BYTES, "remote_script_too_large")?;
        Ok(out)
    }

    pub fn run(&self, t: &dyn Transport, timeout: Duration) -> Result<Reply> {
        t.run(&self.render()?, timeout)
    }
}

/// Functions every step uses. `P_ROOT` is 1 for a real install (the far side must be
/// root) and 0 in a rehearsal (nothing is chowned, nothing runs as another account).
/// `P_TOOL` and `P_KEEP` are the tool's own folders on the machine.
pub const PRELUDE: &str = r#"umask 077
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
LC_ALL=C
export LC_ALL
W=""
say() { printf 'SPUDCTL %s=%s\n' "$1" "$2"; }
kept_say() {
  if [ -n "$W" ] && [ -s "$W/kept" ]; then say kept "$(tr '\n' ' ' < "$W/kept" | head -c 3000)"; fi
  if [ -n "$W" ] && [ -s "$W/inplace" ]; then say written_in_place "$(tr '\n' ' ' < "$W/inplace" | head -c 3000)"; fi
}
fail() { kept_say; say failed "$1"; exit 3; }
if [ "$P_ROOT" = 1 ] && [ "$(id -u)" != 0 ]; then fail not_root; fi
say started "$P_STEP"
W=$(mktemp -d "${TMPDIR:-/tmp}/spudctl.XXXXXXXX")
trap 'rm -rf "$W"' EXIT
: > "$W/kept"; : > "$W/inplace"
emit() { printf 'SPUDCTL %s=' "$1"; head -c "$3" "$2" | base64 | tr -d '\n'; printf '\n'; }
meta() { stat -c '%U:%G %a' "$1" 2>/dev/null || echo absent; }
sha() { sha256sum "$1" | cut -d' ' -f1; }
stamp() { date -u +%Y%m%dT%H%M%SZ; }
own() { if [ "$P_ROOT" = 1 ]; then chown "$2" "$1"; fi; }
as_agent() { if [ "$P_ROOT" = 1 ]; then setpriv --reuid "$P_ACCOUNT" --regid "$P_ACCOUNT" --clear-groups "$@"; else "$@"; fi; }
blob() { printf '%s' "$1" | base64 -d; }
tool_dirs() {
  mkdir -p "$P_TOOL" "$P_KEEP"
  chmod 0711 "$P_TOOL"; own "$P_TOOL" root:root
  chmod 0700 "$P_KEEP"; own "$P_KEEP" root:root
}
check_dir() {
  tool_dirs; mkdir -p "$P_TOOL/check"; chmod 0750 "$P_TOOL/check"; own "$P_TOOL/check" "root:$P_ACCOUNT"
}
keep() {
  k="$P_KEEP/$(printf '%s' "$1" | tr '/' '_').before-$(stamp)"; n=0
  while [ -e "$k" ] || [ -e "$k.$n" ]; do n=$((n + 1)); done
  if [ "$n" != 0 ]; then k="$k.$n"; fi
  cp -p "$1" "$k"; printf '%s\n' "$k" >> "$W/kept"; printf '%s' "$k"
}
place() {
  if [ "$(stat -c %d "$1")" = "$(stat -c %d "$(dirname "$2")")" ]; then mv -f "$1" "$2"
  else cat "$1" > "$2"; rm -f "$1"; printf '%s\n' "$2" >> "$W/inplace"; fi
}
put() {
  tool_dirs; pt="$P_TOOL/stage.$$"; rm -f "$pt"; cat > "$pt"
  if [ -f "$1" ] && cmp -s "$pt" "$1"; then rm -f "$pt"; chmod "$2" "$1"; own "$1" "$3"; echo unchanged; return 0; fi
  chmod "$2" "$pt"; own "$pt" "$3"; ps=created
  if [ -e "$1" ]; then keep "$1" > /dev/null; ps=replaced; fi
  place "$pt" "$1"; chmod "$2" "$1"; own "$1" "$3"; echo "$ps"
}
pid_of_agent() {
  p=0
  if [ "$P_ROOT" = 1 ]; then p=$(systemctl show "$P_UNITNAME" --property=MainPID --value 2>/dev/null || echo 0)
  elif [ "$P_PIDFILE" != none ] && [ -f "$P_PIDFILE" ]; then p=$(head -c 16 "$P_PIDFILE" | tr -cd '0-9'); fi
  case "$p" in ''|*[!0-9]*) p=0 ;; esac
  if [ "$p" != 0 ] && [ ! -d "/proc/$p" ]; then p=0; fi
  printf '%s' "$p"
}
start_of() {
  bt=$(awk '/^btime/ {print $2}' /proc/stat); hz=$(getconf CLK_TCK)
  st=$(sed 's/.*) //' "/proc/$1/stat" | cut -d' ' -f20)
  printf '%s' $(( bt + st / hz ))
}
"#;

/// Read-only: what the machine is and what is there. Nothing is written anywhere.
/// `route_address` is the source address the kernel would use towards the gateway,
/// asked without sending a packet (`ip route get`, else a connected UDP socket).
pub const PROBE: &str = r#"say uid "$(id -u)"
say user "$(id -un 2>/dev/null | tr -cd 'a-z0-9_.-' | head -c 32)"
say now "$(date +%s)"
say os "$(sed -n 's/^ID=//p' /etc/os-release 2>/dev/null | tr -cd 'A-Za-z0-9._-' | head -c 32)"
say os_version "$(sed -n 's/^VERSION_ID=//p' /etc/os-release 2>/dev/null | tr -cd 'A-Za-z0-9._-' | head -c 32)"
say kernel "$(uname -r | tr -cd 'A-Za-z0-9._+-' | head -c 64)"
say arch "$(uname -m)"
say libc "$(getconf GNU_LIBC_VERSION 2>/dev/null | tr -cd 'A-Za-z0-9. ' | head -c 32 || true)"
miss=""
for t in openssl base64 sha256sum stat setpriv systemctl cmp awk getconf; do
  command -v "$t" >/dev/null 2>&1 || miss="$miss $t"
done
say tools_missing "$miss"
pd=$(dirname "$P_PROGRAM"); while [ ! -d "$pd" ]; do pd=$(dirname "$pd"); done
say free_kb "$(df -Pk "$pd" | awk 'NR==2 {print $4}')"
say mem_available_kb "$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo 2>/dev/null)"
ra=""
if command -v ip >/dev/null 2>&1; then ra=$(ip -o route get "$P_GW_IP" 2>/dev/null | sed -n 's/.* src \([^ ]*\).*/\1/p' | head -n 1); fi
if [ -z "$ra" ] && command -v python3 >/dev/null 2>&1; then
  ra=$(python3 -I -c 'import socket,sys
a=socket.getaddrinfo(sys.argv[1],int(sys.argv[2]),0,socket.SOCK_DGRAM)[0]
s=socket.socket(a[0],socket.SOCK_DGRAM);s.connect(a[4]);print(s.getsockname()[0])' "$P_GW_IP" "$P_GW_PORT" 2>/dev/null || true)
fi
ra=$(printf '%s' "$ra" | tr -cd '0-9a-fA-F.:' | head -c 64)
say route_address "${ra:-unknown}"
if [ -f "$P_PROGRAM" ]; then say program_sha256 "$(sha "$P_PROGRAM")"; else say program_sha256 none; fi
if [ -f "$P_CONFIG" ]; then
  say config_sha256 "$(sha "$P_CONFIG")"
  if grep -Eq '^kind = "audit(_exec)?"' "$P_CONFIG"; then say config_has_audit yes; else say config_has_audit no; fi
else say config_sha256 none; say config_has_audit no; fi
if [ -f "$P_KEY" ]; then say key present; else say key absent; fi
if command -v systemctl >/dev/null 2>&1; then say unit_active "$(systemctl show "$P_UNITNAME" --property=ActiveState --value 2>/dev/null | tr -cd 'a-z-' | head -c 32)"; fi
p=$(pid_of_agent)
say pid "$p"
if [ "$p" != 0 ]; then
  say process_start "$(start_of "$p")"
  if [ -r "/proc/$p/exe" ]; then say running_sha256 "$(sha "/proc/$p/exe")"; fi
fi
if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet auditd 2>/dev/null; then say auditd running
elif command -v pidof >/dev/null 2>&1 && pidof auditd >/dev/null 2>&1; then say auditd running
else say auditd not_running; fi
say audit_log_meta "$(meta "$P_AUDIT_LOG")"
say audit_dir_meta "$(meta "$(dirname "$P_AUDIT_LOG")")"
say audit_log_group "$(sed -n 's/^[[:space:]]*log_group[[:space:]]*=[[:space:]]*//p' /etc/audit/auditd.conf 2>/dev/null | head -n 1 | tr -cd 'a-z0-9_-' | head -c 32)""#;

/// Append one piece of the program to the tool's `spud-agent.part` at the stated
/// offset, after checking the piece's own hash. Memory on the far side holds one
/// piece at a time.
pub const PUSH: &str = r#"tool_dirs
part="$P_TOOL/spud-agent.part"
if [ "$P_OFFSET" = 0 ]; then rm -f "$part"; : > "$part"; chmod 0600 "$part"; fi
[ -f "$part" ] || fail part_missing
[ "$(stat -c %s "$part")" = "$P_OFFSET" ] || fail part_offset_mismatch
blob "$P_BLOB" > "$W/piece"
[ "$(sha "$W/piece")" = "$P_PIECE_SHA" ] || fail piece_corrupted_in_transit
cat "$W/piece" >> "$part"
say size "$(stat -c %s "$part")""#;

/// Check the pushed program (hash, it runs here) and put it in place, keeping the old
/// one in the tool's folder.
pub const INSTALL_PROGRAM: &str = r#"part="$P_TOOL/spud-agent.part"
if [ -f "$P_PROGRAM" ] && [ "$(sha "$P_PROGRAM")" = "$P_SHA" ]; then
  rm -f "$part"; say program unchanged
else
  [ -f "$part" ] || fail part_missing
  [ "$(sha "$part")" = "$P_SHA" ] || fail program_corrupted_in_transit
  chmod 0700 "$part"
  "$part" --help > "$W/help" 2>&1 || fail program_does_not_run_here
  grep -q enroll "$W/help" || fail program_does_not_run_here
  mkdir -p "$(dirname "$P_PROGRAM")"
  if [ -f "$P_PROGRAM" ]; then say previous "$(keep "$P_PROGRAM")"; fi
  chmod 0755 "$part"; own "$part" root:root
  if [ "$(stat -c %d "$part")" = "$(stat -c %d "$(dirname "$P_PROGRAM")")" ]; then mv -f "$part" "$P_PROGRAM"
  else cp -p "$part" "$P_PROGRAM.spudctl-new"; mv -f "$P_PROGRAM.spudctl-new" "$P_PROGRAM"; rm -f "$part"; fi
  say program installed
fi
say program_sha256 "$(sha "$P_PROGRAM")""#;

/// The agent's system account (root only).
pub const ACCOUNT: &str = r#"if getent passwd "$P_ACCOUNT" >/dev/null 2>&1; then say account exists
else useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$P_ACCOUNT" || fail useradd; say account created; fi"#;

/// Configuration and state directories. On the gateway's machine the configuration
/// directories are the gateway's too: checked, never changed.
pub const DIRS: &str = r#"for d in "$P_ETC" "$P_PKI"; do
  m=$(meta "$d")
  if [ "$P_SHARED" = 1 ]; then
    [ -d "$d" ] || fail shared_directory_missing
    [ "$m" = "root:root 755" ] || fail shared_directory_differs
  elif [ "$m" = absent ]; then mkdir -p "$d"; chmod 0755 "$d"; own "$d" root:root
  elif [ "$P_ROOT" = 1 ] && [ "$m" != "root:root 755" ]; then chown root:root "$d"; chmod 0755 "$d"; fi
done
mkdir -p "$P_STATE"; chmod 0700 "$P_STATE"; own "$P_STATE" "$P_ACCOUNT:$P_ACCOUNT"
say etc "$(meta "$P_ETC")"
say pki "$(meta "$P_PKI")"
say state "$(meta "$P_STATE")""#;

/// The device key, made here and never sent anywhere, and a certificate request for it.
/// The key is made in the tool's folder and renamed into place when it can be.
pub const KEY: &str = r#"if [ -f "$P_KEY" ]; then say key exists
else
  tool_dirs; t="$P_TOOL/device.key.new"; rm -f "$t"
  openssl genpkey -algorithm ed25519 -out "$t" 2>/dev/null || fail keygen
  chmod 0600 "$t"; own "$t" "$P_ACCOUNT:$P_ACCOUNT"; place "$t" "$P_KEY"; chmod 0600 "$P_KEY"; own "$P_KEY" "$P_ACCOUNT:$P_ACCOUNT"; say key created
fi
say key_meta "$(meta "$P_KEY")"
openssl req -new -key "$P_KEY" -subj /CN=spudguard-device > "$W/req" 2>/dev/null || fail request
emit request_b64 "$W/req" 16384"#;

/// The authority copy and the device certificate; both must chain and match the key here.
pub const CERTS: &str = r#"r=$(blob "$P_CA_B64" | put "$P_CA" 0644 root:root) || fail put_ca
say ca "$r"
r=$(blob "$P_CERT_B64" | put "$P_CERT" 0644 root:root) || fail put_cert
say cert "$r"
openssl verify -CAfile "$P_CA" -purpose sslclient "$P_CERT" > /dev/null 2>&1 || fail certificate_does_not_chain_here
c1=$(openssl x509 -in "$P_CERT" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)
k1=$(openssl pkey -in "$P_KEY" -pubout | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)
say cert_key_sha256 "$c1"
say key_sha256 "$k1"
[ "$c1" = "$P_DEVICE" ] || fail certificate_key_device_disagree
[ "$k1" = "$P_DEVICE" ] || fail certificate_key_device_disagree"#;

/// The gate for a new configuration: it is staged in the tool's folder (readable by
/// the agent's account) and checked there by `P_CHECK_WITH --supervise --check` as the
/// agent's own account. On a refusal the candidate is removed, the installed
/// configuration is untouched, and the agent's own output comes back. Leaves
/// `$P_TOOL/check/agent.toml` for the step that replaces the configuration.
pub const CONFIG_GATE: &str = r#"check_dir
cand="$P_TOOL/check/agent.toml"
rm -f "$cand"; blob "$P_CONFIG_B64" > "$cand"; chmod 0640 "$cand"; own "$cand" "root:$P_ACCOUNT"
say candidate_sha256 "$(sha "$cand")"
if as_agent "$P_CHECK_WITH" --config "$cand" --supervise --check > /dev/null 2> "$W/check"; then say config_check ok
else rc=$?; rm -f "$cand"; say check_rc "$rc"; emit check_stderr_b64 "$W/check" 4096; fail agent_refuses_its_configuration; fi"#;

/// After [`CONFIG_GATE`]: the checked candidate becomes the configuration (the old
/// one kept in the tool's folder), and the enrolment request is made.
/// Every source kind the gateway knows is requested (see `fleet_list::ENROL_SOURCES`).
pub const CONFIG: &str = r#"r=$(put "$P_CONFIG" 0644 root:root < "$cand") || fail put_config
rm -f "$cand"
say config "$r"
rm -rf "$P_REQTMP"; mkdir -p "$P_REQTMP"; chmod 0700 "$P_REQTMP"; own "$P_REQTMP" "$P_ACCOUNT:$P_ACCOUNT"
if as_agent "$P_PROGRAM" enroll-request --config "$P_CONFIG" --out "$P_REQTMP/request.json" --asset "$P_ASSET" \
  --detector-device "$P_ID_DETECTOR" --enrollment "$P_ID_ENROLLMENT" --boot "$P_ID_BOOT" --target "$P_ID_TARGET" --vantage "$P_ID_VANTAGE" \
  --source audit=medium --source canary=low --source fim=medium --source gap=medium --source health=low \
  --source journal=medium --source policy=low --source quarantine=low --source tail=medium > "$W/line" 2> "$W/err"; then :
else emit enroll_stderr_b64 "$W/err" 2048; rm -rf "$P_REQTMP"; fail enroll_request_failed; fi
emit line_b64 "$W/line" 1024
emit request_json_b64 "$P_REQTMP/request.json" 65536
rm -rf "$P_REQTMP""#;

/// Unit file and drop-ins (root only); the effective settings come back for checking.
pub const UNIT: &str = r#"r=$(blob "$P_UNIT_B64" | put "$P_UNIT" 0644 root:root) || fail put_unit
say unit "$r"
mkdir -p "$P_DROPINS"; chmod 0755 "$P_DROPINS"
for f in "$P_DROPINS"/*; do
  [ -e "$f" ] || continue
  case "$(basename "$f")" in 10-groups.conf|20-limits.conf|*.before-*) ;; *) fail unexpected_dropin ;; esac
done
for n in 10 20; do
  case $n in 10) f="$P_DROPINS/10-groups.conf"; v="$P_D10_B64" ;; 20) f="$P_DROPINS/20-limits.conf"; v="$P_D20_B64" ;; esac
  if [ "$v" != none ]; then r=$(blob "$v" | put "$f" 0644 root:root) || fail put_dropin; say "dropin_$n" "$r"
  elif [ -e "$f" ]; then keep "$f" > /dev/null; rm -f "$f"; say "dropin_$n" retired; fi
done
systemctl daemon-reload || fail daemon_reload
if systemd-analyze verify "$P_UNIT" > /dev/null 2>&1; then say unit_verify ok; else say unit_verify warnings; fi
systemctl show "$P_UNITNAME" --property=SupplementaryGroups,MemoryMax,MemoryHigh,MemorySwapMax,TasksMax,CPUQuotaPerSecUSec,User,DropInPaths > "$W/show"
emit show_b64 "$W/show" 8192"#;

/// Start (root only; not enabled at boot).
pub const START: &str = r#"st=$(systemctl show "$P_UNITNAME" --property=ActiveState --value)
if [ "$st" = active ]; then say start already_active; else systemctl start "$P_UNITNAME" || fail start_failed; say start started; fi
sleep 8
say active "$(systemctl show "$P_UNITNAME" --property=ActiveState --value)""#;

/// Restart a unit (root only) and print the time it was asked.
pub const RESTART: &str = r#"say asked_at "$(date +%s)"
systemctl reset-failed "$P_UNITNAME" > /dev/null 2>&1 || true
systemctl restart "$P_UNITNAME" || fail restart_failed
say active "$(systemctl show "$P_UNITNAME" --property=ActiveState --value)""#;

/// Read-only: does the running agent need a restart? Yes when it does not run, when
/// the running program is not the installed one, or when a settings file (the
/// configuration, certificate, authority copy, key, unit or a drop-in) is newer than
/// the process. The start time is known to the second, so a file written up to two
/// seconds before the start also counts (one restart more, never one less).
pub const RESTART_DECIDE: &str = r#"p=$(pid_of_agent)
say pid "$p"
if [ "$p" = 0 ]; then say needed yes; say reasons not_running
else
  s=$(start_of "$p"); say process_start "$s"
  reasons=""
  if [ -r "/proc/$p/exe" ]; then
    rs=$(sha "/proc/$p/exe"); say running_sha256 "$rs"
    if [ -f "$P_PROGRAM" ] && [ "$rs" != "$(sha "$P_PROGRAM")" ]; then reasons="$reasons program_changed"; fi
  else reasons="$reasons running_program_unreadable"; fi
  for f in "$P_CONFIG" "$P_CERT" "$P_CA" "$P_KEY" "$P_UNIT" "$P_DROPINS/10-groups.conf" "$P_DROPINS/20-limits.conf"; do
    [ -e "$f" ] || continue
    if [ "$(stat -c %Y "$f")" -ge $(( s - 2 )) ]; then reasons="$reasons settings_changed:$(basename "$f")"; fi
  done
  if [ -n "$reasons" ]; then say needed yes; say reasons "$reasons"; else say needed no; fi
fi"#;

/// Observe resources and ownership after the configured settle interval (root only).
/// A container can expose an uptime with a different origin from systemd's timestamps.
pub const VERIFY: &str = r#"sleep "$P_SETTLE"
systemctl show "$P_UNITNAME" --property=ActiveState,NRestarts,MemoryCurrent,MemoryPeak,CPUUsageNSec,ControlGroup > "$W/show"
emit show_b64 "$W/show" 4096
cg=$(systemctl show "$P_UNITNAME" --property=ControlGroup --value)
procs=""
if [ -r "/sys/fs/cgroup$cg/cgroup.procs" ]; then
  for p in $(head -c 4096 "/sys/fs/cgroup$cg/cgroup.procs" | tr -cd '0-9\n'); do procs="$procs $(head -c 32 "/proc/$p/comm" 2>/dev/null || true)"; done
fi
say unit_processes "$(printf '%s' "$procs" | tr -cd 'a-zA-Z0-9 ._-' | head -c 512)"
say listeners "$(ss -H -ltnp 2>/dev/null | grep -c spud-agent || true)"
say key_meta "$(meta "$P_KEY")"
say config_meta "$(meta "$P_CONFIG")"
say state_meta "$(meta "$P_STATE")"
say unit_sha256 "$(sha "$P_UNIT")""#;

/// What the agent machine says about itself (read-only): the installed and the running
/// build, when the process started (by the machine's clock, with that clock's now).
pub const AGENT_STATUS: &str = r#"say now "$(date +%s)"
if [ -f "$P_PROGRAM" ]; then say program_sha256 "$(sha "$P_PROGRAM")"; else say program_sha256 none; fi
p=$(pid_of_agent)
say pid "$p"
if [ "$p" != 0 ]; then
  say process_start "$(start_of "$p")"
  if [ -r "/proc/$p/exe" ]; then say running_sha256 "$(sha "/proc/$p/exe")"; fi
fi
if command -v systemctl > /dev/null 2>&1; then
  systemctl show "$P_UNITNAME" --property=ActiveState,NRestarts,MemoryCurrent > "$W/show" 2>/dev/null || true
  emit show_b64 "$W/show" 4096
fi"#;

/// Owner, group, mode and hash of everything under the shared configuration
/// directory that is not the agent's, and of the gateway's files (read-only).
pub const BASELINE: &str = r#": > "$W/list"
for f in $(find "$P_ETC" -xdev 2>/dev/null | LC_ALL=C sort | head -n 2000); do
  case "$f" in "$P_CONFIG"*|"$P_CA"*|"$P_CERT"*|"$P_KEY"*) continue ;; esac
  if [ -f "$f" ]; then h=$(sha "$f"); else h=-; fi
  printf '%s %s %s\n' "$f" "$(meta "$f")" "$h" >> "$W/list"
done
say baseline_sha256 "$(sha "$W/list")"
say baseline_entries "$(wc -l < "$W/list" | tr -d ' ')""#;

/// Remove the agent's own files (and with purge its state and account). Never the
/// shared directories of the gateway's machine. Old copies in the tool's folder stay
/// unless purged.
pub const REMOVE: &str = r#"if [ "$P_ROOT" = 1 ]; then
  st=$(systemctl show "$P_UNITNAME" --property=ActiveState --value)
  if [ "$st" = active ] || [ "$st" = activating ]; then systemctl stop "$P_UNITNAME" || fail stop_failed; say stopped yes; fi
  systemctl disable "$P_UNITNAME" > /dev/null 2>&1 || true
fi
gone=""
for f in "$P_DROPINS/10-groups.conf" "$P_DROPINS/20-limits.conf" "$P_UNIT" "$P_CONFIG" "$P_CA" "$P_CERT" "$P_KEY" "$P_PROGRAM" "$P_PROGRAM.part" "$P_TOOL/spud-agent.part" "$P_TOOL/check/agent.toml"; do
  if [ -e "$f" ] || [ -L "$f" ]; then rm -f "$f"; gone="$gone $f"; fi
done
if rmdir "$P_DROPINS" 2> /dev/null; then gone="$gone $P_DROPINS"; fi
say removed "$gone"
if [ "$P_SHARED" = 0 ]; then rmdir "$P_PKI" 2> /dev/null || true; rmdir "$P_ETC" 2> /dev/null || true; fi
if [ "$P_ROOT" = 1 ]; then systemctl daemon-reload || true; fi
if [ "$P_PURGE" = 1 ]; then
  rm -rf "$P_STATE"; say purged_state yes
  if [ "$P_SHARED" = 0 ]; then rm -rf "$P_TOOL"; say purged_tool_folder yes; fi
  if [ "$P_ROOT" = 1 ] && getent passwd "$P_ACCOUNT" > /dev/null 2>&1; then userdel "$P_ACCOUNT" || fail userdel; say purged_account yes; fi
fi"#;

/// Gateway host: the gateway's own enrol command on a request, with or without `--confirm`.
pub const ENROL: &str = r#"mkdir -p "$P_ENROL_DIR"; chmod 0700 "$P_ENROL_DIR"
req="$P_ENROL_DIR/$P_DEVICE.json"
r=$(blob "$P_REQUEST_B64" | put "$req" 0600 root:root) || fail put_request
if [ "$P_CONFIRM" != none ]; then
  "$P_GW_PROGRAM" gateway-enroll --config "$P_GW_CONFIG" --request "$req" --confirm "$P_CONFIRM" > "$W/out" 2> "$W/err" && rc=0 || rc=$?
else
  "$P_GW_PROGRAM" gateway-enroll --config "$P_GW_CONFIG" --request "$req" > "$W/out" 2> "$W/err" && rc=0 || rc=$?
fi
say rc "$rc"
emit out_b64 "$W/out" 4096
emit err_b64 "$W/err" 1024
if [ "$P_CONFIRM" != none ] && [ "$rc" = 0 ]; then rm -f "$req"; fi"#;

/// Gateway host: revoke one device.
pub const REVOKE: &str = r#""$P_GW_PROGRAM" gateway-revoke --config "$P_GW_CONFIG" --device "$P_DEVICE" > "$W/out" 2> "$W/err" && rc=0 || rc=$?
say rc "$rc"
emit out_b64 "$W/out" 1024
emit err_b64 "$W/err" 1024"#;

/// Gateway host, read-only: devices, health, and whether the running gateway is the installed program.
pub const GATEWAY_STATUS: &str = r#""$P_GW_PROGRAM" gateway-devices --config "$P_GW_CONFIG" > "$W/dev" 2> "$W/err" && rc=0 || rc=$?
say now "$(date +%s)"
say devices_rc "$rc"
emit devices_b64 "$W/dev" 32768
emit devices_err_b64 "$W/err" 1024
if [ -f "$P_GW_HEALTH" ]; then emit health_b64 "$P_GW_HEALTH" 65536; fi
say program_sha256 "$(sha "$P_GW_PROGRAM")"
if [ "$P_ROOT" = 1 ]; then
  pid=$(systemctl show "$P_GW_UNIT" --property=MainPID --value)
  say main_pid "$pid"
  if [ "$pid" != 0 ] && [ -e "/proc/$pid/exe" ]; then say running_sha256 "$(sha "/proc/$pid/exe")"; fi
  if [ -f "$P_ALLOW_DROPIN" ]; then emit allow_b64 "$P_ALLOW_DROPIN" 8192; fi
  say allow_effective "$(systemctl show "$P_GW_UNIT" --property=IPAddressAllow --value | head -c 2048)"
fi"#;

/// Gateway host (root only): write the address drop-in and reload; the effective list comes back.
pub const ALLOW_WRITE: &str = r#"mkdir -p "$(dirname "$P_ALLOW_DROPIN")"
r=$(blob "$P_ALLOW_B64" | put "$P_ALLOW_DROPIN" 0644 root:root) || fail put_allow
say allow "$r"
systemctl daemon-reload || fail daemon_reload
say allow_effective "$(systemctl show "$P_GW_UNIT" --property=IPAddressAllow --value | head -c 2048)""#;

/// Gateway host (root only), read-only: the named firewall chain as listed now, or
/// with `P_FW_KIND=detect`, whether any firewall rules are loaded at all.
pub const FIREWALL_LIST: &str = r#"case "$P_FW_KIND" in
  nftables) nft -a list chain "$P_FW_FAMILY" "$P_FW_TABLE" "$P_FW_CHAIN" > "$W/list" 2> "$W/err" || { emit err_b64 "$W/err" 1024; fail firewall_chain_unreadable; } ;;
  iptables) "$P_FW_IPT" -S "$P_FW_CHAIN" > "$W/list" 2> "$W/err" || { emit err_b64 "$W/err" 1024; fail firewall_chain_unreadable; } ;;
  detect)
    n=0; i=0
    if command -v nft >/dev/null 2>&1; then n=$(nft list ruleset 2>/dev/null | grep -c . || true); fi
    if command -v iptables >/dev/null 2>&1; then i=$(iptables -S 2>/dev/null | grep -vc '^-P' || true); fi
    say nft_lines "$n"; say iptables_rules "$i"; : > "$W/list" ;;
  *) fail firewall_kind ;;
esac
emit list_b64 "$W/list" 65536"#;

/// Gateway host (root only): add the one rule (exactly this address and the
/// gateway's port, accept), then list the chain again.
pub const FIREWALL_ADD: &str = r#"case "$P_FW_KIND" in
  nftables) nft add rule "$P_FW_FAMILY" "$P_FW_TABLE" "$P_FW_CHAIN" "$P_FW_ADDRKW" saddr "$P_FW_ADDR" tcp dport "$P_FW_PORT" accept 2> "$W/err" || { emit err_b64 "$W/err" 1024; fail firewall_add_failed; }
    nft -a list chain "$P_FW_FAMILY" "$P_FW_TABLE" "$P_FW_CHAIN" > "$W/list" ;;
  iptables) "$P_FW_IPT" -I "$P_FW_CHAIN" -s "$P_FW_ADDR" -p tcp --dport "$P_FW_PORT" -j ACCEPT 2> "$W/err" || { emit err_b64 "$W/err" 1024; fail firewall_add_failed; }
    "$P_FW_IPT" -S "$P_FW_CHAIN" > "$W/list" ;;
  *) fail firewall_kind ;;
esac
emit list_b64 "$W/list" 65536"#;

/// Gateway host (root only): take the rule just added out again (by its handle, or
/// the same rule text for iptables).
pub const FIREWALL_UNDO: &str = r#"case "$P_FW_KIND" in
  nftables) nft delete rule "$P_FW_FAMILY" "$P_FW_TABLE" "$P_FW_CHAIN" handle "$P_FW_HANDLE" || fail firewall_undo_failed ;;
  iptables) "$P_FW_IPT" -D "$P_FW_CHAIN" -s "$P_FW_ADDR" -p tcp --dport "$P_FW_PORT" -j ACCEPT || fail firewall_undo_failed ;;
  *) fail firewall_kind ;;
esac
say undone yes"#;

/// Manager host: tell the manager about one file change before it is made
/// (`spudd announce-change`), as the manager's account.
pub const ANNOUNCE: &str = r#"if [ "$P_ROOT" = 1 ]; then
  runuser -u "$P_MGR_ACCOUNT" -- "$P_MGR_PROGRAM" announce-change --state "$P_MGR_STATE" --asset "$P_ASSET" --path "$P_PATH" --sha256 "$P_SHA" --valid-seconds "$P_VALID" --reason "$P_REASON" > "$W/out" 2> "$W/err" && rc=0 || rc=$?
else
  "$P_MGR_PROGRAM" announce-change --state "$P_MGR_STATE" --asset "$P_ASSET" --path "$P_PATH" --sha256 "$P_SHA" --valid-seconds "$P_VALID" --reason "$P_REASON" > "$W/out" 2> "$W/err" && rc=0 || rc=$?
fi
say rc "$rc"
emit err_b64 "$W/err" 1024"#;

/// Upgrade, after the pieces are pushed: the new program (when there is one) must have
/// the right hash and run here; then the configuration gate ([`CONFIG_GATE`]) runs with
/// the program that will run it. Nothing installed is changed.
pub const UPGRADE_PROGRAM_CHECK: &str = r#"part="$P_TOOL/spud-agent.part"
if [ "$P_NEW_PROGRAM" = 1 ]; then
  [ -f "$part" ] || fail part_missing
  [ "$(sha "$part")" = "$P_SHA" ] || fail program_corrupted_in_transit
  chmod 0755 "$part"; own "$part" root:root
  "$part" --help > "$W/help" 2>&1 || fail program_does_not_run_here
  grep -q enroll "$W/help" || fail program_does_not_run_here
fi"#;

/// Upgrade: keep the old program and configuration in the tool's folder and put the
/// new ones in place (only those that change). The agent is not restarted here.
pub const UPGRADE_REPLACE: &str = r#"part="$P_TOOL/spud-agent.part"
cand="$P_TOOL/check/agent.toml"
if [ "$P_NEW_PROGRAM" = 1 ]; then
  [ "$(sha "$part")" = "$P_SHA" ] || fail program_corrupted_in_transit
  say kept_program "$(keep "$P_PROGRAM")"
  if [ "$(stat -c %d "$part")" = "$(stat -c %d "$(dirname "$P_PROGRAM")")" ]; then mv -f "$part" "$P_PROGRAM"
  else cp -p "$part" "$P_PROGRAM.spudctl-new"; mv -f "$P_PROGRAM.spudctl-new" "$P_PROGRAM"; rm -f "$part"; fi
fi
if [ "$P_NEW_CONFIG" = 1 ]; then
  [ -f "$cand" ] || fail candidate_missing
  [ "$(sha "$cand")" = "$P_CONFIG_SHA" ] || fail candidate_changed
  say kept_config "$(keep "$P_CONFIG")"
  chmod 0644 "$cand"; own "$cand" root:root; place "$cand" "$P_CONFIG"; chmod 0644 "$P_CONFIG"; own "$P_CONFIG" root:root
else rm -f "$cand"; fi
say program_sha256 "$(sha "$P_PROGRAM")"
say config_sha256 "$(sha "$P_CONFIG")""#;

/// Upgrade rollback: the kept copies go back (`none` for a file that was not replaced)
/// and, with root, the agent restarts.
pub const UPGRADE_ROLLBACK: &str = r#"if [ "$P_KEPT_PROGRAM" != none ]; then
  [ -f "$P_KEPT_PROGRAM" ] || fail previous_missing
  cp -p "$P_KEPT_PROGRAM" "$P_TOOL/spud-agent.back"
  if [ "$(stat -c %d "$P_TOOL")" = "$(stat -c %d "$(dirname "$P_PROGRAM")")" ]; then mv -f "$P_TOOL/spud-agent.back" "$P_PROGRAM"
  else cp -p "$P_TOOL/spud-agent.back" "$P_PROGRAM.spudctl-new"; mv -f "$P_PROGRAM.spudctl-new" "$P_PROGRAM"; rm -f "$P_TOOL/spud-agent.back"; fi
fi
if [ "$P_KEPT_CONFIG" != none ]; then
  [ -f "$P_KEPT_CONFIG" ] || fail previous_missing
  cp -p "$P_KEPT_CONFIG" "$P_TOOL/agent.toml.back"; place "$P_TOOL/agent.toml.back" "$P_CONFIG"
fi
say restored_at "$(date +%s)"
if [ "$P_ROOT" = 1 ]; then systemctl restart "$P_UNITNAME" || fail restart_failed; fi
say program_sha256 "$(sha "$P_PROGRAM")""#;

/// A renewed certificate (same key), checked here as at install.
pub const CERT_ONLY: &str = r#"r=$(blob "$P_CERT_B64" | put "$P_CERT" 0644 root:root) || fail put_cert
say cert "$r"
openssl verify -CAfile "$P_CA" -purpose sslclient "$P_CERT" > /dev/null 2>&1 || fail certificate_does_not_chain_here
c1=$(openssl x509 -in "$P_CERT" -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)
[ "$c1" = "$P_DEVICE" ] || fail certificate_key_device_disagree"#;

/// Every fixed body, by name (the quoting check below reads them all).
pub const ALL_BODIES: [(&str, &str); 31] = [
    ("prelude", PRELUDE),
    ("probe", PROBE),
    ("push", PUSH),
    ("install_program", INSTALL_PROGRAM),
    ("account", ACCOUNT),
    ("dirs", DIRS),
    ("key", KEY),
    ("certs", CERTS),
    ("config_gate", CONFIG_GATE),
    ("config", CONFIG),
    ("unit", UNIT),
    ("start", START),
    ("restart", RESTART),
    ("restart_decide", RESTART_DECIDE),
    ("verify", VERIFY),
    ("agent_status", AGENT_STATUS),
    ("baseline", BASELINE),
    ("remove", REMOVE),
    ("enrol", ENROL),
    ("revoke", REVOKE),
    ("gateway_status", GATEWAY_STATUS),
    ("allow_write", ALLOW_WRITE),
    ("firewall_list", FIREWALL_LIST),
    ("firewall_add", FIREWALL_ADD),
    ("firewall_undo", FIREWALL_UNDO),
    ("announce", ANNOUNCE),
    ("upgrade_program_check", UPGRADE_PROGRAM_CHECK),
    ("upgrade_replace", UPGRADE_REPLACE),
    ("upgrade_rollback", UPGRADE_ROLLBACK),
    ("cert_only", CERT_ONLY),
    ("stop", STOP),
];

/// Stop the agent (root only), after a failed shared-directory comparison.
pub const STOP: &str = r#"systemctl stop "$P_UNITNAME" || true"#;

/// Variables a body may use in shell arithmetic (set with [`Script::num`]).
pub const NUMERIC_VARS: [&str; 3] = ["P_SETTLE", "P_OFFSET", "P_VALID"];

#[cfg(test)]
#[path = "fleet_remote_tests.rs"]
mod tests;
