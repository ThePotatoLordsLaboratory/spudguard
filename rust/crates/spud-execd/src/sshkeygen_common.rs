// Shared second-verifier source. Included separately to keep signer types
// distinct; the local hooks fix crypto policy, output label and custody.
use nix::{
    fcntl::{FcntlArg, OFlag, fcntl},
    libc::{O_CLOEXEC, O_NOFOLLOW, O_NONBLOCK},
};
use sha2::{Digest, Sha256};
use spud_proto::Rejected;
use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{Duration, Instant},
};
pub trait SecondVerifier {
    fn verify(&self, signature: &[u8], message: &[u8], signer: &VerifiedSigner) -> Result<(), Rejected>;
}
/// No command execution is enabled by default.
pub struct Unqualified;
impl SecondVerifier for Unqualified {
    fn verify(&self, _: &[u8], _: &[u8], _: &VerifiedSigner) -> Result<(), Rejected> {
        Err(Rejected::new("second_verifier_unqualified"))
    }
}
const IO_CAP: usize = 1024;
const EXE_CAP: u64 = 8 * 1024 * 1024;
const FAIL: Rejected = Rejected::new("second_verifier_failed");

/// Must come from trusted request/config state independently of raw signature
/// decoding. Never derive the expected namespace or principal from the envelope.
#[derive(Clone)]
pub struct ExpectedContext {
    pub principal: String,
    pub namespace: String,
    pub key_digest: [u8; 32],
    pub policy_generation: [u8; 32],
    pub hash_alg: HashAlg,
    pub message_digest: Vec<u8>,
}

/// Explicit opt-in library adapter; NOT service qualification. The installed
/// service must separately establish path/mount/uid custody, cancellation, time
/// trust and immutable policy/deadline handling. No configurable executable.
pub struct LocalVerifier<'a> {
    expected: ExpectedContext,
    policy: &'a SignerPolicy,
    now: i64,
    work: PathBuf,
    executable_digest: [u8; 32],
    timeout: Duration,
    cancelled: &'a AtomicBool,
    custody: Custody,
}
impl<'a> LocalVerifier<'a> {
    pub fn new(
        expected: ExpectedContext,
        policy: &'a SignerPolicy,
        now: i64,
        work: &Path,
        executable_digest: [u8; 32],
        timeout: Duration,
        cancelled: &'a AtomicBool,
    ) -> Result<Self, Rejected> {
        if !safe_ident(&expected.principal)
            || !safe_ident(&expected.namespace)
            || expected.policy_generation != policy.generation()
            || expected.message_digest.len() != expected.hash_alg.digest(b"").len()
            || timeout.is_zero()
            || timeout > Duration::from_secs(5)
        {
            return Err(Rejected::new("second_verifier_context"));
        }
        check_directory(work)?;
        Ok(Self {
            expected,
            policy,
            now,
            work: work.into(),
            executable_digest,
            timeout,
            cancelled,
            custody: Custody::Root,
        })
    }
    fn check_context(
        &self,
        signature: &[u8],
        message: &[u8],
        signer: &VerifiedSigner,
    ) -> Result<sshsig::Envelope, Rejected> {
        let e = &self.expected;
        if signature.len() > sshsig::MAX_ARMOR_BYTES || message.len() > sshsig::MAX_MESSAGE_BYTES {
            return Err(Rejected::new("input_too_large"));
        }
        if e.principal != signer.principal
            || e.namespace != signer.namespace
            || e.key_digest != signer.key_digest
            || e.policy_generation != signer.policy_generation
            || e.hash_alg != signer.hash_alg
            || e.message_digest != signer.message_digest
            || e.message_digest != e.hash_alg.digest(message)
        {
            return Err(Rejected::new("second_verifier_context"));
        }
        let env = sshsig::Envelope::from_armored(signature)?;
        let verified = verify_envelope(&env, &e.namespace, message)?;
        let authorized = self.policy.authorize(&verified, &e.principal, &e.namespace, self.now)?;
        if &authorized != signer {
            return Err(Rejected::new("second_verifier_context"));
        }
        Ok(env)
    }
}
impl SecondVerifier for LocalVerifier<'_> {
    fn verify(&self, signature: &[u8], message: &[u8], signer: &VerifiedSigner) -> Result<(), Rejected> {
        let started = Instant::now();
        let env = self.check_context(signature, message, signer)?;
        self.execute(signature, message, signer, &env, started)
    }
}
impl LocalVerifier<'_> {
    // Only verify can enter this process path outside the test module.
    fn execute(
        &self,
        signature: &[u8],
        message: &[u8],
        _signer: &VerifiedSigner,
        env: &sshsig::Envelope,
        started: Instant,
    ) -> Result<(), Rejected> {
        if signature.len() > sshsig::MAX_ARMOR_BYTES || message.len() > sshsig::MAX_MESSAGE_BYTES {
            return Err(Rejected::new("input_too_large"));
        }
        if self.cancelled.load(Ordering::Acquire) {
            return Err(Rejected::new("second_verifier_cancelled"));
        }
        let executable = check_executable(&self.executable_digest, self.custody)?;
        let scratch = Scratch::create(&self.work)?;
        let sig_path = scratch.0.join("signature");
        let policy_path = scratch.0.join("allowed_signers");
        crate::privfile::create_private_file_excl(&sig_path, signature).map_err(|_| FAIL)?;
        crate::privfile::create_private_file_excl(
            &policy_path,
            &self.policy.selected_rows(
                &self.expected.key_digest,
                &self.expected.principal,
                &self.expected.namespace,
                self.now,
            )?,
        )
        .map_err(|_| FAIL)?;
        let mut command = Command::new(crate::paths::SSH_KEYGEN);
        command
            .env_clear()
            .env("LC_ALL", "C")
            .env("TZ", "UTC")
            .env("HOME", &scratch.0)
            .current_dir(&scratch.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .args(["-Y", "verify", "-f"])
            .arg(&policy_path)
            .args(["-I", &self.expected.principal, "-n", &self.expected.namespace, "-s"])
            .arg(&sig_path)
            // Numeric UTC verification time avoids env/local-clock policy drift.
            .args(["-O", &format!("verify-time={}", utc_time(self.now)?)]);
        if started.elapsed() >= self.timeout {
            return Err(Rejected::new("second_verifier_timeout"));
        }
        let mut child = Reaped(command.spawn().map_err(|_| FAIL)?);
        let result = pump(&mut child.0, message, started, self.timeout, self.cancelled)?;
        // Root-only parents prevent unprivileged replacement; verify identity
        // again across execution. Root compromise/service mount custody is an
        // external deployment gate, not established by these checks.
        if executable != check_executable(&self.executable_digest, self.custody)? {
            return Err(Rejected::new("second_verifier_executable"));
        }
        let pk = ssh_key::PublicKey::from_bytes(&env.public_key_blob).map_err(|_| FAIL)?;
        let expected = format!(
            "Good \"{}\" signature for {} with {} key {}\n",
            self.expected.namespace,
            self.expected.principal,
            output_key_type(env),
            pk.fingerprint(ssh_key::HashAlg::Sha256)
        );
        if self.cancelled.load(Ordering::Acquire) {
            return Err(Rejected::new("second_verifier_cancelled"));
        }
        if started.elapsed() >= self.timeout {
            return Err(Rejected::new("second_verifier_timeout"));
        }
        accept_output(&result, expected.as_bytes())
    }
}
fn safe_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= sshsig::MAX_IDENT_BYTES
        && !s.starts_with('-')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"@._+-:".contains(&b))
}
// Deliberately small UTC conversion, confined to trusted policy-check time.
fn utc_time(seconds: i64) -> Result<String, Rejected> {
    if !(0..=4_102_444_799).contains(&seconds) {
        return Err(Rejected::new("second_verifier_context"));
    }
    let mut days = seconds / 86400;
    let mut year = 1970;
    loop {
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let n = if leap { 366 } else { 365 };
        if days < n {
            break;
        }
        days -= n;
        year += 1;
    }
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let mut month = 1;
    for n in [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31] {
        if days < n {
            break;
        }
        days -= n;
        month += 1;
    }
    Ok(format!(
        "{year:04}{month:02}{:02}{:02}{:02}{:02}Z",
        days + 1,
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60
    ))
}
fn check_directory(path: &Path) -> Result<(), Rejected> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        return Err(Rejected::new("second_verifier_path"));
    }
    let mut at = PathBuf::new();
    for component in path.components() {
        at.push(component);
        let m = fs::symlink_metadata(&at).map_err(|_| Rejected::new("second_verifier_path"))?;
        let uid = nix::unistd::geteuid().as_raw();
        if !m.is_dir()
            || m.file_type().is_symlink()
            || (m.uid() != 0 && m.uid() != uid)
            || (m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0)
        {
            return Err(Rejected::new("second_verifier_path"));
        }
    }
    let m = fs::symlink_metadata(path).map_err(|_| FAIL)?;
    if m.uid() != nix::unistd::geteuid().as_raw() || m.mode() & 0o777 != 0o700 {
        return Err(Rejected::new("second_verifier_path"));
    }
    Ok(())
}
#[derive(PartialEq, Eq)]
struct ExecutableIdentity {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
    mtime_ns: i64,
    ctime: i64,
    ctime_ns: i64,
}
fn check_executable(pin: &[u8; 32], custody: Custody) -> Result<ExecutableIdentity, Rejected> {
    let err = Rejected::new("second_verifier_executable");
    for path in ["/", "/usr", "/usr/bin"] {
        let m = fs::symlink_metadata(path).map_err(|_| err)?;
        if !m.is_dir() || m.uid() != custody.owner(path) || m.mode() & 0o022 != 0 {
            return Err(err);
        }
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        .open(crate::paths::SSH_KEYGEN)
        .map_err(|_| err)?;
    let m = f.metadata().map_err(|_| err)?;
    if !m.is_file()
        || m.uid() != custody.owner(crate::paths::SSH_KEYGEN)
        || m.mode() & 0o022 != 0
        || m.mode() & 0o111 == 0
        || m.nlink() != 1
        || m.len() > EXE_CAP
    {
        return Err(err);
    }
    let mut bytes = Vec::new();
    f.take(EXE_CAP + 1).read_to_end(&mut bytes).map_err(|_| err)?;
    if bytes.len() as u64 != m.len() || <[u8; 32]>::from(Sha256::digest(&bytes)) != *pin {
        return Err(err);
    }
    Ok(ExecutableIdentity {
        dev: m.dev(),
        ino: m.ino(),
        size: m.len(),
        mtime: m.mtime(),
        mtime_ns: m.mtime_nsec(),
        ctime: m.ctime(),
        ctime_ns: m.ctime_nsec(),
    })
}
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Scratch(PathBuf);
impl Scratch {
    fn create(root: &Path) -> Result<Self, Rejected> {
        check_directory(root)?;
        let path = root.join(format!("sshsig-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        // mkdir is exclusive. A preexisting file/directory/symlink always refuses.
        DirBuilder::new().mode(0o700).create(&path).map_err(|_| Rejected::new("second_verifier_path"))?;
        let scratch = Self(path);
        check_directory(&scratch.0)?;
        Ok(scratch)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        for name in ["signature", "allowed_signers"] {
            let _ = fs::remove_file(self.0.join(name));
        }
        let _ = fs::remove_dir(&self.0);
    }
}
struct Reaped(Child);
impl Drop for Reaped {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
struct Output {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}
fn accept_output(out: &Output, expected: &[u8]) -> Result<(), Rejected> {
    if !out.status.success() || !out.stderr.is_empty() || out.stdout != expected {
        return Err(Rejected::new("second_verifier_disagreement"));
    }
    Ok(())
}
fn nonblocking<T: std::os::fd::AsFd>(fd: &T) -> Result<(), Rejected> {
    let flags = fcntl(fd, FcntlArg::F_GETFL).map_err(|_| FAIL)?;
    fcntl(fd, FcntlArg::F_SETFL(OFlag::from_bits_truncate(flags) | OFlag::O_NONBLOCK)).map_err(|_| FAIL)?;
    Ok(())
}
fn drain(reader: &mut impl Read, out: &mut Vec<u8>) -> Result<bool, Rejected> {
    let mut buf = [0u8; IO_CAP + 1];
    // One bounded read per stream per iteration: flooding never starves timeout.
    match reader.read(&mut buf) {
        Ok(0) => Ok(true),
        Ok(n) => {
            if out.len().saturating_add(n) > IO_CAP {
                return Err(Rejected::new("second_verifier_output_limit"));
            }
            out.extend_from_slice(buf.get(..n).ok_or(FAIL)?);
            Ok(false)
        }
        Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted) => Ok(false),
        Err(_) => Err(FAIL),
    }
}
fn pump(
    child: &mut Child,
    message: &[u8],
    start: Instant,
    timeout: Duration,
    cancelled: &AtomicBool,
) -> Result<Output, Rejected> {
    let mut stdin = Some(child.stdin.take().ok_or(FAIL)?);
    let mut stdout = child.stdout.take().ok_or(FAIL)?;
    let mut stderr = child.stderr.take().ok_or(FAIL)?;
    if let Some(input) = &stdin {
        nonblocking(input)?;
    }
    nonblocking(&stdout)?;
    nonblocking(&stderr)?;
    let (mut sent, mut out, mut err) = (0, Vec::new(), Vec::new());
    let (mut out_eof, mut err_eof, mut status) = (false, false, None);
    loop {
        if cancelled.load(Ordering::Acquire) {
            return Err(Rejected::new("second_verifier_cancelled"));
        }
        if start.elapsed() >= timeout {
            return Err(Rejected::new("second_verifier_timeout"));
        }
        if let Some(input) = &mut stdin {
            match input.write(message.get(sent..).ok_or(FAIL)?) {
                Ok(n) => sent += n,
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted) => {}
                Err(_) => return Err(FAIL),
            }
            if sent == message.len() {
                stdin = None;
            }
        }
        if !out_eof {
            out_eof = drain(&mut stdout, &mut out)?;
        }
        if !err_eof {
            err_eof = drain(&mut stderr, &mut err)?;
        }
        if status.is_none() {
            status = child.try_wait().map_err(|_| FAIL)?;
        }
        if let Some(status) = status {
            if out_eof && err_eof && sent == message.len() {
                return Ok(Output { status, stdout: out, stderr: err });
            }
            if sent != message.len() {
                return Err(FAIL);
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}
