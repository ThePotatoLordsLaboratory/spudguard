//! Explicit operator-owned SSH connection; never derived from evidence or model output.
use super::transport::{InferenceTransport, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES};
use crate::error::{AiError, AiResult, ensure};
use std::{path::{Path, PathBuf}, process::Stdio, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GateConnection {
    pub host: String,
    pub user: String,
    pub identity_file: PathBuf,
    pub known_hosts_file: PathBuf,
    /// Source address, for a gate key that only accepts one. A parsed literal IP.
    #[serde(default)]
    pub bind_address: Option<std::net::IpAddr>,
}
impl GateConnection {
    pub fn load(path: &Path) -> AiResult<Self> {
        let (bytes, _) = spud_store::fs::read_trusted_config(path, 16_384)?;
        let config: Self = toml::from_str(std::str::from_utf8(&bytes)
            .map_err(|_| AiError::rejected("invalid_ssh_gate_config"))?)
            .map_err(|_| AiError::rejected("invalid_ssh_gate_config"))?;
        config.validate()?;
        Ok(config)
    }
    fn validate(&self) -> AiResult<()> {
        let identifier = |s: &str, extra: &[u8]| !s.is_empty() && s.len() <= 253
            && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || extra.contains(&b));
        ensure(identifier(&self.host, b".-:") && identifier(&self.user, b"_-"), "invalid_ssh_gate_config")?;
        for path in [&self.identity_file, &self.known_hosts_file] {
            let text = path.to_str().ok_or(AiError::rejected("invalid_ssh_gate_config"))?;
            ensure(path.is_absolute() && !text.contains(['%', '"', '\'', '\\']) && !text.chars().any(|c| c.is_whitespace() || c.is_control()),
                "invalid_ssh_gate_config")?;
        }
        Ok(())
    }
}

/// One process at a time within this process. The remote gate also arbitrates other callers.
#[cfg(test)]
pub(crate) static TEST_SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());
pub struct ProcessSsh {
    connection: GateConnection,
    runtime: tokio::runtime::Runtime,
    executable: PathBuf,
    deadline: Duration,
    connect_seconds: u64,
}
impl ProcessSsh {
    pub fn new(connection: GateConnection, profile: &crate::profiles::Profile) -> AiResult<Self> {
        connection.validate()?;
        profile.validate()?;
        ensure(profile.transport == crate::profiles::Transport::SshGate, "invalid_model_transport")?;
        ensure(tokio::runtime::Handle::try_current().is_err(), "blocking_inference_in_async_runtime")?;
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()
            .map_err(|_| AiError::rejected("inference_transport_failed"))?;
        Ok(Self { connection, runtime, executable: PathBuf::from("/usr/bin/ssh"),
            deadline: Duration::from_secs(profile.timeout_seconds), connect_seconds: profile.connect_timeout_seconds })
    }
    #[cfg(test)]
    pub(crate) fn fake_executable(&mut self, path: PathBuf) {
        self.executable = path;
    }
    fn command(&self) -> tokio::process::Command {
        let mut cmd = tokio::process::Command::new(&self.executable);
        cmd.env_clear().args(["-F", "/dev/null", "-T", "-a", "-x"]);
        for option in ["BatchMode=yes", "StrictHostKeyChecking=yes", "ForwardAgent=no", "ForwardX11=no",
            "ClearAllForwardings=yes", "ExitOnForwardFailure=yes", "PasswordAuthentication=no",
            "KbdInteractiveAuthentication=no", "PreferredAuthentications=publickey", "IdentitiesOnly=yes",
            "IdentityAgent=none", "ControlMaster=no", "ControlPath=none", "ProxyCommand=none", "ProxyJump=none",
            "PermitLocalCommand=no", "GlobalKnownHostsFile=/dev/null", "UpdateHostKeys=no", "ConnectionAttempts=1"] {
            cmd.args(["-o", option]);
        }
        if let Some(address) = self.connection.bind_address {
            cmd.arg("-o").arg(format!("BindAddress={address}"));
        }
        cmd.arg("-o").arg(format!("ConnectTimeout={}", self.connect_seconds))
            .arg("-o").arg(format!("UserKnownHostsFile={}", self.connection.known_hosts_file.display()))
            .arg("-i").arg(&self.connection.identity_file).arg("-l").arg(&self.connection.user)
            .arg("--").arg(&self.connection.host)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true);
        cmd
    }
}
impl InferenceTransport for ProcessSsh {
    fn exchange(&mut self, request: &[u8]) -> AiResult<Vec<u8>> {
        ensure(request.len() <= MAX_REQUEST_BYTES, "inference_context_budget")?;
        ensure(tokio::runtime::Handle::try_current().is_err(), "blocking_inference_in_async_runtime")?;
        let _serial = SERIAL.try_lock().map_err(|_| AiError::rejected("inference_busy"))?;
        let mut command = self.command();
        self.runtime.block_on(async {
            let mut child = command.spawn().map_err(|_| AiError::rejected("inference_transport_failed"))?;
            let mut stdin = child.stdin.take().ok_or(AiError::rejected("inference_transport_failed"))?;
            let stdout = child.stdout.take().ok_or(AiError::rejected("inference_transport_failed"))?;
            let work = async {
                let write = async {
                    stdin.write_all(request).await.map_err(|_| AiError::rejected("inference_transport_failed"))?;
                    stdin.shutdown().await.map_err(|_| AiError::rejected("inference_transport_failed"))?;
                    drop(stdin);
                    Ok::<_, AiError>(())
                };
                let read = async {
                    let mut bytes = Vec::new();
                    stdout.take(MAX_RESPONSE_BYTES as u64 + 1).read_to_end(&mut bytes).await
                        .map_err(|_| AiError::rejected("inference_transport_failed"))?;
                    ensure(bytes.len() <= MAX_RESPONSE_BYTES, "inference_response_budget")?;
                    Ok::<_, AiError>(bytes)
                };
                let (_, bytes) = tokio::try_join!(write, read)?;
                let status = child.wait().await.map_err(|_| AiError::rejected("inference_transport_failed"))?;
                ensure(status.success(), "inference_transport_failed")?;
                Ok(bytes)
            };
            let result = tokio::time::timeout(self.deadline, work).await
                .unwrap_or_else(|_| Err(AiError::rejected("inference_deadline")));
            if result.is_err() {
                // Kill and reap, including when stdin blocks or stdout overflows.
                let _ = child.kill().await;
            }
            result
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn fake_ssh_success_failure_deadline_and_output_bound() {
        let _test = TEST_SERIAL.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let executable = dir.path().join("fake-ssh");
        let pid_file = dir.path().join("pid");
        let args_file = dir.path().join("args");
        let request_file = dir.path().join("request");
        let profile = crate::profiles::Config::parse(crate::profiles::DEFAULTS).unwrap().profiles.remove(1);
        let connection = GateConnection { host: "gate.example.invalid".into(), user: "example-user".into(),
            identity_file: "/example/identity".into(), known_hosts_file: "/example/known_hosts".into(),
            bind_address: Some("192.0.2.7".parse().unwrap()) };
        let mut client = ProcessSsh::new(connection, &profile).unwrap();
        client.fake_executable(executable.clone());
        client.deadline = Duration::from_millis(200);
        let held = SERIAL.lock().unwrap();
        assert_eq!(client.exchange(b"x").unwrap_err().code(), "inference_busy");
        drop(held);
        let script = |body: &str| {
            std::fs::write(&executable, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&executable, std::fs::Permissions::from_mode(0o700)).unwrap();
        };
        script(&format!("printf '%s\\n' \"$@\" > '{}'\n/bin/cat > '{}'\nprintf '{{\"ok\":true}}'", args_file.display(), request_file.display()));
        assert_eq!(client.exchange(b"SECRET_REQUEST").unwrap(), br#"{"ok":true}"#);
        assert_eq!(std::fs::read(&request_file).unwrap(), b"SECRET_REQUEST");
        let args = std::fs::read_to_string(args_file).unwrap();
        assert!(!args.contains("SECRET"));
        for option in ["BatchMode=yes", "StrictHostKeyChecking=yes", "ForwardAgent=no", "ForwardX11=no",
            "ClearAllForwardings=yes", "PasswordAuthentication=no", "IdentityAgent=none", "ConnectTimeout=8",
            "UserKnownHostsFile=/example/known_hosts", "BindAddress=192.0.2.7", "/dev/null"] {
            assert!(args.lines().any(|line| line == option), "{option}");
        }
        script("/bin/cat >/dev/null\nprintf SECRET_RESPONSE >&2\nexit 7");
        let error = client.exchange(b"SECRET_REQUEST").unwrap_err();
        assert_eq!(error.code(), "inference_transport_failed");
        assert!(!format!("{error:?} {error}").contains("SECRET"));
        script("/bin/cat >/dev/null\nexec /usr/bin/head -c 128001 /dev/zero");
        assert_eq!(client.exchange(b"x").unwrap_err().code(), "inference_response_budget");
        script(&format!("echo $$ > '{}'\nexec /bin/sleep 30", pid_file.display()));
        let start = std::time::Instant::now();
        assert_eq!(client.exchange(&vec![b'x'; MAX_REQUEST_BYTES]).unwrap_err().code(), "inference_deadline");
        assert!(start.elapsed() < Duration::from_secs(3));
        let pid = std::fs::read_to_string(pid_file).unwrap();
        assert!(!PathBuf::from(format!("/proc/{}", pid.trim())).exists(), "child must be killed and reaped");
        assert_eq!(client.exchange(&vec![b'x'; MAX_REQUEST_BYTES + 1]).unwrap_err().code(), "inference_context_budget");
    }
    #[test]
    fn rejects_option_and_path_expansion_in_operator_config() {
        let mut connection = GateConnection { host: "-oProxyCommand=bad".into(), user: "example".into(),
            identity_file: "/example/key".into(), known_hosts_file: "/example/pins".into(), bind_address: None };
        assert!(connection.validate().is_err());
        connection.host = "gate.example.invalid".into();
        connection.identity_file = "/example/%h".into();
        assert!(connection.validate().is_err());
    }
}
