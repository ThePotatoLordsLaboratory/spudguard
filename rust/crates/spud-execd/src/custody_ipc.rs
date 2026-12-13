//! Bounded transport for the future verifier custody service.
//!
//! This module authenticates a connected peer; it does NOT turn a received
//! document into `Admitted`. Dispatch still uses the old private store and the
//! installer remains fenced. A production caller must obtain its stream from
//! socket activation in a root-created directory and supply root-pinned UIDs.
//! Never derive those UIDs from a message or from socket-file ownership.
use spud_proto::{Rejected, Value, strict::Limits};
use std::{
    io::{Read, Write},
    net::Shutdown,
    os::unix::net::UnixStream,
    time::{Duration, Instant},
};

const MAGIC: [u8; 8] = *b"SGIPC001";
const MAX_BYTES: usize = 65_536;
const BUDGET: Duration = Duration::from_secs(2);

fn reject(code: &'static str) -> Rejected {
    Rejected::new(code)
}

/// Enforce distinct non-root service identities, including on accepted sockets.
/// `actual` must come from `spud_sys::unix_peer_credentials`, never wire data.
fn check_peer(local: u32, expected: u32, actual: spud_sys::PeerCredentials) -> Result<(), Rejected> {
    if matches!(local, 0 | 65534 | u32::MAX)
        || matches!(expected, 0 | 65534 | u32::MAX)
        || local == expected
        || actual.uid != expected
        || actual.pid == 0
    {
        return Err(reject("custody_ipc_peer"));
    }
    Ok(())
}

struct Channel {
    stream: UnixStream,
    until: Instant,
}
impl Channel {
    fn new(stream: UnixStream, expected_uid: u32) -> Result<Self, Rejected> {
        let actual = spud_sys::unix_peer_credentials(&stream).map_err(|_| reject("custody_ipc_peer"))?;
        check_peer(nix::unistd::geteuid().as_raw(), expected_uid, actual)?;
        stream.set_nonblocking(true).map_err(|_| reject("custody_ipc_io"))?;
        Ok(Self { stream, until: Instant::now() + BUDGET })
    }
    fn retry(&self, e: std::io::Error) -> Result<(), Rejected> {
        if Instant::now() >= self.until {
            return Err(reject("custody_ipc_timeout"));
        }
        match e.kind() {
            std::io::ErrorKind::Interrupted => Ok(()),
            std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1));
                Ok(())
            }
            _ => Err(reject("custody_ipc_io")),
        }
    }
    fn read_exact(&mut self, mut out: &mut [u8]) -> Result<(), Rejected> {
        while !out.is_empty() {
            if Instant::now() >= self.until {
                return Err(reject("custody_ipc_timeout"));
            }
            match self.stream.read(out) {
                Ok(0) => return Err(reject("custody_ipc_truncated")),
                Ok(n) => out = out.get_mut(n..).ok_or(reject("custody_ipc_io"))?,
                Err(e) => self.retry(e)?,
            }
        }
        Ok(())
    }
    fn write_all(&mut self, mut raw: &[u8]) -> Result<(), Rejected> {
        while !raw.is_empty() {
            if Instant::now() >= self.until {
                return Err(reject("custody_ipc_timeout"));
            }
            match self.stream.write(raw) {
                Ok(0) => return Err(reject("custody_ipc_io")),
                Ok(n) => raw = raw.get(n..).ok_or(reject("custody_ipc_io"))?,
                Err(e) => self.retry(e)?,
            }
        }
        Ok(())
    }
    fn send(&mut self, value: &Value) -> Result<(), Rejected> {
        let raw = spud_proto::canonical(value).map_err(|_| reject("custody_ipc_encoding"))?;
        if raw.is_empty() || raw.len() > MAX_BYTES {
            return Err(reject("custody_ipc_size"));
        }
        self.write_all(&MAGIC)?;
        self.write_all(&(raw.len() as u32).to_be_bytes())?;
        self.write_all(raw.as_bytes())?;
        self.stream.shutdown(Shutdown::Write).map_err(|_| reject("custody_ipc_io"))
    }
    fn receive(&mut self) -> Result<Value, Rejected> {
        let mut magic = [0; 8];
        self.read_exact(&mut magic)?;
        if magic != MAGIC {
            return Err(reject("custody_ipc_version"));
        }
        let mut length = [0; 4];
        self.read_exact(&mut length)?;
        let length = u32::from_be_bytes(length) as usize;
        if length == 0 || length > MAX_BYTES {
            return Err(reject("custody_ipc_size"));
        }
        let mut raw = vec![0; length];
        self.read_exact(&mut raw)?;
        // One frame per connection. EOF is mandatory, so a second frame or
        // trailing bytes cannot be confused with a second authority operation.
        let mut byte = [0];
        loop {
            if Instant::now() >= self.until {
                return Err(reject("custody_ipc_timeout"));
            }
            match self.stream.read(&mut byte) {
                Ok(0) => break,
                Ok(_) => return Err(reject("custody_ipc_trailing")),
                Err(e) => self.retry(e)?,
            }
        }
        spud_proto::strict::parse(&raw, &Limits::MANIFEST).map_err(|_| reject("custody_ipc_encoding"))
    }
}

/// A single claim request. This selector is not authority. Approval documents,
/// TOTP codes and caller paths are not part of this protocol.
pub struct ClaimRequest {
    channel: Channel,
    ticket: crate::record::AdmittedRecord,
}
impl ClaimRequest {
    pub fn receive(stream: UnixStream, applier_uid: u32) -> Result<Self, Rejected> {
        let mut channel = Channel::new(stream, applier_uid)?;
        let value = channel.receive()?;
        let ticket = parse_request(&value)?;
        Ok(Self { channel, ticket })
    }
    pub fn ticket(&self) -> &crate::record::AdmittedRecord {
        &self.ticket
    }
    /// The caller must durably burn the claim before sending a successful reply.
    /// The payload is opaque here: only a future independent effect-authority
    /// validator may accept it. Dropping this request simply closes the socket.
    pub fn respond(mut self, payload: &Value) -> Result<(), Rejected> {
        self.channel.send(payload)
    }
}

fn parse_request(value: &Value) -> Result<crate::record::AdmittedRecord, Rejected> {
    let object = value.as_object().ok_or(reject("custody_ipc_request"))?;
    if object.len() != 2 || value.get("schema").and_then(Value::as_str) != Some("spudguard.claim.v1") {
        return Err(reject("custody_ipc_request"));
    }
    let ticket = value.get("ticket").and_then(Value::as_str).ok_or(reject("custody_ipc_request"))?;
    if ticket.len() != 80 || !ticket.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(reject("custody_ipc_request"));
    }
    let raw = hex::decode(ticket).map_err(|_| reject("custody_ipc_request"))?;
    crate::record::AdmittedRecord::parse(&raw)
}

/// Authenticate the verifier before sending the selector. Each call has one
/// absolute I/O budget; a peer trickling bytes cannot renew the timeout.
/// This function does not validate or construct effect authority.
pub fn claim(stream: UnixStream, verifier_uid: u32, ticket: &crate::record::AdmittedRecord) -> Result<Value, Rejected> {
    let mut channel = Channel::new(stream, verifier_uid)?;
    channel.send(&Value::Object(spud_proto::map_of([
        ("schema", Value::from("spudguard.claim.v1")),
        ("ticket", Value::from(hex::encode(ticket.encode()))),
    ])))?;
    channel.receive()
}

#[cfg(test)]
mod tests {
    use super::*;
    // Only tests bypass peer checks to isolate framing; production Channel has
    // exactly one constructor and always reads kernel credentials.
    fn pair() -> (Channel, UnixStream) {
        let (a, b) = UnixStream::pair().unwrap();
        a.set_nonblocking(true).unwrap();
        (Channel { stream: a, until: Instant::now() + Duration::from_millis(50) }, b)
    }
    fn wire(body: &[u8]) -> Vec<u8> {
        [MAGIC.as_slice(), &(body.len() as u32).to_be_bytes(), body].concat()
    }
    #[test]
    fn peer_policy_requires_pinned_distinct_nonroot_identity() {
        spud_response::denylist::enable_test_site();
        let peer = spud_sys::PeerCredentials { uid: 201, gid: 202, pid: 1 };
        assert!(check_peer(200, 201, peer).is_ok());
        for (local, expected) in [(0, 201), (200, 0), (201, 201), (200, 202), (200, u32::MAX)] {
            assert!(check_peer(local, expected, peer).is_err());
        }
        let (a, _) = UnixStream::pair().unwrap();
        assert!(Channel::new(a, nix::unistd::geteuid().as_raw()).is_err());
    }
    #[test]
    fn framing_accepts_one_strict_document_and_rejects_bad_frames() {
        spud_response::denylist::enable_test_site();
        let (mut channel, mut writer) = pair();
        writer.write_all(&wire(br#"{"ok":true}"#)).unwrap();
        writer.shutdown(Shutdown::Write).unwrap();
        assert_eq!(channel.receive().unwrap().get("ok"), Some(&Value::Bool(true)));
        for bytes in [
            wire(br#"{"ok":true,"ok":false}"#),
            wire(br#"{"n":1.5}"#),
            [wire(b"{}"), vec![0]].concat(),
            wire(b""),
            [MAGIC.as_slice(), &65_537u32.to_be_bytes()].concat(),
            b"BADPROTO".to_vec(),
            wire(b"{}").into_iter().take(13).collect(),
        ] {
            let (mut channel, mut writer) = pair();
            writer.write_all(&bytes).unwrap();
            writer.shutdown(Shutdown::Write).unwrap();
            assert!(channel.receive().is_err());
        }
    }
    #[test]
    fn missing_eof_and_partial_header_have_absolute_deadlines() {
        spud_response::denylist::enable_test_site();
        for bytes in [wire(b"{}"), MAGIC.to_vec()] {
            let (mut channel, mut writer) = pair();
            writer.write_all(&bytes).unwrap();
            assert_eq!(channel.receive().unwrap_err().code(), "custody_ipc_timeout");
        }
    }
    #[test]
    fn sending_is_framed_bounded_and_half_closed() {
        spud_response::denylist::enable_test_site();
        let (mut channel, mut reader) = pair();
        let value = Value::Object(spud_proto::map_of([("ok", Value::from(true))]));
        channel.send(&value).unwrap();
        let mut raw = Vec::new();
        reader.read_to_end(&mut raw).unwrap();
        assert_eq!(raw, wire(br#"{"ok":true}"#));
        let (mut channel, _) = pair();
        assert_eq!(channel.send(&Value::from("x".repeat(MAX_BYTES))).unwrap_err().code(), "custody_ipc_size");
    }
    #[test]
    fn request_rejects_unknown_fields_and_non_ticket_input() {
        spud_response::denylist::enable_test_site();
        let mut raw = [0; 40];
        raw[0] = 1;
        raw[4] = 1;
        raw[5] = 2;
        raw[7] = 1;
        let request = Value::Object(spud_proto::map_of([
            ("schema", Value::from("spudguard.claim.v1")),
            ("ticket", Value::from(hex::encode(raw))),
        ]));
        assert_eq!(parse_request(&request).unwrap().encode(), raw);
        for raw in [
            br#"{"schema":"spudguard.claim.v1","ticket":"00"}"#.as_slice(),
            br#"{"schema":"spudguard.claim.v1","ticket":"","path":"/tmp/x"}"#,
            br#"{"schema":"wrong","ticket":""}"#,
        ] {
            let value = spud_proto::strict::parse(raw, &Limits::MANIFEST).unwrap();
            assert!(parse_request(&value).is_err());
        }
    }
    #[test]
    #[ignore = "requires disposable user/mount namespace with subordinate UIDs 200 and 201"]
    fn mapped_uid_peer_roundtrip() {
        spud_response::denylist::enable_test_site();
        use std::{
            fs,
            os::unix::{fs::PermissionsExt, net::UnixListener},
            process::{Command, Stdio},
        };
        let role = std::env::var("SPUDGUARD_IPC_TEST_ROLE").unwrap_or_default();
        let ticket = crate::record::AdmittedRecord::parse(&[
            1, 0, 15, 31, 235, 2, 0, 20, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
            7, 7, 7, 7, 7, 7,
        ])
        .unwrap();
        if role == "server" {
            assert_eq!(nix::unistd::geteuid().as_raw(), 200);
            let listener = UnixListener::bind(std::env::var("SPUDGUARD_IPC_TEST_SOCKET").unwrap()).unwrap();
            // Test socket allows the other mapped UID; production socket
            // activation must instead provide a root-owned, group-limited socket.
            fs::set_permissions(
                listener.local_addr().unwrap().as_pathname().unwrap(),
                fs::Permissions::from_mode(0o666),
            )
            .unwrap();
            let (stream, _) = listener.accept().unwrap();
            let request = ClaimRequest::receive(stream, 201).unwrap();
            assert_eq!(request.ticket(), &ticket);
            request.respond(&Value::from("transport-only")).unwrap();
            return;
        }
        if role == "client" {
            assert_eq!(nix::unistd::geteuid().as_raw(), 201);
            let stream = UnixStream::connect(std::env::var("SPUDGUARD_IPC_TEST_SOCKET").unwrap()).unwrap();
            assert_eq!(claim(stream, 200, &ticket).unwrap(), Value::from("transport-only"));
            return;
        }
        assert_eq!(std::env::var("SPUDGUARD_IPC_UID_TEST").as_deref(), Ok("1"));
        assert_eq!(nix::unistd::geteuid().as_raw(), 0);
        assert_ne!(
            fs::read_link("/proc/self/ns/user").unwrap().to_str().unwrap(),
            std::env::var("SPUDGUARD_IPC_HOST_USER_NS").unwrap()
        );
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Command::new("/usr/bin/chown").arg("200:200").arg(dir.path()).status().unwrap().success());
        let executable = dir.path().join("probe");
        fs::copy(std::env::current_exe().unwrap(), &executable).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();
        let socket = dir.path().join("verify.sock");
        let child = |role: &str, uid: &str| {
            let mut command = Command::new("/usr/bin/timeout");
            command
                .args(["5s", "/usr/bin/setpriv", "--reuid", uid, "--regid", uid, "--clear-groups"])
                .arg(&executable)
                .args(["--ignored", "--exact", "custody_ipc::tests::mapped_uid_peer_roundtrip"])
                .env("SPUDGUARD_IPC_TEST_ROLE", role)
                .env("SPUDGUARD_IPC_TEST_SOCKET", &socket)
                .stdout(Stdio::null());
            command
        };
        let mut server = child("server", "200").spawn().unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        // Wait for permissions as well as bind; never race the client's connect.
        while !fs::metadata(&socket).is_ok_and(|m| m.permissions().mode() & 0o777 == 0o666) {
            if Instant::now() >= until {
                let _ = server.kill();
                let _ = server.wait();
                panic!("test server did not bind in time");
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        let client = child("client", "201").status().unwrap();
        if !client.success() {
            let _ = server.kill();
        }
        let server = server.wait().unwrap();
        assert!(client.success());
        assert!(server.success());
    }
}
