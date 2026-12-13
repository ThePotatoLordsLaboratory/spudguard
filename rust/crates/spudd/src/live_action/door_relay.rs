//! `spudd door-relay --socket PATH`: what an SSH forced command runs for the harness door's
//! driver (stage 5, step 19, slice S4; coordinator's decision 1, option (a)).
//!
//! It only moves frames: a frame from standard input to the door's socket, the reply from the
//! socket to standard output, one after the other, until either side closes. A frame is a 4-byte
//! big-endian length and the message. The relay reads no settings and no state, opens nothing but
//! the one socket, parses nothing beyond the length, takes no other argument, and refuses a
//! length over the door library's bounds (a request over 65,536 bytes, a reply over 262,144). Its
//! whole life is bounded by [`LIFE_SECONDS`] (the command ends the process then), and it waits for
//! a reply at most [`REPLY_WAIT_SECONDS`]. It is safe to give to an account that has nothing else:
//! the manager checks the caller's user id itself and decides everything.
use spud_ai::door::{MAX_REPLY_BYTES, MAX_REQUEST_BYTES};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// The relay's whole life, seconds: the longest session (3,600 s) and a margin.
pub const LIFE_SECONDS: u64 = 3_900;
/// The longest wait for one reply from the socket, seconds (the manager's answer budget and a
/// margin).
pub const REPLY_WAIT_SECONDS: u64 = 45;

/// How a relay ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayEnd {
    /// Standard input closed between frames: the driver is done.
    InputClosed,
    /// The socket closed between frames: the manager closed the connection.
    SocketClosed,
}

/// Why a relay stopped early (a code; never the content).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct RelayError(pub &'static str);

/// Move frames between `input`/`output` and the socket at `socket` until either side closes.
pub fn relay(socket: &Path, input: &mut dyn Read, output: &mut dyn Write) -> Result<RelayEnd, RelayError> {
    let mut stream = UnixStream::connect(socket).map_err(|_| RelayError("relay_connect"))?;
    let wait = Some(Duration::from_secs(REPLY_WAIT_SECONDS));
    stream.set_read_timeout(wait).map_err(|_| RelayError("relay_io"))?;
    stream.set_write_timeout(wait).map_err(|_| RelayError("relay_io"))?;
    loop {
        let Some(request) = read_frame(input, MAX_REQUEST_BYTES, "relay_request")? else { return Ok(RelayEnd::InputClosed) };
        write_frame(&mut stream, &request).map_err(|_| RelayError("relay_socket_write"))?;
        let Some(reply) = read_frame(&mut stream, MAX_REPLY_BYTES, "relay_reply")? else { return Ok(RelayEnd::SocketClosed) };
        write_frame(output, &reply).map_err(|_| RelayError("relay_output_write"))?;
    }
}

/// One frame, or `None` when the source closed before its first byte.
fn read_frame(source: &mut dyn Read, max: usize, what: &'static str) -> Result<Option<Vec<u8>>, RelayError> {
    let mut header = [0u8; 4];
    let mut got = 0;
    while got < header.len() {
        match source.read(header.get_mut(got..).ok_or(RelayError(what))?) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(RelayError(what)),
            Ok(n) => got += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(_) => return Err(RelayError(what)),
        }
    }
    let len = u32::from_be_bytes(header) as usize;
    if len > max {
        return Err(RelayError(match what {
            "relay_request" => "relay_request_too_large",
            _ => "relay_reply_too_large",
        }));
    }
    let mut body = vec![0u8; len];
    source.read_exact(&mut body).map_err(|_| RelayError(what))?;
    Ok(Some(body))
}

fn write_frame(sink: &mut dyn Write, body: &[u8]) -> std::io::Result<()> {
    let len = u32::try_from(body.len()).map_err(|_| std::io::Error::from(ErrorKind::InvalidInput))?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    sink.write_all(&out)?;
    sink.flush()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_over_the_bound_is_refused_before_its_body_is_read() {
        let mut input: &[u8] = &[0, 1, 0, 1];
        assert_eq!(read_frame(&mut input, MAX_REQUEST_BYTES, "relay_request"), Err(RelayError("relay_request_too_large")));
        let mut empty: &[u8] = &[];
        assert_eq!(read_frame(&mut empty, MAX_REQUEST_BYTES, "relay_request"), Ok(None));
        let mut half: &[u8] = &[0, 0];
        assert_eq!(read_frame(&mut half, MAX_REQUEST_BYTES, "relay_request"), Err(RelayError("relay_request")));
        let mut one: &[u8] = &[0, 0, 0, 2, b'{', b'}'];
        assert_eq!(read_frame(&mut one, MAX_REQUEST_BYTES, "relay_request"), Ok(Some(b"{}".to_vec())));
    }
}
