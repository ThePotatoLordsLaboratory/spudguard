//! What the manager's own outgoing connections share ([`crate::oauth`], [`crate::escalation`]):
//! which addresses they may reach, a client that checks certificates and follows no redirect,
//! and answers with a largest size.
//!
//! **A name is checked twice.** A URL that holds an address is judged when it is read. A URL that
//! holds a name is judged when the name is looked up ([`Guard`]), so a name that points at an
//! address this program may not reach leads nowhere.

use crate::error::{AiError, AiResult, ensure};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::time::Duration;
use zeroize::Zeroizing;

#[cfg(test)]
pub(crate) mod testing;
#[cfg(test)]
mod tests;

/// Longest URL, in bytes.
pub(crate) const MAX_URL: usize = 512;
/// Longest time to connect.
const CONNECT: Duration = Duration::from_secs(8);

/// How far a connection may go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reach {
    /// Public addresses only.
    Public,
    /// Public and private addresses, and this machine.
    Anywhere,
}

/// Whether a connection may go to this address. Never to one that means no machine, many
/// machines, or the link's own services, such as a cloud's metadata server.
pub(crate) fn address_ok(ip: IpAddr, reach: Reach) -> bool {
    match ip {
        IpAddr::V4(ip) => v4_ok(ip, reach),
        IpAddr::V6(ip) => match v4_inside(ip) {
            Some(inside) => v4_ok(inside, reach),
            None => v6_ok(ip, reach),
        },
    }
}

fn v4_ok(ip: Ipv4Addr, reach: Reach) -> bool {
    let [a, b, c, _] = ip.octets();
    // This network, link-local (and metadata), multicast, reserved and broadcast; and a
    // metadata server in the shared range.
    let never = a == 0 || ip.is_link_local() || a >= 224 || ip == Ipv4Addr::new(100, 100, 100, 200);
    let inside = ip.is_loopback()
        || ip.is_private()
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19));
    !never && (reach == Reach::Anywhere || !inside)
}

fn v6_ok(ip: Ipv6Addr, reach: Reach) -> bool {
    let [first, second, third, ..] = ip.segments();
    let private = ip.is_loopback() || first & 0xfe00 == 0xfc00;
    // Only 2000::/3 is anybody's; all else is reserved (::/16, with ::1 let through above),
    // discarded (100::/64), translated to who knows where (64:ff9b:1::/48), link-local, the old
    // site-local or multicast. Teredo (2001::/32) is an IPv4 address in disguise; and there is a
    // metadata server in the private range.
    let never = !(private || first & 0xe000 == 0x2000)
        || (first == 0x2001 && second == 0)
        || ip == Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254);
    // Benchmarks (2001:2::/48) stay inside, as 198.18.0.0/15 does.
    let inside = private || (first == 0x2001 && second == 2 && third == 0);
    !never && (reach == Reach::Anywhere || !inside)
}

/// The IPv4 address an IPv6 address only wraps: mapped, translated (RFC 2765, RFC 6052),
/// compatible or 6to4.
fn v4_inside(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let v4 = |high: u16, low: u16| {
        let ([a, b], [c, d]) = (high.to_be_bytes(), low.to_be_bytes());
        Ipv4Addr::new(a, b, c, d)
    };
    match ip.segments() {
        [0, 0, 0, 0, 0, 0xffff, high, low]
        | [0, 0, 0, 0, 0xffff, 0, high, low]
        | [0x64, 0xff9b, 0, 0, 0, 0, high, low] => Some(v4(high, low)),
        // Not `::` and `::1`, which are IPv6's own.
        [0, 0, 0, 0, 0, 0, high, low] if (high, low) > (0, 1) => Some(v4(high, low)),
        [0x2002, high, low, ..] => Some(v4(high, low)),
        _ => None,
    }
}

/// The address a URL's host is, when it is no name.
pub(crate) fn literal_host(url: &reqwest::Url) -> Option<IpAddr> {
    url.host_str()?.trim_matches(['[', ']']).parse().ok()
}

/// Whether a URL's host is `127.0.0.1` or `[::1]`, spelled as an address.
pub(crate) fn is_this_machine(url: &reqwest::Url) -> bool {
    matches!(literal_host(url), Some(IpAddr::V4(Ipv4Addr::LOCALHOST)) | Some(IpAddr::V6(Ipv6Addr::LOCALHOST)))
}

/// A URL of plain visible characters, at most [`MAX_URL`] of them, with a host and without a user
/// name, a password or a fragment. `None` for anything else.
pub(crate) fn plain_url(text: &str) -> Option<reqwest::Url> {
    // The parser would quietly drop a line break or a tab, and read `\` as `/`.
    if text.len() > MAX_URL || !text.bytes().all(|b| b.is_ascii_graphic() && b != b'\\') {
        return None;
    }
    let url = reqwest::Url::parse(text).ok()?;
    let plain = url.host_str().is_some_and(|h| !h.is_empty())
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none();
    plain.then_some(url)
}

/// Looks a name up and hands on only addresses this connection may reach.
struct Guard(Reach);

impl reqwest::dns::Resolve for Guard {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let reach = self.0;
        Box::pin(async move {
            let found = tokio::net::lookup_host((name.as_str(), 0)).await?;
            let allowed: Vec<SocketAddr> = found.filter(|a| address_ok(a.ip(), reach)).collect();
            if allowed.is_empty() {
                return Err("address_not_allowed".into());
            }
            Ok(Box::new(allowed.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// The roots a client checks a server against: the caller's, and those of `ca_file`.
pub(crate) fn trust_roots(mut roots: rustls::RootCertStore, ca_file: Option<&Path>) -> AiResult<rustls::RootCertStore> {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let Some(path) = ca_file else { return Ok(roots) };
    let bad = || AiError::rejected("invalid_ca_file");
    let (bytes, _) = spud_store::fs::read_trusted_config(path, 65_536).map_err(|_| bad())?;
    let mut added = 0_usize;
    for cert in CertificateDer::pem_slice_iter(&bytes) {
        roots.add(cert.map_err(|_| bad())?).map_err(|_| bad())?;
        added += 1;
    }
    ensure(added > 0, "invalid_ca_file")?;
    Ok(roots)
}

/// A client that follows no redirect, uses no proxy, checks certificates against `roots` and
/// nothing else, and gives up after `total`. `roots` may be empty only for plain HTTP to this
/// machine: the caller sees to that.
pub(crate) fn client(roots: rustls::RootCertStore, reach: Reach, total: Duration) -> AiResult<reqwest::Client> {
    let failed = || AiError::rejected("outbound_client_failed");
    // rustls 0.23.48 deprecated ring for PQ; ring stays pinned for offline reproducible builds without aws-lc-rs/CMake.
    #[allow(deprecated)]
    let tls =
        rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(rustls::crypto::ring::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| failed())?
            .with_root_certificates(roots)
            .with_no_client_auth();
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Guard(reach))
        .user_agent("spudguard")
        .connect_timeout(CONNECT.min(total))
        .timeout(total)
        .build()
        .map_err(|_| failed())
}

/// The body of an answer, refused with `too_large` past `max` bytes.
pub(crate) async fn bounded_body(
    mut response: reqwest::Response,
    max: usize,
    failed: &'static str,
    too_large: &'static str,
) -> AiResult<Zeroizing<Vec<u8>>> {
    ensure(response.content_length().is_none_or(|n| n <= max as u64), too_large)?;
    // All the room at once, so that growing leaves no copy behind.
    let mut bytes = Zeroizing::new(Vec::with_capacity(max));
    while let Some(chunk) = response.chunk().await.map_err(|_| AiError::rejected(failed))? {
        ensure(bytes.len().saturating_add(chunk.len()) <= max, too_large)?;
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
