//! Hardened release discovery and asset download: HTTPS-only with strict host allowlist,
//! bounded redirects, SSRF public-address filtering, and a 100% offline `--source-dir` backend.
use crate::error::{Result, ensure, rej};
use crate::update::verify::{MAX_MANIFEST_BYTES, MAX_SIG_BYTES, MAX_SUMS_BYTES, MAX_TARBALL_GZ_BYTES, SemVer};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::fs::{self, File};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// Default upstream GitHub repository for signed SpudGuard releases.
pub const DEFAULT_GITHUB_REPO: &str = "ThePotatoLordsLaboratory/spudguard";
/// Maximum GitHub releases API response body size (1 MiB).
pub const MAX_API_JSON_BYTES: usize = 1024 * 1024;
/// Maximum HTTP redirect hops followed when downloading GitHub release assets.
const MAX_REDIRECTS: usize = 3;
/// Allowed GitHub API and release-asset hosts.
const GITHUB_ALLOWED_HOSTS: [&str; 4] =
    ["api.github.com", "github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"];
/// Standard Linux system CA bundle locations.
const SYSTEM_ROOTS: [&str; 3] =
    ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"];

/// Summary of one discovered release candidate before cryptographic verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseInfo {
    pub version: SemVer,
    pub tag: String,
    pub prerelease: bool,
    pub published_at: Option<String>,
}

/// Complete raw files for one release target ready for cryptographic verification.
#[derive(Clone, Debug)]
pub struct DownloadedAssets {
    pub version: SemVer,
    pub target: String,
    pub sums_bytes: Vec<u8>,
    pub sig_bytes: Vec<u8>,
    pub manifest_name: String,
    pub manifest_bytes: Vec<u8>,
    pub tarball_name: String,
    pub tarball_bytes: Vec<u8>,
}

/// Validate a `owner/repo` GitHub repository slug.
pub fn validate_repo_slug(repo: &str) -> Result<()> {
    let (owner, name) = repo.split_once('/').ok_or_else(|| rej("update_repo_invalid"))?;
    let ok_part = |s: &str| {
        !s.is_empty()
            && s.len() <= 100
            && s != "."
            && s != ".."
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    ensure(ok_part(owner) && ok_part(name) && !name.contains('/'), "update_repo_invalid")
}

/// Validate that a URL is plain `https://` with no embedded credentials or fragment and an
/// allowed host.
pub fn validate_https_url(raw: &str, allowed_hosts: &[String]) -> Result<reqwest::Url> {
    ensure(
        !raw.is_empty() && raw.len() <= 1024 && raw.bytes().all(|b| b.is_ascii_graphic() && b != b'\\'),
        "update_url_invalid",
    )?;
    let url = reqwest::Url::parse(raw).map_err(|_| rej("update_url_invalid"))?;
    ensure(url.scheme() == "https", "update_https_required")?;
    ensure(url.username().is_empty() && url.password().is_none() && url.fragment().is_none(), "update_url_invalid")?;
    let host = url.host_str().ok_or_else(|| rej("update_url_invalid"))?.to_ascii_lowercase();
    ensure(allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(&host)), "update_host_not_allowed")?;
    Ok(url)
}

/// Whether an IP address is a globally routable public address (blocking loopback, RFC 1918,
/// CGNAT, link-local, cloud metadata, multicast, and reserved ranges).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => match v4_mapped(v6) {
            Some(inner) => is_public_v4(inner),
            None => is_public_v6(v6),
        },
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let blocked = a == 0
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || a >= 224
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 198 && (b == 18 || b == 19));
    !blocked
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let [first, second, third, ..] = ip.segments();
    let global_unicast = (first & 0xe000) == 0x2000;
    let documentation = first == 0x2001 && second == 0x0db8;
    let teredo = first == 0x2001 && second == 0;
    let benchmark = first == 0x2001 && second == 2 && third == 0;
    global_unicast && !documentation && !teredo && !benchmark
}

fn v4_mapped(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let v4 = |hi: u16, lo: u16| {
        let ([a, b], [c, d]) = (hi.to_be_bytes(), lo.to_be_bytes());
        Ipv4Addr::new(a, b, c, d)
    };
    match ip.segments() {
        [0, 0, 0, 0, 0, 0xffff, hi, lo] | [0, 0, 0, 0, 0xffff, 0, hi, lo] | [0x64, 0xff9b, 0, 0, 0, 0, hi, lo] => {
            Some(v4(hi, lo))
        }
        [0, 0, 0, 0, 0, 0, hi, lo] if (hi, lo) > (0, 1) => Some(v4(hi, lo)),
        [0x2002, hi, lo, ..] => Some(v4(hi, lo)),
        _ => None,
    }
}

struct PublicOnlyResolver {
    allow_private: bool,
}

impl reqwest::dns::Resolve for PublicOnlyResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let allow_private = self.allow_private;
        Box::pin(async move {
            let found = tokio::net::lookup_host((name.as_str(), 0)).await?;
            let allowed: Vec<SocketAddr> = found
                .filter(|addr| {
                    if allow_private {
                        !addr.ip().is_unspecified() && !addr.ip().is_multicast()
                    } else {
                        is_public_ip(addr.ip())
                    }
                })
                .collect();
            if allowed.is_empty() {
                return Err("update_address_not_allowed".into());
            }
            Ok(Box::new(allowed.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

fn load_roots(ca_file: Option<&Path>) -> Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    let mut added = 0usize;
    if let Some(path) = ca_file {
        let bytes = read_regular_bounded(path, 2 * 1024 * 1024)?;
        for cert in CertificateDer::pem_slice_iter(&bytes) {
            let der = cert.map_err(|_| rej("update_ca_invalid"))?;
            roots.add(der).map_err(|_| rej("update_ca_invalid"))?;
            added += 1;
        }
        ensure(added > 0, "update_ca_invalid")?;
        return Ok(roots);
    }
    for path in SYSTEM_ROOTS {
        let p = Path::new(path);
        if let Ok(bytes) = fs::read(p) {
            for cert in CertificateDer::pem_slice_iter(&bytes).flatten() {
                if roots.add(cert).is_ok() {
                    added += 1;
                }
            }
            if added > 0 {
                return Ok(roots);
            }
        }
    }
    Err(rej("update_system_ca_missing"))
}

fn build_http_client(ca_file: Option<&Path>, allow_private: bool, timeout: Duration) -> Result<reqwest::Client> {
    let roots = load_roots(ca_file)?;
    // rustls 0.23.48 deprecated ring for PQ; ring stays pinned for offline reproducible builds without aws-lc-rs/CMake.
    #[allow(deprecated)]
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|_| rej("update_tls_init_failed"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(PublicOnlyResolver { allow_private })
        .user_agent(concat!("spudctl/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(15).min(timeout))
        .timeout(timeout)
        .build()
        .map_err(|_| rej("update_http_client_failed"))
}

async fn get_bounded(
    client: &reqwest::Client,
    initial_url: &str,
    allowed_hosts: &[String],
    accept: Option<&str>,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let mut url = validate_https_url(initial_url, allowed_hosts)?;
    for hop in 0..=MAX_REDIRECTS {
        let mut req = client.get(url.clone());
        if hop == 0
            && let Some(acc) = accept
        {
            req = req.header(reqwest::header::ACCEPT, acc);
        }
        let mut resp = req.send().await.map_err(|_| rej("update_fetch_failed"))?;
        if resp.status().is_redirection() {
            ensure(hop < MAX_REDIRECTS, "update_too_many_redirects")?;
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| rej("update_redirect_invalid"))?;
            url = validate_https_url(loc, allowed_hosts)?;
            continue;
        }
        ensure(resp.status().is_success(), "update_http_status")?;
        if let Some(len) = resp.content_length() {
            ensure(len <= u64::try_from(max_bytes).unwrap_or(u64::MAX), "update_response_too_large")?;
        }
        let mut out = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|_| rej("update_fetch_failed"))? {
            ensure(out.len().saturating_add(chunk.len()) <= max_bytes, "update_response_too_large")?;
            out.extend_from_slice(&chunk);
        }
        return Ok(out);
    }
    Err(rej("update_too_many_redirects"))
}

/// Abstract source of SpudGuard release metadata and signed assets.
pub trait ReleaseSource {
    /// Discover the newest eligible release for `include_prerelease`.
    fn latest_release(&self, include_prerelease: bool) -> Result<ReleaseInfo>;
    /// Download all signed verification files and the target tarball for `version`.
    fn download_assets(&self, version: &SemVer, target: &str) -> Result<DownloadedAssets>;
}

/// Live HTTPS source fetching signed releases from GitHub (or an explicit HTTPS mirror).
pub struct GitHubReleaseSource {
    pub repo: String,
    pub base_url: Option<String>,
    pub allow_private_mirror: bool,
    pub ca_file: Option<PathBuf>,
    pub timeout: Duration,
}

impl GitHubReleaseSource {
    fn allowed_hosts(&self) -> Result<Vec<String>> {
        if let Some(base) = &self.base_url {
            let parsed = reqwest::Url::parse(base).map_err(|_| rej("update_url_invalid"))?;
            ensure(parsed.scheme() == "https", "update_https_required")?;
            let host = parsed.host_str().ok_or_else(|| rej("update_url_invalid"))?.to_ascii_lowercase();
            Ok(vec![host])
        } else {
            validate_repo_slug(&self.repo)?;
            Ok(GITHUB_ALLOWED_HOSTS.iter().map(|s| (*s).to_owned()).collect())
        }
    }

    fn run_async<F, T>(&self, fut: F) -> Result<T>
    where
        F: std::future::Future<Output = Result<T>>,
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| rej("update_runtime_failed"))?;
        rt.block_on(fut)
    }
}

impl ReleaseSource for GitHubReleaseSource {
    fn latest_release(&self, include_prerelease: bool) -> Result<ReleaseInfo> {
        let hosts = self.allowed_hosts()?;
        let url = if let Some(base) = &self.base_url {
            format!("{}/releases.json", base.trim_end_matches('/'))
        } else {
            format!("https://api.github.com/repos/{}/releases?per_page=15", self.repo)
        };
        let client = build_http_client(self.ca_file.as_deref(), self.allow_private_mirror, self.timeout)?;
        let body = self.run_async(get_bounded(
            &client,
            &url,
            &hosts,
            Some("application/vnd.github+json"),
            MAX_API_JSON_BYTES,
        ))?;
        parse_releases_json(&body, include_prerelease)
    }

    fn download_assets(&self, version: &SemVer, target: &str) -> Result<DownloadedAssets> {
        let hosts = self.allowed_hosts()?;
        let tag = version.tag();
        let scoped_manifest = format!("RELEASE_MANIFEST-{target}.json");
        let tarball_name = format!("spudguard-{tag}-{target}.tar.gz");
        let asset_url = |name: &str| {
            if let Some(base) = &self.base_url {
                format!("{}/{tag}/{name}", base.trim_end_matches('/'))
            } else {
                format!("https://github.com/{}/releases/download/{tag}/{name}", self.repo)
            }
        };
        let client = build_http_client(self.ca_file.as_deref(), self.allow_private_mirror, self.timeout)?;
        let max_tarball = usize::try_from(MAX_TARBALL_GZ_BYTES).unwrap_or(usize::MAX);
        self.run_async(async {
            let sums_bytes = get_bounded(&client, &asset_url("SHA256SUMS"), &hosts, None, MAX_SUMS_BYTES).await?;
            let sig_bytes = get_bounded(&client, &asset_url("SHA256SUMS.sig"), &hosts, None, MAX_SIG_BYTES).await?;
            let sums_map = crate::update::verify::parse_sha256sums(&sums_bytes)?;
            let manifest_name = if sums_map.contains_key(&scoped_manifest) {
                scoped_manifest
            } else if sums_map.contains_key("RELEASE_MANIFEST.json") {
                "RELEASE_MANIFEST.json".to_owned()
            } else {
                return Err(rej("update_sums_missing_manifest"));
            };
            let manifest_bytes =
                get_bounded(&client, &asset_url(&manifest_name), &hosts, None, MAX_MANIFEST_BYTES).await?;
            let tarball_bytes = get_bounded(&client, &asset_url(&tarball_name), &hosts, None, max_tarball).await?;
            Ok(DownloadedAssets {
                version: version.clone(),
                target: target.to_owned(),
                sums_bytes,
                sig_bytes,
                manifest_name,
                manifest_bytes,
                tarball_name,
                tarball_bytes,
            })
        })
    }
}

/// Parse a GitHub `/releases` JSON array and return the highest eligible non-draft `SemVer`.
pub fn parse_releases_json(bytes: &[u8], include_prerelease: bool) -> Result<ReleaseInfo> {
    let raw: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| rej("update_releases_json_invalid"))?;
    let items = raw.as_array().ok_or_else(|| rej("update_releases_json_invalid"))?;
    let mut best: Option<ReleaseInfo> = None;
    for item in items.iter().take(64) {
        let Some(obj) = item.as_object() else { continue };
        if obj.get("draft").and_then(serde_json::Value::as_bool).unwrap_or(false) {
            continue;
        }
        let prerelease = obj.get("prerelease").and_then(serde_json::Value::as_bool).unwrap_or(false);
        let Some(tag) = obj.get("tag_name").and_then(serde_json::Value::as_str) else { continue };
        let Ok(version) = SemVer::parse(tag) else { continue };
        let is_pre = prerelease || version.is_prerelease();
        if is_pre && !include_prerelease {
            continue;
        }
        let published_at =
            obj.get("published_at").and_then(serde_json::Value::as_str).filter(|s| s.len() <= 64).map(str::to_owned);
        let candidate = ReleaseInfo { version, tag: tag.to_owned(), prerelease: is_pre, published_at };
        if best.as_ref().is_none_or(|cur| candidate.version > cur.version) {
            best = Some(candidate);
        }
    }
    best.ok_or_else(|| rej("update_no_eligible_release"))
}

/// Offline release source reading signed release assets from a local directory (`--source-dir`),
/// with `O_NOFOLLOW` regular-file custody checks and zero network access.
pub struct LocalDirSource {
    pub dir: PathBuf,
}

impl LocalDirSource {
    pub fn new(dir: PathBuf) -> Result<Self> {
        ensure(dir.is_absolute(), "absolute_path_required")?;
        let meta = fs::symlink_metadata(&dir)?;
        ensure(meta.is_dir() && !meta.file_type().is_symlink(), "update_source_dir_invalid")?;
        Ok(Self { dir })
    }
}

impl ReleaseSource for LocalDirSource {
    fn latest_release(&self, include_prerelease: bool) -> Result<ReleaseInfo> {
        let mut best: Option<ReleaseInfo> = None;
        for entry in fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(s) = name.to_str() else { continue };
            let Some(rest) = s.strip_prefix("spudguard-") else { continue };
            let Some(ver_and_target) = rest.strip_suffix(".tar.gz") else { continue };
            let ver_str = ver_and_target
                .strip_suffix("-x86_64-unknown-linux-gnu")
                .or_else(|| ver_and_target.strip_suffix("-aarch64-unknown-linux-gnu"));
            let Some(ver_str) = ver_str else { continue };
            let Ok(version) = SemVer::parse(ver_str) else { continue };
            if version.is_prerelease() && !include_prerelease {
                continue;
            }
            let tag = version.tag();
            let candidate = ReleaseInfo { prerelease: version.is_prerelease(), version, tag, published_at: None };
            if best.as_ref().is_none_or(|cur| candidate.version > cur.version) {
                best = Some(candidate);
            }
        }
        best.ok_or_else(|| rej("update_no_eligible_release"))
    }

    fn download_assets(&self, version: &SemVer, target: &str) -> Result<DownloadedAssets> {
        let tag = version.tag();
        let scoped_manifest = format!("RELEASE_MANIFEST-{target}.json");
        let manifest_name =
            if self.dir.join(&scoped_manifest).exists() { scoped_manifest } else { "RELEASE_MANIFEST.json".to_owned() };
        let tarball_name = format!("spudguard-{tag}-{target}.tar.gz");
        let max_tarball = usize::try_from(MAX_TARBALL_GZ_BYTES).unwrap_or(usize::MAX);
        Ok(DownloadedAssets {
            version: version.clone(),
            target: target.to_owned(),
            sums_bytes: read_regular_bounded(&self.dir.join("SHA256SUMS"), MAX_SUMS_BYTES)?,
            sig_bytes: read_regular_bounded(&self.dir.join("SHA256SUMS.sig"), MAX_SIG_BYTES)?,
            manifest_bytes: read_regular_bounded(&self.dir.join(&manifest_name), MAX_MANIFEST_BYTES)?,
            tarball_bytes: read_regular_bounded(&self.dir.join(&tarball_name), max_tarball)?,
            manifest_name,
            tarball_name,
        })
    }
}

pub(crate) fn read_regular_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    ensure(meta.is_file() && !meta.file_type().is_symlink(), "update_file_not_regular")?;
    ensure(meta.len() <= u64::try_from(max_bytes).unwrap_or(u64::MAX), "update_file_too_large")?;
    let mut file = File::options().read(true).custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC).open(path)?;
    let mut out = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    let mut limited = (&mut file).take(u64::try_from(max_bytes).unwrap_or(u64::MAX).saturating_add(1));
    limited.read_to_end(&mut out)?;
    ensure(out.len() <= max_bytes, "update_file_too_large")?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_url_and_host_allowlist_enforce_strict_boundaries() {
        let allowed: Vec<String> = GITHUB_ALLOWED_HOSTS.iter().map(|s| (*s).to_owned()).collect();
        assert!(validate_https_url("https://api.github.com/repos/a/b/releases", &allowed).is_ok());
        assert!(validate_https_url("https://objects.githubusercontent.com/x/y", &allowed).is_ok());
        assert_eq!(validate_https_url("http://github.com/a/b", &allowed).unwrap_err().code(), "update_https_required");
        assert_eq!(
            validate_https_url("https://evil.example.net/SHA256SUMS", &allowed).unwrap_err().code(),
            "update_host_not_allowed"
        );
        let mut cred_url = reqwest::Url::parse("https://github.com/a/b").unwrap();
        cred_url.set_username("acct").unwrap();
        cred_url.set_password(Some("pw")).unwrap();
        assert_eq!(validate_https_url(cred_url.as_str(), &allowed).unwrap_err().code(), "update_url_invalid");
    }

    #[test]
    fn public_ip_guard_blocks_private_loopback_and_metadata_ranges() {
        assert!(is_public_ip(IpAddr::V4(Ipv4Addr::from_bits(0x5db8_d822))));
        assert!(is_public_ip(IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1))));
        for blocked in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::from_bits(0x0a00_0001)),
            IpAddr::V4(Ipv4Addr::from_bits(0xac10_0001)),
            IpAddr::V4(Ipv4Addr::from_bits(0xc0a8_fe01)),
            IpAddr::V4(Ipv4Addr::from_bits(0xa9fe_a9fe)),
            IpAddr::V4(Ipv4Addr::from_bits(0x6440_0001)),
            IpAddr::V4(Ipv4Addr::from_bits(0x6464_64c8)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001)),
            IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xa9fe, 0xa9fe)),
        ] {
            assert!(!is_public_ip(blocked), "must block {blocked}");
        }
    }

    #[test]
    fn releases_json_filters_drafts_and_prereleases_by_channel() {
        let body = serde_json::json!([
            { "tag_name": "v1.0.5-draft", "draft": true, "prerelease": false },
            { "tag_name": "v1.0.4-rc.1", "draft": false, "prerelease": true, "published_at": "2026-12-17T00:00:00Z" },
            { "tag_name": "v1.0.3", "draft": false, "prerelease": false, "published_at": "2026-12-16T00:00:00Z" },
            { "tag_name": "v1.0.2", "draft": false, "prerelease": false, "published_at": "2026-12-15T00:00:00Z" }
        ])
        .to_string();
        let stable = parse_releases_json(body.as_bytes(), false).unwrap();
        assert_eq!(stable.tag, "v1.0.3");
        assert!(!stable.prerelease);
        let pre = parse_releases_json(body.as_bytes(), true).unwrap();
        assert_eq!(pre.tag, "v1.0.4-rc.1");
        assert!(pre.prerelease);
    }
}
