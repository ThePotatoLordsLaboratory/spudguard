//! In-process cryptographic verification and strict USTAR `.tar.gz` extraction for
//! signed SpudGuard releases.
//!
//! No external `ssh-keygen` or `tar` process is spawned: signatures are checked in-process
//! with `spud_execd::plain_sshsig` (Ed25519 `verify_strict` + vetted `ssh-key` framing),
//! and archive members are extracted directly from a bounded gzip stream with `O_NOFOLLOW`.
use crate::error::{Result, ensure, rej};
use base64::{Engine as _, engine::general_purpose::STANDARD, engine::general_purpose::STANDARD_NO_PAD};
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256};
use spud_execd::plain_sshsig::{self, Envelope, PublicKey};
use spud_proto::{Sha256Hex, Value, strict};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Official SpudGuard release signing namespace and principal (`SECURITY.md`).
pub const RELEASE_SIGNER_NAMESPACE: &str = "spudguard-release";
/// Official SpudGuard release signing key (`SECURITY.md`, base64 OpenSSH Ed25519 blob).
pub const PINNED_RELEASE_KEY_B64: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIHFZp2ve7ckZBnmjzUFW8F8mvTtDF33Sb1VY1Np3Khg5";
/// Official OpenSSH SHA-256 fingerprint of [`PINNED_RELEASE_KEY_B64`].
pub const PINNED_RELEASE_KEY_FINGERPRINT: &str = "SHA256:uqQuaZpOU9Es7+fbj4szjeHa8EI5xEqocFLH1wDvLO4";
/// Expected release manifest schema identifier (`wave19` `package_release.py`).
pub const RELEASE_MANIFEST_SCHEMA: &str = "spudguard.release-manifest.v1";

/// Maximum accepted `SHA256SUMS` file size (256 KiB).
pub const MAX_SUMS_BYTES: usize = 256 * 1024;
/// Maximum accepted `SHA256SUMS.sig` armored signature size (64 KiB).
pub const MAX_SIG_BYTES: usize = 64 * 1024;
/// Maximum accepted `RELEASE_MANIFEST-*.json` size (4 MiB).
pub const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
/// Maximum accepted compressed release tarball size (128 MiB).
pub const MAX_TARBALL_GZ_BYTES: u64 = 128 * 1024 * 1024;
/// Maximum total uncompressed bytes extracted from one release tarball (512 MiB).
pub const MAX_UNPACKED_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum number of entries in one release tarball.
pub const MAX_TAR_MEMBERS: usize = 512;

/// Strict semantic version (`vMAJOR.MINOR.PATCH[-prerelease]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub prerelease: Option<String>,
}

impl SemVer {
    /// Parse `MAJOR.MINOR.PATCH` or `vMAJOR.MINOR.PATCH` with an optional `-prerelease` label.
    pub fn parse(raw: &str) -> Result<Self> {
        let s = raw.strip_prefix('v').unwrap_or(raw);
        ensure(!s.is_empty() && s.len() <= 64, "update_version_invalid")?;
        ensure(!s.contains('+'), "update_version_invalid")?;
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (s, None),
        };
        let mut parts = core.split('.');
        let major = parse_numeric_part(parts.next())?;
        let minor = parse_numeric_part(parts.next())?;
        let patch = parse_numeric_part(parts.next())?;
        ensure(parts.next().is_none(), "update_version_invalid")?;
        let prerelease = match pre {
            Some(p) => {
                ensure(!p.is_empty(), "update_version_invalid")?;
                for ident in p.split('.') {
                    ensure(
                        !ident.is_empty() && ident.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                        "update_version_invalid",
                    )?;
                    if ident.bytes().all(|b| b.is_ascii_digit()) && ident.len() > 1 {
                        ensure(!ident.starts_with('0'), "update_version_invalid")?;
                    }
                }
                Some(p.to_owned())
            }
            None => None,
        };
        Ok(Self { major, minor, patch, prerelease })
    }

    /// Canonical tag spelling (`vMAJOR.MINOR.PATCH[-prerelease]`).
    pub fn tag(&self) -> String {
        match &self.prerelease {
            Some(p) => format!("v{}.{}.{}-{p}", self.major, self.minor, self.patch),
            None => format!("v{}.{}.{}", self.major, self.minor, self.patch),
        }
    }

    /// Plain Cargo package version spelling (`MAJOR.MINOR.PATCH[-prerelease]`).
    pub fn plain(&self) -> String {
        match &self.prerelease {
            Some(p) => format!("{}.{}.{}-{p}", self.major, self.minor, self.patch),
            None => format!("{}.{}.{}", self.major, self.minor, self.patch),
        }
    }

    /// True when this version carries a `-prerelease` suffix.
    pub fn is_prerelease(&self) -> bool {
        self.prerelease.is_some()
    }

    /// True when moving from `current` to `self` crosses a major version boundary.
    pub fn is_major_bump_from(&self, current: &Self) -> bool {
        self.major > current.major
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.major, self.minor, self.patch).cmp(&(other.major, other.minor, other.patch)).then_with(|| {
            match (&self.prerelease, &other.prerelease) {
                (None, None) => std::cmp::Ordering::Equal,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (Some(_), None) => std::cmp::Ordering::Less,
                (Some(a), Some(b)) => compare_prerelease(a, b),
            }
        })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

fn parse_numeric_part(part: Option<&str>) -> Result<u64> {
    let s = part.ok_or_else(|| rej("update_version_invalid"))?;
    ensure(!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()), "update_version_invalid")?;
    ensure(s.len() == 1 || !s.starts_with('0'), "update_version_invalid")?;
    s.parse::<u64>().map_err(|_| rej("update_version_invalid"))
}

fn compare_prerelease(a: &str, b: &str) -> std::cmp::Ordering {
    let mut ai = a.split('.');
    let mut bi = b.split('.');
    loop {
        match (ai.next(), bi.next()) {
            (None, None) => return std::cmp::Ordering::Equal,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (Some(x), Some(y)) => {
                let ord = match (x.parse::<u64>(), y.parse::<u64>()) {
                    (Ok(xn), Ok(yn)) => xn.cmp(&yn),
                    (Ok(_), Err(_)) => std::cmp::Ordering::Less,
                    (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
                    (Err(_), Err(_)) => x.cmp(y),
                };
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

/// One trusted OpenSSH Ed25519 release signer entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowedSigner {
    pub principal: String,
    pub namespace: String,
    pub public_key: PublicKey,
    pub key_digest: [u8; 32],
    pub fingerprint: String,
}

impl AllowedSigner {
    /// OpenSSH `SHA256:<base64-no-pad>` fingerprint of `key_digest`.
    pub fn format_fingerprint(digest: &[u8; 32]) -> String {
        format!("SHA256:{}", STANDARD_NO_PAD.encode(digest))
    }

    /// Construct an allowed signer from a base64-encoded OpenSSH `ssh-ed25519` public key blob.
    pub fn from_ed25519_b64(principal: &str, namespace: &str, b64: &str) -> Result<Self> {
        ensure(!principal.is_empty() && principal.len() <= 64, "update_allowed_signers_invalid")?;
        ensure(!namespace.is_empty() && namespace.len() <= 64, "update_allowed_signers_invalid")?;
        let blob = STANDARD.decode(b64).map_err(|_| rej("update_allowed_signers_invalid"))?;
        let public_key = PublicKey::parse(&blob).map_err(|_| rej("update_allowed_signers_invalid"))?;
        let key_digest = public_key.digest();
        let fingerprint = Self::format_fingerprint(&key_digest);
        Ok(Self {
            principal: principal.to_owned(),
            namespace: namespace.to_owned(),
            public_key,
            key_digest,
            fingerprint,
        })
    }
}

/// Return the compiled-in official SpudGuard release signing key (`SECURITY.md`).
pub fn pinned_release_signers() -> Result<Vec<AllowedSigner>> {
    let signer =
        AllowedSigner::from_ed25519_b64(RELEASE_SIGNER_NAMESPACE, RELEASE_SIGNER_NAMESPACE, PINNED_RELEASE_KEY_B64)?;
    ensure(signer.fingerprint == PINNED_RELEASE_KEY_FINGERPRINT, "update_pinned_key_mismatch")?;
    Ok(vec![signer])
}

/// Parse an OpenSSH `allowed_signers` file restricting entries to `ssh-ed25519` and
/// requiring a matching `namespaces="spudguard-release"` option.
pub fn parse_allowed_signers(text: &str) -> Result<Vec<AllowedSigner>> {
    ensure(text.len() <= 64 * 1024, "update_allowed_signers_invalid")?;
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let principal = parts.next().ok_or_else(|| rej("update_allowed_signers_invalid"))?;
        let second = parts.next().ok_or_else(|| rej("update_allowed_signers_invalid"))?;
        let (namespace, key_type, key_b64) = if let Some(ns_val) = second.strip_prefix("namespaces=") {
            let trimmed = ns_val.trim_matches('"');
            let ns = trimmed
                .split(',')
                .find(|entry| *entry == RELEASE_SIGNER_NAMESPACE)
                .ok_or_else(|| rej("update_allowed_signers_namespace"))?;
            let kt = parts.next().ok_or_else(|| rej("update_allowed_signers_invalid"))?;
            let kb = parts.next().ok_or_else(|| rej("update_allowed_signers_invalid"))?;
            (ns, kt, kb)
        } else {
            return Err(rej("update_allowed_signers_namespace"));
        };
        ensure(key_type == plain_sshsig::ALG_ED25519, "update_allowed_signers_alg")?;
        let signer = AllowedSigner::from_ed25519_b64(principal, namespace, key_b64)?;
        out.push(signer);
        ensure(out.len() <= 16, "update_allowed_signers_invalid")?;
    }
    ensure(!out.is_empty(), "update_allowed_signers_empty")?;
    Ok(out)
}

/// Verified signer metadata returned after `SHA256SUMS.sig` passes cryptographic verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedReleaseSignature {
    pub principal: String,
    pub fingerprint: String,
    pub namespace: String,
    pub sums_sha256: Sha256Hex,
}

/// Verify an armored OpenSSH Ed25519 `SHA256SUMS.sig` signature over `sums_bytes`
/// against `signers` in namespace `spudguard-release`.
pub fn verify_sums_signature(
    sums_bytes: &[u8],
    sig_bytes: &[u8],
    signers: &[AllowedSigner],
) -> Result<VerifiedReleaseSignature> {
    ensure(!sums_bytes.is_empty() && sums_bytes.len() <= MAX_SUMS_BYTES, "update_sums_size")?;
    ensure(!sig_bytes.is_empty() && sig_bytes.len() <= MAX_SIG_BYTES, "update_sig_size")?;
    ensure(!signers.is_empty(), "update_allowed_signers_empty")?;
    let env = Envelope::from_armored(sig_bytes).map_err(|_| rej("update_signature_malformed"))?;
    let verified = plain_sshsig::verify(&env, RELEASE_SIGNER_NAMESPACE, sums_bytes, ())
        .map_err(|_| rej("update_signature_invalid"))?;
    let matched = signers
        .iter()
        .find(|s| s.namespace == RELEASE_SIGNER_NAMESPACE && s.key_digest == verified.key_digest)
        .ok_or_else(|| rej("update_signer_untrusted"))?;
    Ok(VerifiedReleaseSignature {
        principal: matched.principal.clone(),
        fingerprint: matched.fingerprint.clone(),
        namespace: verified.namespace,
        sums_sha256: spud_proto::digest::sha256_hex(sums_bytes),
    })
}

/// Parse a verified `SHA256SUMS` file (`<64-lower-hex>  <plain-filename>`).
pub fn parse_sha256sums(sums_bytes: &[u8]) -> Result<BTreeMap<String, Sha256Hex>> {
    ensure(!sums_bytes.is_empty() && sums_bytes.len() <= MAX_SUMS_BYTES, "update_sums_size")?;
    let text = std::str::from_utf8(sums_bytes).map_err(|_| rej("update_sums_invalid"))?;
    let mut entries = BTreeMap::new();
    for raw in text.lines() {
        if raw.is_empty() {
            continue;
        }
        let (hex_str, name) = raw.split_once("  ").ok_or_else(|| rej("update_sums_invalid"))?;
        let digest = Sha256Hex::parse(hex_str).map_err(|_| rej("update_sums_invalid"))?;
        ensure(is_plain_filename(name), "update_sums_filename_invalid")?;
        ensure(entries.insert(name.to_owned(), digest).is_none(), "update_sums_duplicate")?;
        ensure(entries.len() <= 64, "update_sums_invalid")?;
    }
    ensure(!entries.is_empty(), "update_sums_invalid")?;
    Ok(entries)
}

fn is_plain_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// One binary entry from `RELEASE_MANIFEST-<target>.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestBinary {
    pub name: String,
    pub sha256: Sha256Hex,
    pub size: u64,
}

/// Verified summary of `RELEASE_MANIFEST-<target>.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedManifest {
    pub version: String,
    pub commit: String,
    pub target: String,
    pub profile: String,
    pub archive_name: String,
    pub archive_sha256: Sha256Hex,
    pub archive_size: Option<u64>,
    pub binaries: BTreeMap<String, ManifestBinary>,
}

/// Parse and verify `RELEASE_MANIFEST-<target>.json` against the expected version, target,
/// and signed tarball digest from `SHA256SUMS`.
pub fn verify_release_manifest(
    bytes: &[u8],
    expected_version: &str,
    expected_target: &str,
    expected_archive_name: &str,
    expected_archive_sha256: &Sha256Hex,
) -> Result<VerifiedManifest> {
    ensure(!bytes.is_empty() && bytes.len() <= MAX_MANIFEST_BYTES, "update_manifest_size")?;
    let limits = strict::Limits {
        max_bytes: MAX_MANIFEST_BYTES,
        max_depth: 10,
        max_string_bytes: 2048,
        max_container_items: 2048,
        max_total_values: 32_768,
        allow_floats: false,
    };
    let doc = strict::parse(bytes, &limits).map_err(|_| rej("update_manifest_invalid"))?;
    let obj = doc.as_object().ok_or_else(|| rej("update_manifest_invalid"))?;
    let get_str = |key: &str| -> Result<&str> {
        obj.get(key).and_then(Value::as_str).ok_or_else(|| rej("update_manifest_invalid"))
    };
    ensure(get_str("schema")? == RELEASE_MANIFEST_SCHEMA, "update_manifest_schema")?;
    let version = get_str("version")?;
    ensure(version == expected_version, "update_manifest_version_mismatch")?;
    let target = get_str("target")?;
    ensure(target == expected_target, "update_manifest_target_mismatch")?;
    let profile = get_str("profile")?;
    ensure(matches!(profile, "full" | "manager" | "sensor"), "update_manifest_profile")?;
    let commit = get_str("commit")?;
    ensure(
        commit.len() == 40 && commit.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "update_manifest_commit",
    )?;
    let archive_obj = obj.get("archive").and_then(Value::as_object).ok_or_else(|| rej("update_manifest_invalid"))?;
    let archive_name =
        archive_obj.get("filename").and_then(Value::as_str).ok_or_else(|| rej("update_manifest_invalid"))?;
    let archive_sha =
        archive_obj.get("sha256").and_then(Value::as_str).ok_or_else(|| rej("update_manifest_invalid"))?;
    let archive_sha256 = Sha256Hex::parse(archive_sha).map_err(|_| rej("update_manifest_invalid"))?;
    let archive_size = match archive_obj.get("size") {
        Some(v) => {
            let n = v.as_u64().ok_or_else(|| rej("update_manifest_invalid"))?;
            ensure(n > 0 && n <= MAX_TARBALL_GZ_BYTES, "update_manifest_invalid")?;
            Some(n)
        }
        None => None,
    };
    ensure(archive_name == expected_archive_name, "update_manifest_archive_mismatch")?;
    ensure(&archive_sha256 == expected_archive_sha256, "update_manifest_archive_mismatch")?;

    let bins_arr = obj.get("binaries").and_then(Value::as_array).ok_or_else(|| rej("update_manifest_invalid"))?;
    ensure(!bins_arr.is_empty() && bins_arr.len() <= 64, "update_manifest_invalid")?;
    let mut binaries = BTreeMap::new();
    for item in bins_arr {
        let b = item.as_object().ok_or_else(|| rej("update_manifest_invalid"))?;
        let name = b.get("name").and_then(Value::as_str).ok_or_else(|| rej("update_manifest_invalid"))?;
        ensure(is_plain_filename(name), "update_manifest_binary_name")?;
        let sha_s = b.get("sha256").and_then(Value::as_str).ok_or_else(|| rej("update_manifest_invalid"))?;
        let sha256 = Sha256Hex::parse(sha_s).map_err(|_| rej("update_manifest_invalid"))?;
        let size = b
            .get("bytes")
            .or_else(|| b.get("size"))
            .and_then(Value::as_u64)
            .ok_or_else(|| rej("update_manifest_invalid"))?;
        ensure(size > 0 && size <= MAX_UNPACKED_BYTES, "update_manifest_invalid")?;
        ensure(
            binaries.insert(name.to_owned(), ManifestBinary { name: name.to_owned(), sha256, size }).is_none(),
            "update_manifest_duplicate_binary",
        )?;
    }

    Ok(VerifiedManifest {
        version: version.to_owned(),
        commit: commit.to_owned(),
        target: target.to_owned(),
        profile: profile.to_owned(),
        archive_name: archive_name.to_owned(),
        archive_sha256,
        archive_size,
        binaries,
    })
}

/// Extracted and cryptographically verified release directory.
#[derive(Clone, Debug)]
pub struct ExtractedBundle {
    pub root: PathBuf,
    pub binaries: BTreeMap<String, PathBuf>,
    pub total_files: usize,
    pub total_bytes: u64,
}

/// Decompress and extract a verified `.tar.gz` release archive into an empty private `dest_dir`,
/// checking USTAR headers, rejecting links/traversal/duplicates/size abuse, and verifying every
/// extracted binary's SHA-256 and byte count against `manifest`.
pub fn extract_verified_tarball(
    gz_bytes: &[u8],
    manifest: &VerifiedManifest,
    dest_dir: &Path,
) -> Result<ExtractedBundle> {
    let actual_gz_sha = spud_proto::digest::sha256_hex(gz_bytes);
    ensure(actual_gz_sha == manifest.archive_sha256, "update_tarball_digest_mismatch")?;
    let gz_len = u64::try_from(gz_bytes.len()).unwrap_or(u64::MAX);
    ensure(gz_len <= MAX_TARBALL_GZ_BYTES, "update_tarball_too_large")?;
    if let Some(expected_len) = manifest.archive_size {
        ensure(gz_len == expected_len, "update_tarball_size_mismatch")?;
    }

    let prefix = format!("spudguard-{}-{}/", manifest.version, manifest.target);
    let mut decoder = GzDecoder::new(gz_bytes);
    let mut header = [0u8; 512];
    let mut seen = BTreeSet::new();
    let mut extracted_bins: BTreeMap<String, (PathBuf, Sha256Hex, u64)> = BTreeMap::new();
    let mut total_files = 0usize;
    let mut total_bytes = 0u64;
    let mut zero_blocks = 0u8;

    loop {
        if !read_exact_or_eof(&mut decoder, &mut header)? {
            break;
        }
        if header.iter().all(|&b| b == 0) {
            zero_blocks += 1;
            if zero_blocks >= 2 {
                break;
            }
            continue;
        }
        ensure(zero_blocks == 0, "update_tar_corrupt")?;
        verify_ustar_checksum(&header)?;
        let typeflag = *header.get(156).ok_or_else(|| rej("update_tar_corrupt"))?;
        ensure(matches!(typeflag, 0 | b'0' | b'5'), "update_tar_unsupported_entry")?;

        let raw_name = parse_ustar_path(&header)?;
        let rel = normalize_member_path(&raw_name, &prefix, typeflag == b'5')?;
        let size = parse_ustar_octal(header.get(124..136).ok_or_else(|| rej("update_tar_corrupt"))?)?;
        let mode = parse_ustar_octal(header.get(100..108).ok_or_else(|| rej("update_tar_corrupt"))?)?;
        ensure(mode & 0o7000 == 0, "update_tar_special_mode")?;

        if typeflag == b'5' {
            ensure(size == 0, "update_tar_corrupt")?;
            if let Some(rel_dir) = rel {
                ensure(seen.insert(format!("dir:{rel_dir}")), "update_tar_duplicate")?;
                create_safe_dirs(dest_dir, Path::new(&rel_dir))?;
            }
            continue;
        }

        let rel_file = rel.ok_or_else(|| rej("update_tar_path_invalid"))?;
        total_files = total_files.saturating_add(1);
        ensure(total_files <= MAX_TAR_MEMBERS, "update_tar_too_many_entries")?;
        ensure(seen.insert(format!("file:{rel_file}")), "update_tar_duplicate")?;
        total_bytes = total_bytes.checked_add(size).ok_or_else(|| rej("update_tar_too_large"))?;
        ensure(total_bytes <= MAX_UNPACKED_BYTES, "update_tar_too_large")?;

        let out_path = dest_dir.join(&rel_file);
        if let Some(parent) = Path::new(&rel_file).parent()
            && !parent.as_os_str().is_empty()
        {
            create_safe_dirs(dest_dir, parent)?;
        }
        let is_bin = rel_file.starts_with("bin/");
        let file_mode = if is_bin { 0o755 } else { 0o644 };
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(file_mode)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_CLOEXEC)
            .open(&out_path)?;
        let mut hasher = Sha256::new();
        let mut remaining = size;
        let mut buf = [0u8; 32 * 1024];
        while remaining > 0 {
            let chunk_len = usize::try_from(remaining.min(buf.len() as u64)).unwrap_or(buf.len());
            let slice = buf.get_mut(..chunk_len).ok_or_else(|| rej("update_tar_corrupt"))?;
            decoder.read_exact(slice).map_err(|_| rej("update_tar_truncated"))?;
            hasher.update(&*slice);
            out.write_all(slice)?;
            remaining -= chunk_len as u64;
        }
        out.sync_all()?;
        drop(out);
        fs::set_permissions(&out_path, fs::Permissions::from_mode(file_mode))?;

        let pad = (512 - (size % 512)) % 512;
        if pad > 0 {
            let mut pad_buf = [0u8; 512];
            let pad_len = usize::try_from(pad).unwrap_or(0);
            let slice = pad_buf.get_mut(..pad_len).ok_or_else(|| rej("update_tar_corrupt"))?;
            decoder.read_exact(slice).map_err(|_| rej("update_tar_truncated"))?;
        }

        if is_bin {
            let bin_name = rel_file.strip_prefix("bin/").ok_or_else(|| rej("update_tar_path_invalid"))?;
            ensure(is_plain_filename(bin_name), "update_tar_path_invalid")?;
            let digest = Sha256Hex::parse(&hex::encode(hasher.finalize())).map_err(|_| rej("update_tar_corrupt"))?;
            extracted_bins.insert(bin_name.to_owned(), (out_path, digest, size));
        }
    }

    // Verify exact 1:1 binary match with the signed manifest.
    ensure(extracted_bins.len() == manifest.binaries.len(), "update_binary_inventory_mismatch")?;
    let mut verified_paths = BTreeMap::new();
    for (name, expected) in &manifest.binaries {
        let (path, actual_sha, actual_size) = extracted_bins.get(name).ok_or_else(|| rej("update_binary_missing"))?;
        ensure(actual_sha == &expected.sha256 && *actual_size == expected.size, "update_binary_digest_mismatch")?;
        verified_paths.insert(name.clone(), path.clone());
    }

    Ok(ExtractedBundle { root: dest_dir.to_owned(), binaries: verified_paths, total_files, total_bytes })
}

fn read_exact_or_eof<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<bool> {
    let mut read_so_far = 0usize;
    while read_so_far < buf.len() {
        let dst = buf.get_mut(read_so_far..).ok_or_else(|| rej("update_tar_corrupt"))?;
        let n = r.read(dst).map_err(|_| rej("update_tar_corrupt"))?;
        if n == 0 {
            if read_so_far == 0 {
                return Ok(false);
            }
            return Err(rej("update_tar_truncated"));
        }
        read_so_far += n;
    }
    Ok(true)
}

fn verify_ustar_checksum(header: &[u8; 512]) -> Result<()> {
    let stored = parse_ustar_octal(header.get(148..156).ok_or_else(|| rej("update_tar_corrupt"))?)?;
    let mut sum = 0u64;
    for (idx, &b) in header.iter().enumerate() {
        sum += if (148..156).contains(&idx) { u64::from(b' ') } else { u64::from(b) };
    }
    ensure(sum == stored, "update_tar_checksum_invalid")
}

fn parse_ustar_octal(field: &[u8]) -> Result<u64> {
    let trimmed = field.split(|&b| b == 0).next().unwrap_or(&[]);
    let s = std::str::from_utf8(trimmed).map_err(|_| rej("update_tar_corrupt"))?.trim();
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| rej("update_tar_corrupt"))
}

fn parse_ustar_path(header: &[u8; 512]) -> Result<String> {
    fn take_cstr(bytes: &[u8]) -> Result<&str> {
        let slice = bytes.split(|&b| b == 0).next().unwrap_or(&[]);
        std::str::from_utf8(slice).map_err(|_| rej("update_tar_path_invalid"))
    }
    let name_bytes = header.get(0..100).ok_or_else(|| rej("update_tar_corrupt"))?;
    let prefix_bytes = header.get(345..500).ok_or_else(|| rej("update_tar_corrupt"))?;
    let name = take_cstr(name_bytes)?;
    let prefix = take_cstr(prefix_bytes)?;
    ensure(!name.is_empty(), "update_tar_path_invalid")?;
    if prefix.is_empty() { Ok(name.to_owned()) } else { Ok(format!("{prefix}/{name}")) }
}

fn normalize_member_path(raw: &str, expected_prefix: &str, is_dir: bool) -> Result<Option<String>> {
    ensure(!raw.starts_with('/') && !raw.contains('\\') && !raw.contains('\0'), "update_tar_path_invalid")?;
    let trimmed = if is_dir { raw.trim_end_matches('/') } else { raw };
    let root_no_slash = expected_prefix.trim_end_matches('/');
    if is_dir && trimmed == root_no_slash {
        return Ok(None);
    }
    let rel = trimmed.strip_prefix(expected_prefix).ok_or_else(|| rej("update_tar_prefix_mismatch"))?;
    ensure(!rel.is_empty() && rel.len() <= 240, "update_tar_path_invalid")?;
    for seg in rel.split('/') {
        ensure(
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg.bytes().all(|b| b.is_ascii_graphic() && b != b'/' && b != b'\\'),
            "update_tar_path_invalid",
        )?;
    }
    Ok(Some(rel.to_owned()))
}

fn create_safe_dirs(root: &Path, rel: &Path) -> Result<()> {
    let mut cur = root.to_path_buf();
    for comp in rel.components() {
        let std::path::Component::Normal(part) = comp else {
            return Err(rej("update_tar_path_invalid"));
        };
        cur.push(part);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => ensure(meta.is_dir() && !meta.file_type().is_symlink(), "update_tar_symlink_conflict")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::DirBuilder::new().mode(0o755).create(&cur)?;
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use flate2::Compression;
    use flate2::write::GzEncoder;

    pub(crate) fn sign_sshsig(sk: &SigningKey, namespace: &str, message: &[u8]) -> (AllowedSigner, Vec<u8>) {
        let pub_bytes = sk.verifying_key().to_bytes();
        let mut blob = Vec::new();
        put_ssh_string(&mut blob, b"ssh-ed25519");
        put_ssh_string(&mut blob, &pub_bytes);
        let b64 = STANDARD.encode(&blob);
        let signer = AllowedSigner::from_ed25519_b64("spudguard-release", namespace, &b64).unwrap();

        let hash_alg = plain_sshsig::HashAlg::Sha512;
        let digest = hash_alg.digest(message);
        let mut signed = Vec::new();
        signed.extend_from_slice(b"SSHSIG");
        put_ssh_string(&mut signed, namespace.as_bytes());
        put_ssh_string(&mut signed, b"");
        put_ssh_string(&mut signed, b"sha512");
        put_ssh_string(&mut signed, &digest);
        let sig_bytes = sk.sign(&signed).to_bytes();

        let mut sig_blob = Vec::new();
        put_ssh_string(&mut sig_blob, b"ssh-ed25519");
        put_ssh_string(&mut sig_blob, &sig_bytes);

        let mut wire = Vec::new();
        wire.extend_from_slice(b"SSHSIG");
        wire.extend_from_slice(&1u32.to_be_bytes());
        put_ssh_string(&mut wire, &blob);
        put_ssh_string(&mut wire, namespace.as_bytes());
        put_ssh_string(&mut wire, b"");
        put_ssh_string(&mut wire, b"sha512");
        put_ssh_string(&mut wire, &sig_blob);

        let armored = spud_execd::sshsig::armor(&wire);
        (signer, armored.into_bytes())
    }

    fn put_ssh_string(out: &mut Vec<u8>, data: &[u8]) {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(data);
    }

    pub(crate) fn build_ustar_gz(entries: &[(&str, u8, u32, &[u8])]) -> Vec<u8> {
        let mut tar = Vec::new();
        for (path, typeflag, mode, data) in entries {
            let mut h = [0u8; 512];
            let pbytes = path.as_bytes();
            h[..pbytes.len()].copy_from_slice(pbytes);
            h[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
            h[108..116].copy_from_slice(b"0000000\0");
            h[116..124].copy_from_slice(b"0000000\0");
            h[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
            h[136..148].copy_from_slice(b"00000000000\0");
            h[148..156].copy_from_slice(b"        ");
            h[156] = *typeflag;
            h[257..263].copy_from_slice(b"ustar\0");
            h[263..265].copy_from_slice(b"00");
            let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
            h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            tar.extend_from_slice(&h);
            tar.extend_from_slice(data);
            let pad = (512 - (data.len() % 512)) % 512;
            tar.resize(tar.len() + pad, 0);
        }
        tar.resize(tar.len() + 1024, 0);
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&tar).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn pinned_release_key_matches_published_security_fingerprint() {
        let signers = pinned_release_signers().unwrap();
        assert_eq!(signers.len(), 1);
        assert_eq!(signers[0].fingerprint, PINNED_RELEASE_KEY_FINGERPRINT);
        assert_eq!(signers[0].namespace, RELEASE_SIGNER_NAMESPACE);
        let line = format!("spudguard-release namespaces=\"spudguard-release\" ssh-ed25519 {PINNED_RELEASE_KEY_B64}\n");
        let parsed = parse_allowed_signers(&line).unwrap();
        assert_eq!(parsed, signers);
    }

    #[test]
    fn semver_ordering_and_policy_gates_work() {
        let v102 = SemVer::parse("v1.0.2").unwrap();
        let v103 = SemVer::parse("1.0.3").unwrap();
        let v103_rc1 = SemVer::parse("v1.0.3-rc.1").unwrap();
        let v200 = SemVer::parse("v2.0.0").unwrap();
        assert!(v102 < v103_rc1 && v103_rc1 < v103 && v103 < v200);
        assert!(v103_rc1.is_prerelease() && !v103.is_prerelease());
        assert!(v200.is_major_bump_from(&v103) && !v103.is_major_bump_from(&v102));
        for bad in ["", "1.0", "v01.0.0", "v1.0.0+meta", "v1.0.0-"] {
            assert!(SemVer::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn signature_verification_accepts_valid_and_rejects_tampering_or_wrong_key() {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let other_sk = SigningKey::from_bytes(&[9u8; 32]);
        let sums = format!("{}  spudguard-v1.0.3-x86_64-unknown-linux-gnu.tar.gz\n", "a".repeat(64));
        let (signer, sig) = sign_sshsig(&sk, RELEASE_SIGNER_NAMESPACE, sums.as_bytes());

        let verified = verify_sums_signature(sums.as_bytes(), &sig, std::slice::from_ref(&signer)).unwrap();
        assert_eq!(verified.fingerprint, signer.fingerprint);

        // Tampered payload refused.
        let mut bad_sums = sums.clone().into_bytes();
        bad_sums[0] = b'b';
        assert_eq!(
            verify_sums_signature(&bad_sums, &sig, std::slice::from_ref(&signer)).unwrap_err().code(),
            "update_signature_invalid"
        );

        // Untrusted key refused.
        let (other_signer, _) = sign_sshsig(&other_sk, RELEASE_SIGNER_NAMESPACE, sums.as_bytes());
        assert_eq!(
            verify_sums_signature(sums.as_bytes(), &sig, &[other_signer]).unwrap_err().code(),
            "update_signer_untrusted"
        );

        // Wrong namespace refused.
        let (_, wrong_ns_sig) = sign_sshsig(&sk, "other-namespace", sums.as_bytes());
        assert_eq!(
            verify_sums_signature(sums.as_bytes(), &wrong_ns_sig, &[signer]).unwrap_err().code(),
            "update_signature_invalid"
        );
    }

    #[test]
    fn tarball_extraction_verifies_binaries_and_refuses_symlinks_and_traversal() {
        let bin_bytes = b"\x7fELF-synthetic-spudd-binary";
        let bin_sha = spud_proto::digest::sha256_hex(bin_bytes);
        let tar_gz = build_ustar_gz(&[
            ("spudguard-v1.0.3-x86_64-unknown-linux-gnu/", b'5', 0o755, b""),
            ("spudguard-v1.0.3-x86_64-unknown-linux-gnu/bin/", b'5', 0o755, b""),
            ("spudguard-v1.0.3-x86_64-unknown-linux-gnu/bin/spudd", b'0', 0o755, bin_bytes),
        ]);
        let gz_sha = spud_proto::digest::sha256_hex(&tar_gz);
        let manifest_json = serde_json::json!({
            "schema": RELEASE_MANIFEST_SCHEMA,
            "version": "v1.0.3",
            "commit": "1".repeat(40),
            "target": "x86_64-unknown-linux-gnu",
            "profile": "manager",
            "archive": {
                "filename": "spudguard-v1.0.3-x86_64-unknown-linux-gnu.tar.gz",
                "sha256": gz_sha.as_str(),
                "size": tar_gz.len()
            },
            "binaries": [{ "name": "spudd", "sha256": bin_sha.as_str(), "size": bin_bytes.len() }]
        })
        .to_string();
        let manifest = verify_release_manifest(
            manifest_json.as_bytes(),
            "v1.0.3",
            "x86_64-unknown-linux-gnu",
            "spudguard-v1.0.3-x86_64-unknown-linux-gnu.tar.gz",
            &gz_sha,
        )
        .unwrap();

        let tmp = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let extracted = extract_verified_tarball(&tar_gz, &manifest, tmp.path()).unwrap();
        assert_eq!(fs::read(extracted.binaries.get("spudd").unwrap()).unwrap(), bin_bytes);

        // Symlink entry refused.
        let bad_sym = build_ustar_gz(&[("spudguard-v1.0.3-x86_64-unknown-linux-gnu/bin/spudd", b'2', 0o777, b"")]);
        let bad_sym_sha = spud_proto::digest::sha256_hex(&bad_sym);
        let mut sym_manifest = manifest.clone();
        sym_manifest.archive_sha256 = bad_sym_sha;
        sym_manifest.archive_size = Some(bad_sym.len() as u64);
        let tmp2 = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        assert_eq!(
            extract_verified_tarball(&bad_sym, &sym_manifest, tmp2.path()).unwrap_err().code(),
            "update_tar_unsupported_entry"
        );

        // Path traversal entry refused.
        let bad_trav = build_ustar_gz(&[("spudguard-v1.0.3-x86_64-unknown-linux-gnu/../evil", b'0', 0o644, b"x")]);
        let bad_trav_sha = spud_proto::digest::sha256_hex(&bad_trav);
        let mut trav_manifest = manifest;
        trav_manifest.archive_sha256 = bad_trav_sha;
        trav_manifest.archive_size = Some(bad_trav.len() as u64);
        let tmp3 = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        assert_eq!(
            extract_verified_tarball(&bad_trav, &trav_manifest, tmp3.path()).unwrap_err().code(),
            "update_tar_path_invalid"
        );
    }
}
