//! The Playbooks page's own work: read a custom pack somebody pasted, say what it would change,
//! keep one that passed, and write the pack in force out again.
//!
//! Everything about what a pack may do is [`spud_response::scenario_playbooks::custom`]'s: a pack
//! may only tighten the compiled playbooks (a higher floor, fewer actions, a stricter mode, a
//! shorter lease, a longer wait for the owner) or add an advisory scenario that permits nothing.
//! This module adds no rule and removes none. It never runs anything: the console has no
//! execution authority, and a pack it keeps is a file for the manager to read and check again.
//!
//! - **Size first.** A pack is at most [`MAX_PACK_BYTES`]; that is checked on the bytes before any
//!   parser sees them, and the parsers check it again.
//! - **Nothing is kept by a preview.** [`preview`] reads and compares, and that is all.
//! - **A kept pack is named by what it holds.** [`keep_pack`] writes the pack in its normal form
//!   to `playbook-<sha256>.toml`, owner-only, put in place whole; `<sha256>` is the SHA-256 of
//!   the file's bytes, so whoever reads it can tell that it is the one that was asked for.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use spud_response::scenario_playbooks::custom::{
    CustomPlaybookPack, EffectivePlaybookSet, MAX_CUSTOM_PLAYBOOK_BYTES, PackFileError, PlaybookDiffReport, PlaybookValidationError, dry_run_diff,
    export_pack_json, export_pack_toml, export_sanitized_pack, parse_custom_pack_json, parse_custom_pack_toml, validate_and_merge,
};
use spud_store::fs::{ModeRule, ensure_private_dir, read_private_file_bounded, write_private_file_atomic};

use crate::error::{ConsoleError, Result};

/// Longest pack, in bytes.
pub const MAX_PACK_BYTES: usize = MAX_CUSTOM_PLAYBOOK_BYTES;

/// The demo's pack: made up, it raises one floor and switches one scenario off, and it is read
/// from no file. A unit test holds it to the rules every pack is held to.
pub const SAMPLE_PACK_TOML: &str = "schema = \"spudguard.custom-playbooks.v1\"\npack_name = \"Sample pack\"\npack_version = 1\n\n[[overrides]]\nscenario_code = \"external_brute_force_no_success\"\nseverity_floor = \"critical\"\n\n[[overrides]]\nscenario_code = \"rogue_or_unexpected_lan_device\"\nenabled = false\n";

/// How a pack is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PackFormat {
    /// TOML.
    Toml,
    /// JSON.
    Json,
}

impl PackFormat {
    /// Its code in a form and a file name.
    pub const fn code(self) -> &'static str {
        match self {
            PackFormat::Toml => "toml",
            PackFormat::Json => "json",
        }
    }

    /// The format of a code.
    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "toml" => Some(PackFormat::Toml),
            "json" => Some(PackFormat::Json),
            _ => None,
        }
    }

    /// Its media type.
    pub const fn media_type(self) -> &'static str {
        match self {
            PackFormat::Toml => "application/toml; charset=utf-8",
            PackFormat::Json => "application/json; charset=utf-8",
        }
    }
}

/// Why a pack was not taken. Each holds only fixed words: nothing of the pack's own is repeated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PackRefusal {
    /// Larger than [`MAX_PACK_BYTES`]. Nothing read it.
    TooLarge,
    /// Not a pack: broken, with a member twice, or with one that does not belong.
    NotAPack,
    /// A pack, and not at least as strict as the compiled playbooks: every reason.
    Loosens(Vec<PlaybookValidationError>),
}

impl PackRefusal {
    /// The HTTP status of a page that says so.
    pub const fn status(&self) -> u16 {
        match self {
            PackRefusal::TooLarge => 413,
            PackRefusal::NotAPack => 400,
            PackRefusal::Loosens(_) => 422,
        }
    }
}

/// Read a pack. The size is checked before anything parses it.
pub fn read_pack(format: PackFormat, bytes: &[u8]) -> std::result::Result<CustomPlaybookPack, PackRefusal> {
    if bytes.len() > MAX_PACK_BYTES {
        return Err(PackRefusal::TooLarge);
    }
    let read = match format {
        PackFormat::Toml => parse_custom_pack_toml(bytes),
        PackFormat::Json => parse_custom_pack_json(bytes),
    };
    read.map_err(|e| match e {
        PackFileError::TooLarge => PackRefusal::TooLarge,
        PackFileError::Invalid => PackRefusal::NotAPack,
    })
}

/// What saving a pack would do, scenario by scenario, without saving it; or why it is refused.
pub fn preview(format: PackFormat, bytes: &[u8]) -> std::result::Result<(CustomPlaybookPack, PlaybookDiffReport), PackRefusal> {
    let pack = read_pack(format, bytes)?;
    let report = dry_run_diff(&pack);
    if !report.is_valid() {
        return Err(PackRefusal::Loosens(report.errors));
    }
    Ok((pack, report))
}

/// Read a pack and merge it into the compiled playbooks: all of it, or a refusal.
pub fn checked(format: PackFormat, bytes: &[u8]) -> std::result::Result<EffectivePlaybookSet, PackRefusal> {
    let pack = read_pack(format, bytes)?;
    validate_and_merge(&pack).map_err(PackRefusal::Loosens)
}

/// A pack as [`keep_pack`] kept it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeptPack {
    /// The SHA-256 of the file's bytes, which is its name.
    pub sha256: String,
    /// The pack's own name.
    pub pack_name: String,
    /// There was no file for it before.
    pub new: bool,
}

/// Where the pack with this digest is kept. `None` for what is no digest.
pub fn pack_path(dir: &Path, sha256: &str) -> Option<PathBuf> {
    crate::validate::is_sha256_hex(sha256).then(|| dir.join(format!("playbook-{sha256}.toml")))
}

/// Keep a pack that passed: its normal form as TOML, with the operator's notes (the file is the
/// operator's own), in an owner-only file named by the SHA-256 of its bytes, put in place whole.
pub fn keep_pack(dir: &Path, set: &EffectivePlaybookSet) -> Result<KeptPack> {
    let failed = || ConsoleError::new(503, "playbook_pack_not_kept");
    let text = export_pack_toml(&export_sanitized_pack(set, true)).map_err(|_| failed())?;
    let sha256 = hex::encode(Sha256::digest(text.as_bytes()));
    let path = pack_path(dir, &sha256).ok_or_else(failed)?;
    ensure_private_dir(dir).map_err(|_| failed())?;
    let new = std::fs::symlink_metadata(&path).is_err();
    write_private_file_atomic(&path, text.as_bytes()).map_err(|_| failed())?;
    Ok(KeptPack { sha256, pack_name: set.pack_name().to_owned(), new })
}

/// Remove a kept pack nothing asked for after all. Whether there was one.
pub fn drop_pack(dir: &Path, sha256: &str) -> bool {
    pack_path(dir, sha256).is_some_and(|p| std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) && std::fs::remove_file(p).is_ok())
}

/// The kept pack with this digest, checked again: the file must be owner-only, hold exactly the
/// bytes it is named by, and still pass against the compiled playbooks of this build.
pub fn kept_pack(dir: &Path, sha256: &str) -> Result<EffectivePlaybookSet> {
    let unreadable = || ConsoleError::new(503, "playbook_pack_unreadable");
    let path = pack_path(dir, sha256).ok_or_else(unreadable)?;
    let bytes = read_private_file_bounded(&path, MAX_PACK_BYTES as u64, ModeRule::ExactlyOwnerRw).map_err(|_| unreadable())?;
    if hex::encode(Sha256::digest(&bytes)) != sha256 {
        return Err(ConsoleError::new(503, "playbook_pack_mismatch"));
    }
    checked(PackFormat::Toml, &bytes).map_err(|_| ConsoleError::new(503, "playbook_pack_refused"))
}

/// A pack written out to hand on: without the operator's notes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Exported {
    /// The file's text.
    pub text: String,
    /// The file's name.
    pub file_name: String,
    /// The digest of the pack's canonical JSON, whatever the format.
    pub digest: String,
}

/// Write `set`'s pack out without the operator's notes.
pub fn export(set: &EffectivePlaybookSet, format: PackFormat) -> Result<Exported> {
    let sanitized = export_sanitized_pack(set, false);
    let text = match format {
        PackFormat::Toml => export_pack_toml(&sanitized),
        PackFormat::Json => export_pack_json(&sanitized),
    }
    .map_err(|e| ConsoleError::new(503, e.code()))?;
    Ok(Exported { text, file_name: format!("spudguard-playbooks.{}", format.code()), digest: sanitized.digest().to_owned() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const TIGHTER: &str = "schema = \"spudguard.custom-playbooks.v1\"\npack_name = \"Home lab\"\npack_version = 1\n\n[[overrides]]\nscenario_code = \"external_brute_force_no_success\"\nseverity_floor = \"critical\"\noperator_note = \"private words\"\n";
    const LOOSER: &str = "schema = \"spudguard.custom-playbooks.v1\"\npack_name = \"Looser\"\npack_version = 1\n\n[[overrides]]\nscenario_code = \"external_brute_force_no_success\"\nseverity_floor = \"low\"\n";

    fn dir() -> tempfile::TempDir {
        tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap()
    }

    #[test]
    fn a_pack_is_measured_before_it_is_read() {
        // Too long by one byte, and not a pack either: the size is what is said.
        let long = vec![b'x'; MAX_PACK_BYTES + 1];
        for format in [PackFormat::Toml, PackFormat::Json] {
            assert_eq!(read_pack(format, &long).unwrap_err(), PackRefusal::TooLarge);
            assert_eq!(preview(format, &long).unwrap_err().status(), 413);
            assert_eq!(read_pack(format, b"not a pack").unwrap_err(), PackRefusal::NotAPack);
        }
        assert_eq!(PackFormat::from_code("yaml"), None);
    }

    #[test]
    fn a_tighter_pack_previews_and_a_looser_one_is_refused_with_its_reason() {
        let (pack, report) = preview(PackFormat::Toml, TIGHTER.as_bytes()).unwrap();
        assert_eq!(pack.pack_name, "Home lab");
        assert!(report.is_valid() && report.scenarios.len() >= 16);
        let PackRefusal::Loosens(errors) = preview(PackFormat::Toml, LOOSER.as_bytes()).unwrap_err() else { panic!("not refused") };
        assert!(errors.iter().any(|e| e.code() == "severity_floor_lowered"), "{errors:?}");
        assert_eq!(checked(PackFormat::Toml, LOOSER.as_bytes()).err().map(|e| e.status()), Some(422));
    }

    #[test]
    fn a_kept_pack_is_named_by_its_bytes_owner_only_and_read_back_checked() {
        let dir = dir();
        let packs = dir.path().join("packs");
        let set = checked(PackFormat::Toml, TIGHTER.as_bytes()).unwrap();
        let kept = keep_pack(&packs, &set).unwrap();
        assert!(kept.new && kept.pack_name == "Home lab");
        let path = pack_path(&packs, &kept.sha256).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(hex::encode(Sha256::digest(&bytes)), kept.sha256);
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&packs).unwrap().permissions().mode() & 0o777, 0o700);
        // The same pack again is the same file.
        assert_eq!(keep_pack(&packs, &set).unwrap(), KeptPack { new: false, ..kept.clone() });
        assert_eq!(kept_pack(&packs, &kept.sha256).unwrap().pack_name(), "Home lab");
        // A file that holds something else than its name says is not used.
        std::fs::write(&path, LOOSER).unwrap();
        assert_eq!(kept_pack(&packs, &kept.sha256).unwrap_err().code(), "playbook_pack_mismatch");
        // Nor one that others may read, nor a name that is no digest.
        std::fs::write(&path, &bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(kept_pack(&packs, &kept.sha256).unwrap_err().code(), "playbook_pack_unreadable");
        assert_eq!(pack_path(&packs, "../x"), None);
        assert!(drop_pack(&packs, &kept.sha256) && !drop_pack(&packs, &kept.sha256));
    }

    #[test]
    fn the_demos_pack_passes_as_any_pack_must_and_tightens_two_scenarios() {
        let (pack, report) = preview(PackFormat::Toml, SAMPLE_PACK_TOML.as_bytes()).unwrap();
        assert!(crate::owner_requests::is_pack_name(&pack.pack_name) && report.is_valid());
        assert_eq!(pack.overrides.len(), 2);
        assert!(checked(PackFormat::Toml, SAMPLE_PACK_TOML.as_bytes()).is_ok());
    }

    #[test]
    fn an_export_leaves_the_operators_notes_out() {
        let set = checked(PackFormat::Toml, TIGHTER.as_bytes()).unwrap();
        for format in [PackFormat::Toml, PackFormat::Json] {
            let out = export(&set, format).unwrap();
            assert!(out.text.contains("Home lab") && !out.text.contains("private words"), "{}", out.text);
            assert!(out.file_name.ends_with(format.code()) && crate::validate::is_sha256_hex(&out.digest));
            // What is exported is a pack that passes again.
            assert!(checked(format, out.text.as_bytes()).is_ok());
        }
        // The compiled set exports as a pack that changes nothing: it names no scenario, and
        // read back it is the compiled set again.
        let compiled = export(&EffectivePlaybookSet::compiled(), PackFormat::Json).unwrap();
        assert!(!compiled.text.contains("scenario_code"), "{}", compiled.text);
        let (pack, report) = preview(PackFormat::Json, compiled.text.as_bytes()).unwrap();
        assert!(pack.overrides.is_empty() && report.is_valid());
        assert!(report.scenarios.iter().all(|s| s.change == spud_response::scenario_playbooks::custom::ScenarioChange::Unchanged));
    }
}
