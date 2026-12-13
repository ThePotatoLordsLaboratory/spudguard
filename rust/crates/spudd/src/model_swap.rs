//! Prepare one replacement for the stable serving aliases, without contacting a model or
//! editing an installed file. PLAN.json is published last. Its digest is retained separately.
use crate::{Error, Result};
use clap::{Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use spud_ai::profiles::{Config, ModelRevision, Profile, PromptFormat, Role};
use spud_proto::Sha256Hex;
use spud_proto::digest::{Sha256Hasher, sha256_hex};
use spud_store::fs;
use std::io::{Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};

const CONFIG_MAX: u64 = 262_144;
const PLAN_MAX: u64 = 8192;
const CATALOG_MAX: u64 = 1 << 20;
const CATALOG_MEMBERS_MAX: usize = 4096;
const PLAN_SCHEMA: &str = "spudguard.model-swap-plan.v1";

#[derive(Clone, Copy, Debug, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Slot {
    ChatA,
    ChatB,
    D1,
}
impl Slot {
    fn alias(self) -> &'static str {
        match self {
            Self::ChatA => "defense-security",
            Self::ChatB => "defense-line2",
            Self::D1 => "defense-d1",
        }
    }
    fn profile(self, config: &Config) -> Result<&Profile> {
        let p = config.profile(self.alias()).ok_or(Error::new("swap_slot_absent"))?;
        let format = match self {
            Self::D1 => PromptFormat::GateDecision,
            _ => PromptFormat::Chat,
        };
        if p.prompt_format != format {
            return Err(Error::new("swap_slot_contract_mismatch"));
        }
        Ok(p)
    }
}

#[derive(Subcommand)]
pub enum Operation {
    /// Show the logical slots present in this caller's models file and its exact rollback pin.
    Inspect {
        #[arg(long)]
        models: PathBuf,
    },
    /// Stage two configuration files and a plan in a new private directory.
    Prepare {
        #[arg(long)]
        models: PathBuf,
        #[arg(long)]
        slot: Slot,
        #[arg(long)]
        expect_config: Sha256Hex,
        #[arg(long)]
        weights_sha256: Sha256Hex,
        #[arg(long)]
        serving_bundle_sha256: Sha256Hex,
        /// Weights pin identifies a sha256sum catalog. Verify all listed shards.
        #[arg(long)]
        weights_catalog: bool,
        /// Serving bundle pin identifies a sha256sum catalog. Verify all listed files.
        #[arg(long)]
        serving_catalog: bool,
        #[arg(long)]
        output: PathBuf,
    },
    /// Re-read the packet and compare its revision with actual local artifact bytes.
    Verify {
        #[arg(long)]
        packet: PathBuf,
        #[arg(long)]
        expect_plan: Sha256Hex,
        #[arg(long)]
        weights: PathBuf,
        #[arg(long)]
        serving_bundle: PathBuf,
        /// Compare the current caller configuration with the packet's incumbent after verifying artifacts.
        #[arg(long)]
        current_models: Option<PathBuf>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    slot: Slot,
    revision: ModelRevision,
    previous_profile_sha256: String,
    candidate_profile_sha256: String,
    rollback_models_sha256: Sha256Hex,
    candidate_models_sha256: Sha256Hex,
}

fn absolute(path: &Path) -> Result<()> {
    if !path.is_absolute() || path.components().any(|c| c == std::path::Component::ParentDir) {
        return Err(Error::new("swap_absolute_path_required"));
    }
    Ok(())
}

fn parse_config(bytes: &[u8]) -> Result<Config> {
    Ok(Config::parse(std::str::from_utf8(bytes).map_err(|_| Error::new("invalid_model_config"))?)?)
}

fn read_config(path: &Path) -> Result<Vec<u8>> {
    absolute(path)?;
    Ok(fs::read_trusted_config(path, CONFIG_MAX)?.0)
}

fn build(original: &[u8], slot: Slot, revision: ModelRevision) -> Result<(Plan, Vec<u8>)> {
    let mut config = parse_config(original)?;
    let incumbent = slot.profile(&config)?;
    if incumbent.revision.as_ref() == Some(&revision) {
        return Err(Error::new("swap_revision_unchanged"));
    }
    let old_hash = incumbent.hash()?;
    let candidate = config.profiles.iter_mut().find(|p| p.id == slot.alias()).ok_or(Error::new("swap_slot_absent"))?;
    candidate.revision = Some(revision.clone());
    candidate.validate()?;
    let new_hash = candidate.hash()?;
    if config.fallback.contains_key(&Role::ActionReview) {
        config.action_review_profile()?;
    }
    let bytes = toml::to_string_pretty(&config).map_err(|_| Error::new("swap_config_encoding"))?.into_bytes();
    // Apply the runtime parser's size and schema limits to the emitted bytes.
    parse_config(&bytes)?;
    let plan = Plan {
        schema: PLAN_SCHEMA.into(),
        slot,
        revision,
        previous_profile_sha256: old_hash,
        candidate_profile_sha256: new_hash,
        rollback_models_sha256: sha256_hex(original),
        candidate_models_sha256: sha256_hex(&bytes),
    };
    Ok((plan, bytes))
}

fn plan_bytes(plan: &Plan) -> Result<Vec<u8>> {
    spud_proto::canonical::to_vec_serialize(plan).map_err(|_| Error::new("swap_plan_encoding"))
}

fn prepare(
    models: &Path,
    slot: Slot,
    expected: &Sha256Hex,
    revision: ModelRevision,
    dest: &Path,
) -> Result<serde_json::Value> {
    let original = read_config(models)?;
    if sha256_hex(&original) != *expected {
        return Err(Error::new("swap_current_config_changed"));
    }
    let (plan, candidate) = build(&original, slot, revision)?;
    let seal = plan_bytes(&plan)?;
    absolute(dest)?;
    let parent = dest.parent().ok_or(Error::new("swap_output_directory"))?;
    fs::check_private_dir(parent)?;
    std::fs::DirBuilder::new().mode(0o700).create(dest).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists { Error::new("swap_output_exists") } else { e.into() }
    })?;
    for (name, bytes) in
        [("rollback-models.toml", &original), ("candidate-models.toml", &candidate), ("PLAN.json", &seal)]
    {
        let mut f = fs::create_new_leased(&dest.join(name))?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::sync_dir(dest)?;
    fs::sync_dir(parent)?;
    Ok(
        serde_json::json!({"status":"prepared","slot":slot,"plan_sha256":sha256_hex(&seal),"qualification":"not_checked","activation":"none"}),
    )
}

fn check_bytes(mut f: fs::LeasedFile, expected: &Sha256Hex) -> Result<()> {
    let len = f.metadata()?.len();
    let mut hash = Sha256Hasher::new();
    let mut reader = (&mut f).take(len);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(buf.get(..n).ok_or(Error::new("swap_artifact_read"))?);
    }
    if reader.limit() != 0 || f.metadata()?.len() != len || hash.finish() != *expected {
        return Err(Error::new("swap_artifact_mismatch"));
    }
    Ok(())
}

/// Verify the bytes at an operator-supplied path. For a catalog, resolve every
/// listed member beneath the same directory descriptor that supplied the catalog.
fn check_artifact(path: &Path, expected: &Sha256Hex, catalog: bool) -> Result<Option<usize>> {
    absolute(path)?;
    if !catalog {
        let f = fs::open_regular_reader(path)?;
        if f.metadata()?.len() == 0 {
            return Err(Error::new("swap_empty_artifact"));
        }
        check_bytes(f, expected)?;
        return Ok(None);
    }
    let invalid = || Error::new("swap_invalid_catalog");
    let root = fs::ReaderDirectory::open(path.parent().ok_or_else(invalid)?)?;
    let name = Path::new(path.file_name().ok_or_else(invalid)?);
    let mut bytes = Vec::new();
    root.member(name)?.take(CATALOG_MAX + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > CATALOG_MAX || bytes.is_empty() {
        return Err(invalid());
    }
    if sha256_hex(&bytes) != *expected {
        return Err(Error::new("swap_artifact_mismatch"));
    }
    let mut members = std::collections::BTreeMap::new();
    for line in std::str::from_utf8(&bytes).map_err(|_| invalid())?.split_terminator('\n') {
        let hash = Sha256Hex::parse(line.get(..64).ok_or_else(invalid)?).map_err(|_| invalid())?;
        let tail = line.get(64..).ok_or_else(invalid)?;
        let file = tail.strip_prefix("  ").or_else(|| tail.strip_prefix(" *")).ok_or_else(invalid)?;
        let file = file.strip_prefix("./").unwrap_or(file);
        if members.len() >= CATALOG_MEMBERS_MAX
            || file.len() > 4096
            || file.chars().any(|c| c.is_control() || c == '\\')
            || file.split('/').any(|part| matches!(part, "" | "." | ".."))
            || Path::new(file) == name
        {
            return Err(invalid());
        }
        if members.insert(file, hash).is_some() {
            return Err(invalid());
        }
    }
    for (file, pin) in &members {
        check_bytes(root.member(Path::new(file))?, pin)?;
    }
    Ok(Some(members.len()))
}

fn verify(
    packet: &Path,
    expected: &Sha256Hex,
    weights: &Path,
    serving: &Path,
    current_models: Option<&Path>,
) -> Result<serde_json::Value> {
    absolute(packet)?;
    fs::check_private_dir(packet)?;
    let member = |name: &str, limit| fs::read_private_file_bounded(&packet.join(name), limit, fs::ModeRule::OwnerOnly);
    let raw = member("PLAN.json", PLAN_MAX)?;
    if sha256_hex(&raw) != *expected {
        return Err(Error::new("swap_plan_pin_mismatch"));
    }
    let p: Plan = spud_proto::from_slice(&raw, &spud_proto::strict::Limits::with_max_bytes(PLAN_MAX as usize))
        .map_err(|_| Error::new("swap_invalid_plan"))?;
    if p.schema != PLAN_SCHEMA {
        return Err(Error::new("swap_invalid_plan"));
    }
    let original = member("rollback-models.toml", CONFIG_MAX)?;
    let candidate = member("candidate-models.toml", CONFIG_MAX)?;
    if sha256_hex(&original) != p.rollback_models_sha256 || sha256_hex(&candidate) != p.candidate_models_sha256 {
        return Err(Error::new("swap_packet_member_changed"));
    }
    let (rebuilt, content) = build(&original, p.slot, p.revision.clone())?;
    if plan_bytes(&rebuilt)? != raw || content != candidate {
        return Err(Error::new("swap_plan_not_reproducible"));
    }
    let weights_members = check_artifact(weights, &p.revision.weights_sha256, p.revision.weights_catalog)?;
    let serving_members = check_artifact(serving, &p.revision.serving_bundle_sha256, p.revision.serving_catalog)?;
    // Artifact hashing may take minutes. Sample the caller file last so a change
    // made while verifying a large release is visible in this result.
    if let Some(path) = current_models
        && read_config(path)? != original
    {
        return Err(Error::new("swap_current_config_changed"));
    }
    Ok(serde_json::json!({
        "status": "local_files_verified", "slot": p.slot, "plan_sha256": expected,
        "weights_members_verified": weights_members, "serving_members_verified": serving_members,
        "incumbent_config_checked": current_models.is_some(), "qualification": "not_checked", "activation": "none"
    }))
}

pub fn run(op: Operation) -> Result<serde_json::Value> {
    match op {
        Operation::Inspect { models } => {
            let bytes = read_config(&models)?;
            let c = parse_config(&bytes)?;
            let mut slots = Vec::new();
            for slot in [Slot::D1, Slot::ChatA, Slot::ChatB] {
                let row = match c.profile(slot.alias()) {
                    Some(_) => {
                        let p = slot.profile(&c)?;
                        serde_json::json!({"slot":slot,"alias":p.id,"roles":p.roles,"mode":p.mode,"profile_sha256":p.hash()?,"revision":p.revision})
                    }
                    None => serde_json::json!({"slot":slot,"alias":slot.alias(),"status":"absent"}),
                };
                slots.push(row);
            }
            Ok(
                serde_json::json!({"config_sha256":sha256_hex(&bytes),"slots":slots,"source":"caller_configuration","activation":"none"}),
            )
        }
        Operation::Prepare {
            models,
            slot,
            expect_config,
            weights_sha256,
            serving_bundle_sha256,
            weights_catalog,
            serving_catalog,
            output,
        } => {
            let revision = ModelRevision { weights_sha256, serving_bundle_sha256, weights_catalog, serving_catalog };
            prepare(&models, slot, &expect_config, revision, &output)
        }
        Operation::Verify { packet, expect_plan, weights, serving_bundle, current_models } => {
            verify(&packet, &expect_plan, &weights, &serving_bundle, current_models.as_deref())
        }
    }
}
