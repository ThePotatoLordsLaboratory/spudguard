//! Typed, bounded resource edits shared by the forms and the manager bridge.
//! An edit can replace just one budget. A form carries the revision it displayed.

use crate::bridges::BridgeError;
use crate::phone::field;
use spud_proto::host_resources::{
    HostResourcesConfig, ProgramHostResources, ResourcePreset, SensorHostBudget, validate_host_id,
};

/// One budget or a return to fleet defaults.
#[derive(Clone, Debug, PartialEq)]
pub enum ResourceEdit {
    Program(ProgramHostResources),
    Fleet(SensorHostBudget),
    Sensor { id: String, budget: SensorHostBudget },
    Reset { id: String },
}

impl ResourceEdit {
    /// Allowed fields depend on the operation. Never ignore a mixed preset/custom post.
    pub(crate) fn keys(form: &[(String, String)]) -> &'static [&'static str] {
        match field(form, "scope") {
            Some("preset") => &["scope", "revision", "preset"],
            Some("program") => {
                &["scope", "revision", "threads", "memory_budget_mib", "cpu_cores", "max_blocking_threads"]
            }
            Some("fleet") => &[
                "scope",
                "revision",
                "ram_target_mb",
                "ram_ceiling_mb",
                "cpu_cores",
                "blackbox_max_mib",
                "worker_threads",
            ],
            Some("sensor") => &[
                "scope",
                "revision",
                "machine_id",
                "ram_target_mb",
                "ram_ceiling_mb",
                "cpu_cores",
                "blackbox_max_mib",
                "worker_threads",
            ],
            Some("reset") => &["scope", "revision", "machine_id"],
            _ => &[],
        }
    }

    /// The session guard checks the allowed keys and CSRF token before parsing.
    pub(crate) fn parse(form: &[(String, String)]) -> Option<(&str, Self)> {
        let get = |key| field(form, key).filter(|s| !s.is_empty() && s.len() <= 64);
        let revision = get("revision").filter(|s| crate::validate::is_sha256_hex(s))?;
        let id = || get("machine_id").filter(|s| validate_host_id(s).is_ok()).map(str::to_owned);
        let sensor = || {
            let budget = SensorHostBudget {
                ram_target_mb: get("ram_target_mb")?.parse().ok()?,
                ram_ceiling_mb: get("ram_ceiling_mb")?.parse().ok()?,
                cpu_cores: get("cpu_cores")?.parse().ok()?,
                blackbox_max_mib: get("blackbox_max_mib")?.parse().ok()?,
                worker_threads: get("worker_threads")?.parse().ok()?,
            };
            budget.validate().ok()?;
            Some(budget)
        };
        let edit = match get("scope")? {
            "preset" => {
                let preset = get("preset")?.parse().ok()?;
                if preset == ResourcePreset::Custom {
                    return None;
                }
                Self::Program(ProgramHostResources::from_preset(preset))
            }
            "program" => {
                let host = ProgramHostResources {
                    preset: ResourcePreset::Custom,
                    threads: get("threads")?.parse().ok()?,
                    memory_budget_mib: get("memory_budget_mib")?.parse().ok()?,
                    cpu_cores: get("cpu_cores")?.parse().ok()?,
                    max_blocking_threads: get("max_blocking_threads")?.parse().ok()?,
                };
                host.validate().ok()?;
                Self::Program(host)
            }
            "fleet" => Self::Fleet(sensor()?),
            "sensor" => Self::Sensor { id: id()?, budget: sensor()? },
            "reset" => Self::Reset { id: id()? },
            _ => return None,
        };
        Some((revision, edit))
    }

    /// Validate the changed fields and the resulting plan before publication.
    pub fn apply(self, plan: &mut HostResourcesConfig) -> Result<(), BridgeError> {
        match self {
            Self::Program(host) => {
                host.validate().map_err(|e| BridgeError(e.code()))?;
                plan.program_host = host;
            }
            Self::Fleet(budget) => {
                budget.validate().map_err(|e| BridgeError(e.code()))?;
                plan.sensor_defaults = budget;
            }
            Self::Sensor { id, budget } => plan.set_sensor_budget(id, budget).map_err(|e| BridgeError(e.code()))?,
            Self::Reset { id } => {
                validate_host_id(&id).map_err(|e| BridgeError(e.code()))?;
                plan.remove_sensor_budget(&id);
            }
        }
        plan.validate().map_err(|e| BridgeError(e.code()))
    }
}

/// Digest of a full validated plan, for detecting stale forms across writers.
pub fn revision(plan: &HostResourcesConfig) -> Result<String, BridgeError> {
    let bytes = plan.to_canonical_json().map_err(|e| BridgeError(e.code()))?;
    Ok(spud_proto::digest::sha256_hex(&bytes).as_str().to_owned())
}

impl ResourceEdit {
    /// Audit classification without any raw form text or host label.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Program(_) => "program_host",
            Self::Fleet(_) => "sensor_defaults",
            Self::Sensor { .. } => "sensor_override",
            Self::Reset { .. } => "sensor_reset",
        }
    }
}
