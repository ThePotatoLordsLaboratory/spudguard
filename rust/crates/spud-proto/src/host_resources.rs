//! Resource plans for the manager, gateway and sensors. No host discovery or I/O.
//!
//! Use [HostResourcesConfig::from_strict_json] for untrusted JSON. When embedding
//! this schema in a site file, validate the deserialized plan with
//! [HostResourcesConfig::validate] before using it. A plan does not change any
//! service, grant review authority or establish measured resource use.

use crate::reject::ensure;
use crate::{Rejected, Value, canonical, strict};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Stable, log-safe rejection code. Never contains a host label or file contents.
pub type HostResourceError = Rejected;

/// Format of a complete resource plan.
pub const HOST_RESOURCES_SCHEMA_VERSION: u32 = 1;
/// Maximum number of named sensors with their own budgets.
pub const MAX_SENSOR_OVERRIDES: usize = 256;
/// Size bound shared by strict parsing and private storage.
pub const MAX_HOST_RESOURCES_JSON_BYTES: usize = 128 * 1024;

/// Black Box storage bounds in whole MiB, matching the sensor's BlackboxConfig.
pub const MIN_BLACKBOX_MIB: u32 = 1;
/// The sensor's default Black Box holds 5 GiB.
pub const DEFAULT_BLACKBOX_MIB: u32 = 5 * 1024;
/// The sensor's maximum Black Box holds 10 GiB.
pub const MAX_BLACKBOX_MIB: u32 = 10 * 1024;
const DEFAULT_SEGMENT_MIB: u32 = 16;
const MAX_HOST_ID_BYTES: usize = 64;

/// Starting settings for a program host. The explicit fields are the settings in force.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ResourcePreset {
    /// A single runtime thread and a 256 MiB budget.
    Lightweight,
    /// Four runtime workers and a 512 MiB budget.
    Balanced,
    /// Eight runtime workers and a 2 GiB budget.
    HighThroughput,
    /// Operator-specified settings.
    Custom,
}

impl std::str::FromStr for ResourcePreset {
    type Err = HostResourceError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "lightweight" => Ok(Self::Lightweight),
            "balanced" => Ok(Self::Balanced),
            "high-throughput" | "high_throughput" => Ok(Self::HighThroughput),
            "custom" => Ok(Self::Custom),
            _ => Err(Rejected::new("program_resource_preset")),
        }
    }
}

/// Runtime worker policy. In TOML, use "single", "auto" or { fixed = 4 }.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ThreadMode {
    /// Keep the current-thread runtime.
    Single,
    /// Use the available parallelism supplied by the runtime owner, up to 64.
    Auto,
    /// Use 1 (current thread) or 2 to 64 workers.
    Fixed(u16),
}

/// The same worker syntax is accepted in the environment, the CLI and console forms.
impl std::str::FromStr for ThreadMode {
    type Err = HostResourceError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "single" => Ok(Self::Single),
            "auto" => Ok(Self::Auto),
            _ if value.len() <= 2 && value.bytes().all(|b| b.is_ascii_digit()) => value
                .parse::<u16>()
                .ok()
                .filter(|n| (1..=64).contains(n))
                .map(Self::Fixed)
                .ok_or(Rejected::new("program_worker_threads")),
            _ => Err(Rejected::new("program_worker_threads")),
        }
    }
}

/// Planned capacity of the manager or gateway process.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProgramHostResources {
    /// Profile used to initialize the fields.
    pub preset: ResourcePreset,
    /// Runtime worker policy.
    pub threads: ThreadMode,
    /// Blocking pool limit, including any idle pool threads.
    pub max_blocking_threads: u16,
    /// Hard memory budget in binary MiB.
    pub memory_budget_mib: u32,
    /// CPU quota in cores, including fractional cores.
    pub cpu_cores: f64,
}

impl Default for ProgramHostResources {
    fn default() -> Self {
        Self::from_preset(ResourcePreset::Lightweight)
    }
}

impl ProgramHostResources {
    /// Start a custom plan at the lightweight settings until the operator edits it.
    pub const fn from_preset(preset: ResourcePreset) -> Self {
        let (threads, max_blocking_threads, memory_budget_mib, cpu_cores) = match preset {
            ResourcePreset::Lightweight | ResourcePreset::Custom => (ThreadMode::Single, 4, 256, 1.0),
            ResourcePreset::Balanced => (ThreadMode::Fixed(4), 8, 512, 2.0),
            ResourcePreset::HighThroughput => (ThreadMode::Fixed(8), 16, 2048, 4.0),
        };
        Self { preset, threads, max_blocking_threads, memory_budget_mib, cpu_cores }
    }

    /// Check all limits before building a runtime or applying a plan.
    pub fn validate(&self) -> Result<(), HostResourceError> {
        if let ThreadMode::Fixed(n) = self.threads {
            ensure((1..=64).contains(&n), "program_worker_threads")?;
        }
        ensure((2..=128).contains(&self.max_blocking_threads), "program_blocking_threads")?;
        ensure((128..=65_536).contains(&self.memory_budget_mib), "program_memory_budget_mib")?;
        ensure((0.25..=64.0).contains(&self.cpu_cores), "program_cpu_cores")
    }

    /// Resolve a validated policy. Unknown parallelism (zero) gives Auto one worker.
    pub fn resolve_worker_threads(&self, available_parallelism: usize) -> usize {
        match self.threads {
            ThreadMode::Single => 1,
            ThreadMode::Auto => available_parallelism.clamp(1, 64),
            ThreadMode::Fixed(n) => usize::from(n).clamp(1, 64),
        }
    }

    /// Select a multi-thread runtime only for two or more workers.
    pub fn use_multi_thread(&self, available_parallelism: usize) -> bool {
        self.resolve_worker_threads(available_parallelism) > 1
    }

    /// SQLite cache allowance in KiB. Keep the small 256 KiB cache below 256 MiB.
    /// Otherwise reserve one eighth of memory, capped at 256 MiB. Callers sharing
    /// a budget across multiple connections must split this allowance.
    pub fn sqlite_cache_size_kib(&self) -> u32 {
        if self.memory_budget_mib < 256 {
            return 256;
        }
        self.memory_budget_mib.saturating_mul(1024 / 8).min(262_144)
    }

    /// Review capacity for planning. For Auto, estimate parallelism from whole
    /// budgeted cores when no host measurement is available.
    pub fn max_concurrent_ai_reviews(&self) -> usize {
        self.max_concurrent_ai_reviews_for(self.cpu_cores as usize)
    }

    /// Review capacity with detected parallelism. Allow one review per worker
    /// and per 256 MiB, bounded to 1..=8. Existing review policy still applies.
    pub fn max_concurrent_ai_reviews_for(&self, available_parallelism: usize) -> usize {
        let workers = self.resolve_worker_threads(available_parallelism);
        workers.min((self.memory_budget_mib / 256) as usize).clamp(1, 8)
    }

    /// Allow one ingest item per two MiB, bounded to 64..=2048 items.
    pub fn ingest_batch_limit(&self) -> usize {
        (self.memory_budget_mib / 2).clamp(64, 2048) as usize
    }

    /// Render a systemd drop-in for attended review. Start throttling at 90% of
    /// the hard limit. Preserve Auto so the destination can resolve it locally.
    pub fn render_systemd_dropin(&self, unit_name: &str) -> Result<String, HostResourceError> {
        self.validate()?;
        ensure(
            (1..=128).contains(&unit_name.len())
                && unit_name.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                && !unit_name.contains("..")
                && unit_name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'-')),
            "invalid_resource_unit_name",
        )?;
        let workers = match self.threads {
            ThreadMode::Auto => "auto".to_owned(),
            ThreadMode::Single => "1".to_owned(),
            ThreadMode::Fixed(n) => n.to_string(),
        };
        let memory = self.memory_budget_mib;
        let high = memory * 9 / 10;
        let quota = cpu_quota_percent(self.cpu_cores);
        Ok(format!(
            "# Attended rollout only. Review this drop-in before installing it.\n\
             # systemctl daemon-reload && systemctl restart {unit_name}\n\
             [Service]\n\
             MemoryHigh={high}M\n\
             MemoryMax={memory}M\n\
             CPUQuota={quota}%\n\
             Environment=\"SPUDD_WORKER_THREADS={workers}\"\n\
             Environment=\"SPUDD_MEMORY_BUDGET_MIB={memory}\"\n"
        ))
    }
}

// Express quotas to a hundredth of a percentage point without binary float tails.
fn cpu_quota_percent(cores: f64) -> f64 {
    (cores * 10_000.0).round() / 100.0
}

/// A sensor and its collection helpers share decimal MB of RAM.
/// Black Box storage and program-host memory use binary MiB.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SensorHostBudget {
    /// Combined resident memory target in decimal MB.
    pub ram_target_mb: u32,
    /// Combined memory ceiling in decimal MB, at least the target.
    pub ram_ceiling_mb: u32,
    /// CPU quota in cores, including fractional cores.
    pub cpu_cores: f64,
    /// Black Box storage limit in whole MiB.
    pub blackbox_max_mib: u32,
    /// Worker budget for this sensor, from 1 to 8.
    pub worker_threads: u16,
}

impl Default for SensorHostBudget {
    fn default() -> Self {
        Self {
            ram_target_mb: 32,
            ram_ceiling_mb: 40,
            cpu_cores: 0.5,
            blackbox_max_mib: DEFAULT_BLACKBOX_MIB,
            worker_threads: 1,
        }
    }
}

impl SensorHostBudget {
    /// Validate memory ordering, CPU, storage and worker limits.
    pub fn validate(&self) -> Result<(), HostResourceError> {
        ensure((16..=4096).contains(&self.ram_target_mb), "sensor_ram_target_mb")?;
        ensure((self.ram_target_mb..=8192).contains(&self.ram_ceiling_mb), "sensor_ram_ceiling_mb")?;
        ensure((0.10..=16.0).contains(&self.cpu_cores), "sensor_cpu_cores")?;
        ensure((MIN_BLACKBOX_MIB..=MAX_BLACKBOX_MIB).contains(&self.blackbox_max_mib), "sensor_blackbox_max_mib")?;
        ensure((1..=8).contains(&self.worker_threads), "sensor_worker_threads")
    }

    /// Combined target in bytes, including collection helpers.
    pub fn ram_target_bytes(&self) -> u64 {
        u64::from(self.ram_target_mb) * 1_000_000
    }

    /// Combined ceiling in bytes, including collection helpers.
    pub fn ram_ceiling_bytes(&self) -> u64 {
        u64::from(self.ram_ceiling_mb) * 1_000_000
    }

    /// Convert MiB to bytes. Widening before multiplication fits even u32::MAX.
    pub fn blackbox_max_bytes(&self) -> u64 {
        u64::from(self.blackbox_max_mib) * 1_048_576
    }

    /// Render two separate snippets for a reviewed, single-sensor rollout.
    /// Bare memory values preserve decimal MB exactly. A small Black Box also
    /// needs a segment limit no larger than the box itself.
    pub fn render_sensor_config_snippet(&self, host_label: &str) -> Result<String, HostResourceError> {
        validate_host_id(host_label)?;
        self.validate()?;
        let bytes = self.blackbox_max_bytes();
        let segment = if self.blackbox_max_mib < DEFAULT_SEGMENT_MIB {
            format!("segment_max_bytes = {bytes}\n")
        } else {
            String::new()
        };
        let high = self.ram_target_bytes();
        let max = self.ram_ceiling_bytes();
        let quota = cpu_quota_percent(self.cpu_cores);
        Ok(format!(
            "# Sensor {host_label}. Attended rollout only. Record measured use and a receipt.\n\
             # Sensor TOML\n\
             [blackbox]\n\
             max_bytes = {bytes}\n\
             {segment}\n\
             # Separate systemd drop-in for this sensor\n\
             [Service]\n\
             MemoryHigh={high}\n\
             MemoryMax={max}\n\
             CPUQuota={quota}%\n"
        ))
    }
}

/// A host ID starts with an ASCII letter or digit, has at most 64 bytes and
/// allows only ASCII letters, digits, dots, underscores and hyphens. No "..".
pub fn validate_host_id(host_id: &str) -> Result<(), HostResourceError> {
    ensure(
        (1..=MAX_HOST_ID_BYTES).contains(&host_id.len())
            && host_id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
            && !host_id.contains("..")
            && host_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
        "invalid_resource_host_id",
    )
}

/// A complete versioned fleet plan. Overrides replace the entire default sensor budget.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostResourcesConfig {
    /// Must equal [HOST_RESOURCES_SCHEMA_VERSION].
    pub schema_version: u32,
    /// Manager or gateway capacity.
    pub program_host: ProgramHostResources,
    /// Budget for sensors with no override.
    pub sensor_defaults: SensorHostBudget,
    /// Named budgets, up to [MAX_SENSOR_OVERRIDES].
    pub sensors: BTreeMap<String, SensorHostBudget>,
}

impl Default for HostResourcesConfig {
    fn default() -> Self {
        Self {
            schema_version: HOST_RESOURCES_SCHEMA_VERSION,
            program_host: ProgramHostResources::default(),
            sensor_defaults: SensorHostBudget::default(),
            sensors: BTreeMap::new(),
        }
    }
}

impl HostResourcesConfig {
    /// Validate the entire plan, including every override key and value.
    pub fn validate(&self) -> Result<(), HostResourceError> {
        ensure(self.schema_version == HOST_RESOURCES_SCHEMA_VERSION, "host_resources_schema_version")?;
        ensure(self.sensors.len() <= MAX_SENSOR_OVERRIDES, "too_many_sensor_overrides")?;
        self.program_host.validate()?;
        self.sensor_defaults.validate()?;
        for (id, budget) in &self.sensors {
            validate_host_id(id)?;
            budget.validate()?;
        }
        Ok(())
    }

    /// Look up a sensor by its exact ID, falling back to the fleet default.
    pub fn effective_sensor_budget(&self, host_id: &str) -> &SensorHostBudget {
        self.sensors.get(host_id).unwrap_or(&self.sensor_defaults)
    }

    /// Add or replace an override. A failed update leaves the map unchanged.
    pub fn set_sensor_budget(&mut self, host_id: String, budget: SensorHostBudget) -> Result<(), HostResourceError> {
        validate_host_id(&host_id)?;
        budget.validate()?;
        let count = self.sensors.len();
        ensure(
            count < MAX_SENSOR_OVERRIDES || (count == MAX_SENSOR_OVERRIDES && self.sensors.contains_key(&host_id)),
            "too_many_sensor_overrides",
        )?;
        self.sensors.insert(host_id, budget);
        Ok(())
    }

    /// Remove an override, returning whether the sensor had one.
    pub fn remove_sensor_budget(&mut self, host_id: &str) -> bool {
        self.sensors.remove(host_id).is_some()
    }

    /// Validate before encoding with the crate's canonical JSON writer.
    pub fn to_canonical_json(&self) -> Result<Vec<u8>, HostResourceError> {
        self.validate()?;
        let bytes = canonical::to_vec_serialize(self).map_err(|e| Rejected::new(e.code()))?;
        ensure(bytes.len() <= MAX_HOST_RESOURCES_JSON_BYTES, "json_too_large")?;
        Ok(bytes)
    }

    /// Strictly parse a complete plan. Reject duplicate keys, unexpected or
    /// missing fields, malformed numbers, trailing data and any invalid budget.
    pub fn from_strict_json(bytes: &[u8]) -> Result<Self, HostResourceError> {
        const LIMITS: strict::Limits = strict::Limits {
            max_bytes: MAX_HOST_RESOURCES_JSON_BYTES,
            max_depth: 3,
            max_string_bytes: MAX_HOST_ID_BYTES,
            max_container_items: MAX_SENSOR_OVERRIDES,
            max_total_values: 2048,
            allow_floats: true,
        };
        let value = strict::parse(bytes, &LIMITS).map_err(|e| Rejected::new(e.kind.code()))?;
        // Serde also accepts structs as positional arrays and unit variants as
        // null-valued maps. Neither is a record in this version of the schema.
        ensure(plan_shape(&value), "invalid_schema")?;
        let plan: Self = crate::from_value(value).map_err(|e| Rejected::new(e.code()))?;
        plan.validate()?;
        Ok(plan)
    }
}

fn plan_shape(value: &Value) -> bool {
    match value {
        Value::Object(fields) => fields.values().all(plan_shape),
        Value::String(_) | Value::Number(_) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests;
