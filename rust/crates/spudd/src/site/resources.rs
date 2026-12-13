//! Startup settings and operator plans. Environment values affect the process
//! only. They are never copied into a saved plan by an unrelated sensor edit.

use super::SiteConfig;
use crate::{Error, Result};
use spud_proto::host_resources::{HostResourcesConfig, ProgramHostResources, ResourcePreset, ThreadMode};
use std::path::Path;
use tokio::runtime::{Builder, Runtime};

impl SiteConfig {
    /// A saved, complete plan replaces the site plan. Only absence selects the fallback.
    pub fn resource_plan(&self, state: &Path) -> Result<HostResourcesConfig> {
        Ok(spud_store::load_host_resources(&state.join(spud_store::HOST_RESOURCES_FILENAME))?
            .unwrap_or_else(|| self.host_resources().cloned().unwrap_or_default()))
    }

    /// Program settings in force for a process starting now.
    pub fn program_resources(&self, state: &Path) -> Result<ProgramHostResources> {
        with_environment(self.resource_plan(state)?.program_host)
    }
}

/// Resolve the current process environment without mutating the saved plan.
pub fn with_environment(plan: ProgramHostResources) -> Result<ProgramHostResources> {
    let get = |key| match std::env::var(key) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(Error::new("resource_environment_invalid")),
    };
    overrides(plan, get("SPUDD_WORKER_THREADS")?.as_deref(), get("SPUDD_MEMORY_BUDGET_MIB")?.as_deref())
}

fn overrides(
    mut plan: ProgramHostResources,
    threads: Option<&str>,
    memory: Option<&str>,
) -> Result<ProgramHostResources> {
    let before = plan;
    if let Some(value) = threads {
        let mode = value.parse::<ThreadMode>().map_err(|e| Error::new(e.code()))?;
        // The generated drop-in spells Single as "1". Preserve its original preset.
        if !(plan.threads == ThreadMode::Single && mode == ThreadMode::Fixed(1)) {
            plan.threads = mode;
        }
    }
    if let Some(value) = memory {
        plan.memory_budget_mib = value
            .parse()
            .ok()
            .filter(|_| value.len() <= 5 && value.bytes().all(|b| b.is_ascii_digit()))
            .ok_or(Error::new("program_memory_budget_mib"))?;
    }
    plan.validate().map_err(|e| Error::new(e.code()))?;
    if plan != before {
        plan.preset = ResourcePreset::Custom;
    }
    Ok(plan)
}

pub(crate) fn available_workers() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from)
}

/// Shared by the live manager and gateway. The single-worker path has no worker pool.
pub fn build_spudd_runtime(plan: &ProgramHostResources) -> Result<Runtime> {
    build_for(plan, available_workers())
}

fn build_for(plan: &ProgramHostResources, available: usize) -> Result<Runtime> {
    plan.validate().map_err(|e| Error::new(e.code()))?;
    let mut builder = if plan.use_multi_thread(available) {
        let mut pool = Builder::new_multi_thread();
        pool.worker_threads(plan.resolve_worker_threads(available));
        pool
    } else {
        Builder::new_current_thread()
    };
    Ok(builder.max_blocking_threads(usize::from(plan.max_blocking_threads)).enable_all().build()?)
}

/// Keep the original follower bounds on a lightweight installation. Other
/// profiles can reduce a batch but cannot exceed the follower's safety limit.
pub(crate) fn ingest_limit(plan: &ProgramHostResources) -> usize {
    if plan.preset == ResourcePreset::Lightweight {
        crate::follow::MAX_BATCH_LINES
    } else {
        plan.ingest_batch_limit().min(crate::follow::MAX_BATCH_LINES)
    }
}

/// Only constant-size, non-identifying settings belong in health. The resource
/// ceiling never widens the independent single-flight model review policy.
pub(crate) fn host_health(plan: &ProgramHostResources, workers: usize) -> serde_json::Value {
    serde_json::json!({
        "preset": plan.preset,
        "threads": plan.threads,
        "worker_threads": workers,
        "multi_thread": workers > 1,
        "max_blocking_threads": plan.max_blocking_threads,
        "memory_budget_mib": plan.memory_budget_mib,
        "cpu_cores": plan.cpu_cores,
        "sqlite_cache_kib": plan.sqlite_cache_size_kib(),
        "max_concurrent_ai_reviews": plan.max_concurrent_ai_reviews_for(workers),
        "ingest_batch_limit": ingest_limit(plan),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tokio::runtime::RuntimeFlavor;

    #[test]
    fn runtime_selects_single_or_multi_and_uses_resolved_worker_count() {
        for (threads, available, n) in [
            (ThreadMode::Single, 4, 1),
            (ThreadMode::Auto, 0, 1),
            (ThreadMode::Auto, 1, 1),
            (ThreadMode::Auto, 3, 3),
            (ThreadMode::Fixed(1), 8, 1),
            (ThreadMode::Fixed(2), 1, 2),
        ] {
            let plan = ProgramHostResources { threads, ..Default::default() };
            let rt = build_for(&plan, available).unwrap();
            let flavor = if n == 1 { RuntimeFlavor::CurrentThread } else { RuntimeFlavor::MultiThread };
            assert_eq!(rt.handle().runtime_flavor(), flavor);
            assert_eq!(rt.metrics().num_workers(), n);
        }
        let bad = ProgramHostResources { max_blocking_threads: 0, ..Default::default() };
        assert_eq!(build_spudd_runtime(&bad).unwrap_err().code(), "program_blocking_threads");
    }

    #[test]
    fn resource_cache_applies_only_to_the_hot_connection_and_preserves_durability() {
        let state = tempfile::Builder::new()
            .prefix("shadow-manager-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        for plan in [ProgramHostResources::default(), ProgramHostResources::from_preset(ResourcePreset::Balanced)] {
            let manager = crate::runtime::Manager::open_shadow_live_with_admission(
                state.path(),
                spud_detect::Config::default(),
                false,
                None,
                Some(plan.sqlite_cache_size_kib()),
            )
            .unwrap();
            let db = manager.queue.0.db().conn();
            let cache: i64 = db.query_row("PRAGMA cache_size", [], |r| r.get(0)).unwrap();
            let sync: i64 = db.query_row("PRAGMA synchronous", [], |r| r.get(0)).unwrap();
            let journal: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0)).unwrap();
            assert_eq!(cache, -i64::from(plan.sqlite_cache_size_kib()));
            assert_eq!(sync, 2);
            assert_eq!(journal, "delete");
        }
    }

    #[test]
    fn a_saved_plan_never_permits_adopting_an_unmarked_queue() {
        let state = tempfile::Builder::new()
            .prefix("shadow-manager-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = state.path().join(spud_store::HOST_RESOURCES_FILENAME);
        spud_store::save_host_resources(&path, &HostResourcesConfig::default()).unwrap();
        let other = state.path().join("shadow-queue.sqlite");
        spud_store::fs::write_private_file_atomic(&other, b"existing").unwrap();
        let error =
            crate::runtime::Manager::open_shadow_live(state.path(), spud_detect::Config::default()).err().unwrap();
        assert_eq!(error.code(), "existing_state_refused");
        assert!(!state.path().join("SHADOW-LIVE").exists());
        assert_eq!(std::fs::read(other).unwrap(), b"existing");
        assert_eq!(spud_store::load_host_resources(&path).unwrap(), Some(HostResourcesConfig::default()));
    }

    #[test]
    fn environment_is_bounded_and_preserves_dropin_round_trip() {
        let default = ProgramHostResources::default();
        assert_eq!(overrides(default, None, None).unwrap(), default);
        assert_eq!(overrides(default, Some("1"), Some("256")).unwrap(), default);
        for threads in ["single", "auto", "1", "64"] {
            for memory in ["128", "65536"] {
                let plan = overrides(default, Some(threads), Some(memory)).unwrap();
                assert_eq!(plan.preset, ResourcePreset::Custom);
                assert_eq!(plan.memory_budget_mib.to_string(), memory);
            }
        }
        for bad in ["0", "65", "max", "", "-1"] {
            assert_eq!(overrides(default, Some(bad), None).unwrap_err().code(), "program_worker_threads");
        }
        for bad in ["127", "65537", "max", "", "+256", "128.0"] {
            assert_eq!(overrides(default, None, Some(bad)).unwrap_err().code(), "program_memory_budget_mib");
        }
        assert_eq!(ingest_limit(&default), crate::follow::MAX_BATCH_LINES);
        assert_eq!(ingest_limit(&overrides(default, None, Some("128")).unwrap()), 64);
        assert_eq!(ingest_limit(&overrides(default, None, Some("65536")).unwrap()), crate::follow::MAX_BATCH_LINES);
    }

    #[test]
    fn resource_plan_uses_site_then_private_state_and_rejects_corruption() {
        let dir = tempfile::Builder::new().permissions(std::fs::Permissions::from_mode(0o700)).tempdir().unwrap();
        let state = dir.path();
        let site = SiteConfig::unconfigured();
        assert!(site.host_resources().is_none());
        assert_eq!(site.resource_plan(state).unwrap(), HostResourcesConfig::default());
        let text = super::super::testing::EXAMPLE_TOML
            .split_once("# BEGIN host resources example\n")
            .unwrap()
            .1
            .split_once("# END host resources example")
            .unwrap()
            .0
            .lines()
            .map(|line| line.strip_prefix("# ").unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        let text = format!("schema = 1\n{text}");
        let loaded = SiteConfig::from_toml_str(&text).unwrap();
        assert_eq!(loaded.host_resources(), Some(&HostResourcesConfig::default()));
        let custom = text.replace("threads = \"single\"", "threads = { fixed = 3 }").replace("256", "1024");
        let site = SiteConfig::from_toml_str(&custom).unwrap();
        assert_eq!(site.resource_plan(state).unwrap().program_host.threads, ThreadMode::Fixed(3));
        assert!(SiteConfig::from_toml_str(&text.replace("32 ", "41 ")).is_err());
        assert!(SiteConfig::from_toml_str(&text.replace("256", "12")).is_err());
        let path = state.join(spud_store::HOST_RESOURCES_FILENAME);
        let saved = HostResourcesConfig {
            program_host: ProgramHostResources::from_preset(ResourcePreset::Balanced),
            ..Default::default()
        };
        spud_store::save_host_resources(&path, &saved).unwrap();
        assert_eq!(site.resource_plan(state).unwrap(), saved);
        spud_store::fs::write_private_file_atomic(&path, b"{").unwrap();
        assert!(site.resource_plan(state).is_err());
        assert!(site.program_resources(state).is_err());
    }
}
