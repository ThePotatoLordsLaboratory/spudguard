//! A deterministic simulated host for tests (and for integration tests in other
//! crates on Day 2). Systemd units, jobs, timers and drop-ins are simulated on a
//! virtual clock; symlink swaps, staging and inventories use the real filesystem
//! (tests point them at private temp directories). Every effect is logged in order.

use crate::error::{Result, ensure, rej};
use crate::inventory::Inventory;
use crate::runner::{CommandOutput, CommandSpec, Mode, Runner, UnitName, UnitStatus, UnitVerb};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Simulated unit behaviour.
#[derive(Clone, Debug)]
pub struct SimUnit {
    /// Current status.
    pub status: UnitStatus,
    /// Virtual ms a stop takes; `None` = never finishes (a hung drain).
    pub stop_delay_ms: Option<u64>,
    /// Virtual ms a start takes.
    pub start_delay_ms: u64,
    /// Start fails while the release link points at this target.
    pub fail_start_on_target: Option<PathBuf>,
    /// Main process dies `crash_after_ms` after starting on this target (settle check).
    pub crash_on_target: Option<(PathBuf, u64)>,
    pending: Option<(UnitVerb, u64)>,
    started_at: u64,
}

impl SimUnit {
    /// A running unit with the given PID.
    pub fn running(pid: u32) -> Self {
        SimUnit {
            status: UnitStatus {
                load_state: "loaded".into(),
                active_state: "active".into(),
                sub_state: "running".into(),
                main_pid: pid,
                tasks_current: Some(1),
                n_restarts: 0,
            },
            stop_delay_ms: Some(1_000),
            start_delay_ms: 200,
            fail_start_on_target: None,
            crash_on_target: None,
            pending: None,
            started_at: 0,
        }
    }
}

type HealthHandler = Box<dyn FnMut(&Path, f64) -> Result<spud_proto::Value>>;

type CommandHandler = Box<dyn FnMut(&CommandSpec) -> CommandOutput>;

/// The simulated host.
pub struct FakeRunner {
    /// Virtual monotonic clock (ms).
    pub clock_ms: u64,
    /// Wall clock at `clock_ms == 0`.
    pub wall_base: f64,
    /// Units.
    pub units: BTreeMap<UnitName, SimUnit>,
    /// Result of `units_referencing`.
    pub referencing: Vec<UnitName>,
    /// Installed runtime drop-ins.
    pub dropins: BTreeMap<(UnitName, String), String>,
    /// Armed dead-man timers (service unit name → argv).
    pub armed: BTreeMap<UnitName, Vec<String>>,
    /// Effect log, in order.
    pub log: Vec<String>,
    /// Commands run.
    pub commands: Vec<CommandSpec>,
    /// The release symlink the simulated units run from.
    pub link: Option<PathBuf>,
    /// Make the next swap fail.
    pub fail_swap: bool,
    /// Make disarming fail.
    pub fail_disarm: bool,
    /// `daemon-reload` calls.
    pub reloads: u32,
    handler: Option<CommandHandler>,
    health_handler: Option<HealthHandler>,
    next_pid: u32,
}

impl Default for FakeRunner {
    fn default() -> Self {
        FakeRunner {
            clock_ms: 0,
            wall_base: 1_793_000_000.0,
            units: BTreeMap::new(),
            referencing: Vec::new(),
            dropins: BTreeMap::new(),
            armed: BTreeMap::new(),
            log: Vec::new(),
            commands: Vec::new(),
            link: None,
            fail_swap: false,
            fail_disarm: false,
            reloads: 0,
            handler: None,
            health_handler: None,
            next_pid: 5_000,
        }
    }
}

impl FakeRunner {
    /// New host.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a running unit.
    pub fn add_unit(&mut self, name: &str, unit: SimUnit) -> Result<UnitName> {
        let n = UnitName::parse(name)?;
        self.units.insert(n.clone(), unit);
        Ok(n)
    }

    /// Mutable access to a unit.
    pub fn unit_mut(&mut self, name: &str) -> Option<&mut SimUnit> {
        let n = UnitName::parse(name).ok()?;
        self.units.get_mut(&n)
    }

    /// Install a command handler (default: every command succeeds with empty output).
    pub fn on_command(&mut self, f: impl FnMut(&CommandSpec) -> CommandOutput + 'static) {
        self.handler = Some(Box::new(f));
    }

    /// Supply deterministic health publications on the virtual clock.
    pub fn on_health(&mut self, f: impl FnMut(&Path, f64) -> Result<spud_proto::Value> + 'static) {
        self.health_handler = Some(Box::new(f));
    }

    /// Effects matching a prefix.
    pub fn log_matching(&self, prefix: &str) -> Vec<&str> {
        self.log.iter().filter(|l| l.starts_with(prefix)).map(String::as_str).collect()
    }

    fn current_target(&self) -> Option<PathBuf> {
        self.link.as_ref().and_then(|l| std::fs::read_link(l).ok())
    }

    fn advance_units(&mut self) {
        let now = self.clock_ms;
        let target = self.current_target();
        let mut next_pid = self.next_pid;
        for u in self.units.values_mut() {
            if let Some((verb, due)) = u.pending
                && now >= due
            {
                u.pending = None;
                match verb {
                    UnitVerb::Stop => {
                        u.status.active_state = "inactive".into();
                        u.status.sub_state = "dead".into();
                        u.status.main_pid = 0;
                        u.status.tasks_current = Some(0);
                    }
                    UnitVerb::Start => {
                        let fail = u.fail_start_on_target.is_some() && u.fail_start_on_target == target;
                        if fail {
                            u.status.active_state = "failed".into();
                            u.status.sub_state = "failed".into();
                            u.status.main_pid = 0;
                            u.status.tasks_current = Some(0);
                        } else {
                            next_pid = next_pid.saturating_add(1);
                            u.status.active_state = "active".into();
                            u.status.sub_state = "running".into();
                            u.status.main_pid = next_pid;
                            u.status.tasks_current = Some(1);
                            u.started_at = now;
                        }
                    }
                }
            }
            if let Some((t, after)) = &u.crash_on_target
                && Some(t) == target.as_ref()
                && u.status.active_state == "active"
                && u.pending.is_none()
                && now >= u.started_at.saturating_add(*after)
            {
                // Restart=on-failure: a new PID and a restart count.
                next_pid = next_pid.saturating_add(1);
                u.status.main_pid = next_pid;
                u.status.n_restarts = u.status.n_restarts.saturating_add(1);
                u.started_at = now;
            }
        }
        self.next_pid = next_pid;
    }
}

impl Runner for FakeRunner {
    fn health_record(&mut self, file: &Path, _user: &str) -> Result<spud_proto::Value> {
        let now = self.now_unix();
        match &mut self.health_handler {
            Some(h) => h(file, now),
            None => crate::release_cli::read_health(file),
        }
    }
    fn mode(&self) -> Mode {
        Mode::Apply
    }
    fn now_unix(&self) -> f64 {
        self.wall_base + self.clock_ms as f64 / 1000.0
    }
    fn monotonic_ms(&self) -> u64 {
        self.clock_ms
    }
    fn sleep_ms(&mut self, ms: u64) {
        self.clock_ms = self.clock_ms.saturating_add(ms);
        self.advance_units();
    }
    fn unit_status(&mut self, unit: &UnitName) -> Result<UnitStatus> {
        self.advance_units();
        if let Some(stem) = unit.as_str().strip_suffix(".timer") {
            let svc = UnitName::parse(&format!("{stem}.service"))?;
            let active = self.armed.contains_key(&svc);
            return Ok(UnitStatus {
                load_state: if active { "loaded".into() } else { "not-found".into() },
                active_state: if active { "active".into() } else { "inactive".into() },
                sub_state: if active { "waiting".into() } else { "dead".into() },
                ..UnitStatus::default()
            });
        }
        match self.units.get(unit) {
            Some(u) => Ok(u.status.clone()),
            None => Ok(UnitStatus {
                load_state: "not-found".into(),
                active_state: "inactive".into(),
                sub_state: "dead".into(),
                ..UnitStatus::default()
            }),
        }
    }
    fn unit_job(&mut self, verb: UnitVerb, unit: &UnitName) -> Result<()> {
        self.advance_units();
        self.log.push(format!("{} {}", if verb == UnitVerb::Stop { "stop" } else { "start" }, unit));
        let now = self.clock_ms;
        let u = self.units.get_mut(unit).ok_or_else(|| rej("unit_not_found"))?;
        match verb {
            UnitVerb::Stop => {
                if u.status.active_state == "inactive" || u.status.active_state == "failed" {
                    return Ok(());
                }
                u.status.active_state = "deactivating".into();
                u.status.sub_state = "stop-sigterm".into();
                u.pending = u.stop_delay_ms.map(|d| (UnitVerb::Stop, now.saturating_add(d)));
            }
            UnitVerb::Start => {
                if u.status.active_state == "active" {
                    return Ok(());
                }
                if u.status.active_state == "deactivating" && u.pending.is_none() {
                    return Ok(()); // queued behind a hung stop
                }
                u.status.active_state = "activating".into();
                u.status.sub_state = "start".into();
                u.pending = Some((UnitVerb::Start, now.saturating_add(u.start_delay_ms)));
            }
        }
        Ok(())
    }
    fn daemon_reload(&mut self) -> Result<()> {
        self.reloads = self.reloads.saturating_add(1);
        self.log.push("daemon-reload".into());
        Ok(())
    }
    fn units_referencing(&mut self, _needles: &[String]) -> Result<Vec<UnitName>> {
        Ok(self.referencing.clone())
    }
    fn put_runtime_dropin(&mut self, unit: &UnitName, name: &str, body: &str) -> Result<()> {
        let key = (unit.clone(), name.to_owned());
        ensure(!self.dropins.contains_key(&key), "dropin_exists")?;
        self.log.push(format!("dropin+ {unit}"));
        self.dropins.insert(key, body.to_owned());
        Ok(())
    }
    fn remove_runtime_dropin(&mut self, unit: &UnitName, name: &str) -> Result<()> {
        self.log.push(format!("dropin- {unit}"));
        self.dropins.remove(&(unit.clone(), name.to_owned()));
        Ok(())
    }
    fn read_link(&mut self, link: &Path) -> Result<Option<PathBuf>> {
        crate::fsops::read_link(link)
    }
    fn swap_symlink(&mut self, link: &Path, target: &Path) -> Result<()> {
        if self.fail_swap {
            self.fail_swap = false;
            return Err(rej("symlink_swap_failed"));
        }
        self.log.push(format!("swap {}", target.display()));
        crate::fsops::swap_symlink(link, target)
    }
    fn stage_tree(&mut self, src: &Path, inv: &Inventory, dest: &Path) -> Result<()> {
        self.log.push(format!("stage {}", dest.display()));
        crate::fsops::stage_tree(src, inv, dest)
    }
    fn inventory(&mut self, root: &Path, strict: bool) -> Result<Inventory> {
        crate::inventory::inventory(root, &crate::inventory::InventoryLimits::default_for(strict))
    }
    fn run(&mut self, spec: &CommandSpec) -> Result<CommandOutput> {
        spec.validate()?;
        self.log.push(format!("run {}", spec.argv().join(" ")));
        self.commands.push(spec.clone());
        let out = match self.handler.as_mut() {
            Some(h) => h(spec),
            None => CommandOutput { status: Some(0), ..CommandOutput::default() },
        };
        self.clock_ms = self.clock_ms.saturating_add(out.elapsed_ms);
        self.advance_units();
        Ok(out)
    }
    fn arm_deadman(&mut self, unit: &UnitName, delay_secs: u64, argv: &[String]) -> Result<()> {
        crate::runner::deadman_spec(unit, delay_secs, argv)?;
        self.log.push(format!("arm {unit}"));
        self.armed.insert(unit.clone(), argv.to_vec());
        Ok(())
    }
    fn disarm_deadman(&mut self, unit: &UnitName) -> Result<()> {
        if self.fail_disarm {
            return Err(rej("deadman_disarm_failed"));
        }
        self.log.push(format!("disarm {unit}"));
        self.armed.remove(unit);
        Ok(())
    }
}

/// Units in `names` that are currently active, for assertions.
pub fn active_units(r: &FakeRunner) -> BTreeSet<String> {
    r.units.iter().filter(|(_, u)| u.status.active_state == "active").map(|(n, _)| n.as_str().to_owned()).collect()
}
