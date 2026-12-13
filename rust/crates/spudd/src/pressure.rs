//! Host pressure (PSI): step back from reading when the machine is struggling.
use crate::{Error, Result};
use std::{
    io::Read,
    path::{Path, PathBuf},
};

const READ_INTERVAL_SECONDS: f64 = 10.0;
const MAX_PSI_BYTES: usize = 4096;
const RESUME_FRACTION: f64 = 0.8;

/// Whole-percent thresholds (1..=100). A field that is unset is not checked.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PressureLimits {
    pub cpu: Option<u8>,
    pub memory: Option<u8>,
    pub io: Option<u8>,
}

impl PressureLimits {
    pub fn any_set(&self) -> bool {
        self.cpu.is_some() || self.memory.is_some() || self.io.is_some()
    }

    pub fn validate(&self) -> Result<()> {
        for value in [self.cpu, self.memory, self.io].into_iter().flatten() {
            if !(1..=100).contains(&value) {
                return Err(Error::new("pressure_limit"));
            }
        }
        Ok(())
    }
}

/// When set, the manager may pause reading during host pressure.
#[derive(Clone, Debug)]
pub struct PressureSettings {
    pub limits: PressureLimits,
    /// Directory holding `cpu`, `memory` and `io` PSI files (tests use fixtures).
    pub proc_dir: PathBuf,
}

/// Tracks PSI reads and pause/resume with hysteresis.
#[derive(Clone, Debug)]
pub struct Monitor {
    limits: PressureLimits,
    proc_dir: PathBuf,
    last_read_at: f64,
    cpu: Option<f64>,
    memory: Option<f64>,
    io: Option<f64>,
    paused: bool,
    pauses: u64,
    paused_accounted: f64,
    paused_since: Option<f64>,
}

impl Monitor {
    pub fn configured(settings: &PressureSettings) -> Result<Self> {
        settings.limits.validate()?;
        Ok(Self {
            limits: settings.limits,
            proc_dir: settings.proc_dir.clone(),
            last_read_at: f64::NEG_INFINITY,
            cpu: None,
            memory: None,
            io: None,
            paused: false,
            pauses: 0,
            paused_accounted: 0.0,
            paused_since: None,
        })
    }

    pub fn update(&mut self, now: f64) {
        self.advance_accounted(now);
        // A last time ahead of `now` is a clock since set back: it holds nothing up.
        if (0.0..READ_INTERVAL_SECONDS).contains(&(now - self.last_read_at)) {
            return;
        }
        self.last_read_at = now;
        if self.limits.cpu.is_some() {
            self.cpu = read_avg60(&self.proc_dir.join("cpu"));
        }
        if self.limits.memory.is_some() {
            self.memory = read_avg60(&self.proc_dir.join("memory"));
        }
        if self.limits.io.is_some() {
            self.io = read_avg60(&self.proc_dir.join("io"));
        }
        if self.paused {
            if self.below_resume_threshold() {
                self.paused = false;
                self.paused_since = None;
            }
        } else if self.at_or_above_pause_threshold() {
            self.paused = true;
            self.pauses = self.pauses.saturating_add(1);
            self.paused_since = Some(now);
        }
    }

    pub fn paused_now(&self) -> bool {
        self.paused
    }

    pub fn health_object(&self, now: f64) -> serde_json::Value {
        let paused_seconds = self.paused_seconds_total(now);
        serde_json::json!({
            "enabled": true,
            "cpu": metric_json(self.cpu),
            "memory": metric_json(self.memory),
            "io": metric_json(self.io),
            "limits": {
                "cpu": self.limits.cpu,
                "memory": self.limits.memory,
                "io": self.limits.io,
            },
            "paused_now": self.paused,
            "pauses": self.pauses,
            "paused_seconds": paused_seconds,
            // When the pause going on now began (null when not paused): how long it has lasted.
            "paused_since": self.paused_since,
        })
    }

    fn paused_seconds_total(&self, now: f64) -> u64 {
        let mut total = self.paused_accounted;
        if let Some(since) = self.paused_since {
            total += (now - since).max(0.0);
        }
        total.floor() as u64
    }

    fn advance_accounted(&mut self, now: f64) {
        if let Some(since) = self.paused_since
            && now > since
        {
            self.paused_accounted += now - since;
            self.paused_since = Some(now);
        }
    }

    fn at_or_above_pause_threshold(&self) -> bool {
        checks_over_limit(
            [(self.limits.cpu, self.cpu), (self.limits.memory, self.memory), (self.limits.io, self.io)],
            |limit, value| value >= f64::from(limit),
        )
    }

    fn below_resume_threshold(&self) -> bool {
        checks_resume(
            [(self.limits.cpu, self.cpu), (self.limits.memory, self.memory), (self.limits.io, self.io)],
            |limit, value| value < f64::from(limit) * RESUME_FRACTION,
        )
    }
}

fn metric_json(value: Option<f64>) -> serde_json::Value {
    match value {
        Some(v) if v.is_finite() => serde_json::json!(v),
        _ => serde_json::Value::Null,
    }
}

fn checks_over_limit(checks: [(Option<u8>, Option<f64>); 3], over: impl Fn(u8, f64) -> bool) -> bool {
    for (limit, value) in checks {
        if let (Some(lim), Some(v)) = (limit, value)
            && over(lim, v)
        {
            return true;
        }
    }
    false
}

fn checks_resume(checks: [(Option<u8>, Option<f64>); 3], under: impl Fn(u8, f64) -> bool) -> bool {
    for (limit, value) in checks {
        if let Some(lim) = limit {
            match value {
                Some(v) if under(lim, v) => {}
                _ => return false,
            }
        }
    }
    true
}

/// Parses the `some avg60=` value from a PSI file (real format includes `full` lines too).
pub fn parse_psi_some_avg60(content: &str) -> Option<f64> {
    for line in content.lines() {
        let line = line.trim();
        if !line.starts_with("some ") {
            continue;
        }
        for token in line.split_whitespace().skip(1) {
            if let Some(rest) = token.strip_prefix("avg60=") {
                return rest
                    .parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite() && *v >= 0.0 && *v <= 100.0);
            }
        }
    }
    None
}

fn read_avg60(path: &Path) -> Option<f64> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
        let n = file.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        if buf.len().saturating_add(n) > MAX_PSI_BYTES {
            return None;
        }
        if let Some(slice) = chunk.get(..n) {
            buf.extend_from_slice(slice);
        }
    }
    let text = std::str::from_utf8(&buf).ok()?;
    parse_psi_some_avg60(text)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_psi_shape_with_some_and_full_lines() {
        let sample = "some avg10=1.23 avg60=4.56 avg300=0.10 total=12345\n\
                      full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";
        assert_eq!(parse_psi_some_avg60(sample), Some(4.56));
    }
    #[test]
    fn a_clock_set_back_does_not_stop_the_readings() {
        let dir = tempfile::tempdir().unwrap();
        let limits = PressureLimits { cpu: Some(50), ..Default::default() };
        let mut monitor = Monitor::configured(&PressureSettings { limits, proc_dir: dir.path().to_path_buf() }).unwrap();
        let write = |avg| std::fs::write(dir.path().join("cpu"), format!("some avg10=0.00 avg60={avg} avg300=0.00 total=0\n")).unwrap();
        for (now, avg, paused) in [(100_000.0, "90.00", true), (1_000.0, "1.00", false), (1_001.0, "90.00", false)] {
            write(avg);
            monitor.update(now);
            assert_eq!(monitor.paused_now(), paused, "{now}");
        }
    }

    #[test]
    fn garbage_and_empty_are_unknown() {
        assert_eq!(parse_psi_some_avg60(""), None);
        assert_eq!(parse_psi_some_avg60("not pressure\n"), None);
    }
}
