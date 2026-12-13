//! Severity (`intake.SEVERITIES`).

use serde::{Deserialize, Serialize};

/// Detector severity, ordered `Low < Medium < High < Critical`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// low
    Low,
    /// medium
    Medium,
    /// high
    High,
    /// critical
    Critical,
}

impl Severity {
    /// All values in order.
    pub const ALL: [Severity; 4] = [Severity::Low, Severity::Medium, Severity::High, Severity::Critical];

    /// Wazuh rule level 0..=15 to severity (`intake.normalize`: >=13 critical,
    /// >=10 high, >=5 medium, else low). `None` outside 0..=15.
    pub fn from_wazuh_level(level: i64) -> Option<Severity> {
        match level {
            13..=15 => Some(Severity::Critical),
            10..=12 => Some(Severity::High),
            5..=9 => Some(Severity::Medium),
            0..=4 => Some(Severity::Low),
            _ => None,
        }
    }

    /// Parse the lowercase name.
    pub fn parse(s: &str) -> Option<Severity> {
        match s {
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }

    /// Lowercase name.
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    /// Base priority score (`intake.priority`: 25/50/75/95).
    pub fn priority_base(self) -> u8 {
        match self {
            Severity::Low => 25,
            Severity::Medium => 50,
            Severity::High => 75,
            Severity::Critical => 95,
        }
    }

    /// High or critical (urgent lane, phone notification eligibility).
    pub fn is_urgent(self) -> bool {
        self >= Severity::High
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
