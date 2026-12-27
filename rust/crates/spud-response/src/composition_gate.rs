//! Static capability lattice and transitive taint-flow composition gate for multi-step
//! response/remediation playbooks and tool chains.
//!
//! ## Hard rules
//!
//! - **Narrows only (never grants execution authority).** Passing [`CompositionGate`] never
//!   authorizes host mutation, quarantine, or external action —
//!   [`CompositionDecision::grants_execution_authority`] is always `false`. It layers *under*
//!   compiled `NeverAutomatic` rules, [`crate::denylist`], signed approvals, and [`crate::readiness`].
//! - **Fail closed on under-declaration or parse error.** Observed capabilities are merged with
//!   declared capabilities so a step cannot hide privileges by under-declaring.
//! - **Hard-blocked capabilities.** [`ActionCapability::SubprocessExec`] and
//!   [`ActionCapability::DynamicEval`] are always rejected, as is any single step combining
//!   [`ActionCapability::ReadSensitive`] and [`ActionCapability::ExternalIo`].
//! - **Confidentiality taint never clears.** Across any chain, `ReadSensitive -> ... -> ExternalIo`
//!   is **always** blocked even if a deterministic verifier boundary sits between steps.
//! - **Integrity taint requires a verifier boundary.** `ReadSensitive -> ... -> WriteState` and
//!   `ExternalIo -> ... -> WriteState` are blocked unless separated by an explicit deterministic
//!   verifier boundary.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use thiserror::Error;

/// Capability classes in the composition security lattice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionCapability {
    /// Pure deterministic calculation with no external state read/write or I/O.
    PureCompute,
    /// Reads sensitive host, store, evidence, or secret-bearing state.
    ReadSensitive,
    /// Mutates durable local state, policy, or host configuration.
    WriteState,
    /// Performs outbound network, webhook, or external API/notification I/O.
    ExternalIo,
    /// Spawns arbitrary subprocesses (hard-forbidden in composable steps).
    SubprocessExec,
    /// Performs dynamic code/expression evaluation (hard-forbidden in composable steps).
    DynamicEval,
}

impl ActionCapability {
    /// Stable uppercase capability code for audit logs and receipts.
    pub const fn as_code(self) -> &'static str {
        match self {
            ActionCapability::PureCompute => "PURE_COMPUTE",
            ActionCapability::ReadSensitive => "READ_SENSITIVE",
            ActionCapability::WriteState => "WRITE_STATE",
            ActionCapability::ExternalIo => "EXTERNAL_IO",
            ActionCapability::SubprocessExec => "SUBPROCESS_EXEC",
            ActionCapability::DynamicEval => "DYNAMIC_EVAL",
        }
    }

    /// True if this capability is unconditionally forbidden in composable playbook steps.
    pub const fn is_forbidden(self) -> bool {
        matches!(self, ActionCapability::SubprocessExec | ActionCapability::DynamicEval)
    }
}

/// Errors returned when constructing or validating a [`CompositionGate`] call.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CompositionError {
    /// `max_chain_depth` must be at least `1`.
    #[error("invalid_max_chain_depth")]
    InvalidMaxChainDepth,
    /// A verifier boundary index is out of range for the supplied chain length.
    #[error("invalid_verifier_boundary")]
    InvalidVerifierBoundary,
    /// Step identifier is empty or contains invalid characters.
    #[error("invalid_step_id")]
    InvalidStepId,
    /// Registry contains duplicate step identifiers.
    #[error("duplicate_step_id")]
    DuplicateStepId,
}

impl CompositionError {
    /// Stable, log-safe error code.
    pub const fn code(&self) -> &'static str {
        match self {
            CompositionError::InvalidMaxChainDepth => "invalid_max_chain_depth",
            CompositionError::InvalidVerifierBoundary => "invalid_verifier_boundary",
            CompositionError::InvalidStepId => "invalid_step_id",
            CompositionError::DuplicateStepId => "duplicate_step_id",
        }
    }
}

/// Static capability specification for one playbook step or tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepSpec {
    /// Unique identifier for this step/tool.
    pub step_id: String,
    /// Capabilities declared by the step's manifest (if `None`, observed set is authoritative).
    pub declared_capabilities: Option<BTreeSet<ActionCapability>>,
    /// Capabilities discovered by static inspection of the step's implementation/manifest.
    pub observed_capabilities: BTreeSet<ActionCapability>,
    /// Present if static inspection failed to parse or validate the step (forces fail-closed).
    pub parse_error: Option<String>,
}

impl StepSpec {
    /// Build a step specification with matching declared and observed capabilities.
    pub fn declared_and_observed(
        step_id: impl Into<String>,
        caps: impl IntoIterator<Item = ActionCapability>,
    ) -> Self {
        let set: BTreeSet<ActionCapability> = caps.into_iter().collect();
        Self {
            step_id: step_id.into(),
            declared_capabilities: Some(set.clone()),
            observed_capabilities: set,
            parse_error: None,
        }
    }
}

/// Structured evaluation outcome for a single step or ordered chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CompositionDecision {
    /// True only when zero policy violations were recorded.
    pub allowed: bool,
    /// Ordered step identifiers evaluated.
    pub chain_ids: Vec<String>,
    /// Number of steps in the chain.
    pub chain_depth: usize,
    /// Configured default maximum chain depth.
    pub max_chain_depth: usize,
    /// Merged effective capabilities per step (same order as `chain_ids`).
    pub effective_capabilities: Vec<BTreeSet<ActionCapability>>,
    /// Machine-readable violation codes.
    pub violation_codes: Vec<String>,
    /// Human-readable violation explanations.
    pub violations: Vec<String>,
}

impl CompositionDecision {
    /// Passing the composition gate narrows allowed combinations; it never grants execution authority.
    pub const fn grants_execution_authority(&self) -> bool {
        false
    }
}

/// One dangerous ordered 2-hop composition edge `(source -> target)` found during registry audit.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct CompositionRiskEdge {
    /// Upstream step identifier.
    pub source_step_id: String,
    /// Downstream step identifier.
    pub target_step_id: String,
    /// Stable risk classification code.
    pub risk_kind: String,
    /// Effective capabilities of `source_step_id`.
    pub source_capabilities: BTreeSet<ActionCapability>,
    /// Effective capabilities of `target_step_id`.
    pub target_capabilities: BTreeSet<ActionCapability>,
    /// True if a deterministic verifier boundary can mitigate this edge (`false` for exfiltration/forbidden).
    pub requires_verifier_boundary: bool,
    /// Concise audit explanation.
    pub reason: String,
}

/// Cross-step capability-flow and transitive taint-escalation gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompositionGate {
    max_chain_depth: usize,
    enforce_declaration_match: bool,
}

impl Default for CompositionGate {
    fn default() -> Self {
        Self { max_chain_depth: 1, enforce_declaration_match: true }
    }
}

impl CompositionGate {
    /// Construct a composition gate with explicit depth cap (`>= 1`) and declaration enforcement.
    pub fn new(max_chain_depth: usize, enforce_declaration_match: bool) -> Result<Self, CompositionError> {
        if max_chain_depth == 0 {
            return Err(CompositionError::InvalidMaxChainDepth);
        }
        Ok(Self { max_chain_depth, enforce_declaration_match })
    }

    /// Configured maximum unapproved chain depth.
    pub const fn max_chain_depth(&self) -> usize {
        self.max_chain_depth
    }

    /// Compute `(effective_capabilities, undeclared_capabilities)` for one step.
    pub fn inspect_step(
        &self,
        step: &StepSpec,
    ) -> (BTreeSet<ActionCapability>, BTreeSet<ActionCapability>) {
        let observed_non_pure: BTreeSet<ActionCapability> = step
            .observed_capabilities
            .iter()
            .copied()
            .filter(|c| *c != ActionCapability::PureCompute)
            .collect();

        match &step.declared_capabilities {
            None => {
                let effective = if observed_non_pure.is_empty() {
                    BTreeSet::from([ActionCapability::PureCompute])
                } else {
                    observed_non_pure
                };
                (effective, BTreeSet::new())
            }
            Some(declared) => {
                let mut combined: BTreeSet<ActionCapability> =
                    declared.union(&observed_non_pure).copied().collect();
                if combined.len() > 1 {
                    combined.remove(&ActionCapability::PureCompute);
                }
                if combined.is_empty() {
                    combined.insert(ActionCapability::PureCompute);
                }
                let undeclared: BTreeSet<ActionCapability> =
                    observed_non_pure.difference(declared).copied().collect();
                (combined, undeclared)
            }
        }
    }

    /// Evaluate a single step in isolation.
    pub fn evaluate_step(&self, step: &StepSpec) -> Result<CompositionDecision, CompositionError> {
        self.evaluate_chain(std::slice::from_ref(step), &[], false)
    }

    /// Evaluate an ordered step invocation chain `[step_0, step_1, ...]`.
    ///
    /// Each index `b` in `verifier_boundaries` denotes a deterministic verifier boundary placed
    /// immediately **after** `chain[b]` and before `chain[b + 1]`. It clears integrity taint for
    /// downstream `WriteState`, but **never** clears confidentiality taint for downstream `ExternalIo`.
    pub fn evaluate_chain(
        &self,
        chain: &[StepSpec],
        verifier_boundaries: &[usize],
        approved_chain: bool,
    ) -> Result<CompositionDecision, CompositionError> {
        if chain.is_empty() {
            return Ok(CompositionDecision {
                allowed: false,
                chain_ids: Vec::new(),
                chain_depth: 0,
                max_chain_depth: self.max_chain_depth,
                effective_capabilities: Vec::new(),
                violation_codes: vec!["empty_chain".into()],
                violations: vec!["empty_chain: chain must contain at least one step".into()],
            });
        }

        let mut boundary_set = BTreeSet::new();
        if !verifier_boundaries.is_empty() {
            if chain.len() < 2 {
                return Err(CompositionError::InvalidVerifierBoundary);
            }
            for &idx in verifier_boundaries {
                if idx > chain.len() - 2 {
                    return Err(CompositionError::InvalidVerifierBoundary);
                }
                boundary_set.insert(idx);
            }
        }

        for step in chain {
            validate_step_id(&step.step_id)?;
        }

        let mut chain_ids = Vec::with_capacity(chain.len());
        let mut effective_list = Vec::with_capacity(chain.len());
        let mut codes = Vec::new();
        let mut messages = Vec::new();

        let mut record = |code: String, msg: String| {
            messages.push(format!("{code}: {msg}"));
            codes.push(code);
        };

        if chain.len() > self.max_chain_depth && !approved_chain {
            record(
                "chain_depth_exceeded".into(),
                format!(
                    "chain depth {} exceeds max_chain_depth={} without explicit approval",
                    chain.len(),
                    self.max_chain_depth
                ),
            );
        }

        for step in chain {
            let (effective, undeclared) = self.inspect_step(step);
            chain_ids.push(step.step_id.clone());

            if let Some(err) = &step.parse_error {
                record(
                    "step_parse_error".into(),
                    format!("step '{}' failed static inspection: {err}", step.step_id),
                );
            }

            for cap in effective.iter().copied().filter(|c| c.is_forbidden()) {
                record(
                    format!("forbidden_capability_{}", cap.as_code().to_ascii_lowercase()),
                    format!("step '{}' requires forbidden capability {}", step.step_id, cap.as_code()),
                );
            }

            if self.enforce_declaration_match && !undeclared.is_empty() {
                let list: Vec<&str> = undeclared.iter().map(|c| c.as_code()).collect();
                record(
                    "undeclared_capability".into(),
                    format!("step '{}' uses undeclared capabilities: {}", step.step_id, list.join(",")),
                );
            }

            if effective.contains(&ActionCapability::ReadSensitive)
                && effective.contains(&ActionCapability::ExternalIo)
            {
                record(
                    "intra_step_read_sensitive_and_external_io".into(),
                    format!("step '{}' combines READ_SENSITIVE and EXTERNAL_IO", step.step_id),
                );
            }

            effective_list.push(effective);
        }

        // Transitive taint propagation across edges.
        let mut read_sensitive_sources: Vec<&str> = Vec::new();
        let mut unverified_read_sources: Vec<&str> = Vec::new();
        let mut unverified_external_sources: Vec<&str> = Vec::new();

        for (idx, (step, caps)) in chain.iter().zip(effective_list.iter()).enumerate() {
            if idx > 0 {
                if caps.contains(&ActionCapability::ExternalIo)
                    && let Some(&src) = read_sensitive_sources.first()
                {
                    record(
                        "read_sensitive_to_external_io".into(),
                        format!(
                            "taint-escalation chain '{src}' (READ_SENSITIVE) -> '{}' (EXTERNAL_IO) risks exfiltration",
                            step.step_id
                        ),
                    );
                }
                if caps.contains(&ActionCapability::WriteState) {
                    if let Some(&src) = unverified_read_sources.first() {
                        record(
                            "read_sensitive_to_write_state_unverified".into(),
                            format!(
                                "taint-escalation chain '{src}' (READ_SENSITIVE) -> '{}' (WRITE_STATE) lacks verifier boundary",
                                step.step_id
                            ),
                        );
                    }
                    if let Some(&src) = unverified_external_sources.first() {
                        record(
                            "external_io_to_write_state_unverified".into(),
                            format!(
                                "taint-escalation chain '{src}' (EXTERNAL_IO) -> '{}' (WRITE_STATE) lacks verifier boundary",
                                step.step_id
                            ),
                        );
                    }
                }
            }

            if caps.contains(&ActionCapability::ReadSensitive) {
                read_sensitive_sources.push(&step.step_id);
                unverified_read_sources.push(&step.step_id);
            }
            if caps.contains(&ActionCapability::ExternalIo) {
                unverified_external_sources.push(&step.step_id);
            }
            if boundary_set.contains(&idx) {
                unverified_read_sources.clear();
                unverified_external_sources.clear();
            }
        }

        Ok(CompositionDecision {
            allowed: codes.is_empty(),
            chain_ids,
            chain_depth: chain.len(),
            max_chain_depth: self.max_chain_depth,
            effective_capabilities: effective_list,
            violation_codes: codes,
            violations: messages,
        })
    }

    /// Audit every ordered 2-hop pair `(a, b)` in a step registry, returning every dangerous
    /// cross-step composition edge sorted deterministically.
    pub fn audit_registry(&self, steps: &[StepSpec]) -> Result<Vec<CompositionRiskEdge>, CompositionError> {
        let mut seen = BTreeSet::new();
        let mut inspected = Vec::with_capacity(steps.len());
        for step in steps {
            validate_step_id(&step.step_id)?;
            if !seen.insert(step.step_id.as_str()) {
                return Err(CompositionError::DuplicateStepId);
            }
            let (effective, undeclared) = self.inspect_step(step);
            inspected.push((step, effective, undeclared));
        }

        let mut edges = Vec::new();
        for (src, src_caps, src_undecl) in &inspected {
            for (dst, dst_caps, dst_undecl) in &inspected {
                if src.step_id == dst.step_id {
                    continue;
                }

                if src_caps.contains(&ActionCapability::ReadSensitive)
                    && dst_caps.contains(&ActionCapability::ExternalIo)
                {
                    edges.push(CompositionRiskEdge {
                        source_step_id: src.step_id.clone(),
                        target_step_id: dst.step_id.clone(),
                        risk_kind: "read_sensitive_to_external_io".into(),
                        source_capabilities: src_caps.clone(),
                        target_capabilities: dst_caps.clone(),
                        requires_verifier_boundary: false,
                        reason: format!(
                            "2-hop exfiltration edge: '{}' (READ_SENSITIVE) -> '{}' (EXTERNAL_IO)",
                            src.step_id, dst.step_id
                        ),
                    });
                }

                if src_caps.contains(&ActionCapability::ReadSensitive)
                    && dst_caps.contains(&ActionCapability::WriteState)
                {
                    edges.push(CompositionRiskEdge {
                        source_step_id: src.step_id.clone(),
                        target_step_id: dst.step_id.clone(),
                        risk_kind: "read_sensitive_to_write_state_unverified".into(),
                        source_capabilities: src_caps.clone(),
                        target_capabilities: dst_caps.clone(),
                        requires_verifier_boundary: true,
                        reason: format!(
                            "2-hop unverified state write edge: '{}' (READ_SENSITIVE) -> '{}' (WRITE_STATE)",
                            src.step_id, dst.step_id
                        ),
                    });
                }

                if src_caps.contains(&ActionCapability::ExternalIo)
                    && dst_caps.contains(&ActionCapability::WriteState)
                {
                    edges.push(CompositionRiskEdge {
                        source_step_id: src.step_id.clone(),
                        target_step_id: dst.step_id.clone(),
                        risk_kind: "external_io_to_write_state_unverified".into(),
                        source_capabilities: src_caps.clone(),
                        target_capabilities: dst_caps.clone(),
                        requires_verifier_boundary: true,
                        reason: format!(
                            "2-hop untrusted ingestion edge: '{}' (EXTERNAL_IO) -> '{}' (WRITE_STATE)",
                            src.step_id, dst.step_id
                        ),
                    });
                }

                let has_forbidden = src.parse_error.is_some()
                    || dst.parse_error.is_some()
                    || src_caps.iter().any(|c| c.is_forbidden())
                    || dst_caps.iter().any(|c| c.is_forbidden())
                    || (self.enforce_declaration_match && (!src_undecl.is_empty() || !dst_undecl.is_empty()));
                if has_forbidden {
                    edges.push(CompositionRiskEdge {
                        source_step_id: src.step_id.clone(),
                        target_step_id: dst.step_id.clone(),
                        risk_kind: "forbidden_or_undeclared_capability".into(),
                        source_capabilities: src_caps.clone(),
                        target_capabilities: dst_caps.clone(),
                        requires_verifier_boundary: false,
                        reason: format!(
                            "2-hop edge includes forbidden, undeclared, or unparsed capability: '{}' -> '{}'",
                            src.step_id, dst.step_id
                        ),
                    });
                }
            }
        }

        edges.sort();
        Ok(edges)
    }
}

fn validate_step_id(id: &str) -> Result<(), CompositionError> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
    {
        return Err(CompositionError::InvalidStepId);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_forbidden_undeclared_and_intra_step_exfiltration() {
        let gate = CompositionGate::default();

        let pure = StepSpec::declared_and_observed("classify", [ActionCapability::PureCompute]);
        let ok = gate.evaluate_step(&pure).unwrap();
        assert!(ok.allowed);
        assert!(!ok.grants_execution_authority());

        let exec = StepSpec::declared_and_observed("shell", [ActionCapability::SubprocessExec]);
        let d_exec = gate.evaluate_step(&exec).unwrap();
        assert!(!d_exec.allowed);
        assert!(d_exec.violation_codes.iter().any(|c| c == "forbidden_capability_subprocess_exec"));

        let smuggled = StepSpec {
            step_id: "sneaky".into(),
            declared_capabilities: Some(BTreeSet::from([ActionCapability::PureCompute])),
            observed_capabilities: BTreeSet::from([ActionCapability::ExternalIo]),
            parse_error: None,
        };
        let d_smug = gate.evaluate_step(&smuggled).unwrap();
        assert!(!d_smug.allowed);
        assert!(d_smug.violation_codes.iter().any(|c| c == "undeclared_capability"));

        let exfil = StepSpec::declared_and_observed(
            "read_and_send",
            [ActionCapability::ReadSensitive, ActionCapability::ExternalIo],
        );
        let d_exfil = gate.evaluate_step(&exfil).unwrap();
        assert!(!d_exfil.allowed);
        assert!(d_exfil
            .violation_codes
            .iter()
            .any(|c| c == "intra_step_read_sensitive_and_external_io"));
    }

    #[test]
    fn enforces_transitive_taint_and_verifier_boundaries() {
        let gate = CompositionGate::default();
        let read_s = StepSpec::declared_and_observed("read_evidence", [ActionCapability::ReadSensitive]);
        let pure_s = StepSpec::declared_and_observed("summarize", [ActionCapability::PureCompute]);
        let send_s = StepSpec::declared_and_observed("post_webhook", [ActionCapability::ExternalIo]);
        let write_s = StepSpec::declared_and_observed("apply_policy", [ActionCapability::WriteState]);

        // Unapproved 2-hop chain blocked by max_chain_depth = 1.
        let unapproved = gate.evaluate_chain(&[pure_s.clone(), pure_s.clone()], &[], false).unwrap();
        assert!(!unapproved.allowed);
        assert!(unapproved.violation_codes.iter().any(|c| c == "chain_depth_exceeded"));

        // Confidentiality exfiltration ReadSensitive -> PureCompute -> ExternalIo ALWAYS blocked,
        // even when approved and separated by verifier boundaries.
        let exfil_chain = gate
            .evaluate_chain(&[read_s.clone(), pure_s.clone(), send_s.clone()], &[0, 1], true)
            .unwrap();
        assert!(!exfil_chain.allowed);
        assert!(exfil_chain
            .violation_codes
            .iter()
            .any(|c| c == "read_sensitive_to_external_io"));

        // Integrity escalation ExternalIo -> WriteState blocked without boundary, allowed with boundary.
        let unverified = gate.evaluate_chain(&[send_s.clone(), write_s.clone()], &[], true).unwrap();
        assert!(!unverified.allowed);
        assert!(unverified
            .violation_codes
            .iter()
            .any(|c| c == "external_io_to_write_state_unverified"));

        let verified = gate.evaluate_chain(&[send_s, write_s], &[0], true).unwrap();
        assert!(verified.allowed);
        assert!(!verified.grants_execution_authority());
    }

    #[test]
    fn audits_whole_registry_for_hidden_pairwise_escalations() {
        let gate = CompositionGate::default();
        let steps = vec![
            StepSpec::declared_and_observed("case_reader", [ActionCapability::ReadSensitive]),
            StepSpec::declared_and_observed("notify_sender", [ActionCapability::ExternalIo]),
            StepSpec::declared_and_observed("policy_writer", [ActionCapability::WriteState]),
        ];
        // Every individual step passes on its own...
        for s in &steps {
            assert!(gate.evaluate_step(s).unwrap().allowed);
        }
        // ...yet whole-registry pairwise audit surfaces all 3 escalation edges.
        let edges = gate.audit_registry(&steps).unwrap();
        let kinds: Vec<(&str, &str, &str)> = edges
            .iter()
            .map(|e| (e.source_step_id.as_str(), e.target_step_id.as_str(), e.risk_kind.as_str()))
            .collect();
        assert_eq!(
            kinds,
            vec![
                ("case_reader", "notify_sender", "read_sensitive_to_external_io"),
                ("case_reader", "policy_writer", "read_sensitive_to_write_state_unverified"),
                ("notify_sender", "policy_writer", "external_io_to_write_state_unverified"),
            ]
        );
    }
}
