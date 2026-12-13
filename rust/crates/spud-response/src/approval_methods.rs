//! Public approval menu and pure policy. Grades are judgement, not certification.
use crate::approval::{SignatureVerifier, VerifiedSignature};
use serde::Serialize;
use spud_proto::{
    Rejected, Sha256Hex,
    types::{ManifestKind, SignatureEnvelope},
};

/// Ordered from weakest to strongest. No arithmetic on letter labels.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Grade {
    C,
    #[serde(rename = "B-")]
    BMinus,
    B,
    #[serde(rename = "B+")]
    BPlus,
    #[serde(rename = "A-")]
    AMinus,
    A,
}
/// The complete menu. Unimplemented entries are descriptive, never config choices.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum ApprovalMethod {
    HardwareKey,
    OneHardwareKey,
    DevicePasskey,
    SyncedPasskey,
    SshKey,
    CodePerNode,
    TwoCodes,
    PrintedList,
}
/// Authority scope, separate from availability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum ApprovalScope {
    Actions,
    RecoveryOnly,
}
/// Actions evaluated independently for the network grade.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalAction {
    Quarantine,
    Release,
    ReplaceLostMethod,
    /// Local software release promotion or rollback, never containment cleanup.
    ReleasePromotion,
}
impl ApprovalScope {
    pub fn permits(self, action: ApprovalAction) -> bool {
        self == Self::Actions || !matches!(action, ApprovalAction::Quarantine | ApprovalAction::ReleasePromotion)
    }
    /// Recovery credentials never authorize activation, renewal or other controls.
    pub fn admits(self, kind: ManifestKind) -> bool {
        self == Self::Actions || kind == ManifestKind::Release
    }
}
#[derive(Clone, Copy, Debug, Serialize)]
pub struct MethodInfo {
    pub method: ApprovalMethod,
    pub name: &'static str,
    pub grade: Grade,
    pub reason: &'static str,
    pub available: bool,
    pub scope: ApprovalScope,
}
use ApprovalMethod::*;
use ApprovalScope::*;
use Grade::*;
/// Single public source for both operator interfaces.
pub const METHODS: [MethodInfo; 8] = [
    MethodInfo {
        method: HardwareKey,
        name: "Two hardware keys",
        grade: A,
        reason: "The key never leaves the device. It is not free.",
        available: true,
        scope: Actions,
    },
    MethodInfo {
        method: OneHardwareKey,
        name: "One hardware key",
        grade: AMinus,
        reason: "Rule changes rely on Shell access instead of a second key. The optional document wait adds a second chance. Keep a recovery route. The printed list provides explicit root-terminal recovery. The node Shell can still release machines and leases expire on their own.",
        available: true,
        scope: Actions,
    },
    MethodInfo {
        method: DevicePasskey,
        name: "Passkey on one device",
        grade: AMinus,
        reason: "No server secrets. A phone has a bigger attack surface.",
        available: false,
        scope: Actions,
    },
    MethodInfo {
        method: SyncedPasskey,
        name: "Synced passkey",
        grade: BPlus,
        reason: "Your Apple or Google account becomes part of security.",
        available: false,
        scope: Actions,
    },
    MethodInfo {
        method: SshKey,
        name: "SSH key on a computer",
        grade: B,
        reason: "No server secrets. The key sits on a general-purpose computer and should be passphrase protected. SpudGuard cannot enforce a passphrase.",
        available: true,
        scope: Actions,
    },
    MethodInfo {
        method: CodePerNode,
        name: "Code per node",
        grade: B,
        reason: "One hacked node cannot approve on others. You need many app entries.",
        available: true,
        scope: Actions,
    },
    MethodInfo {
        method: TwoCodes,
        name: "Two codes with approver",
        grade: BMinus,
        reason: "Easy to use. The approver holds secrets valid across every node.",
        available: true,
        scope: Actions,
    },
    MethodInfo {
        method: PrintedList,
        name: "Printed code list",
        grade: C,
        reason: "Recovery only. Codes are not tied to one action.",
        available: true,
        scope: RecoveryOnly,
    },
];
impl ApprovalMethod {
    pub fn info(self) -> &'static MethodInfo {
        // Exhaustive mapping keeps lookup total, without a fallible/default grade.
        {
            let [hardware, one, device, synced, ssh, code, two, printed] = &METHODS;
            match self {
                HardwareKey => hardware,
                OneHardwareKey => one,
                DevicePasskey => device,
                SyncedPasskey => synced,
                SshKey => ssh,
                CodePerNode => code,
                TwoCodes => two,
                PrintedList => printed,
            }
        }
    }
    /// Legacy config schema: omission is the existing free phone profile.
    pub fn from_config(value: Option<&str>) -> Result<Self, Rejected> {
        match value {
            None | Some("totp") => Ok(CodePerNode),
            Some("sk") => Ok(HardwareKey),
            Some("sk-one") => Ok(OneHardwareKey),
            Some("two-codes") => Ok(TwoCodes),
            Some("ssh-key") => Ok(SshKey),
            _ => Err(Rejected::new("approver_invalid")),
        }
    }
}
/// Lowest grade for the given authority. Empty authority has no grade.
/// Availability is not filtered: this also models future enabled methods.
pub fn network_grade(enabled: &[ApprovalMethod], action: ApprovalAction) -> Option<Grade> {
    enabled.iter().map(|m| m.info()).filter(|m| m.scope.permits(action)).map(|m| m.grade).min()
}
/// Future method-change gate. Approval must be verified by the CURRENT method,
/// bound to the exact requested change; timestamps must come from durable custody.
/// No current runtime method-change command exists. This function grants no proof.
pub fn check_method_change(
    current: ApprovalMethod,
    next: ApprovalMethod,
    approved_by: Option<ApprovalMethod>,
    confirmed_at: i64,
    now: i64,
) -> Result<(), Rejected> {
    if approved_by != Some(current) {
        return Err(Rejected::new("current_method_approval_required"));
    }
    if !next.info().available {
        return Err(Rejected::new("approval_method_unavailable"));
    }
    if next.info().grade < current.info().grade
        && now.checked_sub(confirmed_at).is_none_or(|age| age < crate::registry::PENDING_SECS)
    {
        return Err(Rejected::new("approval_method_pending"));
    }
    Ok(())
}
/// Lost-credential recovery is a separate policy operation, never a method change.
/// The caller must supply durable printed-code custody (or the explicit root TOTP
/// reset ceremony), queue notification before publishing `confirmed_at`, and fence
/// both credentials while pending. This pure gate grants no credential proof.
pub fn check_recovery_replacement(
    current: ApprovalMethod,
    replacement: ApprovalMethod,
    confirmed_at: i64,
    now: i64,
) -> Result<(), Rejected> {
    if current != replacement || !matches!(current, HardwareKey | OneHardwareKey | SshKey | CodePerNode | TwoCodes) {
        return Err(Rejected::new("recovery_same_method_required"));
    }
    if now.checked_sub(confirmed_at).is_none_or(|age| age < crate::registry::PENDING_SECS) {
        return Err(Rejected::new("recovery_replacement_pending"));
    }
    Ok(())
}
/// Exactly one selected verifier. Errors propagate; no alternative is attempted.
pub struct SelectedVerifier<'a> {
    pub method: ApprovalMethod,
    pub verifier: &'a dyn SignatureVerifier,
}
impl SignatureVerifier for SelectedVerifier<'_> {
    fn method(&self) -> Option<ApprovalMethod> {
        Some(self.method)
    }
    fn verify(
        &self,
        namespace: &str,
        digest: &Sha256Hex,
        envelope: &SignatureEnvelope,
    ) -> Result<VerifiedSignature, Rejected> {
        // A menu entry is not a generic signature authority. Printed recovery
        // uses exact root-terminal custody, never this action/document verifier.
        if self.method.info().scope == RecoveryOnly {
            return Err(Rejected::new("recovery_only_method"));
        }
        if !self.method.info().available {
            return Err(Rejected::new("approval_method_unavailable"));
        }
        self.verifier.verify(namespace, digest, envelope)
    }
}
/// Read-only display. None means active method is unknown, never defaulted.
#[derive(Serialize)]
pub struct ApprovalMenu {
    pub methods: &'static [MethodInfo],
    pub active: Option<&'static MethodInfo>,
}
pub fn menu(active: Option<ApprovalMethod>) -> ApprovalMenu {
    ApprovalMenu { methods: &METHODS, active: active.map(ApprovalMethod::info) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_config_and_unavailable_choices() {
        assert_eq!(ApprovalMethod::from_config(None).unwrap(), CodePerNode);
        assert_eq!(ApprovalMethod::from_config(Some("totp")).unwrap(), CodePerNode);
        assert_eq!(ApprovalMethod::from_config(Some("sk")).unwrap(), HardwareKey);
        assert_eq!(ApprovalMethod::from_config(Some("ssh-key")).unwrap(), SshKey);
        assert!(ApprovalMethod::from_config(Some("ssh_key")).is_err());
        for s in ["passkey-device", "passkey-synced", "passkey", "printed", "two_codes", "", "tap"] {
            assert!(ApprovalMethod::from_config(Some(s)).is_err());
        }
        assert_eq!(METHODS.iter().filter(|m| m.available).count(), 6);
    }
    #[test]
    fn weakest_grade_is_scoped_to_authority() {
        use ApprovalAction::*;
        assert_eq!(network_grade(&[], Quarantine), None);
        assert_eq!(network_grade(&[HardwareKey, CodePerNode], Quarantine), Some(B));
        assert_eq!(network_grade(&[PrintedList, HardwareKey], Quarantine), Some(A));
        assert_eq!(network_grade(&[HardwareKey, PrintedList], Release), Some(C));
        assert_eq!(network_grade(&[PrintedList], ReplaceLostMethod), Some(C));
        assert_eq!(network_grade(&[PrintedList], Quarantine), None);
    }
    #[test]
    fn changes_need_current_approval_and_full_downgrade_delay() {
        for (current, next) in [(HardwareKey, CodePerNode), (CodePerNode, HardwareKey), (HardwareKey, OneHardwareKey)] {
            assert!(check_method_change(current, next, None, 0, i64::MAX).is_err());
            assert!(check_method_change(current, next, Some(next), 0, i64::MAX).is_err());
        }
        assert!(check_method_change(HardwareKey, OneHardwareKey, Some(HardwareKey), 0, 86400).is_ok());
        for now in [-1, 0, 86399] {
            assert!(check_method_change(HardwareKey, OneHardwareKey, Some(HardwareKey), 0, now).is_err());
            assert!(check_method_change(HardwareKey, CodePerNode, Some(HardwareKey), 0, now).is_err());
        }
        assert!(check_method_change(HardwareKey, CodePerNode, Some(HardwareKey), 0, 86400).is_ok());
        assert!(check_method_change(CodePerNode, HardwareKey, Some(CodePerNode), 0, 0).is_ok());
        assert!(check_method_change(HardwareKey, PrintedList, Some(HardwareKey), 0, 86399).is_err());
        assert!(check_method_change(HardwareKey, CodePerNode, Some(HardwareKey), i64::MIN, i64::MAX).is_err());
    }
    #[test]
    fn passkey_grades_and_unavailable_targets() {
        assert_eq!(DevicePasskey.info().grade, AMinus);
        assert_eq!(SyncedPasskey.info().grade, BPlus);
        // Equal grade is not a downgrade; moving from B+ to B is.
        assert!(check_method_change(DevicePasskey, OneHardwareKey, Some(DevicePasskey), 0, 0).is_ok());
        assert!(check_method_change(SyncedPasskey, CodePerNode, Some(SyncedPasskey), 0, 86399).is_err());
        assert!(check_method_change(SyncedPasskey, CodePerNode, Some(SyncedPasskey), 0, 86400).is_ok());
        for next in [DevicePasskey, SyncedPasskey] {
            assert_eq!(check_method_change(HardwareKey, next, Some(HardwareKey), 0, i64::MAX).unwrap_err().code(), "approval_method_unavailable");
        }
    }
    #[test]
    fn recovery_scope_cannot_admit_activate_or_renew() {
        assert!(!RecoveryOnly.admits(ManifestKind::Activate));
        assert!(!RecoveryOnly.admits(ManifestKind::Renew));
        assert!(!RecoveryOnly.admits(ManifestKind::Unfreeze));
        for kind in [ManifestKind::Activate,ManifestKind::Renew,ManifestKind::Escalate,ManifestKind::Stepdown,
            ManifestKind::Hold,ManifestKind::ReleaseHold,ManifestKind::Resume,ManifestKind::AmendAllowance,
            ManifestKind::Preserve,ManifestKind::RemediateApply,ManifestKind::RevertS1,ManifestKind::EscalateRevertS1,
            ManifestKind::Freeze,ManifestKind::Unfreeze] {
            assert!(!RecoveryOnly.admits(kind));
        }
        assert!(RecoveryOnly.admits(ManifestKind::Release));
    }
    #[test]
    fn recovery_cannot_verify_any_action_or_document_signature() {
        struct Never;
        impl SignatureVerifier for Never {
            fn verify(&self,_: &str,_: &Sha256Hex,_: &SignatureEnvelope)->Result<VerifiedSignature,Rejected> {panic!("printed credentials are not signature authority");}
        }
        let e=SignatureEnvelope {alg:spud_proto::types::SignatureAlg::AutoEd25519,key_id:"recovery".into(),signature:"unused".into(),authenticator_data:None,client_data_json:None};
        let selected=SelectedVerifier {method:PrintedList,verifier:&Never};
        for ns in ["manifest@spudguard","registry@spudguard","policy@spudguard","hold@spudguard","documents-one-key@spudguard","documents-ssh-key@spudguard"] {
            assert_eq!(selected.verify(ns,&Sha256Hex::zero(),&e).unwrap_err().code(),"recovery_only_method");
        }
        assert!(ApprovalMethod::from_config(Some("printed")).is_err());
    }
    #[test]
    fn selected_failure_never_falls_back() {
        use std::cell::Cell;
        struct Refuse(Cell<usize>);
        impl SignatureVerifier for Refuse {
            fn verify(&self, _: &str, _: &Sha256Hex, _: &SignatureEnvelope) -> Result<VerifiedSignature, Rejected> {
                self.0.set(self.0.get() + 1);
                Err(Rejected::new("selected_failed"))
            }
        }
        let v = Refuse(Cell::new(0));
        let envelope = SignatureEnvelope {
            alg: spud_proto::types::SignatureAlg::AutoEd25519,
            key_id: "fixture".into(),
            signature: "invalid".into(),
            authenticator_data: None,
            client_data_json: None,
        };
        for method in [HardwareKey, OneHardwareKey, CodePerNode, SshKey] {
            assert_eq!(
                SelectedVerifier { method, verifier: &v }
                    .verify("manifest@spudguard", &Sha256Hex::zero(), &envelope)
                    .unwrap_err()
                    .code(),
                "selected_failed"
            );
        }
        assert_eq!(v.0.get(), 4);
    }
}

#[cfg(test)]
mod admission_scope_tests {
    use super::*;
    #[test]
    fn recovery_method_is_rejected_at_manifest_admission_before_verification() {
        crate::denylist::enable_test_site();
        struct Never;
        impl SignatureVerifier for Never {
            fn verify(&self, _: &str, _: &Sha256Hex, _: &SignatureEnvelope) -> Result<VerifiedSignature, Rejected> {
                panic!("recovery admission must refuse before verification")
            }
        }
        for kind in [ManifestKind::Activate, ManifestKind::Renew] {
            let m = crate::manifest::tests::manifest(
                kind,
                spud_proto::types::QuarantineLevel::Q2,
                spud_proto::types::LeaseMode::Lease,
                1000,
            );
            let approval = crate::approval::Approval {
                manifest_digest: m.digest().unwrap(),
                received_at: 1000,
                envelope: SignatureEnvelope {
                    alg: spud_proto::types::SignatureAlg::AutoEd25519,
                    key_id: "recovery".into(),
                    signature: "unused".into(),
                    authenticator_data: None,
                    client_data_json: None,
                },
            };
            let verifier = SelectedVerifier { method: PrintedList, verifier: &Never };
            assert_eq!(
                crate::approval::verify_approval(&m, &approval, &verifier).unwrap_err().code(),
                "recovery_only_method"
            );
        }
    }
}

#[cfg(test)]
mod replacement_tests {
    use super::*;
    #[test]
    fn recovery_never_changes_method_and_waits_a_full_day() {
        for current in METHODS.iter().map(|m| m.method) {
            for next in METHODS.iter().map(|m| m.method) {
                let supported = matches!(current, HardwareKey | OneHardwareKey | SshKey | CodePerNode | TwoCodes);
                assert_eq!(check_recovery_replacement(current, next, 100, 86500).is_ok(), supported && current == next);
                for now in [99, 100, 86499] {
                    assert!(check_recovery_replacement(current, next, 100, now).is_err());
                }
            }
            assert!(check_recovery_replacement(current, current, i64::MIN, i64::MAX).is_err());
        }
    }
}
