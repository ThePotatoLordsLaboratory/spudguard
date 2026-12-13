//! Content-bound receipt chain. Hash validity alone never establishes signer authority.
use crate::approval::{SignatureVerifier, check_envelope_shape};
use serde::{Deserialize, Serialize};
use spud_proto::types::{ActionManifest, ManifestId, SignatureEnvelope};
use spud_proto::{Rejected, Sha256Hex, Value};
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub schema: String,
    pub seq: u64,
    pub previous: Option<Sha256Hex>,
    pub manifest_id: ManifestId,
    pub manifest_digest: Sha256Hex,
    pub target_id: String,
    pub state: String,
    pub body: Value,
    pub digest: Sha256Hex,
    pub signature: SignatureEnvelope,
}
impl Receipt {
    pub fn parse(raw: &[u8]) -> Result<Self, Rejected> {
        spud_proto::from_slice(raw, &spud_proto::strict::Limits::LEDGER_BODY)
            .map_err(|_| Rejected::new("receipt_schema"))
    }
    pub fn compute_digest(&self) -> Result<Sha256Hex, Rejected> {
        let mut v = spud_proto::to_value(self).map_err(|_| Rejected::new("receipt_encoding"))?;
        if let Value::Object(ref mut o) = v {
            o.remove("digest");
            o.remove("signature");
        }
        Ok(spud_proto::digest::digest_value(&v))
    }
    pub fn verify(
        &self,
        previous: Option<&Sha256Hex>,
        seq: u64,
        manifest: &ActionManifest,
        verifier: &dyn SignatureVerifier,
    ) -> Result<(), Rejected> {
        if self.schema != "spudguard.receipt.v1"
            || self.seq != seq
            || seq == 0
            || self.previous.as_ref() != previous
            || self.manifest_digest != manifest.digest().map_err(|_| Rejected::new("manifest_encoding"))?
            || self.manifest_id != manifest.manifest_id
            || self.target_id != manifest.target_id
            || self.digest != self.compute_digest()?
        {
            return Err(Rejected::new("receipt_binding_mismatch"));
        }
        spud_proto::types::text::token(&self.target_id, 120)?;
        spud_proto::types::text::token(&self.state, 64)?;
        let raw = spud_proto::canonical::to_vec_serialize(self).map_err(|_| Rejected::new("receipt_encoding"))?;
        if raw.len() > 65536 {
            return Err(Rejected::new("receipt_capacity"));
        }
        check_envelope_shape(&self.signature)?;
        verifier.verify(crate::namespace::RECEIPT, &self.digest, &self.signature)?;
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::{
        Ed25519Keyring, KeyClass, PinnedEd25519,
        tests::{TestKeys, sign},
    };
    use spud_proto::types::{LeaseMode, ManifestKind, QuarantineLevel, SignatureAlg};
    #[test]
    fn receipt_signature_manifest_target_and_chain_are_all_bound() {
        crate::denylist::enable_test_site();
        let keys = TestKeys::new();
        let mut ring = Ed25519Keyring::new();
        ring.pin(PinnedEd25519 {
            key_id: "receipt-key".into(),
            class: KeyClass::Auto,
            key: keys.auto.verifying_key(),
            namespaces: vec![crate::namespace::RECEIPT],
        })
        .unwrap();
        let m = crate::manifest::tests::manifest(ManifestKind::Activate, QuarantineLevel::Q2, LeaseMode::Lease, 1000);
        let mut r = Receipt {
            schema: "spudguard.receipt.v1".into(),
            seq: 1,
            previous: None,
            manifest_id: m.manifest_id,
            manifest_digest: m.digest().unwrap(),
            target_id: m.target_id.clone(),
            state: "active_unverified".into(),
            body: Value::Null,
            digest: Sha256Hex::zero(),
            signature: sign(
                &keys.auto,
                "receipt-key",
                crate::namespace::RECEIPT,
                &Sha256Hex::zero(),
                SignatureAlg::AutoEd25519,
            ),
        };
        r.digest = r.compute_digest().unwrap();
        r.signature = sign(&keys.auto, "receipt-key", crate::namespace::RECEIPT, &r.digest, SignatureAlg::AutoEd25519);
        r.verify(None, 1, &m, &ring).unwrap();
        assert!(r.verify(None, 2, &m, &ring).is_err());
        assert!(r.verify(Some(&Sha256Hex::zero()), 1, &m, &ring).is_err());
        let mut other = m.clone();
        other.target_id = "different-target".into();
        assert!(r.verify(None, 1, &other, &ring).is_err());
        r.body = Value::from("forged");
        assert!(r.verify(None, 1, &m, &ring).is_err());
        r.digest = r.compute_digest().unwrap();
        assert!(r.verify(None, 1, &m, &ring).is_err());
    }
}
