//! Bounded current-section identity parser. Snapshot sections cannot grant authority.
use spud_proto::{Rejected, types::AssetClass};
use spud_response::{admission::LiveIdentity, registry::RegistryTarget};
use std::collections::BTreeMap;
pub trait PveSource {
    fn current_config(&self, target: &RegistryTarget, node: &str) -> Result<Vec<u8>, Rejected>;
}
pub fn current(raw: &[u8]) -> Result<BTreeMap<String, String>, Rejected> {
    if raw.len() > 65536 {
        return Err(Rejected::new("config_capacity"));
    }
    let text = std::str::from_utf8(raw).map_err(|_| Rejected::new("config_encoding"))?;
    let mut out = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        if i >= 1024 || line.len() > 4096 {
            return Err(Rejected::new("config_capacity"));
        }
        let line = line.trim();
        if line.starts_with('[') {
            break;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once(':').ok_or(Rejected::new("config_shape"))?;
        if k.is_empty() || k.len() > 64 || !k.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.')) {
            return Err(Rejected::new("config_shape"));
        }
        if out.insert(k.to_owned(), v.trim().to_owned()).is_some() {
            return Err(Rejected::new("config_duplicate"));
        }
    }
    Ok(out)
}
pub fn check(raw: &[u8], t: &RegistryTarget, node: &str) -> Result<(), Rejected> {
    t.validate()?;
    spud_response::denylist::Denylist::compiled().check(&t.subject(&t.macs()))?;
    if !t.allowed_nodes.iter().any(|n| n == node) || !spud_response::denylist::is_armable_node(node) {
        return Err(Rejected::new("node_not_allowed"));
    }
    // LXC identity/config qualification is not established; never silently treat it as QEMU.
    if t.class != AssetClass::PveQemu {
        return Err(Rejected::new("lxc_backend_unqualified"));
    }
    let c = current(raw)?;
    if c.keys().any(|k| {
        k == "args"
            || k == "hookscript"
            || k.starts_with("hostpci")
            || k.starts_with("usb")
            || k.starts_with("virtiofs")
            || k.starts_with("ivshmem")
            || k.starts_with("lxc.")
            || k.starts_with("mp")
            || k.starts_with("serial") && c.get(k).is_some_and(|v| v != "socket")
    }) {
        return Err(Rejected::new("config_disallowed_key"));
    }
    if c.get("name") != Some(&t.name) {
        return Err(Rejected::new("identity_mismatch"));
    }
    if let Some(uuid) = &t.smbios_uuid {
        let values = c.get("smbios1").ok_or(Rejected::new("identity_mismatch"))?;
        let mut uuids = values.split(',').filter_map(|s| s.strip_prefix("uuid="));
        if uuids.next() != Some(uuid.as_str()) || uuids.next().is_some() {
            return Err(Rejected::new("identity_mismatch"));
        }
    }
    let nets: Vec<_> = c.iter().filter(|(k, _)| k.starts_with("net")).collect();
    if nets.len() != t.nics.len() {
        return Err(Rejected::new("identity_mismatch"));
    }
    for nic in &t.nics {
        let v = c.get(&format!("net{}", nic.index)).ok_or(Rejected::new("identity_mismatch"))?;
        let mut fields = BTreeMap::new();
        for part in v.split(',') {
            let (k, v) = part.split_once('=').ok_or(Rejected::new("config_nic"))?;
            if fields.insert(k, v).is_some() {
                return Err(Rejected::new("config_nic"));
            }
        }
        if fields.keys().any(|k| !matches!(*k, "virtio" | "bridge" | "tag" | "firewall" | "link_down"))
            || fields.get("virtio").map(|m| m.to_ascii_lowercase()) != Some(nic.mac.clone())
            || fields.get("bridge").copied() != Some(nic.bridge.as_str())
            || fields.get("firewall").is_some_and(|v| *v != "0")
            || fields.get("link_down").is_some_and(|v| *v != "0")
            || fields.get("tag").map(|v| v.parse::<u16>()) != nic.vlan_tag.map(Ok)
        {
            return Err(Rejected::new("config_nic"));
        }
    }
    Ok(())
}
pub struct Identity<S>(pub S);
impl<S: PveSource> LiveIdentity for Identity<S> {
    fn check(&self, t: &RegistryTarget, node: &str) -> Result<(), Rejected> {
        check(&self.0.current_config(t, node)?, t, node)
    }
}

/// Fixed local pmxcfs source. Never invokes qm, pvesh or a carrier-provided path.
pub struct LocalPve;
impl PveSource for LocalPve {
    fn current_config(&self, t: &RegistryTarget, node: &str) -> Result<Vec<u8>, Rejected> {
        t.validate()?;
        spud_proto::types::text::token(node, 63)?;
        if !spud_response::denylist::is_armable_node(node) || t.class != AssetClass::PveQemu {
            return Err(Rejected::new("bridge_profile_unsupported"));
        }
        let path = std::path::Path::new(crate::paths::PVE_ROOT)
            .join("nodes")
            .join(node)
            .join("qemu-server")
            .join(format!("{}.conf", t.vmid));
        crate::privfile::read_world_readable_bounded(&path, 65536).map_err(|_| Rejected::new("identity_read_failed"))
    }
}
