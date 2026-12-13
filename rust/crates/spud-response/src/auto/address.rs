//! Which outside addresses may never be blocked automatically.
//!
//! Two layers, both checked by the manager before it asks and again by the executor before it
//! acts:
//! 1. **Compiled ranges** ([`compiled_refusal`]): private, loopback, link-local, shared
//!    (carrier-grade and tailnet), multicast, broadcast, reserved and the other special-use
//!    blocks. No setting changes these.
//! 2. **Site addresses** ([`SiteAddresses`]): the gateway, name servers, time sources, the
//!    notification route, management addresses, every approved machine's addresses, the site's
//!    own networks and the owner's current session addresses. Each list must be supplied, even
//!    if empty: a list that is not supplied refuses every address, because the program cannot
//!    tell whether the address is on it.
//!
//! Only IPv4 is supported (as the catalogue's `block_indicator`); there is no IPv6 block.

use ipnet::Ipv4Net;
use std::net::Ipv4Addr;

/// Why an address may not be blocked automatically.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AddressRefusal {
    /// A private (RFC 1918) address.
    Private,
    /// Loopback.
    Loopback,
    /// Link-local.
    LinkLocal,
    /// Shared address space (carrier-grade NAT, also used by tailnets).
    Shared,
    /// Multicast.
    Multicast,
    /// Broadcast, unspecified, "this network", reserved or another special-use block.
    Reserved,
    /// The gateway.
    Gateway,
    /// A name server.
    NameServer,
    /// A time source.
    TimeSource,
    /// The route notifications take to the owner.
    NotificationRoute,
    /// A management address.
    Management,
    /// An address of an approved machine.
    ApprovedMachine,
    /// Inside one of the site's own networks.
    SiteNetwork,
    /// The address the owner is connected from now.
    OwnerSession,
    /// A list needed to check the address was not supplied.
    ListNotSupplied,
}

impl AddressRefusal {
    /// Stable reason code.
    pub fn code(self) -> &'static str {
        match self {
            AddressRefusal::Private => "address_private",
            AddressRefusal::Loopback => "address_loopback",
            AddressRefusal::LinkLocal => "address_link_local",
            AddressRefusal::Shared => "address_shared_space",
            AddressRefusal::Multicast => "address_multicast",
            AddressRefusal::Reserved => "address_reserved",
            AddressRefusal::Gateway => "address_is_gateway",
            AddressRefusal::NameServer => "address_is_name_server",
            AddressRefusal::TimeSource => "address_is_time_source",
            AddressRefusal::NotificationRoute => "address_is_notification_route",
            AddressRefusal::Management => "address_is_management",
            AddressRefusal::ApprovedMachine => "address_is_approved_machine",
            AddressRefusal::SiteNetwork => "address_in_site_network",
            AddressRefusal::OwnerSession => "address_is_owner_session",
            AddressRefusal::ListNotSupplied => "address_list_not_supplied",
        }
    }
    /// One plain sentence.
    pub fn plain(self) -> &'static str {
        match self {
            AddressRefusal::Private => "The address is a private one, so it is inside a home or lab network.",
            AddressRefusal::Loopback => "The address is the machine itself.",
            AddressRefusal::LinkLocal => "The address is a link-local one, on the machine's own wire.",
            AddressRefusal::Shared => "The address is in the shared range used by carriers and tailnets.",
            AddressRefusal::Multicast => "The address is a multicast one.",
            AddressRefusal::Reserved => "The address is reserved or special, not a real outside machine.",
            AddressRefusal::Gateway => "The address is the gateway.",
            AddressRefusal::NameServer => "The address is a name server.",
            AddressRefusal::TimeSource => "The address is a time source.",
            AddressRefusal::NotificationRoute => "The address is on the route your notifications take.",
            AddressRefusal::Management => "The address is a management address.",
            AddressRefusal::ApprovedMachine => "The address belongs to one of your approved machines.",
            AddressRefusal::SiteNetwork => "The address is inside one of your own networks.",
            AddressRefusal::OwnerSession => "You are connected from this address right now.",
            AddressRefusal::ListNotSupplied => {
                "A list needed to check the address was not available, so it was not blocked."
            }
        }
    }
}

fn within(addr: Ipv4Addr, net: Ipv4Addr, prefix: u8) -> bool {
    Ipv4Net::new(net, prefix).is_ok_and(|n| n.contains(&addr))
}

/// The compiled refusal for an address, if any. Pure; no setting changes it.
pub fn compiled_refusal(addr: Ipv4Addr) -> Option<AddressRefusal> {
    let a = |p: [u8; 4]| Ipv4Addr::from(p);
    if addr.is_loopback() {
        return Some(AddressRefusal::Loopback);
    }
    if addr.is_private() {
        return Some(AddressRefusal::Private);
    }
    if addr.is_link_local() {
        return Some(AddressRefusal::LinkLocal);
    }
    if within(addr, a([100, 64, 0, 0]), 10) {
        return Some(AddressRefusal::Shared);
    }
    if addr.is_multicast() {
        return Some(AddressRefusal::Multicast);
    }
    let reserved: [([u8; 4], u8); 6] = [
        ([0, 0, 0, 0], 8),       // "this network" and unspecified
        ([192, 0, 0, 0], 24),    // IETF protocol assignments
        ([192, 88, 99, 0], 24),  // old relay anycast
        ([198, 18, 0, 0], 15),   // benchmarking
        ([240, 0, 0, 0], 4),     // reserved, includes broadcast
        ([255, 255, 255, 255], 32),
    ];
    if reserved.iter().any(|(n, p)| within(addr, a(*n), *p)) {
        return Some(AddressRefusal::Reserved);
    }
    None
}

/// The site's addresses that may never be blocked. `None` means the list was not supplied,
/// which refuses every address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SiteAddresses {
    /// Gateways.
    pub gateways: Option<Vec<Ipv4Addr>>,
    /// Name servers.
    pub name_servers: Option<Vec<Ipv4Addr>>,
    /// Time sources.
    pub time_sources: Option<Vec<Ipv4Addr>>,
    /// Every address on the route notifications take (the push service and any relay).
    pub notification_route: Option<Vec<Ipv4Addr>>,
    /// Management networks (consoles, out-of-band access, the owner's admin paths).
    pub management: Option<Vec<Ipv4Net>>,
    /// Every address of every approved machine.
    pub approved_machines: Option<Vec<Ipv4Addr>>,
    /// The site's own networks.
    pub site_networks: Option<Vec<Ipv4Net>>,
    /// The addresses the owner is connected from now (from successful logins and console
    /// sessions).
    pub owner_sessions: Option<Vec<Ipv4Addr>>,
}

impl SiteAddresses {
    /// Every list supplied and empty: for tests and for a site that truly has none.
    pub fn empty_supplied() -> Self {
        SiteAddresses {
            gateways: Some(Vec::new()),
            name_servers: Some(Vec::new()),
            time_sources: Some(Vec::new()),
            notification_route: Some(Vec::new()),
            management: Some(Vec::new()),
            approved_machines: Some(Vec::new()),
            site_networks: Some(Vec::new()),
            owner_sessions: Some(Vec::new()),
        }
    }
}

fn in_list(addr: Ipv4Addr, list: &Option<Vec<Ipv4Addr>>, why: AddressRefusal) -> Result<(), AddressRefusal> {
    match list {
        None => Err(AddressRefusal::ListNotSupplied),
        Some(l) if l.contains(&addr) => Err(why),
        Some(_) => Ok(()),
    }
}

fn in_nets(addr: Ipv4Addr, list: &Option<Vec<Ipv4Net>>, why: AddressRefusal) -> Result<(), AddressRefusal> {
    match list {
        None => Err(AddressRefusal::ListNotSupplied),
        Some(l) if l.iter().any(|n| n.contains(&addr)) => Err(why),
        Some(_) => Ok(()),
    }
}

/// Check an address against the compiled ranges and every site list. The first refusal is
/// returned; `Ok` means the address may be blocked as far as addresses go.
pub fn check(addr: Ipv4Addr, site: &SiteAddresses) -> Result<(), AddressRefusal> {
    if let Some(r) = compiled_refusal(addr) {
        return Err(r);
    }
    in_list(addr, &site.gateways, AddressRefusal::Gateway)?;
    in_list(addr, &site.name_servers, AddressRefusal::NameServer)?;
    in_list(addr, &site.time_sources, AddressRefusal::TimeSource)?;
    in_list(addr, &site.notification_route, AddressRefusal::NotificationRoute)?;
    in_nets(addr, &site.management, AddressRefusal::Management)?;
    in_list(addr, &site.approved_machines, AddressRefusal::ApprovedMachine)?;
    in_nets(addr, &site.site_networks, AddressRefusal::SiteNetwork)?;
    in_list(addr, &site.owner_sessions, AddressRefusal::OwnerSession)?;
    Ok(())
}

/// Strict dotted-quad parse: four decimal parts, no leading zeros, no spaces.
pub fn parse_strict(s: &str) -> Option<Ipv4Addr> {
    if s.is_empty() || s.len() > 15 {
        return None;
    }
    let addr: Ipv4Addr = s.parse().ok()?;
    (addr.to_string() == s).then_some(addr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(a: u8, b: u8, c: u8, d: u8) -> Ipv4Addr {
        Ipv4Addr::new(a, b, c, d)
    }

    #[test]
    fn compiled_ranges_are_refused() {
        for (addr, why) in [
            (ip(10, 1, 2, 3), AddressRefusal::Private),
            (ip(172, 31, 254, 253), AddressRefusal::Private),
            (ip(192, 168, 7, 1), AddressRefusal::Private),
            (ip(127, 0, 0, 1), AddressRefusal::Loopback),
            (ip(169, 254, 3, 4), AddressRefusal::LinkLocal),
            (ip(100, 100, 1, 1), AddressRefusal::Shared),
            (ip(224, 0, 0, 1), AddressRefusal::Multicast),
            (ip(0, 0, 0, 0), AddressRefusal::Reserved),
            (ip(255, 255, 255, 255), AddressRefusal::Reserved),
            (ip(240, 1, 1, 1), AddressRefusal::Reserved),
            (ip(198, 19, 0, 1), AddressRefusal::Reserved),
            (ip(192, 0, 0, 8), AddressRefusal::Reserved),
        ] {
            assert_eq!(compiled_refusal(addr), Some(why), "{addr}");
            assert_eq!(check(addr, &SiteAddresses::empty_supplied()), Err(why));
        }
        assert_eq!(compiled_refusal(ip(203, 0, 113, 5)), None);
    }

    #[test]
    fn site_lists_are_refused_and_missing_lists_refuse_everything() {
        let outside = ip(203, 0, 113, 5);
        assert_eq!(check(outside, &SiteAddresses::empty_supplied()), Ok(()));
        let mut s = SiteAddresses::empty_supplied();
        s.name_servers = Some(vec![outside]);
        assert_eq!(check(outside, &s), Err(AddressRefusal::NameServer));
        let mut s = SiteAddresses::empty_supplied();
        s.owner_sessions = Some(vec![outside]);
        assert_eq!(check(outside, &s), Err(AddressRefusal::OwnerSession));
        let mut s = SiteAddresses::empty_supplied();
        s.management = Some(vec![Ipv4Net::new(ip(203, 0, 113, 0), 24).unwrap()]);
        assert_eq!(check(outside, &s), Err(AddressRefusal::Management));
        let mut s = SiteAddresses::empty_supplied();
        s.site_networks = Some(vec![Ipv4Net::new(ip(203, 0, 112, 0), 23).unwrap()]);
        assert_eq!(check(outside, &s), Err(AddressRefusal::SiteNetwork));
        for which in 0..8 {
            let mut s = SiteAddresses::empty_supplied();
            match which {
                0 => s.gateways = None,
                1 => s.name_servers = None,
                2 => s.time_sources = None,
                3 => s.notification_route = None,
                4 => s.management = None,
                5 => s.approved_machines = None,
                6 => s.site_networks = None,
                _ => s.owner_sessions = None,
            }
            assert_eq!(check(outside, &s), Err(AddressRefusal::ListNotSupplied));
        }
    }

    #[test]
    fn strict_parse() {
        assert_eq!(parse_strict("203.0.113.5"), Some(ip(203, 0, 113, 5)));
        for bad in ["", " 203.0.113.5", "203.0.113.05", "203.0.113", "203.0.113.5/32", "::1", "203.0.113.256"] {
            assert_eq!(parse_strict(bad), None, "{bad}");
        }
    }

    proptest::proptest! {
        #[test]
        fn nothing_private_or_special_ever_passes(raw in proptest::num::u32::ANY) {
            let addr = Ipv4Addr::from(raw);
            let special = addr.is_private() || addr.is_loopback() || addr.is_link_local()
                || addr.is_multicast() || addr.is_broadcast() || addr.is_unspecified()
                || within(addr, ip(100, 64, 0, 0), 10) || within(addr, ip(240, 0, 0, 0), 4);
            if special {
                proptest::prop_assert!(check(addr, &SiteAddresses::empty_supplied()).is_err());
            }
        }
    }
}
