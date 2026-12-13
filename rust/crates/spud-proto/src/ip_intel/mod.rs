//! Offline IP intelligence: address scope, RIR region, port/service meaning and MaxMind DB
//! location/AS lookups, with no I/O and no outside crate.
//!
//! - [`scope`]: [`IpScope`] and a tiny [`IpCidr`] (site networks, RFC 1918, CGNAT, …).
//! - [`rir`]: [`RirRegion`] from built-in IANA IPv4 `/8` and IPv6 assignment tables.
//! - [`ports`]: [`PortIntel`] and [`PortRisk`] for well-known, admin, database, control-plane,
//!   suspicious and ephemeral ports.
//! - [`mmdb`]: a bounded [`MmdbReader`] over bytes the caller loaded (City, Country, ASN).
//! - [`IpIntelResolver`]: all of the above in one call, giving an [`IpIntel`] with
//!   operator-ready labels.
//!
//! ```
//! use spud_proto::ip_intel::{IpIntelResolver, IpScope, IpCidr};
//! use std::net::{IpAddr, Ipv4Addr};
//! let site = vec![IpCidr::parse("192.0.2.0/24").unwrap()];
//! let r = IpIntelResolver::new(site, None, None);
//! let inside = r.resolve(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
//! assert_eq!(inside.scope, IpScope::SiteInside);
//! assert_eq!(inside.location_label(), "Site inside");
//! let lan = r.resolve(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));
//! assert_eq!(lan.location_label(), "LAN (RFC 1918)");
//! ```

pub mod mmdb;
pub mod ports;
pub mod rir;
pub mod scope;

pub use mmdb::{MmdbError, MmdbReader, MmdbValue};
pub use ports::{PortIntel, PortRisk, classify_port};
pub use rir::{RirRegion, classify_rir, legacy_administrator};
pub use scope::{CidrError, IpCidr, IpScope, classify_scope};

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Longest location text kept (country, region, city), characters.
pub const MAX_GEO_TEXT: usize = 80;
/// Longest AS organisation kept, characters.
pub const MAX_ORG_TEXT: usize = 120;

/// Make untrusted text safe to show: control, format (bidi, zero-width) and private-use
/// characters removed, runs of whitespace folded to one space, trimmed, at most `max_chars`
/// characters. `None` when nothing printable is left.
pub fn sanitize_text(raw: &str, max_chars: usize) -> Option<String> {
    let mut out = String::with_capacity(raw.len().min(max_chars.saturating_mul(4)));
    let mut kept = 0usize;
    let mut pending_space = false;
    for c in raw.chars() {
        if kept >= max_chars {
            break;
        }
        if c.is_whitespace() {
            pending_space = kept > 0;
            continue;
        }
        let cp = u32::from(c);
        let hidden = c.is_control()
            || matches!(cp, 0x00AD | 0x061C | 0x180E | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F | 0xFEFF)
            || matches!(cp, 0xE000..=0xF8FF | 0xF0000..=0x10FFFF | 0xFFF9..=0xFFFB);
        if hidden {
            continue;
        }
        if pending_space {
            if kept + 1 >= max_chars {
                break;
            }
            out.push(' ');
            kept += 1;
            pending_space = false;
        }
        out.push(c);
        kept += 1;
    }
    (!out.is_empty()).then_some(out)
}

/// Location fields of a MaxMind City/Country record, sanitized.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct GeoLocation {
    /// ISO 3166-1 alpha-2 country code, upper case (`country.iso_code`, else
    /// `registered_country.iso_code`).
    pub country_iso: Option<String>,
    /// English country name (`country.names.en`, else `registered_country.names.en`).
    pub country_name: Option<String>,
    /// First subdivision's English name, else its ISO code.
    pub region: Option<String>,
    /// English city name.
    pub city: Option<String>,
    /// Latitude in degrees (only with a longitude).
    pub latitude: Option<f64>,
    /// Longitude in degrees (only with a latitude).
    pub longitude: Option<f64>,
}

impl GeoLocation {
    /// True when no field is set.
    pub fn is_empty(&self) -> bool {
        self.country_iso.is_none()
            && self.country_name.is_none()
            && self.region.is_none()
            && self.city.is_none()
            && self.latitude.is_none()
            && self.longitude.is_none()
    }

    /// `"US, Chicago, Illinois"`: country (code, else name), city, region; `None` when all are
    /// missing.
    pub fn place_label(&self) -> Option<String> {
        let country = self.country_iso.as_deref().or(self.country_name.as_deref());
        let parts: Vec<&str> = [country, self.city.as_deref(), self.region.as_deref()].into_iter().flatten().collect();
        (!parts.is_empty()).then(|| parts.join(", "))
    }

    /// Fill each missing field from `other`.
    fn fill_from(&mut self, other: &GeoLocation) {
        if self.country_iso.is_none() {
            self.country_iso.clone_from(&other.country_iso);
        }
        if self.country_name.is_none() {
            self.country_name.clone_from(&other.country_name);
        }
        if self.region.is_none() {
            self.region.clone_from(&other.region);
        }
        if self.city.is_none() {
            self.city.clone_from(&other.city);
        }
        if self.latitude.is_none() || self.longitude.is_none() {
            self.latitude = other.latitude;
            self.longitude = other.longitude;
        }
    }
}

/// Autonomous system of an address.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AsnInfo {
    /// AS number (never 0).
    pub asn: u32,
    /// AS organisation, sanitized, at most [`MAX_ORG_TEXT`] characters.
    pub org: Option<String>,
}

impl AsnInfo {
    /// `"AS15169 Google LLC"`, or `"AS15169"` without an organisation.
    pub fn label(&self) -> String {
        match &self.org {
            Some(org) => format!("AS{} {}", self.asn, org),
            None => format!("AS{}", self.asn),
        }
    }
}

/// What a MaxMind DB says about itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MmdbInfo {
    /// Nodes in the search tree.
    pub node_count: u32,
    /// Bits per record: 24, 28 or 32.
    pub record_size: u16,
    /// 4 or 6.
    pub ip_version: u16,
    /// `database_type` (e.g. `GeoLite2-City`), sanitized.
    pub database_type: String,
    /// `build_epoch`, Unix seconds (0 when absent).
    pub build_epoch: u64,
    /// Always 2.
    pub binary_format_major_version: u16,
    /// Minor version, as written.
    pub binary_format_minor_version: u16,
    /// Size of the whole file, bytes.
    pub size_bytes: u64,
}

/// Everything known offline about one address.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IpIntel {
    /// The address as asked.
    pub ip: IpAddr,
    /// Where it lives.
    pub scope: IpScope,
    /// RIR region (public addresses only).
    pub rir: Option<RirRegion>,
    /// For [`RirRegion::Legacy`] space, the RIR that administers it now.
    #[serde(default)]
    pub rir_administrator: Option<RirRegion>,
    /// Location from a City/Country database (public addresses only).
    pub geo: Option<GeoLocation>,
    /// Autonomous system from an ASN database (public addresses only).
    pub asn: Option<AsnInfo>,
}

impl IpIntel {
    /// The region text used when no location is known: `"North America (ARIN)"`, or for legacy
    /// space `"North America (ARIN, legacy)"`.
    fn region_text(&self) -> Option<String> {
        match (self.rir, self.rir_administrator) {
            (Some(RirRegion::Legacy), Some(admin)) => {
                let label = admin.region_label();
                Some(match label.strip_suffix(')') {
                    Some(head) => format!("{head}, legacy)"),
                    None => format!("{label}, legacy"),
                })
            }
            (Some(r), _) => Some(r.region_label().to_owned()),
            (None, _) => None,
        }
    }

    /// One line for an operator: `"US, Chicago, Illinois · AS15169 Google LLC"` with databases,
    /// `"Public · North America (ARIN)"` with the built-in tables only, and the scope label
    /// (`"LAN (RFC 1918)"`, `"Tailscale / CGNAT"`, `"Site inside"`, …) for non-public addresses.
    pub fn location_label(&self) -> String {
        if !self.scope.is_public() {
            return self.scope.label().to_owned();
        }
        let mut parts: Vec<String> = Vec::with_capacity(3);
        match self.geo.as_ref().and_then(GeoLocation::place_label) {
            Some(place) => parts.push(place),
            None => {
                parts.push(self.scope.label().to_owned());
                parts.extend(self.region_text());
            }
        }
        if let Some(asn) = &self.asn {
            parts.push(asn.label());
        }
        parts.join(" · ")
    }

    /// A short token for dense tables and model summaries: `"US/Chicago AS15169"`, `"US"`,
    /// `"ARIN AS64500"`, `"LEGACY/ARIN"`, `"public"`, or the scope code (`"lan_private"`, …).
    pub fn compact_label(&self) -> String {
        if !self.scope.is_public() {
            return self.scope.code().to_owned();
        }
        let geo = self.geo.as_ref();
        let place = match (geo.and_then(|g| g.country_iso.as_deref()), geo.and_then(|g| g.city.as_deref())) {
            (Some(cc), Some(city)) => Some(format!("{cc}/{}", city.replace(' ', "_"))),
            (Some(cc), None) => Some(cc.to_owned()),
            _ => None,
        };
        let head = place.unwrap_or_else(|| match (self.rir, self.rir_administrator) {
            (Some(RirRegion::Legacy), Some(admin)) => format!("LEGACY/{}", admin.code()),
            (Some(r), _) => r.code().to_owned(),
            (None, _) => self.scope.code().to_owned(),
        });
        match &self.asn {
            Some(a) => format!("{head} AS{}", a.asn),
            None => head,
        }
    }
}

/// Resolves addresses against the site's networks, the built-in tables and optional MaxMind
/// databases. Cheap to clone (database bytes are shared).
#[derive(Clone, Debug, Default)]
pub struct IpIntelResolver {
    site_nets: Vec<IpCidr>,
    geo: Option<MmdbReader>,
    fallback_country: Option<MmdbReader>,
    asn: Option<MmdbReader>,
}

impl IpIntelResolver {
    /// Built-in tables only: no site networks, no databases.
    pub fn builtin_only() -> Self {
        IpIntelResolver::default()
    }

    /// Site networks, an optional City (or Country) database and an optional ASN database.
    pub fn new(site_nets: Vec<IpCidr>, city_or_country_mmdb: Option<MmdbReader>, asn_mmdb: Option<MmdbReader>) -> Self {
        IpIntelResolver { site_nets, geo: city_or_country_mmdb, fallback_country: None, asn: asn_mmdb }
    }

    /// Add a Country database consulted when the City database has no record or no country.
    pub fn with_fallback_country_mmdb(mut self, country_mmdb: MmdbReader) -> Self {
        self.fallback_country = Some(country_mmdb);
        self
    }

    /// The site networks.
    pub fn site_nets(&self) -> &[IpCidr] {
        &self.site_nets
    }

    /// Metadata of the City/Country database, if one is loaded.
    pub fn geo_info(&self) -> Option<&MmdbInfo> {
        self.geo.as_ref().map(MmdbReader::metadata)
    }

    /// Metadata of the fallback Country database, if one is loaded.
    pub fn fallback_country_info(&self) -> Option<&MmdbInfo> {
        self.fallback_country.as_ref().map(MmdbReader::metadata)
    }

    /// Metadata of the ASN database, if one is loaded.
    pub fn asn_info(&self) -> Option<&MmdbInfo> {
        self.asn.as_ref().map(MmdbReader::metadata)
    }

    fn lookup_geo(&self, ip: IpAddr) -> Option<GeoLocation> {
        let primary = self.geo.as_ref().and_then(|r| r.lookup_geo(ip));
        let needs_fallback = primary.as_ref().is_none_or(|g| g.country_iso.is_none());
        if !needs_fallback {
            return primary;
        }
        let fallback = self.fallback_country.as_ref().and_then(|r| r.lookup_geo(ip));
        match (primary, fallback) {
            (Some(mut p), Some(f)) => {
                p.fill_from(&f);
                Some(p)
            }
            (p, f) => p.or(f),
        }
    }

    /// Everything known about `ip`. Databases are consulted only for public addresses, so
    /// private, site and special-purpose addresses never reach a lookup.
    pub fn resolve(&self, ip: IpAddr) -> IpIntel {
        let scope = classify_scope(ip, &self.site_nets);
        let public = scope.is_public();
        IpIntel {
            ip,
            scope,
            rir: if public { classify_rir(ip) } else { None },
            rir_administrator: if public { legacy_administrator(ip) } else { None },
            geo: if public { self.lookup_geo(ip) } else { None },
            asn: if public { self.asn.as_ref().and_then(|r| r.lookup_asn(ip)) } else { None },
        }
    }
}

#[cfg(test)]
mod testing;
#[cfg(test)]
mod tests;
