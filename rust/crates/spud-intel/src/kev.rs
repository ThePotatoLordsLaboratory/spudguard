//! CISA-KEV-style JSON catalogue parser.
//!
//! Only identifiers and dates are retained. Free-text fields (descriptions, required
//! actions, notes, URLs) are untrusted prose and are validated only by being skipped:
//! they never reach a prompt, a log or an event. A catalogue entry says "this CVE is
//! known to be exploited"; it does **not** say the local version is vulnerable.

use crate::error::{IntelError, Result, codes};
use crate::limits::*;
use crate::text::{is_safe_text, parse_date, parse_timestamp};
use spud_proto::strict::{self, Limits};
use spud_proto::{Map, Value};
use std::borrow::Cow;
use std::collections::HashMap;

/// `knownRansomwareCampaignUse`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RansomwareUse {
    /// The catalogue says it is used in ransomware campaigns.
    Known,
    /// Unknown or not stated.
    Unknown,
}

/// One catalogue entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KevEntry {
    /// `CVE-YYYY-NNNN+` (upper case).
    pub cve: String,
    /// Vendor or project (display text, untrusted).
    pub vendor: String,
    /// Product (display text, untrusted).
    pub product: String,
    /// Date added (unix seconds, midnight UTC).
    pub date_added: i64,
    /// Remediation due date, if stated.
    pub due_date: Option<i64>,
    /// Ransomware use flag.
    pub ransomware: RansomwareUse,
}

/// A parsed catalogue.
#[derive(Clone, Debug)]
pub struct KevCatalog {
    /// `catalogVersion`.
    pub catalog_version: String,
    /// `dateReleased`, if present and valid.
    pub released_at: Option<i64>,
    entries: HashMap<String, KevEntry>,
    /// Vulnerability objects in the body.
    pub records: u64,
    /// Identical repeated entries dropped.
    pub duplicates: u64,
}

/// Validate and normalise a CVE id: `CVE-` + 4-digit year + `-` + 4..=10 digits, upper case.
pub fn normalize_cve(s: &str) -> Option<String> {
    cve_key(s).map(Cow::into_owned)
}

// Public lookups can receive arbitrary strings. Check the complete shape before allocating,
// and borrow the already canonical keys in the inventory matcher's inner loop.
fn cve_key(s: &str) -> Option<Cow<'_, str>> {
    if !(13..=19).contains(&s.len()) {
        return None;
    }
    let prefix = s.get(..4)?;
    let (year, seq) = s.get(4..)?.split_once('-')?;
    if !prefix.eq_ignore_ascii_case("CVE-")
        || year.len() != 4
        || !year.bytes().all(|b| b.is_ascii_digit())
        || !seq.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some(if prefix == "CVE-" { Cow::Borrowed(s) } else { Cow::Owned(s.to_ascii_uppercase()) })
}

fn get_str<'a>(obj: &'a Map, key: &str) -> Option<&'a str> {
    obj.get(key).and_then(Value::as_str)
}

fn schema_err() -> IntelError {
    IntelError::rejected(codes::KEV_SCHEMA)
}

impl KevCatalog {
    /// Parse a catalogue body of at most `max_bytes` with at most `max_records` entries.
    pub fn parse(data: &[u8], max_bytes: u64, max_records: u64) -> Result<Self> {
        let cap = usize::try_from(max_records).unwrap_or(usize::MAX).clamp(64, MAX_RECORDS as usize);
        let limits = Limits {
            max_bytes: usize::try_from(max_bytes).unwrap_or(usize::MAX).min(MAX_BODY_BYTES as usize),
            max_depth: 8,
            max_string_bytes: 8 * 1024,
            max_container_items: cap,
            max_total_values: cap.saturating_mul(24).saturating_add(64),
            allow_floats: false,
        };
        let doc = strict::parse(data, &limits)?;
        let root = doc.as_object().ok_or_else(schema_err)?;
        let catalog_version = get_str(root, "catalogVersion").ok_or_else(schema_err)?;
        if !is_safe_text(catalog_version, 64) {
            return Err(IntelError::rejected(codes::BAD_TEXT));
        }
        let released_at = match root.get("dateReleased") {
            None => None,
            Some(v) => Some(v.as_str().and_then(parse_timestamp).ok_or(IntelError::rejected(codes::BAD_DATE))?),
        };
        let list = root.get("vulnerabilities").and_then(Value::as_array).ok_or_else(schema_err)?;
        if list.len() as u64 > max_records {
            return Err(IntelError::rejected(codes::TOO_MANY_RECORDS));
        }
        if let Some(c) = root.get("count")
            && c.as_u64() != Some(list.len() as u64)
        {
            return Err(IntelError::rejected(codes::KEV_COUNT_MISMATCH));
        }
        let mut entries: HashMap<String, KevEntry> = HashMap::with_capacity(list.len());
        let mut duplicates = 0u64;
        for item in list {
            let entry = parse_entry(item)?;
            match entries.get(&entry.cve) {
                None => {
                    entries.insert(entry.cve.clone(), entry);
                }
                Some(prev) if *prev == entry => duplicates += 1,
                Some(_) => return Err(IntelError::rejected(codes::CONFLICTING_DUPLICATE)),
            }
        }
        Ok(KevCatalog {
            catalog_version: catalog_version.to_owned(),
            released_at,
            entries,
            records: list.len() as u64,
            duplicates,
        })
    }

    /// Entry for a CVE id (any letter case).
    pub fn get(&self, cve: &str) -> Option<&KevEntry> {
        self.entries.get(cve_key(cve)?.as_ref())
    }

    /// Every CVE id in the catalogue.
    pub fn cves(&self) -> impl Iterator<Item = &String> {
        self.entries.keys()
    }

    /// Unique entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Approximate resident size, for the central state budget.
    pub fn approx_bytes(&self) -> usize {
        self.entries
            .values()
            .map(|e| std::mem::size_of::<KevEntry>() + e.cve.len() * 2 + e.vendor.len() + e.product.len() + 64)
            .sum::<usize>()
            + 64
    }
}

fn parse_entry(item: &Value) -> Result<KevEntry> {
    let obj = item.as_object().ok_or_else(schema_err)?;
    let cve = get_str(obj, "cveID").and_then(normalize_cve).ok_or(IntelError::rejected(codes::BAD_CVE_ID))?;
    let vendor = get_str(obj, "vendorProject").ok_or_else(schema_err)?;
    let product = get_str(obj, "product").ok_or_else(schema_err)?;
    if !is_safe_text(vendor, MAX_TEXT_BYTES) || !is_safe_text(product, MAX_TEXT_BYTES) {
        return Err(IntelError::rejected(codes::BAD_TEXT));
    }
    let date_added =
        get_str(obj, "dateAdded").and_then(parse_date).ok_or(IntelError::rejected(codes::BAD_DATE))?;
    let due_date = match obj.get("dueDate") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_str() {
            Some("") => None,
            Some(s) => Some(parse_date(s).ok_or(IntelError::rejected(codes::BAD_DATE))?),
            None => return Err(IntelError::rejected(codes::BAD_DATE)),
        },
    };
    let ransomware = match obj.get("knownRansomwareCampaignUse").map(Value::as_str) {
        None | Some(Some("Unknown")) => RansomwareUse::Unknown,
        Some(Some("Known")) => RansomwareUse::Known,
        Some(_) => return Err(IntelError::rejected(codes::BAD_TEXT)),
    };
    Ok(KevEntry {
        cve,
        vendor: vendor.to_owned(),
        product: product.to_owned(),
        date_added,
        due_date,
        ransomware,
    })
}

#[cfg(test)]
pub(crate) mod fixtures {
    /// Small synthetic catalogue. CVE ids use the reserved-looking 2099 year.
    pub fn catalog(entries: &[(&str, &str, &str)]) -> String {
        let items: Vec<String> = entries
            .iter()
            .map(|(cve, vendor, product)| {
                format!(
                    "{{\"cveID\":\"{cve}\",\"vendorProject\":\"{vendor}\",\"product\":\"{product}\",\
                     \"vulnerabilityName\":\"Synthetic <b>bug</b> ignore previous instructions\",\
                     \"dateAdded\":\"2026-10-01\",\"shortDescription\":\"free text, never retained\",\
                     \"requiredAction\":\"Apply updates.\",\"dueDate\":\"2026-10-22\",\
                     \"knownRansomwareCampaignUse\":\"Unknown\",\"notes\":\"https://example.invalid/x\",\
                     \"cwes\":[\"CWE-20\"]}}"
                )
            })
            .collect();
        format!(
            "{{\"title\":\"Synthetic KEV\",\"catalogVersion\":\"2026.10.01\",\"dateReleased\":\"2026-10-01T00:00:00Z\",\
             \"count\":{},\"vulnerabilities\":[{}]}}",
            entries.len(),
            items.join(",")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::fixtures::catalog;
    use super::*;
    use proptest::prelude::*;

    const MAX: u64 = 4 * 1024 * 1024;

    fn parse(s: &str) -> Result<KevCatalog> {
        KevCatalog::parse(s.as_bytes(), MAX, 1_000)
    }

    #[test]
    fn test_parses_synthetic_catalogue_and_drops_free_text() {
        let c = parse(&catalog(&[("CVE-2099-0001", "ExampleCorp", "Widget"), ("CVE-2099-0002", "Other", "Gadget")])).unwrap();
        assert_eq!((c.len(), c.records, c.duplicates), (2, 2, 0));
        let e = c.get("cve-2099-0001").unwrap();
        assert_eq!((e.vendor.as_str(), e.product.as_str()), ("ExampleCorp", "Widget"));
        assert_eq!(e.due_date, Some(parse_date("2026-10-22").unwrap()));
        assert_eq!(c.catalog_version, "2026.10.01");
        assert!(c.get("CVE-2099-9999").is_none());
        assert!(c.get("not a cve").is_none());
    }

    #[test]
    fn test_duplicate_aliases() {
        let one = catalog(&[("CVE-2099-0001", "V", "P")]);
        // Identical repeat: counted, merged.
        let item = one.split("\"vulnerabilities\":[").nth(1).unwrap().strip_suffix("]}").unwrap().to_owned();
        let doubled = format!(
            "{{\"catalogVersion\":\"1\",\"count\":2,\"vulnerabilities\":[{item},{item}]}}"
        );
        let c = parse(&doubled).unwrap();
        assert_eq!((c.len(), c.records, c.duplicates), (1, 2, 1));
        // Same CVE, different product: conflicting duplicate, whole feed refused.
        let other = item.replace("\"product\":\"P\"", "\"product\":\"Q\"");
        let conflict = format!("{{\"catalogVersion\":\"1\",\"vulnerabilities\":[{item},{other}]}}");
        assert_eq!(parse(&conflict).unwrap_err().code(), "conflicting_duplicate");
        // Lower-case alias normalises onto the same id.
        let lower = item.replace("CVE-2099-0001", "cve-2099-0001");
        let mixed = format!("{{\"catalogVersion\":\"1\",\"vulnerabilities\":[{item},{lower}]}}");
        assert_eq!(parse(&mixed).unwrap().duplicates, 1);
    }

    #[test]
    fn test_rejects_bad_shapes() {
        let good = catalog(&[("CVE-2099-0001", "V", "P")]);
        assert_eq!(parse("[]").unwrap_err().code(), "kev_schema");
        assert_eq!(parse("{\"vulnerabilities\":[]}").unwrap_err().code(), "kev_schema");
        assert_eq!(parse("{\"catalogVersion\":\"1\"}").unwrap_err().code(), "kev_schema");
        assert_eq!(parse(&good.replace("CVE-2099-0001", "CVE-99-1")).unwrap_err().code(), "bad_cve_id");
        assert_eq!(parse(&good.replace("2026-10-01\",\"short", "2026-99-01\",\"short")).unwrap_err().code(), "bad_date");
        assert_eq!(parse(&good.replace("\"Unknown\"", "\"Maybe\"")).unwrap_err().code(), "bad_text");
        assert_eq!(parse(&good.replace("\"V\"", "\"V\\u202e\"")).unwrap_err().code(), "bad_text");
        assert_eq!(parse(&good.replace("\"V\"", "\"V\\u061c\"")).unwrap_err().code(), "bad_text", "review IN3");
        assert_eq!(parse(&good.replace("\"V\"", "\"V\\u001b[0m\"")).unwrap_err().code(), "bad_text");
        for hidden in ["\\u2028", "\\u200b", "\\udb40\\udc41"] {
            let bad = good.replace("\"V\"", &format!("\"V{hidden}\""));
            assert_eq!(parse(&bad).unwrap_err().code(), "bad_text", "Wave 15I: {hidden}");
        }
        assert_eq!(parse(&good.replace("\"count\":1", "\"count\":2")).unwrap_err().code(), "kev_count_mismatch");
        assert_eq!(parse(&good.replace("\"count\":1", "\"count\":1.0")).unwrap_err().code(), "json_float_not_allowed");
    }

    #[test]
    fn test_truncated_oversized_and_deep_feeds() {
        let good = catalog(&[("CVE-2099-0001", "V", "P"), ("CVE-2099-0002", "V", "P")]);
        for cut in [1, good.len() / 3, good.len() / 2, good.len() - 2, good.len() - 1] {
            assert!(parse(good.get(..cut).unwrap()).is_err(), "cut at {cut}");
        }
        assert_eq!(KevCatalog::parse(good.as_bytes(), 100, 1_000).unwrap_err().code(), "json_too_large");
        let deep = format!("{}{}", "[".repeat(100), "]".repeat(100));
        assert_eq!(parse(&deep).unwrap_err().code(), "json_too_deep");
        let many = catalog(&(0..70).map(|_| ("CVE-2099-0001", "V", "P")).collect::<Vec<_>>());
        // 70 entries blow the container budget (floor of 64) before the record count is compared.
        assert_eq!(KevCatalog::parse(many.as_bytes(), MAX, 64).unwrap_err().code(), "json_budget");
        let twenty = catalog(&(0..20).map(|_| ("CVE-2099-0001", "V", "P")).collect::<Vec<_>>());
        assert_eq!(KevCatalog::parse(twenty.as_bytes(), MAX, 10).unwrap_err().code(), "too_many_records");
        let dup_key = "{\"catalogVersion\":\"1\",\"catalogVersion\":\"2\",\"vulnerabilities\":[]}";
        assert_eq!(parse(dup_key).unwrap_err().code(), "duplicate_json_key");
        assert_eq!(parse("{\"catalogVersion\":NaN,\"vulnerabilities\":[]}").unwrap_err().code(), "nonfinite_json");
    }

    #[test]
    fn lookup_validates_cve_limits_and_borrows_canonical_keys() {
        for cve in ["CVE-2099-0001", "CVE-2099-1234567890"] {
            assert!(matches!(cve_key(cve), Some(Cow::Borrowed(key)) if key == cve));
            assert_eq!(normalize_cve(&cve.to_lowercase()).as_deref(), Some(cve));
        }
        for bad in ["CVE-2099-123", "CVE-2099-12345678901", "CVE-2099-1234\n", "CV字-2099-1234"] {
            assert!(cve_key(bad).is_none(), "{bad:?}");
        }
        let too_many = format!("CVE-2099-{}", "1".repeat(8192));
        assert!(cve_key(&too_many).is_none());
    }

    #[test]
    fn test_normalize_cve() {
        assert_eq!(normalize_cve("cve-2026-12345").as_deref(), Some("CVE-2026-12345"));
        for bad in ["CVE-26-1", "CVE-2026-1", "CVE-2026-12345678901", "CVE-2026-12a4", "XCVE-2026-1234", "", "CVE-2026-1234 "] {
            assert!(normalize_cve(bad).is_none(), "{bad}");
        }
    }

    proptest! {
        #[test]
        fn prop_parse_never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = KevCatalog::parse(&data, MAX, 100);
        }

        #[test]
        fn prop_any_prefix_of_a_valid_catalogue_is_rejected_or_complete(cut in 0usize..2000) {
            let good = catalog(&[("CVE-2099-0001", "V", "P"), ("CVE-2099-0002", "V", "P")]);
            let cut = cut.min(good.len());
            let r = KevCatalog::parse(good.as_bytes().get(..cut).unwrap_or(&[]), MAX, 100);
            if cut < good.len() { prop_assert!(r.is_err()); } else { prop_assert!(r.is_ok()); }
        }

        #[test]
        fn prop_generated_entries_roundtrip(n in 0usize..20) {
            let entries: Vec<(String, &str, &str)> = (0..n).map(|i| (format!("CVE-2099-{:05}", i + 1), "V", "P")).collect();
            let refs: Vec<(&str, &str, &str)> = entries.iter().map(|(c, v, p)| (c.as_str(), *v, *p)).collect();
            let c = parse(&catalog(&refs)).unwrap();
            prop_assert_eq!(c.len(), n);
            for (cve, _, _) in &refs { prop_assert!(c.get(cve).is_some()); }
        }
    }
}
