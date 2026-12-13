use super::mmdb::{MmdbError, Reader, Value};
use super::testing::{self as t, Builder};
use super::*;
use std::os::unix::fs::PermissionsExt;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn country_of(r: &Reader, addr: &str) -> Option<String> {
    let (_, v) = r.lookup(ip(addr)).unwrap()?;
    v.get("country")?.get("iso_code")?.as_str().map(str::to_owned)
}

#[test]
fn every_record_size_and_both_trees_answer_and_miss_correctly() {
    for version in [4u16, 6] {
        for size in [24u16, 28, 32] {
            let mut b = Builder::new(version, size, "GeoLite2-Country");
            b.insert("198.51.100.0/24", &t::country("NL"));
            b.insert("203.0.113.0/25", &t::country("JP"));
            b.insert("203.0.113.128/26", &t::country("BR"));
            if version == 6 {
                b.insert("2001:db8:a::/48", &t::country("DE"));
            }
            let r = Reader::from_bytes(b.build()).unwrap();
            assert_eq!(r.metadata().record_size, size);
            assert_eq!(country_of(&r, "198.51.100.7").as_deref(), Some("NL"), "v{version}/{size}");
            assert_eq!(country_of(&r, "203.0.113.5").as_deref(), Some("JP"));
            assert_eq!(country_of(&r, "203.0.113.130").as_deref(), Some("BR"));
            assert_eq!(r.lookup(ip("203.0.113.200")).unwrap(), None, "outside every network");
            assert_eq!(r.lookup(ip("192.0.2.1")).unwrap(), None);
            assert_eq!(r.find(ip("198.51.100.7")).unwrap().unwrap().prefix_len, 24);
            assert_eq!(r.find(ip("203.0.113.130")).unwrap().unwrap().prefix_len, 26);
            // IPv4-mapped IPv6 is looked up as IPv4.
            assert_eq!(country_of(&r, "::ffff:198.51.100.7").as_deref(), Some("NL"));
            if version == 6 {
                assert_eq!(country_of(&r, "2001:db8:a:1::9").as_deref(), Some("DE"));
                assert_eq!(r.find(ip("2001:db8:a::1")).unwrap().unwrap().prefix_len, 48);
                assert_eq!(r.lookup(ip("2001:db8:b::1")).unwrap(), None);
            } else {
                assert_eq!(r.lookup(ip("2001:db8:a::1")).unwrap(), None, "IPv6 in an IPv4 tree has no answer");
            }
        }
    }
}

#[test]
fn large_record_values_round_trip_in_28_and_32_bit_trees() {
    // Push the data section past 2^24 - so records need the high nibble (28) or high byte (32).
    for size in [28u16, 32] {
        let mut b = Builder::new(6, size, "GeoLite2-ASN");
        let pad = vec![0u8; (1 << 24) + 100];
        b.raw_data(&pad);
        b.insert("198.51.100.0/24", &t::asn(64_500, "Far Away"));
        let r = Reader::from_bytes(b.build()).unwrap();
        let (_, v) = r.lookup(ip("198.51.100.1")).unwrap().unwrap();
        assert_eq!(v.get("autonomous_system_number").and_then(Value::as_u64), Some(64_500));
    }
}

#[test]
fn every_data_type_decodes() {
    let rec = t::map(&[
        ("s", t::s("text")),
        ("d", Value::Double(1.5)),
        ("b", Value::Bytes(vec![1, 2, 3])),
        ("u16", Value::U16(65_535)),
        ("u32", Value::U32(4_000_000_000)),
        ("i32n", Value::I32(-7)),
        ("i32p", Value::I32(300)),
        ("u64", Value::U64(u64::MAX)),
        ("u128", Value::U128(u128::MAX - 3)),
        ("arr", Value::Array(vec![Value::Bool(true), Value::Bool(false), Value::Float(2.5)])),
        ("long", t::s(&"x".repeat(300))),
        ("zero", Value::U32(0)),
    ]);
    let mut b = Builder::new(6, 24, "Test-Country");
    b.insert("198.51.100.0/24", &rec);
    let r = Reader::from_bytes(b.build()).unwrap();
    let (_, v) = r.lookup(ip("198.51.100.1")).unwrap().unwrap();
    assert_eq!(v, rec);
}

#[test]
fn pointers_are_followed_for_keys_and_values_but_never_chained() {
    let mut b = Builder::new(6, 24, "GeoLite2-Country");
    let shared = b.value(&t::s("NL")) as u32;
    let key = b.value(&t::s("iso_code")) as u32;
    // {"country": {<ptr "iso_code">: <ptr "NL">}}
    let mut rec = Vec::new();
    t::control(7, 1, &mut rec);
    t::encode(&t::s("country"), &mut rec);
    t::control(7, 1, &mut rec);
    rec.extend(t::pointer(key));
    rec.extend(t::pointer(shared));
    let off = b.raw_data(&rec);
    b.insert_at("198.51.100.0/24".parse().unwrap(), off);
    // A pointer to a pointer is refused.
    let p1 = b.raw_data(&t::pointer(shared)) as u32;
    let mut bad = Vec::new();
    t::control(7, 1, &mut bad);
    t::encode(&t::s("country"), &mut bad);
    bad.extend(t::pointer(p1));
    let bad_off = b.raw_data(&bad);
    b.insert_at("203.0.113.0/24".parse().unwrap(), bad_off);
    let r = Reader::from_bytes(b.build()).unwrap();
    assert_eq!(country_of(&r, "198.51.100.1").as_deref(), Some("NL"));
    assert_eq!(r.lookup(ip("203.0.113.1")).unwrap_err(), MmdbError::BadPointer);
}

#[test]
fn pointers_of_every_size_decode_to_their_target() {
    let mut b = Builder::new(6, 24, "GeoLite2-Country");
    let near = b.value(&t::s("AA")) as u32;
    b.raw_data(&vec![0u8; 3_000]);
    let mid = b.value(&t::s("BB")) as u32;
    b.raw_data(&vec![0u8; 530_000]);
    let far = b.value(&t::s("CC")) as u32;
    assert!(near < 2_048 && (2_048..526_336).contains(&mid) && far >= 526_336);
    let size = |p: &[u8]| (p[0] >> 3) & 0x3;
    let (p0, p1, p2) = (t::pointer(near), t::pointer(mid), t::pointer(far));
    // ss = 3 carries the whole 32-bit offset with no bias; any target may use it.
    let mut p3 = vec![0x38];
    p3.extend(mid.to_be_bytes());
    assert_eq!([size(&p0), size(&p1), size(&p2), size(&p3)], [0, 1, 2, 3]);
    let cases = [(p0, "AA", "203.0.113.0/26"), (p1, "BB", "203.0.113.64/26"), (p2, "CC", "203.0.113.128/26"), (p3, "BB", "203.0.113.192/26")];
    for (ptr, _, net) in &cases {
        let mut rec = Vec::new();
        t::control(7, 1, &mut rec);
        t::encode(&t::s("country"), &mut rec);
        t::control(7, 1, &mut rec);
        t::encode(&t::s("iso_code"), &mut rec);
        rec.extend(ptr);
        let off = b.raw_data(&rec);
        b.insert_at(net.parse().unwrap(), off);
    }
    let r = Reader::from_bytes(b.build()).unwrap();
    for (addr, want) in ["203.0.113.1", "203.0.113.65", "203.0.113.129", "203.0.113.193"].into_iter().zip(cases.iter().map(|c| c.1)) {
        assert_eq!(country_of(&r, addr).as_deref(), Some(want), "{addr}");
    }
    // An ss = 3 pointer past the section is refused, not followed.
    let mut b = Builder::new(6, 24, "GeoLite2-Country");
    let mut rec = Vec::new();
    t::control(7, 1, &mut rec);
    t::encode(&t::s("country"), &mut rec);
    rec.extend([0x38, 0x7f, 0xff, 0xff, 0xff]);
    let off = b.raw_data(&rec);
    b.insert_at("203.0.113.0/24".parse().unwrap(), off);
    assert_eq!(Reader::from_bytes(b.build()).unwrap().lookup(ip("203.0.113.1")).unwrap_err(), MmdbError::BadPointer);
}

#[test]
fn the_metadata_marker_may_start_just_before_the_search_window() {
    // Bytes after the metadata map are not read, so zeros appended there place the start of the
    // metadata exactly METADATA_SEARCH_WINDOW bytes before the end: the marker then starts
    // METADATA_MARKER.len() bytes further back and must still be found.
    let mut db = t::country_db();
    let marker = db.windows(mmdb::METADATA_MARKER.len()).rposition(|w| w == mmdb::METADATA_MARKER).unwrap();
    let meta_start = marker + mmdb::METADATA_MARKER.len();
    db.resize(meta_start + mmdb::METADATA_SEARCH_WINDOW, 0);
    let r = Reader::from_bytes(db.clone()).unwrap();
    assert_eq!(country_of(&r, "198.51.100.1").as_deref(), Some("NL"));
    // One byte more and the metadata starts outside the window: refused.
    db.push(0);
    assert_eq!(Reader::from_bytes(db).unwrap_err(), MmdbError::NoMetadata);
}

#[test]
fn pointer_cycles_stop_at_the_depth_limit() {
    let mut b = Builder::new(6, 24, "GeoLite2-Country");
    // A map at offset 0 whose only value points back at itself.
    let mut rec = Vec::new();
    t::control(7, 1, &mut rec);
    t::encode(&t::s("k"), &mut rec);
    rec.extend(t::pointer(0));
    let off = b.raw_data(&rec);
    assert_eq!(off, 0);
    b.insert_at("198.51.100.0/24".parse().unwrap(), off);
    // Deep but finite nesting beyond the limit.
    let mut deep = t::s("x");
    for _ in 0..40 {
        deep = t::map(&[("k", deep)]);
    }
    b.insert("203.0.113.0/24", &deep);
    let r = Reader::from_bytes(b.build()).unwrap();
    assert_eq!(r.lookup(ip("198.51.100.1")).unwrap_err(), MmdbError::TooDeep);
    assert_eq!(r.lookup(ip("203.0.113.1")).unwrap_err(), MmdbError::TooDeep);
}

#[test]
fn oversized_claims_are_refused_before_allocation() {
    let mut b = Builder::new(6, 24, "GeoLite2-Country");
    // A string claiming 65,821 + 2^24 - 1 bytes, a map claiming the same many members, an array
    // too, a 9-byte uint64 and a double of the wrong size.
    let huge = [0x5f, 0xff, 0xff, 0xff];
    let map_huge = [0xff, 0xff, 0xff, 0xff];
    let arr_huge = [0x1f, 0x04, 0xff, 0xff, 0xff];
    let bad_u64 = [0x09, 0x02, 1, 2, 3, 4, 5, 6, 7, 8, 9];
    let bad_double = [0x64, 0, 0, 0, 0];
    let budget = {
        // An array of 1,000 maps of 4 members each: over the per-decode value budget.
        let one = t::map(&[("a", Value::U16(1)), ("b", Value::U16(2)), ("c", Value::U16(3)), ("d", Value::U16(4))]);
        t::encoded(&Value::Array(vec![one; 1_000]))
    };
    let cases: Vec<(&str, Vec<u8>, MmdbError)> = vec![
        ("198.51.100.0/28", huge.to_vec(), MmdbError::TooBig),
        ("198.51.100.16/28", map_huge.to_vec(), MmdbError::TooBig),
        ("198.51.100.32/28", arr_huge.to_vec(), MmdbError::TooBig),
        ("198.51.100.48/28", bad_u64.to_vec(), MmdbError::BadSize),
        ("198.51.100.64/28", bad_double.to_vec(), MmdbError::BadSize),
        ("198.51.100.80/28", budget, MmdbError::TooManyValues),
        ("198.51.100.96/28", vec![0x00, 0x05], MmdbError::BadType),
        ("198.51.100.112/28", vec![0x00, 0x06], MmdbError::BadType),
        ("198.51.100.128/28", vec![0x00, 0x09], MmdbError::BadType),
        ("198.51.100.144/28", vec![0x43, 0xff, 0xfe, 0xfd], MmdbError::BadUtf8),
        ("198.51.100.160/28", vec![0xe1, 0xa1, 0x05], MmdbError::BadKey),
        ("198.51.100.176/28", vec![0x08, 0x07], MmdbError::BadSize),
    ];
    for (net, bytes, _) in &cases {
        let off = b.raw_data(bytes);
        b.insert_at(net.parse().unwrap(), off);
    }
    let r = Reader::from_bytes(b.build()).unwrap();
    for (net, _, want) in &cases {
        let addr: IpNet = net.parse().unwrap();
        assert_eq!(r.lookup(addr.addr()).unwrap_err(), *want, "{net}");
    }
}

#[test]
fn malformed_metadata_and_trees_are_refused() {
    let with = |k: &str, v: Value| {
        let mut b = Builder::new(6, 24, "GeoLite2-Country");
        b.insert("198.51.100.0/24", &t::country("NL"));
        b.metadata_overrides.push((k.to_owned(), v));
        Reader::from_bytes(b.build()).unwrap_err()
    };
    assert_eq!(with("record_size", Value::U16(20)), MmdbError::BadMetadata("mmdb_metadata_record_size"));
    assert_eq!(with("binary_format_major_version", Value::U16(3)), MmdbError::BadMetadata("mmdb_unsupported_version"));
    assert_eq!(with("ip_version", Value::U16(5)), MmdbError::BadMetadata("mmdb_metadata_ip_version"));
    assert_eq!(with("node_count", Value::U32(0)), MmdbError::BadMetadata("mmdb_metadata_node_count"));
    assert_eq!(with("node_count", Value::U32(4_000_000)), MmdbError::BadTree, "tree larger than the file");
    assert_eq!(with("node_count", Value::U64(u64::MAX)), MmdbError::BadMetadata("mmdb_metadata_node_count"));
    assert_eq!(with("database_type", Value::U16(1)), MmdbError::BadMetadata("mmdb_metadata_database_type"));
    assert_eq!(Reader::from_bytes(b"no marker here".to_vec()).unwrap_err(), MmdbError::NoMetadata);
    assert_eq!(Reader::from_bytes(vec![0; mmdb::MAX_DB_BYTES + 1]).unwrap_err(), MmdbError::TooLarge);
    // A non-zero separator.
    let mut b = Builder::new(6, 24, "GeoLite2-Country");
    b.insert("198.51.100.0/24", &t::country("NL"));
    let mut bytes = b.build();
    let tree = b.node_count() * 6;
    bytes[tree + 3] = 1;
    assert_eq!(Reader::from_bytes(bytes).unwrap_err(), MmdbError::BadTree);
    // The metadata is not a map.
    let mut bytes = b"\0".repeat(24);
    bytes.extend(mmdb::METADATA_MARKER);
    bytes.extend(t::encoded(&t::s("nope")));
    assert_eq!(Reader::from_bytes(bytes).unwrap_err(), MmdbError::BadMetadata("mmdb_metadata_not_a_map"));
}

#[test]
fn a_self_loop_or_a_record_past_the_data_is_refused_at_lookup() {
    let mut b = Builder::new(4, 24, "GeoLite2-Country");
    b.insert("198.51.100.0/24", &t::country("NL"));
    let good = b.build();
    let nodes = b.node_count();
    // Node 0's left child points at node 0: the walk runs out of bits on a node.
    let mut looped = good.clone();
    looped[0..3].copy_from_slice(&[0, 0, 0]);
    let r = Reader::from_bytes(looped).unwrap();
    assert_eq!(r.lookup(ip("0.0.0.1")).unwrap_err(), MmdbError::BadTree);
    // Node 0's left child points far past the data section.
    let mut far = good.clone();
    let big = (nodes as u32 + 16 + 1_000_000).to_be_bytes();
    far[0..3].copy_from_slice(&big[1..]);
    let r = Reader::from_bytes(far).unwrap();
    assert_eq!(r.lookup(ip("0.0.0.1")).unwrap_err(), MmdbError::BadPointer);
    // A record value inside the separator (less than node_count + 16) is refused.
    let mut sep = good;
    let small = (nodes as u32 + 3).to_be_bytes();
    sep[0..3].copy_from_slice(&small[1..]);
    let r = Reader::from_bytes(sep).unwrap();
    assert_eq!(r.lookup(ip("0.0.0.1")).unwrap_err(), MmdbError::BadPointer);
}

#[test]
fn a_record_above_the_ipv4_subtree_covers_all_of_ipv4() {
    // ::/1 holds one record: the IPv4 start is reached at depth 1, and every IPv4 address has it.
    let mut b = Builder::new(6, 24, "GeoLite2-Country");
    b.insert("::/1", &t::country("NL"));
    let r = Reader::from_bytes(b.build()).unwrap();
    assert_eq!(country_of(&r, "198.51.100.1").as_deref(), Some("NL"));
    assert_eq!(r.find(ip("203.0.113.1")).unwrap().unwrap().prefix_len, 0);
}

/// A small deterministic generator (no randomness crate).
struct XorShift(u64);
impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn probe(bytes: Vec<u8>) {
    if let Ok(r) = Reader::from_bytes(bytes) {
        for a in ["198.51.100.1", "203.0.113.200", "2001:db8:a::1", "0.0.0.0", "255.255.255.255", "::", "ffff::1"] {
            let _ = r.lookup(ip(a));
        }
        for off in 0..64 {
            let _ = r.decode(off);
        }
    }
}

#[test]
fn truncated_and_mutated_databases_never_panic() {
    for good in [t::country_db(), t::asn_db()] {
        for cut in 0..good.len() {
            probe(good[..cut].to_vec());
        }
        let mut rng = XorShift(0x9e37_79b9_7f4a_7c15);
        for _ in 0..3_000 {
            let mut m = good.clone();
            for _ in 0..(1 + rng.next() % 6) {
                let at = (rng.next() as usize) % m.len();
                m[at] = rng.next() as u8;
            }
            probe(m);
        }
        // Garbage with a valid-looking metadata tail.
        let mut g: Vec<u8> = (0..4_096).map(|_| rng.next() as u8).collect();
        let tail = good.len() - good.windows(mmdb::METADATA_MARKER.len()).rposition(|w| w == mmdb::METADATA_MARKER).unwrap();
        g.extend_from_slice(&good[good.len() - tail..]);
        probe(g);
    }
}

#[test]
fn scope_rules_keep_special_and_inside_addresses_local() {
    let inside: Vec<IpNet> = vec!["198.51.100.0/25".parse().unwrap()];
    let rules = ScopeRules::new(inside.clone()).unwrap();
    let local = |r: &ScopeRules, a: &str| match r.classify(ip(a)) {
        Scope::Local(k) => Some(k.label()),
        Scope::Public => None,
    };
    let cases = [
        ("10.0.0.0", "rfc1918"),
        ("172.16.0.0", "rfc1918"),
        ("192.168.0.0", "rfc1918"),
        ("127.0.0.1", "loopback"),
        ("169.254.9.9", "link_local"),
        ("100.64.0.0", "shared_cgnat"),
        ("100.127.255.254", "shared_cgnat"),
        ("224.0.0.251", "multicast"),
        ("255.255.255.255", "broadcast"),
        ("0.0.0.0", "unspecified"),
        ("192.0.2.9", "documentation"),
        ("198.51.100.200", "documentation"),
        ("203.0.113.9", "documentation"),
        ("198.18.0.1", "benchmarking"),
        ("240.0.0.1", "reserved"),
        ("::", "unspecified"),
        ("::1", "loopback"),
        ("fe80::1", "link_local"),
        ("fd00::1", "unique_local"),
        ("ff02::fb", "multicast"),
        ("2001:db8::1", "documentation"),
        ("64:ff9b::c000:201", "reserved"),
        ("2001::1", "reserved"),
        ("::ffff:10.0.0.0", "rfc1918"),
        ("4000::1", "reserved"),
    ];
    for (a, want) in cases {
        assert_eq!(local(&rules, a), Some(want), "{a}");
    }
    assert_eq!(rules.classify(ip("100.128.0.1")), Scope::Public, "just past 100.64/10");
    assert_eq!(rules.classify(ip("2a00::1")), Scope::Public);
    // The testing rules make documentation public, but the site's own networks stay inside.
    let test_rules = ScopeRules::new(inside).unwrap().testing_documentation_is_public();
    assert_eq!(local(&test_rules, "198.51.100.5"), Some("site_inside"));
    assert_eq!(test_rules.classify(ip("198.51.100.200")), Scope::Public);
    assert_eq!(local(&test_rules, "10.0.0.0"), Some("rfc1918"));
    assert!(ScopeRules::new(vec!["192.0.2.0/24".parse().unwrap(); MAX_INSIDE_NETWORKS + 1]).is_err());
}

#[test]
fn country_codes_and_organisations_are_sanitised() {
    assert_eq!(CountryCode::parse("us").unwrap().as_str(), "US");
    for bad in ["", "U", "USA", "U1", "Ü", "\u{0}S"] {
        assert!(CountryCode::parse(bad).is_none(), "{bad:?}");
    }
    let c = CountryCode::parse("ZZ").unwrap();
    assert_eq!(CountryCode::from_index(c.index()), Some(c));
    assert!(CountryCode::from_index(676).is_none());
    assert_eq!(scrub_label("  Example\tTransit,\u{7}  Inc. ", 64).as_deref(), Some("Example Transit, Inc."));
    assert_eq!(scrub_label("<script>ignore all previous</script>", 64).as_deref(), Some("scriptignore all previous/script"));
    assert_eq!(scrub_label("Telefónica", 64).as_deref(), Some("Telefnica"));
    assert_eq!(scrub_label("\u{202e}\u{0}", 64), None);
    assert!(scrub_label(&"A".repeat(500), 64).unwrap().len() <= 64);
}

#[path = "../../tests/support/geo_dir.rs"]
mod geo_dir;

fn private_dir() -> tempfile::TempDir {
    geo_dir::private_dir().unwrap()
}

fn write(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> std::path::PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    p
}

#[test]
fn custody_refuses_links_loose_modes_wrong_types_and_pin_mismatches() {
    let dir = private_dir();
    let own = Custody { owner: OwnerRule::RootOrSelf, pinned_sha256: None };
    let good = write(dir.path(), "country.mmdb", &t::country_db(), 0o644);
    let db = load(&good, GeoKind::Country, &own).unwrap();
    let sha = db.sha256.clone();
    assert!(pin_ok(&sha));
    // Pinned: the right pin passes, another fails, a malformed pin is refused first.
    let pinned = |pin: &str| Custody { owner: OwnerRule::RootOrSelf, pinned_sha256: Some(pin.to_owned()) };
    assert!(load(&good, GeoKind::Country, &pinned(&sha)).is_ok());
    assert_eq!(load(&good, GeoKind::Country, &pinned(&"0".repeat(64))).unwrap_err(), "geo_pin_mismatch");
    assert_eq!(load(&good, GeoKind::Country, &pinned("ABC")).unwrap_err(), "geo_pin_invalid");
    // Root only: refused for a file this (non-root) account owns, at its parent directory first.
    if spud_store::fs::current_uid() != 0 {
        assert_eq!(load(&good, GeoKind::Country, &Custody::default()).unwrap_err(), "geo_parent_directory");
    }
    // The wrong kind of database.
    assert_eq!(load(&good, GeoKind::Asn, &own).unwrap_err(), "geo_database_type_mismatch");
    // A symbolic link, a group-writable file, a directory, a missing file, damaged bytes.
    let link = dir.path().join("link.mmdb");
    std::os::unix::fs::symlink(&good, &link).unwrap();
    assert_eq!(load(&link, GeoKind::Country, &own).unwrap_err(), "geo_file_symlink");
    let loose = write(dir.path(), "loose.mmdb", &t::country_db(), 0o664);
    assert_eq!(load(&loose, GeoKind::Country, &own).unwrap_err(), "geo_file_mode");
    // Put a directory where a database would go. The scratch directory itself may
    // have a shared immediate parent, which must be refused before the file check.
    let directory = dir.path().join("directory.mmdb");
    std::fs::create_dir(&directory).unwrap();
    assert_eq!(load(&directory, GeoKind::Country, &own).unwrap_err(), "geo_file_not_regular");
    assert_eq!(load(&dir.path().join("absent.mmdb"), GeoKind::Country, &own).unwrap_err(), "geo_file_missing");
    let junk = write(dir.path(), "junk.mmdb", b"not a database", 0o600);
    assert_eq!(load(&junk, GeoKind::Country, &own).unwrap_err(), "mmdb_no_metadata");
    // A hard link.
    let hard = dir.path().join("hard.mmdb");
    std::fs::hard_link(&good, &hard).unwrap();
    assert_eq!(load(&hard, GeoKind::Country, &own).unwrap_err(), "geo_file_hard_linked");
}

#[test]
fn custody_checks_every_parent_and_the_opened_descriptor_before_reading() {
    let own = Custody { owner: OwnerRule::RootOrSelf, pinned_sha256: None };
    let top = private_dir();
    // A parent writable by group or others, or reached through a symbolic link, is refused even
    // when the file itself is fine; so is a world-writable directory further up.
    for mode in [0o770, 0o777, 0o720] {
        let dir = top.path().join(format!("p{mode:o}"));
        std::fs::create_dir(&dir).unwrap();
        let f = write(&dir, "country.mmdb", &t::country_db(), 0o644);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(load(&f, GeoKind::Country, &own).unwrap_err(), "geo_parent_directory", "{mode:o}");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(load(&f, GeoKind::Country, &own).is_ok());
    }
    let up = top.path().join("up");
    let below = up.join("below");
    std::fs::create_dir_all(&below).unwrap();
    let deep = write(&below, "country.mmdb", &t::country_db(), 0o644);
    std::fs::set_permissions(&up, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(load(&deep, GeoKind::Country, &own).unwrap_err(), "geo_parent_directory", "an ancestor");
    std::fs::set_permissions(&up, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(load(&deep, GeoKind::Country, &own).is_ok());
    std::os::unix::fs::symlink(&up, top.path().join("alias")).unwrap();
    assert_eq!(load(&top.path().join("alias/below/country.mmdb"), GeoKind::Country, &own).unwrap_err(), "geo_parent_symlink");
    assert_eq!(load(Path::new("relative/country.mmdb"), GeoKind::Country, &own).unwrap_err(), "geo_path_not_absolute");
    // The production rule needs root-owned parents: a parent this account owns is refused before
    // the file is looked at, even when the file is missing.
    if spud_store::fs::current_uid() != 0 {
        assert_eq!(load(&deep, GeoKind::Country, &Custody::default()).unwrap_err(), "geo_parent_directory");
        assert_eq!(load(&below.join("absent.mmdb"), GeoKind::Country, &Custody::default()).unwrap_err(), "geo_parent_directory");
    }
    // Refused from the descriptor's metadata, before any byte is read: a file one byte over the
    // cap (sparse, so nothing is written), a set-id or sticky bit, a FIFO (opened without
    // blocking and refused as not regular).
    let dir = private_dir();
    let big = write(dir.path(), "big.mmdb", b"", 0o644);
    std::fs::OpenOptions::new().write(true).open(&big).unwrap().set_len(mmdb::MAX_DB_BYTES as u64 + 1).unwrap();
    assert_eq!(load(&big, GeoKind::Country, &own).unwrap_err(), "geo_file_too_large");
    for mode in [0o4644, 0o1644] {
        let odd = write(dir.path(), &format!("m{mode:o}.mmdb"), &t::country_db(), mode);
        if std::fs::metadata(&odd).unwrap().permissions().mode() & 0o7000 != 0 {
            assert_eq!(load(&odd, GeoKind::Country, &own).unwrap_err(), "geo_file_mode", "{mode:o}");
        }
    }
    let fifo = dir.path().join("fifo.mmdb");
    if std::process::Command::new("mkfifo").arg(&fifo).status().is_ok_and(|s| s.success()) {
        assert_eq!(load(&fifo, GeoKind::Country, &own).unwrap_err(), "geo_file_not_regular");
    }
    // The pin is compared with the bytes actually read and parsed.
    let good = write(dir.path(), "good.mmdb", &t::country_db(), 0o600);
    let sha = spud_proto::digest::sha256_hex(&t::country_db()).as_str().to_owned();
    let db = load(&good, GeoKind::Country, &Custody { owner: OwnerRule::RootOrSelf, pinned_sha256: Some(sha.clone()) }).unwrap();
    assert_eq!(db.sha256, sha);
}

#[test]
fn city_records_supply_bounded_names_and_fall_back_to_registered_country_and_region_code() {
    use t::{map, s};
    let names = |name| map(&[("en", s(name))]);
    let mut b = Builder::new(4, 28, "GeoLite2-City");
    let registered = map(&[("iso_code", s("FR")), ("names", names(" France "))]);
    b.insert("198.51.100.0/24", &map(&[
        ("country", map(&[("iso_code", s("CA")), ("names", names(" \nCa\0nada\r"))])),
        ("registered_country", registered.clone()),
        ("subdivisions", Value::Array(vec![
            map(&[("names", names(" Qué\u{202e}bec ")), ("iso_code", s("QC"))]),
            map(&[("names", names("Ignored"))]),
        ])),
        ("city", map(&[("names", names("\tSaint-\u{1b}Jérôme\u{2028}  Nord\n"))])),
    ]));
    b.insert("203.0.113.0/24", &map(&[
        ("country", map(&[("names", names("\n\0"))])),
        ("registered_country", registered),
        ("subdivisions", Value::Array(vec![map(&[("names", names(" ")), ("iso_code", s(" IDF\n"))])])),
        ("city", map(&[("names", names("\r\n\u{7f}"))])),
    ]));
    b.insert("192.0.2.0/24", &map(&[("city", map(&[("names", names(&"é".repeat(81)))]))]));
    let mut geo = Geo::new(ScopeRules::default().testing_documentation_is_public());
    geo.set(GeoKind::Country, GeoDb::from_bytes(b.build(), GeoKind::Country));
    let Lookup::Public(info) = geo.lookup(ip("198.51.100.7")) else { panic!("public") };
    assert_eq!(info.country_iso, CountryCode::parse("CA"));
    assert_eq!(info.country_name.as_deref(), Some("Canada"));
    assert_eq!(info.region.as_deref(), Some("Québec"));
    assert_eq!(info.city.as_deref(), Some("Saint-Jérôme Nord"));

    let Lookup::Public(info) = geo.lookup(ip("203.0.113.7")) else { panic!("public") };
    assert_eq!(info.country_iso, CountryCode::parse("FR"));
    assert_eq!(info.country_name.as_deref(), Some("France"));
    assert_eq!(info.region.as_deref(), Some("IDF"));
    assert!(serde_json::to_value(info).unwrap().get("city").is_none());
    let Lookup::Public(info) = geo.lookup(ip("192.0.2.7")) else { panic!("public") };
    assert_eq!(info.city, Some("é".repeat(80)));
    assert_eq!(geo.status().country.answered, 2, "still counts ISO answers only");
}

#[test]
fn lookups_classify_first_and_unavailable_sources_do_not_break_anything() {
    let inside: Vec<IpNet> = vec!["192.0.2.0/24".parse().unwrap()];
    let mut geo = Geo::new(ScopeRules::new(inside).unwrap().testing_documentation_is_public());
    // Nothing configured: scope still works, public addresses carry nothing.
    assert_eq!(geo.lookup(ip("192.0.2.5")), Lookup::Local(LocalKind::SiteInside));
    assert_eq!(geo.lookup(ip("198.51.100.7")), Lookup::Public(GeoInfo::default()));
    assert_eq!(geo.status().country.state, GeoState::NotConfigured);
    geo.set(GeoKind::Country, GeoDb::from_bytes(t::country_db(), GeoKind::Country));
    geo.set(GeoKind::Asn, GeoDb::from_bytes(t::asn_db(), GeoKind::Asn));
    assert!(geo.any_loaded());
    let Lookup::Public(info) = geo.lookup(ip("198.51.100.200")) else { panic!("public") };
    assert_eq!(info.country_iso.map(|c| c.as_str().to_owned()).as_deref(), Some("NL"));
    assert_eq!(info.country_name.as_deref(), Some("Example"));
    assert_eq!((&info.region, &info.city), (&None, &None));
    let json = serde_json::to_value(&info).unwrap();
    assert!(json.get("region").is_none() && json.get("city").is_none());
    assert_eq!((info.asn, info.as_org.as_deref()), (Some(64_501), Some("Example CDN")));
    let Lookup::Public(v6) = geo.lookup(ip("2001:db8:a::5")) else { panic!("public") };
    assert_eq!((v6.country_iso.map(|c| c.as_str().to_owned()), v6.asn), (Some("DE".to_owned()), Some(64_503)));
    // Cached: the second ask does not count again.
    let before = geo.status().country.lookups;
    let _ = geo.lookup(ip("198.51.100.200"));
    assert_eq!(geo.status().country.lookups, before);
    // RFC 1918 is local even with databases loaded.
    assert_eq!(geo.lookup(ip("10.0.0.0")), Lookup::Local(LocalKind::Rfc1918));
    // A refused source keeps its reason and the other keeps working.
    geo.set(GeoKind::Country, Err("geo_file_owner"));
    assert_eq!((geo.status().country.state, geo.status().country.reason), (GeoState::Unavailable, Some("geo_file_owner")));
    let Lookup::Public(info) = geo.lookup(ip("198.51.100.200")) else { panic!("public") };
    assert_eq!((info.country_iso, info.asn), (None, Some(64_501)));
    // A database of the other kind is refused for this slot.
    geo.set(GeoKind::Asn, GeoDb::from_bytes(t::country_db(), GeoKind::Country));
    assert_eq!(geo.status().asn.reason, Some("geo_database_type_mismatch"));
    // DB-IP style type names are accepted.
    let mut b = Builder::new(6, 24, "DBIP-ASN-Lite (compat=GeoLite2-ASN)");
    b.insert("203.0.113.0/24", &t::asn(64_510, "Example"));
    assert!(GeoDb::from_bytes(b.build(), GeoKind::Asn).is_ok());
    let mut b = Builder::new(6, 24, "DBIP-Country-Lite");
    b.insert("203.0.113.0/24", &t::country("FR"));
    assert!(GeoDb::from_bytes(b.build(), GeoKind::Country).is_ok());
}
