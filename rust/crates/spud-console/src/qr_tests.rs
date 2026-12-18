//! Tests of the QR encoder: the published worked values, the module layout an outside reader
//! verified for the node's own encoder, and a reader of this file's own that takes every code
//! apart again.

use super::*;

/// The sample the node's encoder was checked on with an outside reader (dummy text).
const SAMPLE: &str =
    "otpauth://totp/SpudGuard:test?secret=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&issuer=SpudGuard&algorithm=SHA1&digits=6&period=30";

fn grid(m: &Matrix) -> String {
    (0..m.size()).map(|y| (0..m.size()).map(|x| if m.at(x, y) { '1' } else { '0' }).collect::<String>() + "\n").collect()
}

/// Read a code back: its level and mask from the format marks, the mask taken off, the modules
/// walked, each block's check words recomputed, the length read and the text cut out.
pub(crate) fn read(m: &Matrix) -> Vec<u8> {
    let n = m.size();
    let version = (n - 17) / 4;
    let mut plain = Matrix::new(version);
    plain.function_patterns(version);
    // The format bits beside the first finder mark, most significant first.
    let at = [(0, 8), (1, 8), (2, 8), (3, 8), (4, 8), (5, 8), (7, 8), (8, 8), (8, 7), (8, 5), (8, 4), (8, 3), (8, 2), (8, 1), (8, 0)];
    let format = at.iter().fold(0u32, |bits, (x, y)| bits << 1 | u32::from(m.at(*x, *y))) ^ 0x5412;
    assert_eq!(format >> 13, 0b01, "level L");
    assert_eq!(bch(format >> 10, 0x537, 10), format & 0x3ff, "the format marks check");
    // The second copy says the same.
    let again: Vec<(usize, usize)> = (0..7).map(|i| (8, n - 1 - i)).chain((0..8).map(|i| (n - 8 + i, 8))).collect();
    assert_eq!(again.iter().fold(0u32, |bits, (x, y)| bits << 1 | u32::from(m.at(*x, *y))) ^ 0x5412, format);
    let mask = format >> 10 & 0b111;

    let mut bits = Vec::new();
    let mut right = n as i32 - 1;
    let mut upward = true;
    while right >= 1 {
        if right == 6 {
            right = 5;
        }
        for step in 0..n {
            let y = if upward { n - 1 - step } else { step };
            for x in [right as usize, right as usize - 1] {
                if plain.is_data(y * n + x) {
                    bits.push(m.at(x, y) != masked(mask, x, y));
                }
            }
        }
        upward = !upward;
        right -= 2;
    }
    let words: Vec<u8> = bits.as_chunks::<8>().0.iter().map(|b| b.iter().fold(0u8, |w, bit| w << 1 | u8::from(*bit))).collect();
    let (total, ec, blocks) = LEVEL_L[version - 1];
    assert!(words.len() >= total, "{} of {total}", words.len());
    let width = (total - ec * blocks) / blocks;
    let mut data = Vec::new();
    for b in 0..blocks {
        let block: Vec<u8> = (0..width).map(|i| words[i * blocks + b]).collect();
        let checks: Vec<u8> = (0..ec).map(|i| words[width * blocks + i * blocks + b]).collect();
        assert_eq!(remainder(&block, &generator(ec)), checks, "block {b} of version {version}");
        data.extend(block);
    }
    let nibble = |i: usize| if i.is_multiple_of(2) { data[i / 2] >> 4 } else { data[i / 2] & 0xf };
    assert_eq!(nibble(0), 0b0100, "byte mode");
    let byte = |i: usize| nibble(i) << 4 | nibble(i + 1);
    let len = usize::from(byte(1));
    (0..len).map(|i| byte(3 + i * 2)).collect()
}

/// The finder mark at a corner: dark ring, light ring, dark middle, and the light edge around it.
fn assert_finder(m: &Matrix, left: usize, top: usize) {
    for y in 0..7usize {
        for x in 0..7usize {
            let ring = x.abs_diff(3).max(y.abs_diff(3));
            assert_eq!(m.at(left + x, top + y), ring != 2, "({x},{y})");
        }
    }
    for i in 0..8usize {
        let (x, y) = (if left == 0 { 7 } else { left - 1 }, if top == 0 { 7 } else { top - 1 });
        let (row, column) = (if top == 0 { i } else { top - 1 + i }, if left == 0 { i } else { left - 1 + i });
        assert!(!m.at(x, row) && !m.at(column, y), "edge {i}");
    }
}

#[test]
fn reed_solomon_and_the_format_and_version_bits_match_the_published_values() {
    // ISO/IEC 18004 Annex I: "01234567", version 1-M, ten check codewords.
    let data = [0x10, 0x20, 0x0C, 0x56, 0x61, 0x80, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11];
    assert_eq!(remainder(&data, &generator(10)), [0xA5, 0x24, 0xD4, 0xC1, 0xED, 0x36, 0xC7, 0x87, 0x2C, 0x55]);
    assert_eq!((0b00101 << 10 | bch(0b00101, 0x537, 10)) ^ 0x5412, 0b100000011001110);
    assert_eq!(7 << 12 | bch(7, 0x1F25, 12), 0x07C94);
}

#[test]
fn a_verified_text_keeps_its_verified_module_layout() {
    // The digest of the layout the node's encoder makes, which an outside reader decoded.
    let digest = spud_proto::digest::sha256_hex(grid(&encode(SAMPLE).unwrap()).as_bytes());
    assert_eq!(digest.as_str(), "6d15ce9ccef918b1d4705337f19e9be68572aec331707ba3e54c3dbcdc10eb15");
}

#[test]
fn the_length_picks_the_version_and_what_does_not_fit_is_refused() {
    for (len, version) in [(1, 1), (17, 1), (18, 2), (32, 2), (33, 3), (53, 3), (54, 4), (78, 4), (79, 5), (106, 5), (107, 6), (134, 6), (135, 7), (154, 7), (155, 8), (192, 8)] {
        let m = encode(&"a".repeat(len)).unwrap();
        assert_eq!(m.size(), version * 4 + 17, "{len}");
    }
    assert!(encode(&"a".repeat(193)).is_none() && terminal(&"a".repeat(193), false).is_none());
    assert!(encode("").is_none());
}

#[test]
fn every_version_and_mask_has_its_marks_and_reads_back() {
    for len in [1, 17, 18, 32, 33, 53, 54, 78, 79, 106, 107, 134, 135, 154, 155, 192] {
        let text: String = (0..len).map(|i| char::from(b"https://console.example.test/sign-in?ABCxyz019"[i * 7 % 46])).collect();
        for mask in (0..8).map(Some).chain([None]) {
            let m = build(text.as_bytes(), mask).unwrap();
            let n = m.size();
            assert_finder(&m, 0, 0);
            assert_finder(&m, n - 7, 0);
            assert_finder(&m, 0, n - 7);
            // The timing marks alternate, and the one module that is always dark is.
            for i in 8..n - 8 {
                assert_eq!((m.at(i, 6), m.at(6, i)), (i % 2 == 0, i % 2 == 0), "timing {i}");
            }
            assert!(m.at(8, n - 8));
            assert_eq!(String::from_utf8(read(&m)).unwrap(), text, "len {len} mask {mask:?}");
        }
    }
}

#[test]
fn the_terminal_lines_rebuild_the_code_with_its_light_border() {
    let m = encode("https://console.example.test/sign-in").unwrap();
    let side = m.size() + QUIET * 2;
    for colour in [false, true] {
        let text = terminal("https://console.example.test/sign-in", colour).unwrap();
        assert_eq!(text.contains('\x1b'), colour);
        let mut rows = Vec::new();
        for line in text.lines() {
            let cells: Vec<char> = line.trim_start_matches("\x1b[40;37;1m").trim_end_matches("\x1b[0m").chars().collect();
            assert_eq!(cells.len(), side);
            assert!(cells.iter().all(|c| matches!(c, '█' | '▀' | '▄' | ' ')));
            rows.push(cells.iter().map(|c| !matches!(c, '█' | '▀')).collect::<Vec<_>>());
            rows.push(cells.iter().map(|c| !matches!(c, '█' | '▄')).collect::<Vec<_>>());
        }
        assert!(rows.len() >= side);
        for (y, row) in rows.iter().enumerate() {
            for (x, dark) in row.iter().enumerate() {
                let inside = x.checked_sub(QUIET).zip(y.checked_sub(QUIET)).is_some_and(|(x, y)| m.at(x, y));
                assert_eq!(*dark, inside, "({x},{y})");
            }
        }
    }
}

#[test]
fn inline_svg_renders_quiet_zone_and_is_completely_inert() {
    let url = "https://console.example.test/sign-in";
    let m = encode(url).unwrap();
    let side = m.size() + QUIET * 2;
    let html = svg_markup(url, "Sign-in QR").unwrap().into_string();
    assert!(html.starts_with("<svg class=\"qr-code\""));
    assert!(html.contains(&format!("viewBox=\"0 0 {side} {side}\"")));
    assert!(html.contains("role=\"img\" aria-label=\"Sign-in QR\""));
    assert!(html.contains("<path d=\"M"));
    for forbidden in ["<script", " style=", "http://", "https://", "javascript:", "onload="] {
        assert!(!html.contains(forbidden), "forbidden: {forbidden}");
    }
    assert!(svg_markup("", "empty").is_none());
    assert!(svg_markup(&"a".repeat(MAX_BYTES + 1), "too-long").is_none());
}
