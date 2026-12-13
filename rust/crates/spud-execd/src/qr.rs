//! Small QR Model 2 encoder for showing an enrollment secret on the owner's own
//! terminal. Byte mode, error correction level L, versions 1 to 9. Local only:
//! the secret never reaches another process, package or network service.
use spud_proto::Rejected;
use zeroize::Zeroizing;

/// Total codewords, error correction codewords per block, and blocks at level L.
const LEVEL_L: [(usize, usize, usize); 9] = [
    (26, 7, 1), (44, 10, 1), (70, 15, 1), (100, 20, 1), (134, 26, 1),
    (172, 18, 2), (196, 20, 2), (242, 24, 2), (292, 30, 2),
];
const ALIGNMENT: [&[usize]; 9] = [
    &[], &[6, 18], &[6, 22], &[6, 26], &[6, 30], &[6, 34],
    &[6, 22, 38], &[6, 24, 42], &[6, 26, 46],
];
const QUIET: i32 = 2;
/// Largest byte payload at version 9, level L.
pub(crate) const MAX_BYTES: usize = 230;

struct Matrix {
    size: usize,
    dark: Zeroizing<Vec<bool>>,
    reserved: Vec<bool>,
}

impl Matrix {
    fn new(version: usize) -> Self {
        let size = version * 4 + 17;
        Self { size, dark: Zeroizing::new(vec![false; size * size]), reserved: vec![false; size * size] }
    }
    fn at(&self, x: usize, y: usize) -> bool { self.dark.get(y * self.size + x).copied().unwrap_or(false) }
    fn fixed(&mut self, x: usize, y: usize, dark: bool) {
        let i = y * self.size + x;
        if let Some(module) = self.dark.get_mut(i) { *module = dark; }
        if let Some(reserved) = self.reserved.get_mut(i) { *reserved = true; }
    }
    fn is_data(&self, i: usize) -> bool { !self.reserved.get(i).copied().unwrap_or(true) }
    fn finder(&mut self, cx: i32, cy: i32) {
        let last = self.size as i32;
        for dy in -4..=4i32 {
            for dx in -4..=4i32 {
                let (x, y) = (cx + dx, cy + dy);
                let ring = dx.abs().max(dy.abs());
                if (0..last).contains(&x) && (0..last).contains(&y) {
                    self.fixed(x as usize, y as usize, ring != 2 && ring != 4);
                }
            }
        }
    }
    fn alignment(&mut self, cx: usize, cy: usize) {
        for dy in 0..5usize {
            for dx in 0..5usize {
                let ring = dx.abs_diff(2).max(dy.abs_diff(2));
                self.fixed(cx + dx - 2, cy + dy - 2, ring != 1);
            }
        }
    }
    fn function_patterns(&mut self, version: usize) {
        let size = self.size;
        for i in 0..size {
            self.fixed(6, i, i.is_multiple_of(2));
            self.fixed(i, 6, i.is_multiple_of(2));
        }
        let far = size as i32 - 4;
        self.finder(3, 3);
        self.finder(far, 3);
        self.finder(3, far);
        let centers = ALIGNMENT.get(version - 1).copied().unwrap_or(&[]);
        let edge = centers.len().saturating_sub(1);
        for (i, &cy) in centers.iter().enumerate() {
            for (j, &cx) in centers.iter().enumerate() {
                let corner = (i == 0 && j == 0) || (i == 0 && j == edge) || (i == edge && j == 0);
                if !corner { self.alignment(cx, cy); }
            }
        }
        self.format(0);
        if version >= 7 {
            let bits = (version as u32) << 12 | bch(version as u32, 0x1F25, 12);
            for i in 0..18 {
                let dark = bits >> i & 1 == 1;
                let (a, b) = (size - 11 + i % 3, i / 3);
                self.fixed(a, b, dark);
                self.fixed(b, a, dark);
            }
        }
    }
    /// Level L is the two-bit value 01. Also places the always-dark module.
    fn format(&mut self, mask: u32) {
        let data = 0b01 << 3 | mask;
        let bits = (data << 10 | bch(data, 0x537, 10)) ^ 0x5412;
        let bit = |i: usize| bits >> i & 1 == 1;
        let size = self.size;
        for i in 0..6 { self.fixed(8, i, bit(i)); }
        self.fixed(8, 7, bit(6));
        self.fixed(8, 8, bit(7));
        self.fixed(7, 8, bit(8));
        for i in 9..15 { self.fixed(14 - i, 8, bit(i)); }
        for i in 0..8 { self.fixed(size - 1 - i, 8, bit(i)); }
        for i in 8..15 { self.fixed(8, size - 15 + i, bit(i)); }
        self.fixed(8, size - 8, true);
    }
    fn place(&mut self, codewords: &[u8]) {
        let size = self.size;
        let total = codewords.len() * 8;
        let mut i = 0;
        let mut right = size as i32 - 1;
        while right >= 1 {
            if right == 6 { right = 5; }
            let upward = (right + 1) & 2 == 0;
            for step in 0..size {
                let y = if upward { size - 1 - step } else { step };
                for x in [right as usize, right as usize - 1] {
                    let at = y * size + x;
                    if self.is_data(at) && i < total {
                        let bit = codewords.get(i / 8).is_some_and(|byte| byte >> (7 - i % 8) & 1 == 1);
                        if let Some(module) = self.dark.get_mut(at) { *module = bit; }
                        i += 1;
                    }
                }
            }
            right -= 2;
        }
    }
    fn apply_mask(&mut self, mask: u32) {
        let size = self.size;
        for y in 0..size {
            for x in 0..size {
                let at = y * size + x;
                if self.is_data(at) && masked(mask, x, y)
                    && let Some(module) = self.dark.get_mut(at) { *module = !*module; }
            }
        }
    }
    fn penalty(&self) -> usize {
        let n = self.size;
        let mut score = 0;
        for line in 0..n {
            let row: Vec<bool> = (0..n).map(|i| self.at(i, line)).collect();
            let column: Vec<bool> = (0..n).map(|i| self.at(line, i)).collect();
            score += line_penalty(&row) + line_penalty(&column);
        }
        for y in 0..n - 1 {
            for x in 0..n - 1 {
                let c = self.at(x, y);
                if c == self.at(x + 1, y) && c == self.at(x, y + 1) && c == self.at(x + 1, y + 1) { score += 3; }
            }
        }
        let dark = self.dark.iter().filter(|d| **d).count();
        score + (dark * 100 / (n * n)).abs_diff(50) / 5 * 10
    }
}

fn line_penalty(line: &[bool]) -> usize {
    const FINDER: [bool; 7] = [true, false, true, true, true, false, true];
    let mut score = 0;
    let mut run = 0;
    let mut previous = None;
    for module in line {
        run = if previous == Some(*module) { run + 1 } else { 1 };
        previous = Some(*module);
        if run == 5 { score += 3; } else if run > 5 { score += 1; }
    }
    for window in line.windows(11) {
        let light_before = window.iter().take(4).all(|d| !d);
        let light_after = window.iter().skip(7).all(|d| !d);
        if (window.ends_with(&FINDER) && light_before) || (window.starts_with(&FINDER) && light_after) { score += 40; }
    }
    score
}

fn masked(mask: u32, x: usize, y: usize) -> bool {
    match mask {
        0 => (x + y).is_multiple_of(2),
        1 => y.is_multiple_of(2),
        2 => x.is_multiple_of(3),
        3 => (x + y).is_multiple_of(3),
        4 => (x / 3 + y / 2).is_multiple_of(2),
        5 => x * y % 2 + x * y % 3 == 0,
        6 => (x * y % 2 + x * y % 3).is_multiple_of(2),
        _ => ((x + y) % 2 + x * y % 3).is_multiple_of(2),
    }
}

/// Remainder of `data` shifted by `width` bits, over GF(2).
fn bch(data: u32, poly: u32, width: u32) -> u32 {
    let mut rem = data << width;
    for bit in (width..32).rev() {
        if rem >> bit & 1 == 1 { rem ^= poly << (bit - width); }
    }
    rem
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    while b != 0 {
        if b & 1 == 1 { product ^= a; }
        let carry = a & 0x80 != 0;
        a <<= 1;
        if carry { a ^= 0x1D; }
        b >>= 1;
    }
    product
}

/// Monic generator with its leading 1 omitted, highest power first.
fn generator(degree: usize) -> Vec<u8> {
    let mut poly = vec![0u8; degree];
    if let Some(last) = poly.last_mut() { *last = 1; }
    let mut root = 1u8;
    for _ in 0..degree {
        for i in 0..degree {
            let next = poly.get(i + 1).copied().unwrap_or(0);
            if let Some(value) = poly.get_mut(i) { *value = gf_mul(*value, root) ^ next; }
        }
        root = gf_mul(root, 2);
    }
    poly
}

fn remainder(data: &[u8], generator: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; generator.len()];
    for byte in data {
        let factor = byte ^ out.first().copied().unwrap_or(0);
        out.rotate_left(1);
        if let Some(last) = out.last_mut() { *last = 0; }
        for (value, coefficient) in out.iter_mut().zip(generator) { *value ^= gf_mul(*coefficient, factor); }
    }
    out
}

fn bytes_for(text: &[u8], capacity: usize) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(capacity));
    // Byte-mode indicator, then an eight-bit length, then the payload offset by four bits.
    let mut held = 0b0100u16;
    for byte in [text.len() as u8].iter().chain(text) {
        held = held << 8 | u16::from(*byte);
        out.push((held >> 4) as u8);
        held &= 0xf;
    }
    // Capacity always leaves room: the four-bit terminator completes this byte.
    out.push((held << 4) as u8);
    for pad in [0xEC, 0x11].into_iter().cycle() {
        if out.len() >= capacity { break; }
        out.push(pad);
    }
    out
}

fn codewords(text: &[u8], (total, ec, blocks): (usize, usize, usize)) -> Zeroizing<Vec<u8>> {
    let capacity = total - ec * blocks;
    let data = bytes_for(text, capacity);
    let width = capacity / blocks;
    let gen_poly = generator(ec);
    let mut out = Zeroizing::new(Vec::with_capacity(total));
    for i in 0..width {
        out.extend(data.iter().skip(i).step_by(width));
    }
    let checks: Vec<Zeroizing<Vec<u8>>> = data.chunks(width).map(|b| Zeroizing::new(remainder(b, &gen_poly))).collect();
    for i in 0..ec {
        out.extend(checks.iter().filter_map(|block| block.get(i)));
    }
    out
}

fn version_for(len: usize) -> Option<usize> {
    LEVEL_L.iter().position(|(total, ec, blocks)| len + 2 <= total - ec * blocks).map(|i| i + 1)
}

fn build(text: &[u8], mask: Option<u32>) -> Result<Matrix, Rejected> {
    if text.len() > MAX_BYTES { return Err(Rejected::new("qr_too_long")); }
    let version = version_for(text.len()).ok_or(Rejected::new("qr_too_long"))?;
    let shape = LEVEL_L.get(version - 1).copied().ok_or(Rejected::new("qr_too_long"))?;
    let mut matrix = Matrix::new(version);
    matrix.function_patterns(version);
    matrix.place(&codewords(text, shape));
    let choice = mask.unwrap_or_else(|| {
        (0..8).min_by_key(|candidate| {
            matrix.apply_mask(*candidate);
            matrix.format(*candidate);
            let score = matrix.penalty();
            matrix.apply_mask(*candidate);
            score
        }).unwrap_or(0)
    });
    matrix.apply_mask(choice);
    matrix.format(choice);
    Ok(matrix)
}

/// Two modules per character row, with explicit colors for dark terminals.
pub(crate) fn terminal(text: &str) -> Result<Zeroizing<String>, Rejected> {
    let matrix = build(text.as_bytes(), None)?;
    let size = matrix.size as i32;
    let light = |x: i32, y: i32| {
        !((0..size).contains(&x) && (0..size).contains(&y) && matrix.at(x as usize, y as usize))
    };
    let mut out = Zeroizing::new(String::new());
    for y in (-QUIET..size + QUIET).step_by(2) {
        out.push_str("\x1b[40;37;1m");
        for x in -QUIET..size + QUIET {
            out.push(match (light(x, y), light(x, y + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        out.push_str("\x1b[0m\n");
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    const SAMPLE: &str = "otpauth://totp/SpudGuard:test?secret=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&issuer=SpudGuard&algorithm=SHA1&digits=6&period=30";

    fn grid(m: &Matrix) -> String {
        (0..m.size).map(|y| (0..m.size).map(|x| if m.at(x, y) { '1' } else { '0' }).collect::<String>() + "\n").collect()
    }
    #[test]
    fn reed_solomon_matches_the_published_worked_example() {
        // ISO/IEC 18004 Annex I: "01234567", version 1-M, ten check codewords.
        let data = [0x10, 0x20, 0x0C, 0x56, 0x61, 0x80, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11];
        assert_eq!(remainder(&data, &generator(10)), [0xA5, 0x24, 0xD4, 0xC1, 0xED, 0x36, 0xC7, 0x87, 0x2C, 0x55]);
    }
    #[test]
    fn format_and_version_bits_match_published_values() {
        // Level M mask 5, ISO worked example, then published version 7 information.
        assert_eq!((0b00101 << 10 | bch(0b00101, 0x537, 10)) ^ 0x5412, 0b100000011001110);
        assert_eq!(7 << 12 | bch(7, 0x1F25, 12), 0x07C94);
    }
    #[test]
    fn payload_sizes_select_the_published_versions() {
        for (len, version) in [(17, 1), (18, 2), (106, 5), (107, 6), (134, 6), (135, 7), (192, 8), (193, 9), (230, 9)] {
            assert_eq!(version_for(len), Some(version), "{len}");
        }
        assert_eq!(version_for(231), None);
        assert!(build(&[b'a'; 231], None).is_err());
    }
    #[test]
    fn padding_fills_capacity_after_the_terminator() {
        let out = bytes_for(b"A", 6);
        assert_eq!(out.as_slice(), [0x40, 0x14, 0x10, 0xEC, 0x11, 0xEC]);
        assert_eq!(bytes_for(&[b'A'; 17], 19).len(), 19);
    }
    #[test]
    fn terminal_rows_rebuild_the_exact_matrix() {
        let matrix = build(SAMPLE.as_bytes(), None).unwrap();
        let text = terminal(SAMPLE).unwrap();
        let mut rebuilt = Vec::new();
        for line in text.lines() {
            let cells: Vec<char> = line.trim_start_matches("\x1b[40;37;1m").trim_end_matches("\x1b[0m").chars().collect();
            assert_eq!(cells.len(), matrix.size + 4);
            rebuilt.push(cells.iter().map(|c| !matches!(c, '█' | '▀')).collect::<Vec<_>>());
            rebuilt.push(cells.iter().map(|c| !matches!(c, '█' | '▄')).collect::<Vec<_>>());
        }
        for y in 0..matrix.size {
            for x in 0..matrix.size { assert_eq!(rebuilt[y + 2][x + 2], matrix.at(x, y)); }
        }
    }
    #[test]
    fn known_uri_keeps_its_verified_module_layout() {
        let digest = spud_proto::digest::sha256_hex(grid(&build(SAMPLE.as_bytes(), None).unwrap()).as_bytes());
        assert_eq!(digest.as_str(), "6d15ce9ccef918b1d4705337f19e9be68572aec331707ba3e54c3dbcdc10eb15");
    }
    /// Run with --ignored when `zbarimg` is installed. An outside reader must
    /// decode every version and mask exactly, using dummy text only.
    #[test]
    #[ignore = "needs zbarimg"]
    fn independent_reader_decodes_every_version_and_mask() {
        let dir = tempfile::tempdir().unwrap();
        let mut checked = 0;
        let mut seed = 0x2545_F491_4F6C_DD1Du64;
        for len in [1, 7, 17, 18, 32, 33, 53, 54, 78, 79, 106, 107, 120, 134, 135, 154, 155, 192, 193, 229, 230] {
            let text: String = (0..len).map(|_| {
                seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
                char::from(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567abc:/?&=".get((seed % 40) as usize).copied().unwrap())
            }).collect();
            for mask in (0..8).map(Some).chain([None]) {
                let m = build(text.as_bytes(), mask).unwrap();
                let (scale, border) = (5, 4);
                let side = (m.size + border * 2) * scale;
                let mut image = format!("P5\n{side} {side}\n255\n").into_bytes();
                for py in 0..side {
                    for px in 0..side {
                        let (x, y) = ((px / scale).wrapping_sub(border), (py / scale).wrapping_sub(border));
                        image.push(if x < m.size && y < m.size && m.at(x, y) { 0 } else { 255 });
                    }
                }
                let path = dir.path().join("q.pgm");
                std::fs::write(&path, image).unwrap();
                let out = std::process::Command::new("zbarimg").args(["-q", "--raw"]).arg(&path).output().unwrap();
                assert_eq!(String::from_utf8_lossy(&out.stdout).trim_end_matches('\n'), text, "len {len} mask {mask:?}");
                checked += 1;
            }
        }
        assert_eq!(checked, 21 * 9);
    }
}
