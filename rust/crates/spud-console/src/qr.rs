//! A small QR Model 2 encoder for the sign-in page's address, drawn on the operator's own
//! terminal (`--qr` of `spudd console-ticket` and `spud-console --mint-ticket`). Byte mode, error
//! correction level L, versions 1 to 8, the standard library only. The same method as the node's
//! enrollment code (`spud-execd/src/qr.rs`), whose module layout an outside reader verified and a
//! test here holds this one to.
//!
//! **Only an address goes in, never a secret**, with the one exception of the line after. A picture of a terminal travels further than its
//! text, and a phone keeps the addresses it opened. [`crate::phone::sign_in_url`] makes the one
//! address this is used for; the ticket is typed or pasted by hand. The exception is the
//! authenticator secret of [`crate::admin::init_totp`], which an app can only be given so.

/// Total codewords, error correction codewords per block, and blocks, at level L.
const LEVEL_L: [(usize, usize, usize); 8] =
    [(26, 7, 1), (44, 10, 1), (70, 15, 1), (100, 20, 1), (134, 26, 1), (172, 18, 2), (196, 20, 2), (242, 24, 2)];
/// Where the alignment marks sit, by version.
const ALIGNMENT: [&[usize]; 8] = [&[], &[6, 18], &[6, 22], &[6, 26], &[6, 30], &[6, 34], &[6, 22, 38], &[6, 24, 42]];
/// The light border around the code, in modules (the standard asks for four).
pub const QUIET: usize = 4;
/// The longest text that fits (version 8, level L).
pub const MAX_BYTES: usize = 192;

/// A finished code: a square of dark and light modules.
pub struct Matrix {
    size: usize,
    dark: Vec<bool>,
    reserved: Vec<bool>,
}

impl Matrix {
    fn new(version: usize) -> Self {
        let size = version * 4 + 17;
        Self { size, dark: vec![false; size * size], reserved: vec![false; size * size] }
    }
    /// Modules along one side.
    pub fn size(&self) -> usize {
        self.size
    }
    /// Whether the module at (`x`, `y`) is dark; outside the code nothing is.
    pub fn at(&self, x: usize, y: usize) -> bool {
        x < self.size && y < self.size && self.dark.get(y * self.size + x).copied().unwrap_or(false)
    }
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

fn bytes_for(text: &[u8], capacity: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(capacity);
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

fn codewords(text: &[u8], (total, ec, blocks): (usize, usize, usize)) -> Vec<u8> {
    let capacity = total - ec * blocks;
    let data = bytes_for(text, capacity);
    let width = capacity / blocks;
    let gen_poly = generator(ec);
    let mut out = Vec::with_capacity(total);
    for i in 0..width {
        out.extend(data.iter().skip(i).step_by(width));
    }
    let checks: Vec<Vec<u8>> = data.chunks(width).map(|b| remainder(b, &gen_poly)).collect();
    for i in 0..ec {
        out.extend(checks.iter().filter_map(|block| block.get(i)));
    }
    out
}

fn version_for(len: usize) -> Option<usize> {
    LEVEL_L.iter().position(|(total, ec, blocks)| len + 2 <= total - ec * blocks).map(|i| i + 1)
}

/// The code of `text`; `None` when it is empty or longer than [`MAX_BYTES`].
pub fn encode(text: &str) -> Option<Matrix> {
    build(text.as_bytes(), None)
}

fn build(text: &[u8], mask: Option<u32>) -> Option<Matrix> {
    if text.is_empty() || text.len() > MAX_BYTES {
        return None;
    }
    let version = version_for(text.len())?;
    let shape = LEVEL_L.get(version - 1).copied()?;
    let mut matrix = Matrix::new(version);
    matrix.function_patterns(version);
    matrix.place(&codewords(text, shape));
    let choice = mask.unwrap_or_else(|| {
        (0..8)
            .min_by_key(|candidate| {
                matrix.apply_mask(*candidate);
                matrix.format(*candidate);
                let score = matrix.penalty();
                matrix.apply_mask(*candidate);
                score
            })
            .unwrap_or(0)
    });
    matrix.apply_mask(choice);
    matrix.format(choice);
    Some(matrix)
}

/// The code of `text` as lines of half blocks, two modules to a character, with its light border.
/// A light module is drawn and a dark one left blank, as a dark terminal shows it. `colour` adds
/// the escape codes that make it so on a light terminal too; leave it off when the output is not a
/// terminal.
pub fn terminal(text: &str, colour: bool) -> Option<String> {
    let matrix = encode(text)?;
    let side = matrix.size + QUIET * 2;
    let light = |x: usize, y: usize| match (x.checked_sub(QUIET), y.checked_sub(QUIET)) {
        (Some(x), Some(y)) => !matrix.at(x, y),
        _ => true,
    };
    let mut out = String::new();
    for y in (0..side).step_by(2) {
        if colour {
            out.push_str("\x1b[40;37;1m");
        }
        for x in 0..side {
            out.push(match (light(x, y), light(x, y + 1)) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        if colour {
            out.push_str("\x1b[0m");
        }
        out.push('\n');
    }
    Some(out)
}

/// Render `text` as a zero-JS, CSP-safe inline `<svg class="qr-code">` with a standard 4-module
/// light quiet zone around the dark modules. Returns `None` if `text` is empty or longer than
/// [`MAX_BYTES`]. Never put a bearer token or session secret into a QR rendered on a web page.
pub fn svg_markup(text: &str, label: &str) -> Option<maud::Markup> {
    use std::fmt::Write as _;
    let matrix = encode(text)?;
    let side = matrix.size + QUIET * 2;
    let mut path = String::with_capacity(matrix.size * matrix.size * 6);
    for y in 0..matrix.size {
        let mut x = 0usize;
        while x < matrix.size {
            if !matrix.at(x, y) {
                x += 1;
                continue;
            }
            let start = x;
            while x < matrix.size && matrix.at(x, y) {
                x += 1;
            }
            let run = x - start;
            let _ = write!(path, "M{} {}h{run}v1h-{run}z", start + QUIET, y + QUIET);
        }
    }
    let view_box = format!("0 0 {side} {side}");
    Some(maud::html! {
        svg.qr-code viewBox=(view_box) width="192" height="192" role="img" aria-label=(label) {
            rect width=(side) height=(side) fill="#ffffff" {}
            path d=(path) fill="#000000" {}
        }
    })
}

#[cfg(test)]
#[path = "qr_tests.rs"]
pub(crate) mod tests;
