//! The console's constant files: the stylesheet, the icons and the web manifest.
//!
//! Every byte here is fixed by the build. Nothing is read from disk or from a store, and no
//! file says anything about the site, so the server hands these out without sign-in (the Host
//! and method checks still apply). The icons are drawn here from a few shapes in the
//! stylesheet's colours (a gold shield outline with a dot, on graphite) and encoded as PNG
//! and ICO by the small encoders below, so the crate needs no image library.

use std::sync::OnceLock;

/// The one stylesheet. No inline styles exist anywhere, so CSP `style-src 'self'` holds.
pub const STYLESHEET: &str = include_str!("assets/console.css");

/// Page ground of the dark theme (`--s0`), used behind the icons.
const GROUND: [u8; 3] = [0x0d, 0x0e, 0x0d];
/// The dark theme's gold (`--gold`).
const GOLD: [u8; 3] = [0xe6, 0xc3, 0x6d];

/// The favicon as drawn: the same shapes the PNG icons are rasterised from.
pub const FAVICON_SVG: &str = concat!(
    "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 64 64\">",
    "<rect width=\"64\" height=\"64\" rx=\"14\" fill=\"#0d0e0d\"/>",
    "<path d=\"M32 8 51 15V30C51 43 43 51.5 32 56C21 51.5 13 43 13 30V15Z\" fill=\"none\" stroke=\"#e6c36d\" stroke-width=\"4.5\" stroke-linejoin=\"round\"/>",
    "<circle cx=\"32\" cy=\"31\" r=\"5.5\" fill=\"#e6c36d\"/>",
    "</svg>\n"
);

/// The web manifest, so the console can be added to a home screen.
pub const MANIFEST: &str = concat!(
    "{\"name\":\"SpudGuard\",\"short_name\":\"SpudGuard\",",
    "\"description\":\"Home network defense console\",",
    "\"start_url\":\"/\",\"scope\":\"/\",\"display\":\"standalone\",",
    "\"background_color\":\"#0d0e0d\",\"theme_color\":\"#0d0e0d\",",
    "\"icons\":[",
    "{\"src\":\"/icon-192.png\",\"sizes\":\"192x192\",\"type\":\"image/png\",\"purpose\":\"any\"},",
    "{\"src\":\"/icon-512.png\",\"sizes\":\"512x512\",\"type\":\"image/png\",\"purpose\":\"any\"},",
    "{\"src\":\"/icon-maskable-512.png\",\"sizes\":\"512x512\",\"type\":\"image/png\",\"purpose\":\"maskable\"},",
    "{\"src\":\"/favicon.svg\",\"sizes\":\"any\",\"type\":\"image/svg+xml\"}",
    "]}\n"
);

/// Every constant path, with its media type. Exact paths only.
pub const PATHS: [(&str, &str); 8] = [
    ("/static/console.css", "text/css; charset=utf-8"),
    ("/favicon.svg", "image/svg+xml"),
    ("/favicon.ico", "image/x-icon"),
    ("/apple-touch-icon.png", "image/png"),
    ("/icon-192.png", "image/png"),
    ("/icon-512.png", "image/png"),
    ("/icon-maskable-512.png", "image/png"),
    ("/manifest.webmanifest", "application/manifest+json"),
];

/// The constant file at `path`: its media type and bytes. `None` for every other path.
pub fn lookup(path: &str) -> Option<(&'static str, &'static [u8])> {
    let (_, kind) = PATHS.iter().find(|(p, _)| *p == path)?;
    let bytes: &'static [u8] = match path {
        "/static/console.css" => STYLESHEET.as_bytes(),
        "/favicon.svg" => FAVICON_SVG.as_bytes(),
        "/manifest.webmanifest" => MANIFEST.as_bytes(),
        "/favicon.ico" => cached(&ICO, || ico(&[16, 32, 48])),
        "/apple-touch-icon.png" => cached(&APPLE, || png_icon(180, Style::FullBleed(0.8))),
        "/icon-192.png" => cached(&ICON_192, || png_icon(192, Style::Rounded)),
        "/icon-512.png" => cached(&ICON_512, || png_icon(512, Style::Rounded)),
        "/icon-maskable-512.png" => cached(&MASKABLE, || png_icon(512, Style::FullBleed(0.62))),
        _ => return None,
    };
    Some((kind, bytes))
}

static ICO: OnceLock<Vec<u8>> = OnceLock::new();
static APPLE: OnceLock<Vec<u8>> = OnceLock::new();
static ICON_192: OnceLock<Vec<u8>> = OnceLock::new();
static ICON_512: OnceLock<Vec<u8>> = OnceLock::new();
static MASKABLE: OnceLock<Vec<u8>> = OnceLock::new();

fn cached(cell: &'static OnceLock<Vec<u8>>, make: impl FnOnce() -> Vec<u8>) -> &'static [u8] {
    cell.get_or_init(make).as_slice()
}

// ---------------------------------------------------------------- background

/// Contour lines of a fixed, made-up height map (1200 × 900 units), drawn once by a script
/// from a seeded sum of hills and kept as constant paths.
pub const FIELD_CONTOURS: [&str; 20] = [
    "M1087 -20 1133 0 1165 20 1200 52 1220 78",
    "M24 -20 0 12 -20 47",
    "M902 -20 980 -10 1026 0 1080 19 1120 41 1164 80 1192 120 1209 160 1220 211",
    "M55 -20 10 40 -9 80 -20 115",
    "M669 -20 740 -6 920 14 980 24 1020 36 1060 53 1100 78 1120 96 1153 140 1177 200 1187 260 1200 420 1220 509",
    "M88 -20 50 20 24 60 7 100 -4 140 -11 220 -2 380 -2 440 -9 500 -20 545",
    "M584 -20 660 5 720 19 900 43 960 55 1027 80 1060 100 1083 120 1115 160 1140 220 1152 280 1165 400 1175 460 1193 520 1220 591",
    "M52 920 20 898 -20 856",
    "M123 -20 80 19 60 44 39 80 18 140 9 220 20 400 19 460 9 520 -20 627",
    "M519 -20 620 20 700 44 880 74 940 87 1000 111 1043 140 1077 180 1100 228 1114 280 1135 420 1148 480 1220 664",
    "M104 920 64 900 36 880 0 842 -20 807",
    "M1220 844 1195 880 1174 900 1144 920",
    "M165 -20 120 11 91 40 60 87 40 140 33 180 30 240 41 400 41 460 29 540 -4 660 -11 720 -7 760 0 786 16 820 40 849 60 867 100 892 140 908 188 920",
    "M458 -20 620 48 680 69 740 84 880 110 940 127 999 160 1040 203 1060 240 1074 280 1101 420 1116 480 1138 540 1190 660 1203 700 1210 740 1206 800 1200 820 1180 856 1140 893 1120 904 1077 920",
    "M223 -20 160 9 120 41 100 64 80 96 60 150 52 200 50 240 63 400 64 460 53 540 18 680 16 720 20 760 37 800 60 831 96 860 136 880 220 901 412 920",
    "M386 -20 460 4 660 93 720 112 860 143 920 164 951 180 980 203 1010 240 1030 280 1082 480 1105 540 1160 659 1174 700 1182 760 1175 800 1167 820 1140 857 1120 873 1100 884 1054 900 1000 907 840 910 719 920",
    "M240 -1 180 23 133 60 117 80 94 120 76 180 71 260 87 420 88 480 79 540 49 660 44 720 52 760 60 780 91 820 140 852 180 866 220 875 480 902 600 907 820 888 1020 879 1060 869 1100 849 1120 832 1140 801 1147 780 1150 740 1136 680 1053 500 990 300 967 260 940 231 900 203 860 186 720 147 660 126 484 40 420 13 360 -3 320 -8 280 -8 240 -1",
    "M260 18 260 18",
    "M280 39 280 39",
    "M240 77 240 77",
];

/// Gold traces: a few right-angled runs with 45° bends, each ending at a pad.
pub const FIELD_TRACES: [&str; 3] = [
    "M-20 640H180L260 560H460L520 500V380",
    "M1220 180H1010L940 250H760L700 310V420",
    "M340 920V820L400 760H640L700 700H860L920 640V560",
];

/// The pads at the traces' ends: centre x, centre y.
pub const FIELD_PADS: [(u16, u16); 3] = [(520, 380), (700, 420), (920, 560)];

// ---------------------------------------------------------------- drawing

/// How the mark sits in its square.
#[derive(Clone, Copy)]
enum Style {
    /// A rounded graphite square with transparent corners (favicon, "any" icons).
    Rounded,
    /// Graphite to every edge, the mark scaled about the centre (touch icon, maskable icon,
    /// whose safe zone is the central circle of 80 % diameter).
    FullBleed(f64),
}

/// The shield outline in the 64-unit square of [`FAVICON_SVG`], flattened to a closed polyline.
fn shield() -> Vec<(f64, f64)> {
    let mut points = vec![(32.0, 8.0), (51.0, 15.0), (51.0, 30.0)];
    cubic(&mut points, (51.0, 30.0), (51.0, 43.0), (43.0, 51.5), (32.0, 56.0));
    cubic(&mut points, (32.0, 56.0), (21.0, 51.5), (13.0, 43.0), (13.0, 30.0));
    points.push((13.0, 15.0));
    points
}

fn cubic(out: &mut Vec<(f64, f64)>, p0: (f64, f64), p1: (f64, f64), p2: (f64, f64), p3: (f64, f64)) {
    const STEPS: u32 = 12;
    for step in 1..=STEPS {
        let t = f64::from(step) / f64::from(STEPS);
        let u = 1.0 - t;
        let (a, b, c, d) = (u * u * u, 3.0 * u * u * t, 3.0 * u * t * t, t * t * t);
        out.push((a * p0.0 + b * p1.0 + c * p2.0 + d * p3.0, a * p0.1 + b * p1.1 + c * p2.1 + d * p3.1));
    }
}

fn segment_distance(p: (f64, f64), a: (f64, f64), b: (f64, f64)) -> f64 {
    let (dx, dy) = (b.0 - a.0, b.1 - a.1);
    let len2 = dx * dx + dy * dy;
    let t = if len2 == 0.0 { 0.0 } else { (((p.0 - a.0) * dx + (p.1 - a.1) * dy) / len2).clamp(0.0, 1.0) };
    let (x, y) = (a.0 + t * dx - p.0, a.1 + t * dy - p.1);
    (x * x + y * y).sqrt()
}

fn polyline_distance(p: (f64, f64), points: &[(f64, f64)]) -> f64 {
    let mut best = f64::INFINITY;
    for (i, a) in points.iter().enumerate() {
        let b = points.get(i + 1).or(points.first()).unwrap_or(a);
        best = best.min(segment_distance(p, *a, *b));
    }
    best
}

/// Coverage of a shape whose signed distance (negative inside) is `d`, for a pixel `px` wide.
fn coverage(d: f64, px: f64) -> f64 {
    (0.5 - d / px).clamp(0.0, 1.0)
}

/// Signed distance to the rounded square that fills the 64-unit box, corner radius 14.
fn rounded_square(p: (f64, f64)) -> f64 {
    let (half, r) = (32.0, 14.0);
    let qx = (p.0 - 32.0).abs() - (half - r);
    let qy = (p.1 - 32.0).abs() - (half - r);
    let outside = (qx.max(0.0).powi(2) + qy.max(0.0).powi(2)).sqrt();
    outside + qx.max(qy).min(0.0) - r
}

/// The icon at `size` px as straight (not premultiplied) RGBA rows.
fn draw(size: u32, style: Style) -> Vec<u8> {
    let outline = shield();
    let scale = match style {
        Style::Rounded => 1.0,
        Style::FullBleed(s) => s,
    };
    let unit = 64.0 / f64::from(size);
    let mut rgba = Vec::with_capacity((size * size * 4) as usize);
    for y in 0..size {
        for x in 0..size {
            let p = ((f64::from(x) + 0.5) * unit, (f64::from(y) + 0.5) * unit);
            let ground = match style {
                Style::Rounded => coverage(rounded_square(p), unit),
                Style::FullBleed(_) => 1.0,
            };
            // The mark's own coordinates: scaled about the centre.
            let q = ((p.0 - 32.0) / scale + 32.0, (p.1 - 32.0) / scale + 32.0);
            let mark_px = unit / scale;
            let stroke = coverage(polyline_distance(q, &outline) - 2.25, mark_px);
            let dot_distance = ((q.0 - 32.0).powi(2) + (q.1 - 31.0).powi(2)).sqrt();
            let dot = coverage(dot_distance - 5.5, mark_px);
            let gold = stroke.max(dot).min(ground);
            for (g, k) in GROUND.iter().zip(GOLD.iter()) {
                rgba.push((f64::from(*g) * (1.0 - gold) + f64::from(*k) * gold).round() as u8);
            }
            rgba.push((ground * 255.0).round() as u8);
        }
    }
    rgba
}

fn png_icon(size: u32, style: Style) -> Vec<u8> {
    png(size, size, &draw(size, style))
}

/// An ICO file holding one PNG per size (sizes up to 256).
fn ico(sizes: &[u32]) -> Vec<u8> {
    let images: Vec<(u32, Vec<u8>)> = sizes.iter().map(|&s| (s, png_icon(s, Style::Rounded))).collect();
    let mut out = vec![0, 0, 1, 0];
    out.extend_from_slice(&(images.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * images.len();
    for (size, data) in &images {
        let side = if *size >= 256 { 0 } else { *size as u8 };
        out.extend_from_slice(&[side, side, 0, 0]);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += data.len();
    }
    for (_, data) in images {
        out.extend_from_slice(&data);
    }
    out
}

// ---------------------------------------------------------------- PNG

/// An 8-bit RGBA PNG. Rows use the "up" filter, so flat shapes compress to runs.
pub(crate) fn png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    let stride = width as usize * 4;
    let mut raw = Vec::with_capacity((stride + 1) * height as usize);
    let mut prior: Option<&[u8]> = None;
    for row in rgba.chunks(stride.max(1)) {
        match prior {
            None => {
                raw.push(0);
                raw.extend_from_slice(row);
            }
            Some(up) => {
                raw.push(2);
                raw.extend(row.iter().zip(up.iter()).map(|(a, b)| a.wrapping_sub(*b)));
            }
        }
        prior = Some(row);
    }
    let mut out = vec![0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n'];
    let mut header = Vec::with_capacity(13);
    header.extend_from_slice(&width.to_be_bytes());
    header.extend_from_slice(&height.to_be_bytes());
    header.extend_from_slice(&[8, 6, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &header);
    chunk(&mut out, b"IDAT", &zlib(&raw));
    chunk(&mut out, b"IEND", &[]);
    out
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = crc32(out.get(start..).unwrap_or(&[]));
    out.extend_from_slice(&crc.to_be_bytes());
}

pub(crate) fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 { (crc >> 1) ^ 0xedb8_8320 } else { crc >> 1 };
        }
    }
    !crc
}

pub(crate) fn adler32(bytes: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in bytes {
        a = (a + u32::from(x)) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

/// A zlib stream: one fixed-Huffman deflate block whose only matches repeat the previous
/// byte or the previous pixel (distance 1 or 4), which is enough for flat icons.
pub(crate) fn zlib(data: &[u8]) -> Vec<u8> {
    let mut bits = Bits::default();
    bits.put(1, 1); // last block
    bits.put(1, 2); // fixed Huffman codes
    let mut i = 0;
    while i < data.len() {
        let mut best = (0usize, 0usize);
        for distance in [1usize, 4] {
            if i < distance {
                continue;
            }
            let mut len = 0;
            while len < 258 && i + len < data.len() && data.get(i + len) == data.get(i + len - distance) {
                len += 1;
            }
            if len > best.0 {
                best = (len, distance);
            }
        }
        if best.0 >= 3 {
            bits.length(best.0);
            bits.put_code(best.1 as u32 - 1, 5); // distance codes 0..=3 are distances 1..=4
            i += best.0;
        } else {
            bits.literal(u32::from(data.get(i).copied().unwrap_or(0)));
            i += 1;
        }
    }
    bits.literal(256);
    let mut out = vec![0x78, 0x01];
    out.extend_from_slice(&bits.finish());
    out.extend_from_slice(&adler32(data).to_be_bytes());
    out
}

#[derive(Default)]
struct Bits {
    out: Vec<u8>,
    acc: u64,
    n: u32,
}

const LENGTH_BASE: [usize; 29] =
    [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LENGTH_EXTRA: [u32; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];

impl Bits {
    /// Plain bits, least significant first.
    fn put(&mut self, value: u32, count: u32) {
        self.acc |= u64::from(value) << self.n;
        self.n += count;
        while self.n >= 8 {
            self.out.push((self.acc & 0xff) as u8);
            self.acc >>= 8;
            self.n -= 8;
        }
    }

    /// A Huffman code, most significant bit first.
    fn put_code(&mut self, code: u32, count: u32) {
        let reversed = code.reverse_bits() >> (32 - count);
        self.put(reversed, count);
    }

    /// A literal byte or the end-of-block code, in the fixed literal/length code.
    fn literal(&mut self, v: u32) {
        match v {
            0..=143 => self.put_code(0x30 + v, 8),
            144..=255 => self.put_code(0x190 + v - 144, 9),
            256..=279 => self.put_code(v - 256, 7),
            _ => self.put_code(0xc0 + v - 280, 8),
        }
    }

    /// A match length of 3 to 258.
    fn length(&mut self, len: usize) {
        let index = LENGTH_BASE.iter().rposition(|&base| base <= len).unwrap_or(0);
        let base = LENGTH_BASE.get(index).copied().unwrap_or(3);
        let extra = LENGTH_EXTRA.get(index).copied().unwrap_or(0);
        self.literal(257 + index as u32);
        if extra > 0 {
            self.put((len - base) as u32, extra);
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.n > 0 {
            self.out.push((self.acc & 0xff) as u8);
        }
        self.out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fixed-Huffman inflater, enough to read back what [`zlib`] writes.
    fn inflate_fixed(stream: &[u8]) -> Vec<u8> {
        assert_eq!(&stream[..2], &[0x78, 0x01]);
        let body = &stream[2..stream.len() - 4];
        let mut pos = 0usize;
        let bit = |pos: &mut usize| -> u32 {
            let b = (body[*pos / 8] >> (*pos % 8)) & 1;
            *pos += 1;
            u32::from(b)
        };
        let bits = |pos: &mut usize, n: u32| -> u32 { (0..n).fold(0, |acc, i| acc | (bit(pos) << i)) };
        assert_eq!(bits(&mut pos, 3), 0b011, "one final fixed block");
        let mut out: Vec<u8> = Vec::new();
        loop {
            // Read the literal/length code MSB first.
            let mut code = 0u32;
            let mut len = 0;
            let sym = loop {
                code = (code << 1) | bit(&mut pos);
                len += 1;
                match (len, code) {
                    (7, 0..=0x17) => break code + 256,
                    (8, 0x30..=0xbf) => break code - 0x30,
                    (8, 0xc0..=0xc7) => break code - 0xc0 + 280,
                    (9, 0x190..=0x1ff) => break code - 0x190 + 144,
                    _ => assert!(len < 9, "bad code"),
                }
            };
            match sym {
                0..=255 => out.push(sym as u8),
                256 => break,
                _ => {
                    let i = (sym - 257) as usize;
                    let length = LENGTH_BASE[i] + bits(&mut pos, LENGTH_EXTRA[i]) as usize;
                    let dcode = (0..5).fold(0, |acc, _| (acc << 1) | bit(&mut pos));
                    assert!(dcode <= 3);
                    let distance = dcode as usize + 1;
                    for _ in 0..length {
                        out.push(out[out.len() - distance]);
                    }
                }
            }
        }
        assert_eq!(&stream[stream.len() - 4..], &adler32(&out).to_be_bytes());
        out
    }

    #[test]
    fn deflate_round_trips_runs_pixels_and_noise() {
        let mut data = vec![7u8; 1000];
        data.extend((0..600u32).map(|i| (i * 31 % 251) as u8));
        data.extend([1, 2, 3, 4].iter().cycle().take(900));
        assert_eq!(inflate_fixed(&zlib(&data)), data);
        assert_eq!(inflate_fixed(&zlib(&[])), Vec::<u8>::new());
        // Flat runs compress: a 512 px icon is far smaller than its raw pixels.
        assert!(zlib(&vec![0u8; 512 * 2049]).len() < 8 * 1024);
    }

    #[test]
    fn checksums_match_known_values() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);
    }

    fn png_chunks(png: &[u8]) -> Vec<(String, Vec<u8>)> {
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        let mut at = 8;
        let mut chunks = Vec::new();
        while at < png.len() {
            let len = u32::from_be_bytes(png[at..at + 4].try_into().unwrap()) as usize;
            let kind = &png[at + 4..at + 8];
            let data = &png[at + 8..at + 8 + len];
            let crc = u32::from_be_bytes(png[at + 8 + len..at + 12 + len].try_into().unwrap());
            assert_eq!(crc, crc32(&png[at + 4..at + 8 + len]), "chunk crc");
            chunks.push((String::from_utf8(kind.to_vec()).unwrap(), data.to_vec()));
            at += 12 + len;
        }
        chunks
    }

    #[test]
    fn icons_are_valid_pngs_of_their_size_in_the_palette() {
        for (path, size) in [("/apple-touch-icon.png", 180u32), ("/icon-192.png", 192), ("/icon-512.png", 512), ("/icon-maskable-512.png", 512)] {
            let (kind, bytes) = lookup(path).unwrap();
            assert_eq!(kind, "image/png");
            let chunks = png_chunks(bytes);
            let names: Vec<&str> = chunks.iter().map(|(k, _)| k.as_str()).collect();
            assert_eq!(names, ["IHDR", "IDAT", "IEND"], "{path}");
            assert_eq!(&chunks[0].1[..8], &[size.to_be_bytes(), size.to_be_bytes()].concat()[..], "{path}");
            // Unfilter and look at the pixels: graphite ground, gold mark, nothing else.
            let raw = inflate_fixed(&chunks[1].1);
            let stride = size as usize * 4;
            assert_eq!(raw.len(), (stride + 1) * size as usize);
            let mut pixels: Vec<u8> = Vec::new();
            for (y, row) in raw.chunks(stride + 1).enumerate() {
                let filter = row[0];
                for (x, &b) in row[1..].iter().enumerate() {
                    let up = if y == 0 { 0 } else { pixels[(y - 1) * stride + x] };
                    pixels.push(if filter == 2 { b.wrapping_add(up) } else { b });
                }
            }
            let centre = ((size as usize / 2) * stride) + (size as usize / 2) * 4;
            assert_eq!(&pixels[centre..centre + 4], &[GOLD[0], GOLD[1], GOLD[2], 255], "{path}: the dot is gold");
            let near_corner = (size as usize / 20) * stride + (size as usize / 2) * 4;
            assert_eq!(&pixels[near_corner..near_corner + 4], &[GROUND[0], GROUND[1], GROUND[2], 255], "{path}: graphite ground");
            if path.contains("maskable") || path.contains("apple") {
                assert_eq!(pixels[3], 255, "{path}: full bleed, no transparent corner");
            } else {
                assert_eq!(pixels[3], 0, "{path}: rounded corner is transparent");
            }
        }
    }

    #[test]
    fn the_ico_holds_three_pngs_and_every_constant_path_answers() {
        let (kind, ico) = lookup("/favicon.ico").unwrap();
        assert_eq!(kind, "image/x-icon");
        assert_eq!(&ico[..6], &[0, 0, 1, 0, 3, 0]);
        for (i, side) in [16u8, 32, 48].iter().enumerate() {
            let entry = &ico[6 + 16 * i..6 + 16 * (i + 1)];
            assert_eq!(entry[0], *side);
            let size = u32::from_le_bytes(entry[8..12].try_into().unwrap()) as usize;
            let offset = u32::from_le_bytes(entry[12..16].try_into().unwrap()) as usize;
            png_chunks(&ico[offset..offset + size]);
        }
        for (path, kind) in PATHS {
            assert_eq!(lookup(path).unwrap().0, kind);
        }
        assert!(lookup("/static/other.css").is_none() && lookup("/favicon.svg/").is_none());
        let manifest: serde_json::Value = serde_json::from_str(MANIFEST).unwrap();
        assert_eq!(manifest["display"], "standalone");
        for icon in manifest["icons"].as_array().unwrap() {
            assert!(lookup(icon["src"].as_str().unwrap()).is_some());
        }
        assert!(FAVICON_SVG.contains("#e6c36d") && !FAVICON_SVG.contains("<text"));
    }
}
