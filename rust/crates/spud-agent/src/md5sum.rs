//! MD5 (RFC 1321), only to compare a watched file with the checksum the Debian package
//! database records for it ([`crate::package_owner`]). dpkg records MD5 and nothing
//! stronger, and no MD5 crate is among the workspace's frozen dependencies, so this small
//! implementation is the sensor's own.
//!
//! It is **not** used for any security decision. MD5 is broken for collision resistance:
//! a match is weak evidence that a file holds the content dpkg's database names, never
//! proof. The file watch binds each MD5 it computes to the record's own SHA-256 (both from
//! one read of the file, and that read's SHA-256 must equal the record's), so a match can
//! only be claimed for the content the record describes.

/// An MD5 state fed in pieces.
#[derive(Clone)]
pub struct Md5 {
    state: [u32; 4],
    /// Bytes fed so far.
    len: u64,
    /// The partial block.
    buf: [u8; 64],
    used: usize,
}

impl Default for Md5 {
    fn default() -> Self {
        Self::new()
    }
}

const S: [u32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4,
    11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

/// `floor(abs(sin(i + 1)) * 2^32)`, as RFC 1321 tabulates it.
const K: [u32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501, 0x698098d8, 0x8b44f7af,
    0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
    0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8,
    0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244, 0x432aff97,
    0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
];

impl Md5 {
    pub fn new() -> Self {
        Md5 { state: [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476], len: 0, buf: [0; 64], used: 0 }
    }

    fn block(&mut self, block: &[u8; 64]) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            let at = i * 4;
            let b = |k: usize| u32::from(block.get(at + k).copied().unwrap_or(0));
            *w = b(0) | (b(1) << 8) | (b(2) << 16) | (b(3) << 24);
        }
        let [mut a, mut b, mut c, mut d] = self.state;
        for i in 0..64usize {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let k = K.get(i).copied().unwrap_or(0);
            let s = S.get(i).copied().unwrap_or(0);
            let w = m.get(g).copied().unwrap_or(0);
            let t = a.wrapping_add(f).wrapping_add(k).wrapping_add(w);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(t.rotate_left(s));
        }
        let [s0, s1, s2, s3] = self.state;
        self.state = [s0.wrapping_add(a), s1.wrapping_add(b), s2.wrapping_add(c), s3.wrapping_add(d)];
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);
        while !data.is_empty() {
            let take = (64 - self.used).min(data.len());
            let (head, rest) = data.split_at(take);
            if let Some(dst) = self.buf.get_mut(self.used..self.used + take) {
                dst.copy_from_slice(head);
            }
            self.used += take;
            data = rest;
            if self.used == 64 {
                let block = self.buf;
                self.block(&block);
                self.used = 0;
            }
        }
    }

    /// The 16-byte digest.
    pub fn finish(mut self) -> [u8; 16] {
        let bits = self.len.wrapping_mul(8);
        self.update(&[0x80]);
        while self.used != 56 {
            self.update(&[0]);
        }
        self.update(&bits.to_le_bytes());
        let mut out = [0u8; 16];
        for (i, w) in self.state.iter().enumerate() {
            if let Some(dst) = out.get_mut(i * 4..i * 4 + 4) {
                dst.copy_from_slice(&w.to_le_bytes());
            }
        }
        out
    }
}

/// The digest of `data`.
pub fn md5(data: &[u8]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(data);
    h.finish()
}

/// 32 lower-case hex digits to 16 bytes; anything else is `None`.
pub fn parse_hex(text: &[u8]) -> Option<[u8; 16]> {
    if text.len() != 32 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = (digit(*text.get(2 * i)?)? << 4) | digit(*text.get(2 * i + 1)?)?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(d: [u8; 16]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// RFC 1321 appendix A.5, and lengths around the padding boundaries (checked against an
    /// independent implementation when written).
    #[test]
    fn known_answers() {
        let rfc: [(&[u8], &str); 7] = [
            (b"", "d41d8cd98f00b204e9800998ecf8427e"),
            (b"a", "0cc175b9c0f1b6a831c399e269772661"),
            (b"abc", "900150983cd24fb0d6963f7d28e17f72"),
            (b"message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (b"abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b"),
            (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "d174ab98d277d9f5a5611c2c9f419d9f"),
            (
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ];
        for (input, want) in rfc {
            assert_eq!(hex(md5(input)), want);
        }
        let sized = [
            (55, "52c0e574e1198de5fe3f8f11440dcb1b"),
            (56, "46c9907fc908ee68b1e7b8e71286a518"),
            (63, "a62f6d59e837867693f042f5b8f5a236"),
            (64, "7160b8fb5e9e4023d549c3971fbaeead"),
            (65, "70bd662e7aefbda85a0f7244167b7897"),
            (119, "e84905d4214f4d1ca56c2cdcc152b143"),
            (120, "e3eb5a6c8669ea01a8c185b8abc8a5dc"),
            (128, "10b2da1a82f16d99a81a7203fe9f02cb"),
            (1000, "10046f077f2082ac19676b8079f1cb1a"),
            (100_000, "59f08777fcd1aa2b8e0c8f892cfaae09"),
        ];
        for (n, want) in sized {
            let data: Vec<u8> = (0..n).map(|i: usize| ((i * 7 + 3) % 256) as u8).collect();
            assert_eq!(hex(md5(&data)), want, "{n} bytes");
            // Fed in uneven pieces: the same digest.
            let mut h = Md5::new();
            for chunk in data.chunks(37) {
                h.update(chunk);
            }
            assert_eq!(hex(h.finish()), want, "{n} bytes in pieces");
        }
        assert_eq!(parse_hex(b"d41d8cd98f00b204e9800998ecf8427e"), Some(md5(b"")));
        assert_eq!(parse_hex(b"D41D8CD98F00B204E9800998ECF8427E"), None);
        assert_eq!(parse_hex(b"d41d8cd98f00b204e9800998ecf8427"), None);
    }
}
