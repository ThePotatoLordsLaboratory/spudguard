//! One rule for text a device chose (account names, forward and network names, pool and dataset
//! names, initiator names, schedule fields) before it goes into a record: bounded length, and every
//! control, direction, zero-width or other invisible character replaced by U+FFFD, counted.
//!
//! Why: such text is later shown in a brief or the console, where a right-to-left override or a
//! zero-width character can make one account name read like another or hide part of a line
//! (review F7). Replacing rather than refusing keeps the record (a refused sign-in row would hold
//! the audit's place) and shows that something was there. A name longer than its bound is cut and
//! its last kept character becomes U+FFFD. Look-alike letters from other scripts are kept: they
//! are visible, and the reader's display must not be trusted to tell them apart.
//!
//! Counts are kept per thread ([`take_counts`]) so the part functions stay plain functions; each
//! runner takes them after building a record and adds them to its status.

use std::cell::Cell;

/// What replaces a removed character, and marks a cut.
pub const REPLACEMENT: char = '\u{FFFD}';

thread_local! {
    static REPLACED: Cell<u64> = const { Cell::new(0) };
    static CUT: Cell<u64> = const { Cell::new(0) };
}

/// Whether `c` is replaced: control characters (C0, DEL, C1), format characters (direction marks,
/// embeddings, overrides and isolates, zero-width space, joiners, word joiner, invisible operators,
/// byte-order mark, soft hyphen, tags, interlinear annotation), line and paragraph separators,
/// variation selectors, fillers and blanks that render as nothing, and noncharacters.
pub fn invisible(c: char) -> bool {
    let code = c as u32;
    c.is_control()
        || (code & 0xFFFF) >= 0xFFFE // Last two code points on every plane.
        || matches!(
            code,
            0x00AD
                | 0x034F
                | 0x0600..=0x0605
                | 0x061C
                | 0x06DD
                | 0x070F
                | 0x08E2
                | 0x115F
                | 0x1160
                | 0x17B4
                | 0x17B5
                | 0x180B..=0x180F
                | 0x200B..=0x200F
                | 0x2028..=0x202E
                | 0x2060..=0x206F
                | 0x2800
                | 0x3164
                | 0xFDD0..=0xFDEF
                | 0xFE00..=0xFE0F
                | 0xFEFF
                | 0xFFA0
                | 0xFFF0..=0xFFFC
                | 0x110BD
                | 0x110CD
                | 0x13430..=0x1343F
                | 0x1BCA0..=0x1BCA3
                | 0x1D173..=0x1D17A
                | 0xE0000..=0xE0FFF
        )
}

/// `s` with every [`invisible`] character replaced and at most `max_chars` characters (a longer
/// text is cut and ends in [`REPLACEMENT`]). Each replaced character and each cut is counted.
pub fn clean(s: &str, max_chars: usize) -> String {
    // At most one extra character is needed to distinguish an exact fit from a cut.
    let total = s.chars().take(max_chars.saturating_add(1)).count();
    let keep = if total > max_chars { max_chars.saturating_sub(1) } else { total };
    let mut out = String::with_capacity(s.len().min(max_chars.saturating_mul(4)));
    let mut replaced = 0u64;
    for c in s.chars().take(keep) {
        if invisible(c) {
            out.push(REPLACEMENT);
            replaced += 1;
        } else {
            out.push(c);
        }
    }
    if total > max_chars {
        if max_chars > 0 {
            out.push(REPLACEMENT);
        }
        CUT.with(|n| n.set(n.get().saturating_add(1)));
    }
    REPLACED.with(|n| n.set(n.get().saturating_add(replaced)));
    out
}

/// Whether `s` needs no change under the rule (for configuration, which is refused instead).
pub fn is_clean(s: &str, max_chars: usize) -> bool {
    s.chars().nth(max_chars).is_none() && !s.chars().any(invisible)
}

/// The characters replaced and the texts cut on this thread since the last call; resets both.
pub fn take_counts() -> (u64, u64) {
    (REPLACED.with(|n| n.replace(0)), CUT.with(|n| n.replace(0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noncharacters_are_replaced_on_every_plane() {
        let _ = take_counts();
        let noncharacters: String = (0xFDD0..=0xFDEF)
            .chain((0..=16).flat_map(|plane| [(plane << 16) + 0xFFFE, (plane << 16) + 0xFFFF]))
            .filter_map(char::from_u32)
            .collect();
        assert_eq!(noncharacters.chars().count(), 66);
        assert!(!is_clean(&noncharacters, 66));
        assert_eq!(clean(&noncharacters, 66), "\u{FFFD}".repeat(66));
        assert_eq!(take_counts(), (66, 0));
        let neighbors = "\u{FDCF}\u{FDF0}\u{1FFFD}\u{10FFFD}";
        assert!(is_clean(neighbors, 4));
        assert_eq!(clean(neighbors, 4), neighbors);
    }

    #[test]
    fn invisible_characters_are_replaced_and_counted() {
        let _ = take_counts();
        assert_eq!(clean("ro\u{202E}ot", 128), "ro\u{FFFD}ot");
        assert_eq!(clean("a\u{200B}d\u{200D}m\u{FEFF}in\u{2066}", 128), "a\u{FFFD}d\u{FFFD}m\u{FFFD}in\u{FFFD}");
        assert_eq!(clean("x\u{7}\u{85}\u{2028}\u{E0041}", 128), "x\u{FFFD}\u{FFFD}\u{FFFD}\u{FFFD}");
        assert_eq!(take_counts(), (9, 0));
        // Visible text, other scripts and spaces stay.
        assert_eq!(clean("Zoë bäcker 名前 a b", 128), "Zoë bäcker 名前 a b");
        assert_eq!(take_counts(), (0, 0));
        // Bounded: cut to the bound, the last kept character marks the cut.
        assert_eq!(clean(&"a".repeat(200), 128), format!("{}\u{FFFD}", "a".repeat(127)));
        assert_eq!(clean(&"a".repeat(128), 128), "a".repeat(128));
        assert_eq!(take_counts(), (0, 1));
        assert!(is_clean("admin-a", 128) && !is_clean("admin\u{202E}", 128) && !is_clean("aa", 1));
    }
}
