//! The console's charts and icons: inline SVG, drawn on the server from numbers.
//!
//! Every element here is written by maud from a fixed name, and every attribute is a number this
//! module computed or a fixed word. Text that comes from a watched machine, a model or a file (a
//! label, a name) is passed through maud's escaping like any other text, and never becomes markup
//! or an attribute name. There is no script, no `style` attribute and no address outside the
//! page: colour, size and motion are the stylesheet's, by class.
//!
//! Rules the charts keep:
//!
//! - **A number that is not known is drawn as not known**: a dashed outline or a dashed line and
//!   the words, never a zero and never a full bar.
//! - **Colour is never the only signal.** A status has its shape and its words; a chart has a
//!   spoken label (`role="img"` with `aria-label`) that says the figures, and its legend.
//! - **Scales are honest.** A share is a share of the whole track; a meter's limit is where its
//!   tick is; a stacked column's height is its total.
//! - Decoration is hidden from a screen reader (`aria-hidden="true"`).

use maud::{Markup, html};

/// A number as an attribute: at most two decimals, no trailing zeros.
pub fn num(value: f64) -> String {
    let text = format!("{:.2}", if value.is_finite() { value } else { 0.0 });
    let text = text.trim_end_matches('0').trim_end_matches('.');
    if text.is_empty() || text == "-0" { "0".to_owned() } else { text.to_owned() }
}

/// A share of the width as an attribute: `12.5%`.
fn pct(value: f64) -> String {
    format!("{}%", num(value.clamp(0.0, 100.0)))
}

/// A count in few characters: `950`, `1.2k`, `37.2k`, `1.4M`.
pub fn short_count(n: u64) -> String {
    match n {
        0..=999 => n.to_string(),
        1_000..=999_949 => format!("{}k", num((n as f64 / 100.0).round() / 10.0)),
        _ => format!("{}M", num((n as f64 / 100_000.0).round() / 10.0)),
    }
}

/// A count with thousands separators: `37,230`.
pub fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

// --------------------------------------------------------------------------------------- icons

/// A drawn icon. Decoration only: the words beside it carry the meaning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Icon {
    /// Overview.
    Overview,
    /// Machines.
    Machines,
    /// Traffic.
    Traffic,
    /// AI and models.
    Ai,
    /// Playbooks.
    Playbooks,
    /// The daily brief.
    Brief,
    /// Settings.
    Settings,
    /// Locked.
    Lock,
    /// Unlocked.
    Open,
    /// Protected.
    Shield,
    /// Go on.
    Go,
    /// A sensor: a mast with its rings (Wave 32, the deck's first station).
    Sensor,
    /// A list of alerts (Wave 32, the deck's second station).
    Alerts,
    /// A tray of what waits (Wave 32, "Needs you").
    Inbox,
    /// A device on a lane of the flow map (Wave 32).
    Device,
}

/// The icon, 20 by 20, stroked in the text colour.
pub fn icon(which: Icon) -> Markup {
    html! {
        svg.ic viewBox="0 0 20 20" aria-hidden="true" focusable="false" {
            @match which {
                Icon::Overview => {
                    rect x="3" y="3" width="6" height="8" rx="1.2" {}
                    rect x="11.5" y="3" width="5.5" height="4.5" rx="1.2" {}
                    rect x="11.5" y="10" width="5.5" height="7" rx="1.2" {}
                    rect x="3" y="13.5" width="6" height="3.5" rx="1.2" {}
                }
                Icon::Machines => {
                    rect x="3" y="3.5" width="14" height="5.2" rx="1.2" {}
                    rect x="3" y="11.3" width="14" height="5.2" rx="1.2" {}
                    path d="M6 6.1h.01M6 13.9h.01M9.5 6.1H14M9.5 13.9H14" {}
                }
                Icon::Traffic => path d="M2 11.5h3l2-5.5 3.4 9 2.6-6.5 1.5 3H18" {},
                Icon::Ai => {
                    rect x="5.8" y="5.8" width="8.4" height="8.4" rx="1.6" {}
                    path d="M8.2 3v2.8M11.8 3v2.8M8.2 14.2V17M11.8 14.2V17M3 8.2h2.8M3 11.8h2.8M14.2 8.2H17M14.2 11.8H17" {}
                    circle cx="10" cy="10" r="1.3" {}
                }
                Icon::Playbooks => {
                    path d="M4 4.2c2.2-.9 4.2-.9 6 .3 1.8-1.2 3.8-1.2 6-.3v11.3c-2.2-.9-4.2-.9-6 .3-1.8-1.2-3.8-1.2-6-.3zM10 4.5v11.3" {}
                    path d="M6.2 8.2h1.8M6.2 10.8h1.8M12 8.2h1.8M12 10.8h1.8" {}
                }
                Icon::Brief => path d="M5.5 2.8h6l3 3v11.4h-9zM11.5 2.8v3h3M8 10.2h4M8 13.3h4" {},
                Icon::Settings => {
                    path d="M3 6.5h6.5M14 6.5h3M3 13.5h3M10.5 13.5H17" {}
                    circle cx="11.8" cy="6.5" r="2.1" {}
                    circle cx="8.2" cy="13.5" r="2.1" {}
                }
                Icon::Lock => {
                    rect x="4.5" y="9" width="11" height="8" rx="1.5" {}
                    path d="M7 9V6.8a3 3 0 0 1 6 0V9M10 12.2v1.8" {}
                }
                Icon::Open => {
                    rect x="4.5" y="9" width="11" height="8" rx="1.5" {}
                    path d="M7 9V6.8a3 3 0 0 1 5.7-1.3M10 12.2v1.8" {}
                }
                Icon::Shield => path d="M10 2.6 16 5v4.4c0 3.9-2.4 6.6-6 8-3.6-1.4-6-4.1-6-8V5z" {},
                Icon::Go => path d="M7.5 5l5 5-5 5" {},
                Icon::Sensor => path d="M8.6 8.4a1.4 1.4 0 1 0 2.8 0 1.4 1.4 0 1 0-2.8 0M6.6 5.2a4.6 4.6 0 0 0 0 6.4M13.4 5.2a4.6 4.6 0 0 1 0 6.4M4.4 3a7.8 7.8 0 0 0 0 10.8M15.6 3a7.8 7.8 0 0 1 0 10.8M10 10v7.5m-2.5 0h5" {},
                Icon::Alerts => path d="M3 3.5h14v5H3zM3 11.5h14v5H3zM5.5 6h.01M5.5 14h.01M12 6h2.5M12 14h2.5" {},
                Icon::Inbox => path d="M4.5 4h11l2.5 8v4H2v-4zM2 11.5h5l1.6 1.8h2.8l1.6-1.8h5" {},
                Icon::Device => {
                    rect x="2.5" y="3.5" width="15" height="10" rx="1.4" {}
                    path d="M7 17h6M10 13.5V17" {}
                }
            }
        }
    }
}

/// The one gradient the charts share (the wash under a trace), written once a page. Its stops are
/// coloured by the stylesheet.
pub fn defs() -> Markup {
    html! {
        svg.defs width="0" height="0" aria-hidden="true" focusable="false" {
            defs {
                linearGradient id="sg-wash" x1="0" y1="0" x2="0" y2="1" {
                    stop.g0 offset="0" {}
                    stop.g1 offset="1" {}
                }
            }
        }
    }
}

// -------------------------------------------------------------------------- the hero's field

/// How many sensors are in each state, as every chart of them is drawn from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FleetMarks {
    /// Reporting and fine.
    pub ok: u64,
    /// Worth a look (stale).
    pub look: u64,
    /// Silent, never reported or faulty.
    pub bad: u64,
    /// Their state cannot be judged.
    pub unknown: u64,
}

/// One sensor's mark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mark {
    Ok,
    Look,
    Bad,
    Unknown,
    /// No sensor: an empty place.
    Empty,
}

/// Places in the strip and on the field.
pub const SLOTS: usize = 10;

impl FleetMarks {
    /// All of them.
    pub fn total(&self) -> u64 {
        self.ok.saturating_add(self.look).saturating_add(self.bad).saturating_add(self.unknown)
    }

    /// The ten places, the fine ones first and the ones that are not after them. With more than
    /// ten sensors each place stands for several, and every state that has a sensor keeps at
    /// least one place, so that one silent sensor among a hundred is still drawn.
    fn slots(&self) -> [Mark; SLOTS] {
        let mut out = [Mark::Empty; SLOTS];
        let total = self.total();
        if total == 0 {
            return out;
        }
        let states = [(Mark::Bad, self.bad), (Mark::Unknown, self.unknown), (Mark::Look, self.look), (Mark::Ok, self.ok)];
        let places = (total.min(SLOTS as u64)) as usize;
        let mut given = [0usize; 4];
        let mut left = places;
        // One each first, the worst first; then by size.
        for (i, (_, n)) in states.iter().enumerate() {
            if *n > 0 && left > 0 {
                if let Some(g) = given.get_mut(i) {
                    *g = 1;
                }
                left -= 1;
            }
        }
        while left > 0 {
            // The state whose share is least met takes the next place.
            let next = states
                .iter()
                .enumerate()
                .filter(|(i, (_, n))| (given.get(*i).copied().unwrap_or(0) as u64) < *n)
                .max_by(|(a, (_, x)), (b, (_, y))| {
                    let need = |i: usize, n: u64| n as f64 / (given.get(i).copied().unwrap_or(0) as f64 + 0.5);
                    need(*a, *x).partial_cmp(&need(*b, *y)).unwrap_or(std::cmp::Ordering::Equal)
                })
                .map(|(i, _)| i);
            let Some(i) = next else { break };
            if let Some(g) = given.get_mut(i) {
                *g += 1;
            }
            left -= 1;
        }
        // Drawn in reading order: fine, worth a look, problem, can't tell.
        let order = [(Mark::Ok, 3usize), (Mark::Look, 2), (Mark::Bad, 0), (Mark::Unknown, 1)];
        let marks = order.into_iter().flat_map(|(mark, i)| std::iter::repeat_n(mark, given.get(i).copied().unwrap_or(0)));
        for (slot, mark) in out.iter_mut().zip(marks) {
            *slot = mark;
        }
        out
    }

    /// The figures in a sentence, for a chart's spoken label.
    pub fn spoken(&self) -> String {
        format!(
            "Of {}, {} healthy, {} worth a look, {} with a problem and {} that can\u{2019}t be told",
            counted(self.total(), "sensor", "sensors"),
            self.ok,
            self.look,
            self.bad,
            self.unknown
        )
    }
}

fn counted(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// The contour lines of the hero's field: whether it is an index line, its opacity, its path.
const HERO_CONTOURS: [(bool, &str, &str); 13] = [
    (false, "0.2", "M0 155.2Q52.7 116 60.2 108Q67.6 100 79.9 84Q92.1 68 101.3 60Q110.5 52 121.3 46.9Q132 41.7 166.9 30.9Q201.7 20 210 16Q218.3 12 236.7 0"),
    (false, "0.2", "M378.1 0Q432 26.7 443 33.3Q454 40 462.4 48Q470.9 56 480 71.7"),
    (false, "0.2", "M300.5 368Q310 360 321.5 348Q333 336 340.5 330.6Q348 325.2 357.7 320.6Q367.5 316 391.7 307.5Q416 299 422.5 295.5Q429.1 292 433.8 288Q438.5 284 441.4 280Q444.3 276 446.8 270Q449.3 264 450.5 258Q451.7 252 453.1 236Q454.6 220 456.7 212Q458.8 204 461.6 198Q464.4 192 480 167"),
    (true, "0.3", "M298.8 5.3Q305.6 4 316.8 4.1Q328 4.1 340 6.5Q352 8.9 366 13.6Q380 18.4 392 23.9Q404 29.3 416 36.4Q428 43.5 435.6 49.7Q443.3 56 448.3 62Q453.3 68 457.4 76Q461.5 84 463.2 90Q464.8 96 465.5 102Q466.2 108 465.7 116Q465.1 124 463.6 130Q462.1 136 457.4 146Q452.7 156 440.1 176Q427.4 196 418.3 220Q409.2 244 404.6 251.6Q400 259.2 395.4 263.6Q390.9 268 383.4 272.7Q376 277.3 346 290.7Q316 304 290 318.9Q264 333.8 256 336.9Q248 340.1 240 342.2Q232 344.4 218 346.7Q204 349.1 182 351.6Q160 354.1 142 355.5Q124 356.9 110 357.2Q96 357.5 86 356.7Q76 355.9 68 354.3Q60 352.6 54 350.2Q48 347.8 42 343.9Q36.1 340 30 333.4Q24 326.8 18.7 317.4Q13.5 308 10 298Q6.5 288 4.5 276Q2.4 264 2.3 252Q2.3 240 4.1 228Q5.9 216 9.2 206Q12.5 196 18.2 186.7Q24 177.4 30.4 170.7Q36.8 164 54.4 148Q72 131.9 92.3 108Q112.7 84 122.3 76.2Q132 68.5 146 62Q160 55.6 194.2 45.8Q228.4 36 254.2 23.3Q280 10.7 286 8.6Q292 6.5 298.8 5.3Z"),
    (false, "0.4", "M296.4 27.1Q304.8 24 314.4 22.4Q324 20.9 334 21.3Q344 21.7 354 23.8Q364 25.8 376 30.1Q388 34.5 400 41Q412 47.5 419.9 53.7Q427.7 60 432.8 66Q438 72 442.1 80Q446.2 88 447.6 94Q449.1 100 449.3 106Q449.6 112 448.7 118Q447.9 124 445.9 130Q443.9 136 439.6 144Q435.3 152 421.4 172Q407.4 192 397.7 210Q387.9 228 382.2 236Q376.5 244 368.2 251.1Q360 258.2 350 264Q340 269.8 316.7 280.9Q293.5 292 268.7 305Q244 318 234 322.1Q224 326.2 212 329.7Q200 333.3 176 337.2Q152 341.2 130 341.8Q108 342.5 100 341.6Q92 340.7 84 338.8Q76 336.9 70 334.4Q64 331.8 58 327.8Q52 323.8 46.5 317.9Q41.1 312 36.6 304Q32.2 296 29.7 288Q27.3 280 26.3 270Q25.3 260 26.1 250Q27 240 29.7 230Q32.3 220 37.2 210Q42.1 200 48 192Q54 184 71 165.5Q88 147 105.1 125.5Q122.1 104 128.2 98Q134.2 92 139.5 88Q144.8 84 152.4 79.8Q160 75.7 168 72.6Q176 69.6 210 60.7Q244 51.8 266 41Q288 30.2 296.4 27.1Z"),
    (false, "0.5", "M308.3 38.9Q316.6 36 324.3 34.8Q332 33.6 342 34Q352 34.5 362 36.8Q372 39.1 382 43.3Q392 47.5 400 52.5Q408 57.6 413.8 62.8Q419.5 68 424 74Q428.4 80 431.6 88Q434.7 96 435.1 106Q435.5 116 434 122Q432.5 128 429.8 134Q427 140 423.1 146Q419.2 152 406.8 168Q394.3 184 383.2 201.4Q372 218.8 366.9 225.4Q361.8 232 352.9 239.9Q344 247.8 332 254.9Q320 262 273.6 285Q227.2 308 217.6 312Q208 316 198 319.1Q188 322.3 168 325.8Q148 329.4 130 329.5Q112 329.6 104 328.2Q96 326.9 90 325Q84 323.1 78 319.9Q72 316.8 68 313.7Q64 310.6 58.3 303.3Q52.6 296 49.1 286Q45.6 276 45.3 266Q45 256 48.1 244Q51.1 232 54 226Q56.9 220 62.2 212Q67.5 204 83.8 184.4Q100 164.8 113.3 146.4Q126.6 128 133.3 120Q140 112 148 105.1Q156 98.2 165.3 93.1Q174.6 88 185.3 84.4Q196 80.8 215.7 76.4Q235.4 72 243.7 69.5Q252 66.9 259.7 63.5Q267.3 60 283.7 50.9Q300 41.9 308.3 38.9Z"),
    (true, "0.5", "M311.6 51.3Q319.2 48 327.6 46.3Q336 44.6 344 44.7Q352 44.8 360 46.3Q368 47.9 376 51Q384 54 392 58.9Q400 63.8 406 69.6Q412 75.5 415.9 81.7Q419.7 88 421.5 94Q423.3 100 423.2 108Q423.1 116 421.6 121.4Q420 126.9 417.8 131.4Q415.6 136 411.5 142Q407.4 148 393.9 164Q380.5 180 369.3 196Q358.2 212 353.1 218.2Q348 224.4 339 232.2Q330 240 319 246.6Q308 253.2 262 275.5Q216 297.9 198 304.6Q180 311.4 164 314.5Q148 317.5 134 317.6Q120 317.7 107.9 314.8Q95.7 312 89.9 308.9Q84 305.7 80.5 302.9Q77 300 72.6 294Q68.2 288 65.8 280Q63.3 272 63.6 264Q63.8 256 66.3 248Q68.7 240 74.7 230Q80.6 220 96.3 200.4Q112 180.9 125.9 160.4Q139.7 140 146.1 132Q152.6 124 160.3 117.2Q168 110.5 176 105.9Q184 101.4 194 97.9Q204 94.3 224 89.7Q244 85.1 252 82.5Q260 79.9 268 75.9Q276 71.9 290 63.2Q304 54.6 311.6 51.3Z"),
    (false, "0.6", "M322.3 60Q332.6 56 340.3 55.3Q348 54.5 354 55.1Q360 55.7 368 58.2Q376 60.6 382 63.8Q388 67 393.4 71.5Q398.8 76 402 80Q405.2 84 407.9 90Q410.6 96 411.4 102Q412.2 108 411.2 114Q410.2 120 406.2 128Q402.2 136 385.1 155.4Q368 174.8 356 191.3Q344 207.8 338.6 213.9Q333.2 220 324.6 227Q316 234.1 304 241Q292 247.8 248 268.2Q204 288.5 188.6 294.2Q173.1 300 160.6 302.4Q148 304.8 136 304.7Q124 304.6 115.4 302.3Q106.8 300 103 298Q99.2 296 95.6 293Q92 290 88.6 285Q85.2 280 83.8 274Q82.4 268 82.9 262Q83.5 256 85.7 250Q88 244 93.1 236Q98.2 228 112.3 210Q126.5 192 140.6 170Q154.6 148 161.3 139.9Q168 131.9 174 126.8Q180 121.7 188 117.2Q196 112.7 204 109.8Q212 106.9 232 102.1Q252 97.3 260 94.5Q268 91.8 275.3 87.9Q282.5 84 297.3 74Q312 64 322.3 60Z"),
    (false, "0.7", "M323.7 71.9Q331.4 68 337.7 66.6Q344 65.2 350 65.3Q356 65.4 362 66.7Q368 68.1 372.4 70Q376.9 72 382.4 76Q388 80 391.2 84Q394.5 88 396.4 92Q398.3 96 399.2 102Q400.1 108 398.8 114Q397.5 120 394.1 126Q390.8 132 373.4 150Q356.1 168 344 184.6Q332 201.2 326 207.9Q320 214.6 311.5 221.3Q303.1 228 291.5 234.3Q280 240.7 227.3 262.3Q174.6 284 165.3 286.3Q156 288.5 148 289.1Q140 289.6 132 288.1Q124 286.7 118.4 283.4Q112.7 280 110 276Q107.3 272 106.5 268Q105.8 264 106.3 260Q106.9 256 108.4 252Q110 248 125 226.6Q140 205.1 154 181.3Q168 157.5 175.3 148.7Q182.7 140 189.3 134.9Q196 129.8 204 125.8Q212 121.9 238 115Q264 108.1 272 105Q280 101.8 286 98.1Q292 94.4 304 85.1Q316 75.8 323.7 71.9Z"),
    (true, "0.8", "M329.9 83.4Q335.8 80 339.9 78.8Q344 77.7 350 77.5Q356 77.3 360 78.2Q364 79.1 368 81Q372 82.9 375.2 85.4Q378.4 88 381.2 92Q383.9 96 385 100Q386.1 104 385.8 108Q385.6 112 384.1 116Q382.6 120 379.9 124Q377.1 128 359.7 144Q342.2 160 331.1 176.7Q320 193.3 313.7 200.7Q307.5 208 301.7 212.7Q296 217.4 288 222.3Q280 227.1 270 231.5Q260 236 248 240.2Q236 244.3 204 253.1Q172 261.9 164 262.1Q156 262.3 152 260.4Q148 258.4 146.7 255.2Q145.3 252 145.9 248Q146.6 244 157.8 218Q169 192 175.1 180Q181.2 168 188.6 158.8Q196 149.7 202.4 144.8Q208.9 140 216.4 136.4Q224 132.9 248 127.1Q272 121.3 280 118.5Q288 115.7 294 112Q300 108.3 312 97.6Q324 86.8 329.9 83.4Z"),
    (false, "0.8", "M345.8 97.9Q351.5 96 355.8 97.4Q360 98.8 362 101.4Q363.9 104 364 106.9Q364 109.9 362.5 112.9Q361.1 116 356.5 119.8Q352 123.6 348 125.4Q344 127.2 340 128.3Q336 129.4 332 129.2Q328 129 327.1 126.5Q326.2 124 326.6 122Q326.9 120 329.6 114Q332.3 108 336.1 103.9Q340 99.8 345.8 97.9Z"),
    (false, "0.8", "M253 141.6Q262 140 283 138.8Q304 137.6 308 137.8Q312 138.1 313.7 139.1Q315.4 140 315.8 144Q316.2 148 314.2 158Q312.1 168 309.8 174Q307.5 180 303.8 186.3Q300 192.7 296 197.1Q292 201.6 286 206.2Q280 210.9 274 214.1Q268 217.4 259.2 220.7Q250.4 224 241.2 226.1Q232 228.3 224 228.9Q216 229.6 210 228.8Q204 228.1 200 226.1Q196 224 193.5 220Q191 216 190.6 208Q190.3 200 192.5 192Q194.6 184 199.1 176Q203.6 168 209.6 162Q215.6 156 221.8 152.3Q228 148.6 236 145.9Q244 143.2 253 141.6Z"),
    (false, "0.9", "M248 165.1Q252 164 258 164Q264 164 268.7 166Q273.4 168 274.9 170Q276.5 172 276.9 174Q277.4 176 276.6 180Q275.7 184 271.9 188.6Q268 193.3 262 196.7Q256 200.1 248 201.4Q240 202.7 235.2 201.3Q230.5 200 228.4 198Q226.4 196 225.6 194Q224.8 192 224.7 190Q224.6 188 225.8 184Q227.1 180 231.5 175.2Q236 170.4 240 168.3Q244 166.2 248 165.1Z"),
];

/// Where the ten sensor marks sit on the field.
const HERO_POINTS: [(&str, &str); SLOTS] = [
    ("192", "98.1"),
    ("236", "87"),
    ("296", "59.2"),
    ("394.6", "60"),
    ("410.4", "144"),
    ("358.2", "212"),
    ("317.4", "247.5"),
    ("277.4", "268"),
    ("236.2", "288"),
    ("172", "313.5"),
];

/// The hero's field: a contour map with the manager at its middle and a mark for each sensor
/// place. Decoration: the words beside it and the Sensors figure say the same and more, so the
/// whole of it is hidden from a screen reader. `None` draws the map with no sensor on it.
pub fn hero_field(marks: Option<&FleetMarks>) -> Markup {
    let slots = marks.map(FleetMarks::slots);
    html! {
        div.fieldbox aria-hidden="true" {
            svg.hero-field viewBox="0 0 480 370" focusable="false" {
                @for (index, opacity, d) in HERO_CONTOURS {
                    @if index { path.idx opacity=(opacity) d=(d) {} } @else { path opacity=(opacity) d=(d) {} }
                }
                @if let Some(slots) = slots {
                    g.pts {
                        @for (mark, (x, y)) in slots.into_iter().zip(HERO_POINTS) {
                            @match mark {
                                Mark::Ok => circle.pt cx=(x) cy=(y) r="3" {},
                                Mark::Look => circle.pt.pl cx=(x) cy=(y) r="4" {},
                                Mark::Bad => rect.px x=(x) y=(y) width="8" height="8" transform="translate(-4 -4)" {},
                                Mark::Unknown => circle.pq cx=(x) cy=(y) r="4.5" {},
                                Mark::Empty => {},
                            }
                        }
                    }
                }
                circle.halo cx="240" cy="185" r="10" {}
                circle.core cx="240" cy="185" r="4.5" {}
            }
            span.sweep {}
            span.ping {}
            span.ping.late {}
        }
    }
}

// ------------------------------------------------------------------------------------ the KPIs

/// The small glyph over a place that is not fine, 16 by 16.
fn glyph(mark: Mark) -> Markup {
    html! {
        @match mark {
            Mark::Look => path.g-warn fill-rule="evenodd" d="M8 1.4 15.3 14.2H.7zM7.15 5.8v4.2h1.7V5.8zM7.15 11.1v1.7h1.7v-1.7z" {},
            Mark::Bad => path.g-bad fill-rule="evenodd" d="M5.1 1h5.8L15 5.1v5.8L10.9 15H5.1L1 10.9V5.1zM9.8 4.9L11.1 6.2L9.3 8L11.1 9.8L9.8 11.1L8 9.3L6.2 11.1L4.9 9.8L6.7 8L4.9 6.2L6.2 4.9L8 6.7Z" {},
            Mark::Unknown => {
                circle.g-unk cx="8" cy="8" r="6.7" {}
                path.g-unk d="M5.9 6.2a2.1 2.1 0 1 1 3.1 1.85C8.4 8.4 8 8.8 8 9.6M8 11.8v.1" {}
            }
            Mark::Ok | Mark::Empty => {},
        }
    }
}

/// The Sensors strip: ten places, a filled one for each sensor (or share of them), with a small
/// drawn mark over every place that is not fine. `None`: how many there are is not known, and
/// ten dashed outlines say so.
pub fn sensor_strip(marks: Option<&FleetMarks>) -> Markup {
    let label = marks.map_or_else(|| "How the sensors are is not known".to_owned(), FleetMarks::spoken);
    let slots = marks.map(FleetMarks::slots);
    html! {
        svg.viz width="100%" height="40" role="img" aria-label=(label) focusable="false" {
            @match slots {
                None => { @for i in 0..SLOTS { rect.o-unk x=(pct(i as f64 * 10.0 + 0.4)) y="14.5" width="6.8%" height="23" rx="2" {} } }
                Some(slots) => {
                    g.rise {
                        @for (i, mark) in slots.into_iter().enumerate() {
                            @let x = pct(i as f64 * 10.0);
                            @match mark {
                                Mark::Ok => rect.f-ok x=(x) y="14" width="7.6%" height="24" rx="2" {},
                                Mark::Look => rect.f-warn x=(x) y="14" width="7.6%" height="24" rx="2" {},
                                Mark::Bad => rect.f-bad x=(x) y="14" width="7.6%" height="24" rx="2" {},
                                Mark::Unknown => rect.o-unk x=(pct(i as f64 * 10.0 + 0.4)) y="14.5" width="6.8%" height="23" rx="2" {},
                                Mark::Empty => rect.track x=(x) y="14" width="7.6%" height="24" rx="2" {},
                            }
                        }
                    }
                    @for (i, mark) in slots.into_iter().enumerate() {
                        @if matches!(mark, Mark::Look | Mark::Bad | Mark::Unknown) {
                            svg.gl x=(pct(i as f64 * 10.0 + 3.8)) y="1" width="10" height="10" viewBox="0 0 16 16" {
                                g transform="translate(-8 0)" { (glyph(mark)) }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The path of a line through `values`, in a box `width` by 34 whose line runs between 4 and 31.
fn spark_points(values: &[u64], width: f64) -> Vec<(f64, f64)> {
    let max = values.iter().copied().max().unwrap_or(0).max(1) as f64;
    let step = if values.len() > 1 { width / (values.len() - 1) as f64 } else { 0.0 };
    values.iter().enumerate().map(|(i, v)| (i as f64 * step, 31.0 - (*v as f64 / max) * 27.0)).collect()
}

fn line_path(points: &[(f64, f64)]) -> String {
    let mut d = String::new();
    for (i, (x, y)) in points.iter().enumerate() {
        d.push(if i == 0 { 'M' } else { 'L' });
        d.push_str(&num(*x));
        d.push(' ');
        d.push_str(&num(*y));
    }
    d
}

/// The Alerts sparkline: one point a period over the last day, the newest at the right with a
/// dot. `None`, or fewer than two points: not known, drawn as a dashed line.
pub fn sparkline(values: Option<&[u64]>, label: &str) -> Markup {
    let values = values.filter(|v| v.len() >= 2);
    html! {
        svg.viz width="100%" height="40" role="img" aria-label=(label) focusable="false" {
            @match values {
                None => line.o-unk x1="0" x2="100%" y1="26" y2="26" {},
                Some(values) => {
                    @let points = spark_points(values, 110.0);
                    @let trace = line_path(&points);
                    @let last = points.last().map_or(31.0, |p| p.1);
                    svg.free y="4" width="96%" height="34" viewBox="0 0 110 34" preserveAspectRatio="none" {
                        path.area.rise fill="url(#sg-wash)" d=(format!("M0 36L{}L110 36Z", trace.trim_start_matches('M'))) {}
                        path.trace d=(trace) {}
                    }
                    circle.dot cx="96%" cy=(num(last + 4.0)) r="3.5" {}
                }
            }
        }
    }
}

/// The Connections histogram: one bar an hour, the busiest bright and the rest dim. `None`: not
/// known, drawn as a dashed line.
pub fn mini_histogram(values: Option<&[u64]>, label: &str) -> Markup {
    let values = values.filter(|v| !v.is_empty());
    html! {
        @match values {
            None => svg.viz width="100%" height="40" role="img" aria-label=(label) focusable="false" { line.o-unk x1="0" x2="100%" y1="26" y2="26" {} },
            Some(values) => {
                @let max = values.iter().copied().max().unwrap_or(0);
                @let peak = values.iter().position(|v| *v == max);
                @let step = 240.0 / values.len() as f64;
                svg.viz width="100%" height="40" viewBox="0 0 240 100" preserveAspectRatio="none" role="img" aria-label=(label) focusable="false" {
                    g.rise {
                        @for (i, v) in values.iter().enumerate() {
                            @let h = if max == 0 { 0.0 } else { (*v as f64 / max as f64 * 100.0).max(if *v > 0 { 3.0 } else { 0.0 }) };
                            @if Some(i) == peak && max > 0 {
                                rect.bar x=(num(i as f64 * step + step * 0.15)) y=(num(100.0 - h)) width=(num(step * 0.7)) height=(num(h)) {}
                            } @else {
                                rect.bar.dim x=(num(i as f64 * step + step * 0.15)) y=(num(100.0 - h)) width=(num(step * 0.7)) height=(num(h)) {}
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Pips in the budget meter.
pub const PIPS: u32 = 30;

/// The AI calls meter: thirty pips for the hour's budget, as many gold as were used. `used` of
/// `None`: not known. A budget of nothing is drawn as an empty meter.
pub fn budget_pips(used: Option<u64>, budget: u64, label: &str) -> Markup {
    let share = match (used, budget) {
        (Some(u), b) if b > 0 => Some((u.min(b) as f64 / b as f64).clamp(0.0, 1.0)),
        _ => None,
    };
    html! {
        svg.viz width="100%" height="40" role="img" aria-label=(label) focusable="false" {
            text.s x="0" y="9" { "0" }
            text.s x="100%" y="9" text-anchor="end" { (budget) }
            @if used.is_none() {
                line.o-unk x1="0" x2="100%" y1="26" y2="26" {}
            } @else {
                line.pip.s-track x1="0" x2="100%" y1="26" y2="26" pathLength=(PIPS) stroke-dasharray=".66 .34" {}
                @if let Some(share) = share.filter(|s| *s > 0.0) {
                    line.pip.s-gold.grow x1="0" x2=(pct(share * 100.0)) y1="26" y2="26" pathLength=(num(share * f64::from(PIPS))) stroke-dasharray=".66 .34" {}
                }
            }
        }
    }
}

/// [`budget_pips`] for the Overview's AI calls (Wave 30E): an hourly limit that is not reported is
/// a dashed unknown path with no number at the right end, never a limit of zero; a limit of zero
/// that is reported is drawn as one.
pub fn budget_pips_known(used: Option<u64>, budget: Option<u64>, label: &str) -> Markup {
    match budget {
        Some(b) => budget_pips(used, b, label),
        None => html! {
            svg.viz width="100%" height="40" role="img" aria-label=(label) focusable="false" {
                line.o-unk x1="0" x2="100%" y1="26" y2="26" {}
            }
        },
    }
}

/// Two counted groups as one segmented bar (Wave 30E): the Overview's attention, review and
/// recovery figures. `None` (not measured, an overflowing total, or a split whose scope is not
/// clear) is a dashed unknown line; a measured zero is the plain axis, never an empty bar drawn
/// as if it were data. Each group's class pair is fixed by the caller, and its words (`words`)
/// name both counts, so no colour alone tells the groups apart.
pub fn pair_bar(pair: Option<(u64, u64)>, first: &'static str, second: &'static str, words: &str) -> Markup {
    let measured = pair.and_then(|(a, b)| a.checked_add(b).map(|sum| (a, b, sum)));
    html! {
        svg.viz width="100%" height="40" role="img" aria-label=(words) focusable="false" {
            @match measured {
                None => line.o-unk x1="0" x2="100%" y1="20" y2="20" {},
                Some((_, _, 0)) => line.axis x1="0" x2="100%" y1="20" y2="20" {},
                Some((a, b, total)) => {
                    @for (class, x, w) in segmented(&[(first, a), (second, b)], total) {
                        rect class=(class) x=(pct(x)) y="14" width=(pct(w)) height="12" rx="2" {}
                    }
                    @if a > 0 && b > 0 {
                        @let edge = pct(100.0 * a as f64 / total as f64);
                        line.part-cut x1=(edge) x2=(edge) y1="14" y2="26" {}
                    }
                }
            }
        }
    }
}

/// Counted groups as one segmented bar, as [`pair_bar`] draws two (Wave 30E round 1): the
/// Overview's listed black boxes, recording, stopped and not known. A group of none is left out;
/// a cut is drawn between two groups that are drawn.
pub fn parts_bar(parts: Option<&[(&'static str, u64)]>, words: &str) -> Markup {
    let measured = parts.and_then(|p| p.iter().try_fold(0u64, |sum, (_, n)| sum.checked_add(*n)).map(|sum| (p, sum)));
    html! {
        svg.viz width="100%" height="40" role="img" aria-label=(words) focusable="false" {
            @match measured {
                None => line.o-unk x1="0" x2="100%" y1="20" y2="20" {},
                Some((_, 0)) => line.axis x1="0" x2="100%" y1="20" y2="20" {},
                Some((p, total)) => {
                    @let drawn = segmented(p, total);
                    @for (class, x, w) in &drawn {
                        rect class=(class) x=(pct(*x)) y="14" width=(pct(*w)) height="12" rx="2" {}
                    }
                    @for (_, x, _) in drawn.iter().skip(1) {
                        @let edge = pct(*x);
                        line.part-cut x1=(edge) x2=(edge) y1="14" y2="26" {}
                    }
                }
            }
        }
    }
}

// ------------------------------------------------------------------------- the week of verdicts

/// One day of the models' verdicts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VerdictDay {
    /// The day's short name ("Mon") or date.
    pub label: String,
    /// Called routine.
    pub routine: u64,
    /// Called worth a look.
    pub look: u64,
    /// Called suspicious.
    pub suspicious: u64,
    /// No conclusive verdict: answered `insufficient_evidence` (cannot tell), or asked with no
    /// usable reply (a timeout, an unreadable or refused answer).
    pub no_answer: u64,
}

impl VerdictDay {
    fn total(&self) -> u64 {
        self.routine.saturating_add(self.look).saturating_add(self.suspicious).saturating_add(self.no_answer)
    }
}

/// A round number at or above `n` for the top of a scale: 5, 10, 20, 50, 100, 200, ... Never
/// below `n`: past the last round number a count can hold, the top is `n` itself, so that the
/// largest figure is drawn at the top of its plot and not above it.
fn nice_top(n: u64) -> u64 {
    let mut top = 5u64;
    // 5 to 10 to 20 is twice each; 20 to 50 is two and a half times. Then again from 50.
    for half_more in [false, false, true].into_iter().cycle() {
        if top >= n {
            break;
        }
        if top > u64::MAX / 16 {
            return n;
        }
        top = if half_more { top / 2 * 5 } else { top * 2 };
    }
    top
}

/// The legend of the verdicts, with the week's totals.
fn verdict_legend(days: &[VerdictDay]) -> Markup {
    let sum = |f: fn(&VerdictDay) -> u64| days.iter().map(f).fold(0u64, u64::saturating_add);
    let rows: [(&str, &str, u64); 4] = [
        ("f-ok", "Routine", sum(|d| d.routine)),
        ("f-warn", "Worth a look", sum(|d| d.look)),
        ("f-bad", "Suspicious", sum(|d| d.suspicious)),
        ("f-unk", "No conclusive verdict", sum(|d| d.no_answer)),
    ];
    html! {
        ul.leg.inl {
            @for (class, words, n) in rows {
                li { svg.sq viewBox="0 0 12 12" aria-hidden="true" focusable="false" { rect class=(class) width="12" height="12" rx="2" {} } span { (words) } span.num { (n) } }
            }
        }
    }
}

/// Seven days of verdicts, one stacked column a day: routine at the bottom, then worth a look,
/// then suspicious, and no conclusive verdict (cannot tell, or no usable reply) in neutral grey
/// on top. A column's height is its total. An
/// empty list is "not known"; a day with nothing is an empty place, which is a fact.
pub fn verdict_week(days: &[VerdictDay]) -> Markup {
    if days.is_empty() {
        return html! {
            svg.week width="100%" height="122" role="img" aria-label="The models' verdicts for the last seven days are not known" focusable="false" {
                line.o-unk x1="0" x2="100%" y1="100" y2="100" {}
            }
            p.small { "Not known: no daily brief could be read for these days." }
        };
    }
    let top = nice_top(days.iter().map(VerdictDay::total).max().unwrap_or(0));
    let sum = |f: fn(&VerdictDay) -> u64| days.iter().map(f).fold(0u64, u64::saturating_add);
    let label = format!(
        "The models\u{2019} verdicts each day for {}: {} routine, {} worth a look, {} suspicious, {} with no conclusive verdict",
        counted(days.len() as u64, "day", "days"),
        sum(|d| d.routine),
        sum(|d| d.look),
        sum(|d| d.suspicious),
        sum(|d| d.no_answer)
    );
    // The plot runs from y 12.5 (the top of the scale) down to 100.
    let scale = 87.5 / top as f64;
    let step = 80.0 / days.len().max(1) as f64;
    html! {
        svg.week width="100%" height="122" role="img" aria-label=(label) focusable="false" {
            line.gridl x1="0" x2="100%" y1="12.5" y2="12.5" {}
            line.gridl x1="0" x2="100%" y1="56.5" y2="56.5" {}
            text.s x="0" y="9" { (top) }
            text.s x="0" y="53" { (top / 2) }
            line.axis x1="0" x2="100%" y1="100.5" y2="100.5" {}
            @for (i, day) in days.iter().enumerate() {
                @let x = pct(14.0 + i as f64 * step);
                g.rise transform="translate(-10 0)" {
                    title { (day.label) ": " (day.routine) " routine, " (day.look) " worth a look, " (day.suspicious) " suspicious, " (day.no_answer) " with no conclusive verdict" }
                    @for (class, top_y, h) in stacked(&[("f-ok", day.routine), ("f-warn", day.look), ("f-bad", day.suspicious), ("f-unk", day.no_answer)], scale) {
                        rect class=(class) x=(x) y=(num(top_y)) width="20" height=(num((h - 2.0).max(1.2))) rx="2" {}
                    }
                }
                text x=(x) y="117" text-anchor="middle" { (day.label) }
            }
        }
        (verdict_legend(days))
    }
}

/// The parts of one stacked bar that have something in them, bottom first: each with the y of its
/// top and its height. The baseline is at y 100; a part is never thinner than can be seen.
fn stacked(parts: &[(&'static str, u64)], scale: f64) -> Vec<(&'static str, f64, f64)> {
    let mut y = 100.0;
    let mut out = Vec::new();
    for &(class, n) in parts.iter().filter(|(_, n)| *n > 0) {
        let h = (n as f64 * scale).max(2.4);
        y -= h;
        out.push((class, y, h));
    }
    out
}

/// The parts of one segmented bar that have something in them, left first: each with where it
/// starts and how wide it is, in percent of the whole.
fn segmented(parts: &[(&'static str, u64)], total: u64) -> Vec<(&'static str, f64, f64)> {
    let mut x = 0.0;
    let mut out = Vec::new();
    for &(class, n) in parts.iter().filter(|(_, n)| *n > 0) {
        let w = n as f64 / total as f64 * 100.0;
        out.push((class, x, w));
        x += w;
    }
    out
}

/// A stacked share bar (Wave 31 pass 2): each part's share of `total`, in the order given, every
/// part drawn by its class. The caller says the parts and their counts in words beside it and
/// draws no bar at all when the total is not exact. An empty total draws the empty track.
pub(crate) fn share_strip(parts: &[(&'static str, u64)], label: &str) -> Markup {
    let total = parts.iter().map(|(_, n)| *n).fold(0u64, u64::saturating_add);
    html! {
        svg.seg.share-strip width="100%" height="14" role="img" aria-label=(label) focusable="false" {
            @if total == 0 { rect.track y="2" width="100%" height="10" rx="2" {} }
            @else {
                @for (class, x, w) in segmented(parts, total) {
                    rect class=(class) x=(pct(x)) y="2" width=(pct(w)) height="10" {}
                }
            }
        }
    }
}

// --------------------------------------------------------------------------- the bullet meter

/// Where on a meter's track its limit sits, in percent of the width. The fifth to the right of
/// it is the room past the limit.
pub const LIMIT_AT: f64 = 80.0;

/// A bullet meter: the value as a bar on a track, a tick at the limit, and the part past the
/// limit dimmed. A value past the limit is drawn past the tick, in the problem colour, up to the
/// end of the track. `None`: not measured, drawn as a dashed line.
pub fn bullet(value: Option<f64>, limit: f64, label: &str) -> Markup {
    let value = value.filter(|v| v.is_finite() && *v >= 0.0 && limit > 0.0);
    html! {
        @match value {
            None => svg.bullet width="100%" height="12" role="img" aria-label=(label) focusable="false" { line.o-unk x1="0" x2="100%" y1="6" y2="6" {} },
            Some(v) => {
                svg.bullet width="100%" height="12" role="img" aria-label=(label) focusable="false" {
                    rect.track y="3" width="100%" height="6" rx="3" {}
                    rect.over x=(pct(LIMIT_AT)) y="3" width=(pct(100.0 - LIMIT_AT)) height="6" {}
                    @if v > limit {
                        rect.bar.past.grow y="3" width=(pct(v / limit * LIMIT_AT)) height="6" rx="3" {}
                    } @else {
                        rect.bar.grow y="3" width=(pct(v / limit * LIMIT_AT)) height="6" rx="3" {}
                    }
                    line.tick x1=(pct(LIMIT_AT)) x2=(pct(LIMIT_AT)) y1="1" y2="11" {}
                }
            }
        }
    }
}

/// The small drawings of a meter's legend: the bar that is "now", and the track with its tick.
pub fn bullet_key_now() -> Markup {
    html! { svg.keyfig viewBox="0 0 26 12" aria-hidden="true" focusable="false" { rect.bar y="3" width="26" height="6" rx="3" {} } }
}

/// See [`bullet_key_now`].
pub fn bullet_key_limit() -> Markup {
    html! {
        svg.keyfig viewBox="0 0 26 12" aria-hidden="true" focusable="false" {
            rect.track y="3" width="26" height="6" rx="3" {}
            line.tick x1="18" x2="18" y1="1" y2="11" {}
        }
    }
}

// ------------------------------------------------------------------------------- the day's plot

/// The 24-hour plot: connections an hour as a line over a wash, the busiest hour named, and a
/// band for each hour that shows its figure when the pointer is over it (the stylesheet alone
/// does that; nothing runs). The same figures are in the table under the plot for everyone who
/// has no pointer. `hours` is the count of each hour from 00:00 UTC; anything but 24 of them is
/// "not known".
pub fn day_plot(hours: Option<&[u64]>, noun: &str) -> Markup {
    let Some(hours) = hours.filter(|h| h.len() == 24) else {
        return html! {
            svg.plot width="100%" height="204" role="img" aria-label=(format!("{noun} by hour are not known")) focusable="false" {
                line.o-unk x1="0" x2="100%" y1="178" y2="178" {}
                text.ink x="0" y="100" { "Not known" }
            }
        };
    };
    let max = hours.iter().copied().max().unwrap_or(0);
    let top = nice_top(max.max(1));
    let total: u64 = hours.iter().copied().fold(0, u64::saturating_add);
    let peak = hours.iter().position(|v| *v == max).unwrap_or(0);
    // In the inner box (24 wide, 100 high) hour i sits at x = i + 0.5.
    let y_of = |v: u64| 100.0 - (v as f64 / top as f64) * 100.0;
    let mut trace = format!("M0 {}", num(y_of(hours.first().copied().unwrap_or(0))));
    for (i, v) in hours.iter().enumerate() {
        trace.push_str(&format!("L{} {}", num(i as f64 + 0.5), num(y_of(*v))));
    }
    trace.push_str(&format!("L24 {}", num(y_of(hours.last().copied().unwrap_or(0)))));
    let area = format!("M0 100{}L24 100Z", trace.replacen('M', "L", 1));
    let label = format!("{noun} by hour over 24 hours, {} in all, busiest at {:02}:00 with {}", grouped(total), peak, grouped(max));
    let band = 100.0 / 24.0;
    let peak_x = (peak as f64 + 0.5) * band;
    // The plot box is 136 high and starts at y 42.
    let cy = |v: u64| 42.0 + y_of(v) * 1.36;
    html! {
        svg.plot width="100%" height="204" role="img" aria-label=(label) focusable="false" {
            line.gridl x1="0" x2="100%" y1="42.5" y2="42.5" {}
            line.gridl x1="0" x2="100%" y1="110.5" y2="110.5" {}
            text.s x="0" y="38" { (grouped(top)) }
            text.s x="0" y="106" { (grouped(top / 2)) }
            svg y="42" width="100%" height="136" viewBox="0 0 24 100" preserveAspectRatio="none" {
                path.area.rise fill="url(#sg-wash)" d=(area) {}
            }
            g.glow {
                svg.free y="42" width="100%" height="136" viewBox="0 0 24 100" preserveAspectRatio="none" {
                    path.trace d=(trace) {}
                }
            }
            line.axis x1="0" x2="100%" y1="178.5" y2="178.5" {}
            text x="0%" y="196" text-anchor="start" { "00:00" }
            text x="25%" y="196" text-anchor="middle" { "06:00" }
            text x="50%" y="196" text-anchor="middle" { "12:00" }
            text x="75%" y="196" text-anchor="middle" { "18:00" }
            text x="100%" y="196" text-anchor="end" { "24:00" }
            @if max > 0 {
                g.note {
                    line.lead x1=(pct(peak_x)) x2=(pct(peak_x)) y1="10" y2=(num((cy(max) - 8.0).max(12.0))) {}
                    @if peak >= 12 {
                        text.ink x=(pct(peak_x)) dx="-7" y="19" text-anchor="end" { "Busiest: " (grouped(max)) " at " (format!("{peak:02}:00")) }
                    } @else {
                        text.ink x=(pct(peak_x)) dx="7" y="19" text-anchor="start" { "Busiest: " (grouped(max)) " at " (format!("{peak:02}:00")) }
                    }
                }
                circle.dot cx=(pct(peak_x)) cy=(num(cy(max))) r="4.5" {}
            }
            @for (i, v) in hours.iter().enumerate() {
                g.hr {
                    rect x=(pct(i as f64 * band)) y="42" width=(pct(band)) height="136" {}
                    circle cx=(pct((i as f64 + 0.5) * band)) cy=(num(cy(*v))) r="4" {}
                    svg.tip x=(pct((i as f64 + 0.5) * band)) {
                        // On the right half the note opens to the left, so it stays on the plot.
                        @if i >= 12 {
                            g transform="translate(-158 0)" { (tip(*v, i, noun)) }
                        } @else {
                            (tip(*v, i, noun))
                        }
                    }
                }
            }
        }
    }
}

fn tip(v: u64, hour: usize, noun: &str) -> Markup {
    html! {
        rect x="-6" y=".5" width="168" height="35" rx="3" {}
        text.ink x="3" y="15" { (grouped(v)) " " (noun.to_lowercase()) }
        text.s x="3" y="29" { (format!("{hour:02}:00 to {:02}:00 UTC", hour + 1)) }
    }
}

/// The table of the same 24 hours, for a reader with no pointer.
pub fn day_table(hours: &[u64], noun: &str) -> Markup {
    html! {
        table.hours {
            thead { tr { th scope="col" { "Hour (UTC)" } th scope="col" { (noun) } } }
            tbody {
                @for (i, v) in hours.iter().enumerate() {
                    tr { td { (format!("{i:02}:00")) } td.num { (grouped(*v)) } }
                }
            }
        }
    }
}

// ----------------------------------------------------------------------------- shares of a whole

/// Rows of a share chart at most; what is left over is "Other".
pub const SHARE_ROWS: usize = 5;

/// Shares of a whole: one bar a row on a track that is the whole, so a bar's length is its share
/// and nothing else. The largest [`SHARE_ROWS`] are named and the rest are "Other". The label of
/// a row is untrusted text and is escaped as text. An empty list, or a whole of nothing, is said
/// to be so.
pub fn share_bars(rows: &[(String, u64)]) -> Markup {
    let total: u64 = rows.iter().map(|(_, n)| *n).fold(0, u64::saturating_add);
    if total == 0 {
        return html! { p.small { "Nothing was counted." } };
    }
    let mut sorted: Vec<&(String, u64)> = rows.iter().filter(|(_, n)| *n > 0).collect();
    sorted.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let (named, rest) = sorted.split_at(sorted.len().min(SHARE_ROWS));
    let other: u64 = rest.iter().map(|(_, n)| *n).fold(0, u64::saturating_add);
    let share = |n: u64| n as f64 / total as f64 * 100.0;
    let words = |n: u64| {
        let s = share(n);
        if s > 0.0 && s < 1.0 { "<1%".to_owned() } else { format!("{}%", s.round() as u64) }
    };
    html! {
        div.shares role="list" {
            @for (label, n) in named.iter().map(|r| (&r.0, r.1)) {
                div.pb role="listitem" {
                    span { (label) }
                    svg width="100%" height="10" aria-hidden="true" focusable="false" {
                        rect.track y="2" width="100%" height="6" rx="3" {}
                        rect.bar.grow y="2" width=(pct(share(n))) height="6" rx="3" {}
                    }
                    span.num { (words(n)) }
                }
            }
            @if other > 0 {
                div.pb role="listitem" {
                    span { "Other" }
                    svg width="100%" height="10" aria-hidden="true" focusable="false" {
                        rect.track y="2" width="100%" height="6" rx="3" {}
                        rect.bar.dim.grow y="2" width=(pct(share(other))) height="6" rx="3" {}
                    }
                    span.num { (words(other)) }
                }
            }
        }
    }
}

/// A segmented bar of the same four verdicts, for one line of a page (the week in one bar).
pub fn verdict_bar(routine: u64, look: u64, suspicious: u64, no_answer: u64) -> Markup {
    let total = routine.saturating_add(look).saturating_add(suspicious).saturating_add(no_answer);
    let label = format!("{routine} routine, {look} worth a look, {suspicious} suspicious, {no_answer} with no conclusive verdict");
    if total == 0 {
        return html! { svg.seg width="100%" height="14" role="img" aria-label="No verdicts" focusable="false" { rect.track y="2" width="100%" height="10" rx="2" {} } };
    }
    let parts = segmented(&[("f-ok", routine), ("f-warn", look), ("f-bad", suspicious), ("f-unk", no_answer)], total);
    html! {
        svg.seg width="100%" height="14" role="img" aria-label=(label) focusable="false" {
            @for (class, x, w) in parts {
                rect class=(class) x=(pct(x)) y="2" width=(pct(w)) height="10" {}
            }
        }
    }
}

// ------------------------------------------------------------ the command deck's instruments (Wave 31)

/// The class that bounds a reading's motion by how long it stays fresh: the largest of 300, 120,
/// 60, 30 or 15 seconds that is not more than `remaining`; none under 15 seconds, so a reading
/// about to go stale never moves. The stylesheet stops the motion when that time is up, even on a
/// page left open.
pub fn fresh_class(remaining: Option<u64>) -> Option<&'static str> {
    let r = remaining?;
    [(300, "sg-fresh-300"), (120, "sg-fresh-120"), (60, "sg-fresh-60"), (30, "sg-fresh-30"), (15, "sg-fresh-15")]
        .into_iter()
        .find(|(at_least, _)| r >= *at_least)
        .map(|(_, class)| class)
}

/// Most segments the fleet dial draws one a sensor; above it, one arc a state.
pub const DIAL_SEGMENTS: u64 = 48;
/// Most cells the recorder strip draws one a recorder; above it, each cell stands for several.
pub const LED_CELLS: u64 = 32;

/// A point on the dial's circle (centre 60,60), `deg` clockwise from the top.
fn on_dial(r: f64, deg: f64) -> (f64, f64) {
    let a = (deg - 90.0).to_radians();
    (60.0 + r * a.cos(), 60.0 + r * a.sin())
}

/// An arc of the dial from `from` to `to` degrees.
fn dial_arc(from: f64, to: f64) -> String {
    let (x1, y1) = on_dial(48.0, from);
    let (x2, y2) = on_dial(48.0, to);
    let large = if to - from > 180.0 { 1 } else { 0 };
    format!("M{} {}A48 48 0 {large} 1 {} {}", num(x1), num(y1), num(x2), num(y2))
}

/// The fleet dial: one segment a watched sensor (up to [`DIAL_SEGMENTS`]), healthy first, then
/// worth a look, problem and can't tell (dashed); above that, one arc a state, its length its
/// share. `None` or an empty fleet: a dashed ring and the words. The figures are said beside it.
pub fn fleet_dial(marks: Option<&FleetMarks>) -> Markup {
    let label = marks.map_or_else(|| "How the sensors are is not known".to_owned(), FleetMarks::spoken);
    let total = marks.map_or(0, FleetMarks::total);
    let parts: Vec<(&'static str, u64)> = marks.map_or_else(Vec::new, |m| vec![("seg-ok", m.ok), ("seg-warn", m.look), ("seg-bad", m.bad), ("seg-unk", m.unknown)]);
    let mut arcs: Vec<(&'static str, String)> = Vec::new();
    if total > 1 && total <= DIAL_SEGMENTS {
        // One segment a sensor, with a small gap between them.
        let step = 360.0 / total as f64;
        let gap = step.min(6.0) * 0.3;
        let classes = parts.iter().flat_map(|(class, n)| std::iter::repeat_n(*class, *n as usize));
        for (i, class) in classes.enumerate() {
            let from = i as f64 * step;
            arcs.push((class, dial_arc(from + gap / 2.0, from + step - gap / 2.0)));
        }
    } else if total > DIAL_SEGMENTS {
        // One arc a state, its length its share; a state with a sensor is always seen.
        let mut at = 0.0f64;
        for (class, n) in parts.iter().filter(|(_, n)| *n > 0) {
            let sweep = (*n as f64 / total as f64 * 360.0).max(4.0).min((360.0 - at).max(2.0));
            arcs.push((class, dial_arc(at + 1.0, (at + sweep - 1.0).max(at + 1.5))));
            at += sweep;
        }
    }
    let single = (total == 1).then(|| parts.iter().find(|(_, n)| *n == 1).map_or("seg-unk", |(c, _)| *c));
    html! {
        svg.dial viewBox="0 0 120 120" role="img" aria-label=(label) focusable="false" {
            circle.dial-track cx="60" cy="60" r="48" {}
            @if let Some(class) = single { circle class=(class) cx="60" cy="60" r="48" {} }
            @for (class, d) in &arcs { path class=(*class) d=(d) {} }
            @if total == 0 { circle.dial-none cx="60" cy="60" r="48" {} }
            // Wave 32 pass 2: the count in the middle, decoration beside the spoken label.
            @match (marks, total) {
                (Some(m), 1..) => {
                    text.dial-val x="60" y="58" text-anchor="middle" aria-hidden="true" { (m.ok) "/" (total) }
                    text.dial-cap x="60" y="74" text-anchor="middle" aria-hidden="true" { "reporting" }
                }
                (known, _) => {
                    text.dial-val x="60" y="60" text-anchor="middle" aria-hidden="true" { "\u{2014}" }
                    text.dial-cap x="60" y="75" text-anchor="middle" aria-hidden="true" { @if known.is_some() { "none" } @else { "unknown" } }
                }
            }
        }
    }
}

/// The recorder strip: one cell a listed black box (up to [`LED_CELLS`]): recording, then
/// stopped, then state unknown (dashed). Above that, each cell stands for several and every state
/// keeps at least one. `None`: not known, an empty dashed strip. No cell names a machine.
pub fn led_strip(recording: u64, stopped: u64, unknown: u64, known: bool, label: &str) -> Markup {
    let total = recording.saturating_add(stopped).saturating_add(unknown);
    let cells: Vec<&'static str> = if !known || total == 0 {
        Vec::new()
    } else if total <= LED_CELLS {
        std::iter::repeat_n("led-on", recording as usize)
            .chain(std::iter::repeat_n("led-stop", stopped as usize))
            .chain(std::iter::repeat_n("led-unk", unknown as usize))
            .collect()
    } else {
        // Scaled: every state with a box keeps one cell, the rest by share.
        let states = [("led-on", recording), ("led-stop", stopped), ("led-unk", unknown)];
        let mut given = states.map(|(_, n)| u64::from(n > 0));
        let mut left = LED_CELLS - given.iter().sum::<u64>();
        for (g, (_, n)) in given.iter_mut().zip(states) {
            let more = (n.saturating_mul(LED_CELLS) / total).saturating_sub(*g).min(left);
            *g += more;
            left -= more;
        }
        if let Some((g, _)) = given.iter_mut().zip(states).max_by_key(|(_, (_, n))| *n) {
            *g += left;
        }
        states.iter().zip(given).flat_map(|((class, _), g)| std::iter::repeat_n(*class, g as usize)).collect()
    };
    let width = 100.0 / LED_CELLS as f64;
    html! {
        svg.leds viewBox="0 0 100 10" preserveAspectRatio="none" role="img" aria-label=(label) focusable="false" {
            @if cells.is_empty() { rect.led-none x="0.2" y="1" width="99.6" height="8" rx="1" {} }
            @for (i, class) in cells.iter().enumerate() {
                rect class=(*class) x=(num(i as f64 * width + 0.3)) y="1" width=(num(width - 0.6)) height="8" rx="0.8" {}
            }
        }
    }
}

/// The week of verdicts as a line: each day's verdicts (routine, worth a look and suspicious), and
/// a dashed line of the answers that gave no conclusive verdict, drawn apart. Only the days the
/// manager counted are drawn; a missing day is never made up.
pub fn verdict_spark(days: &[VerdictDay], label: &str) -> Markup {
    let verdicts: Vec<u64> = days.iter().map(|d| d.routine.saturating_add(d.look).saturating_add(d.suspicious)).collect();
    let none: Vec<u64> = days.iter().map(|d| d.no_answer).collect();
    let max = verdicts.iter().chain(none.iter()).copied().max().unwrap_or(0).max(1) as f64;
    let points = |values: &[u64]| -> Vec<(f64, f64)> {
        let step = if values.len() > 1 { 120.0 / (values.len() - 1) as f64 } else { 0.0 };
        values.iter().enumerate().map(|(i, v)| (i as f64 * step, 34.0 - (*v as f64 / max) * 28.0)).collect()
    };
    html! {
        svg.vspark viewBox="0 0 120 40" preserveAspectRatio="none" role="img" aria-label=(label) focusable="false" {
            line.spark-grid x1="0" x2="120" y1="34" y2="34" {}
            @if days.len() >= 2 {
                path.spark-none d=(line_path(&points(&none))) {}
                path.spark-line d=(line_path(&points(&verdicts))) {}
            } @else {
                line.o-unk x1="0" x2="120" y1="20" y2="20" {}
            }
        }
    }
}

/// The pipeline's wire: four stations joined by one still line, in reading order. Decoration.
/// Wave 31 pass 3: no mark travels on it, since no reading measures a handoff between stations.
pub fn wave_wire() -> Markup {
    // Wave 32: the approved study's ribbon of seven translucent strands across each of the three
    // gaps between the four stations, around one still centre line. Every strand is still.
    html! {
        svg.wave viewBox="0 0 300 50" preserveAspectRatio="none" aria-hidden="true" focusable="false" {
            @for (high, low) in WAVE_STRANDS {
                path.wave-strand d=(strand(high, low)) {}
            }
            path.wave-bed d="M0 25H300" {}
        }
    }
}

/// Each strand's two control heights, from the outermost to the centre and out the other side.
const WAVE_STRANDS: [(u8, u8); 7] = [(1, 46), (9, 39), (17, 32), (25, 25), (33, 18), (41, 11), (49, 4)];

/// One strand of the ribbon: two lobes a gap, three gaps.
fn strand(high: u8, low: u8) -> String {
    let mut d = String::from("M0 25");
    for gap in 0..3u32 {
        let o = gap * 100;
        d.push_str(&format!(" C{} {high} {} {low} {} 25 S{} {high} {} 25", o + 26, o + 30, o + 50, o + 75, o + 100));
    }
    d
}

/// A day of counts as small bars, oldest at the left; the busiest is drawn full. `None`: not known.
pub fn hour_bars(values: Option<&[u64]>, label: &str) -> Markup {
    let values = values.filter(|v| !v.is_empty());
    html! {
        svg.hbars viewBox="0 0 240 40" preserveAspectRatio="none" role="img" aria-label=(label) focusable="false" {
            @match values {
                None => line.o-unk x1="0" x2="240" y1="30" y2="30" {},
                Some(values) => {
                    @let max = values.iter().copied().max().unwrap_or(0);
                    @let step = 240.0 / values.len() as f64;
                    @for (i, v) in values.iter().enumerate() {
                        @let h = if max == 0 { 0.0 } else { (*v as f64 / max as f64 * 36.0).max(if *v > 0 { 1.5 } else { 0.0 }) };
                        rect.hbar x=(num(i as f64 * step + 1.0)) y=(num(38.0 - h)) width=(num((step - 2.0).max(1.0))) height=(num(h)) {}
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No chart may carry what the content policy refuses or what a reader could not trust.
    fn inert(html: &str) {
        for refused in ["<script", " style=", "onload", "onclick", "javascript:", "http://", "https://", "<foreignObject", "<image", "xlink:"] {
            assert!(!html.contains(refused), "{refused} in {html}");
        }
    }

    fn week() -> Vec<VerdictDay> {
        ["Fri", "Sat", "Sun", "Mon", "Tue", "Wed", "Thu"]
            .into_iter()
            .enumerate()
            .map(|(i, d)| VerdictDay { label: d.into(), routine: 9 + i as u64, look: 2, suspicious: u64::from(i % 2 == 1), no_answer: u64::from(i == 6) })
            .collect()
    }

    #[test]
    fn numbers_are_written_plainly() {
        assert_eq!((num(61.5), num(7.0), num(0.004), num(f64::NAN), num(-0.0)), ("61.5".into(), "7".into(), "0".into(), "0".into(), "0".into()));
        assert_eq!((pct(120.0), pct(-3.0), pct(4.1667)), ("100%".into(), "0%".into(), "4.17%".into()));
        assert_eq!((short_count(950), short_count(1_240), short_count(37_230), short_count(1_400_000)), ("950".into(), "1.2k".into(), "37.2k".into(), "1.4M".into()));
        assert_eq!((grouped(7), grouped(1_000), grouped(37_230), grouped(1_234_567)), ("7".into(), "1,000".into(), "37,230".into(), "1,234,567".into()));
        assert_eq!((nice_top(0), nice_top(5), nice_top(6), nice_top(17), nice_top(21), nice_top(383)), (5, 5, 10, 20, 50, 500));
    }

    #[test]
    fn the_strip_gives_every_state_a_place_and_says_the_figures() {
        let nine = FleetMarks { ok: 8, look: 1, bad: 0, unknown: 1 };
        assert_eq!(nine.slots(), [Mark::Ok, Mark::Ok, Mark::Ok, Mark::Ok, Mark::Ok, Mark::Ok, Mark::Ok, Mark::Ok, Mark::Look, Mark::Unknown]);
        // Fewer than ten: the rest are empty places, not sensors.
        let three = FleetMarks { ok: 2, bad: 1, ..Default::default() };
        assert_eq!(three.slots().iter().filter(|m| **m == Mark::Empty).count(), 7);
        // One silent sensor among a hundred keeps its place.
        let many = FleetMarks { ok: 99, bad: 1, ..Default::default() };
        assert_eq!(many.slots().iter().filter(|m| **m == Mark::Bad).count(), 1);
        assert_eq!(many.slots().iter().filter(|m| **m == Mark::Ok).count(), 9);
        let html = sensor_strip(Some(&nine)).into_string();
        inert(&html);
        assert!(html.contains("role=\"img\"") && html.contains("aria-label=\"Of 10 sensors, 8 healthy, 1 worth a look, 0 with a problem and 1 that can\u{2019}t be told\""));
        assert_eq!(html.matches("class=\"f-ok\"").count(), 8);
        assert_eq!((html.matches("class=\"f-warn\"").count(), html.matches("class=\"o-unk\"").count()), (1, 1));
        // Not known is ten dashed outlines and no fill at all.
        let unknown = sensor_strip(None).into_string();
        assert!(unknown.matches("class=\"o-unk\"").count() == 10 && !unknown.contains("f-ok") && unknown.contains("not known"));
        // The field is decoration, whole.
        let field = hero_field(Some(&nine)).into_string();
        inert(&field);
        assert!(field.starts_with("<div class=\"fieldbox\" aria-hidden=\"true\">") && field.matches("<path").count() == 13);
        assert_eq!((field.matches("class=\"pt\"").count(), field.matches("class=\"pq\"").count()), (8, 1));
        assert!(!hero_field(None).into_string().contains("class=\"pts\""));
    }

    #[test]
    fn the_small_charts_draw_what_is_known_and_a_dashed_line_for_what_is_not() {
        let alerts = [0u64, 1, 1, 0, 1, 2, 1, 1, 2, 3, 1, 1];
        let spark = sparkline(Some(&alerts), "Alerts every two hours").into_string();
        inert(&spark);
        assert!(spark.contains("class=\"trace\" d=\"M0 31L10 22L20 22L30 31") && spark.contains("class=\"dot\" cx=\"96%\" cy=\"26\""));
        assert!(sparkline(None, "x").into_string().contains("class=\"o-unk\"") && sparkline(Some(&[1]), "x").into_string().contains("class=\"o-unk\""));
        let hours: Vec<u64> = (0..24).map(|h| if h == 20 { 400 } else { 100 + h * 5 }).collect();
        let bars = mini_histogram(Some(&hours), "Connections by hour").into_string();
        inert(&bars);
        assert_eq!((bars.matches("class=\"bar dim\"").count(), bars.matches("class=\"bar\"").count()), (23, 1));
        assert!(mini_histogram(None, "x").into_string().contains("o-unk"));
        let pips = budget_pips(Some(9), 30, "9 of 30 AI calls used this hour").into_string();
        inert(&pips);
        assert!(pips.contains("pathLength=\"30\"") && pips.contains("x2=\"30%\"") && pips.contains("pathLength=\"9\""));
        // More used than the budget is a full meter, never more than full.
        assert!(budget_pips(Some(99), 30, "x").into_string().contains("x2=\"100%\""));
        assert!(!budget_pips(Some(0), 30, "x").into_string().contains("s-gold"));
        let unknown = budget_pips(None, 30, "x").into_string();
        assert!(unknown.contains("o-unk") && !unknown.contains("s-track"));
    }

    #[test]
    fn a_week_of_verdicts_stacks_to_its_totals_with_no_conclusive_verdict_in_grey() {
        let html = verdict_week(&week()).into_string();
        inert(&html);
        assert!(html.contains("role=\"img\"") && html.contains("84 routine, 14 worth a look, 3 suspicious, 1 with no conclusive verdict"));
        assert_eq!(html.matches("<title>").count(), 7);
        assert!(html.contains("<title>Thu: 15 routine, 2 worth a look, 0 suspicious, 1 with no conclusive verdict</title>"));
        // Grey for no conclusive verdict: once in the plot, once in the legend.
        assert_eq!(html.matches("class=\"f-unk\"").count(), 2);
        assert!(html.contains("<span>No conclusive verdict</span><span class=\"num\">1</span>"));
        // 28E-M6: the bucket holds "cannot tell" and calls without a usable reply alike, so it
        // is never named as if no model had answered.
        assert!(!html.contains("No answer") && !html.contains("with no answer"));
        let none = verdict_week(&[]).into_string();
        assert!(none.contains("not known") && none.contains("o-unk") && !none.contains("f-ok"));
        let bar = verdict_bar(74, 17, 5, 0).into_string();
        inert(&bar);
        assert!(bar.contains("74 routine, 17 worth a look, 5 suspicious, 0 with no conclusive verdict") && !bar.contains("f-unk"));
    }

    #[test]
    fn a_bullet_meter_puts_its_limit_at_the_tick_and_never_hides_what_is_past_it() {
        let inside = bullet(Some(24.6), 32.0, "24.6 of 32 megabytes").into_string();
        inert(&inside);
        assert!(inside.contains("class=\"bar grow\" y=\"3\" width=\"61.5%\"") && inside.contains("class=\"tick\" x1=\"80%\" x2=\"80%\""));
        assert!(inside.contains("class=\"over\" x=\"80%\" y=\"3\" width=\"20%\""));
        // At the limit the bar ends at the tick; past it, it goes on in the problem colour.
        assert!(bullet(Some(32.0), 32.0, "x").into_string().contains("class=\"bar grow\" y=\"3\" width=\"80%\""));
        let past = bullet(Some(36.0), 32.0, "x").into_string();
        assert!(past.contains("class=\"bar past grow\" y=\"3\" width=\"90%\""));
        assert!(bullet(Some(500.0), 32.0, "x").into_string().contains("width=\"100%\" height=\"6\" rx=\"3\"></rect><line"));
        for unknown in [bullet(None, 32.0, "Not known"), bullet(Some(f64::NAN), 32.0, "x"), bullet(Some(-1.0), 32.0, "x"), bullet(Some(1.0), 0.0, "x")] {
            let html = unknown.into_string();
            assert!(html.contains("o-unk") && !html.contains("class=\"bar"), "{html}");
        }
    }

    #[test]
    fn the_day_plot_has_a_band_for_every_hour_and_shares_are_of_the_whole() {
        let hours: Vec<u64> = (0..24).map(|h| if h == 20 { 2_400 } else { 600 + h * 20 }).collect();
        let html = day_plot(Some(&hours), "Connections").into_string();
        inert(&html);
        assert_eq!(html.matches("<g class=\"hr\">").count(), 24);
        assert!(html.contains("busiest at 20:00 with 2,400") && html.contains("Busiest: 2,400 at 20:00"));
        assert!(html.contains("2,400 connections") && html.contains("20:00 to 21:00 UTC") && html.contains("fill=\"url(#sg-wash)\""));
        assert_eq!(day_table(&hours, "Connections").into_string().matches("<tr>").count(), 25);
        for unknown in [day_plot(None, "Connections"), day_plot(Some(&hours[..23]), "Connections")] {
            let html = unknown.into_string();
            assert!(html.contains("are not known") && !html.contains("class=\"hr\""));
        }
        let rows = vec![("HTTPS".to_owned(), 62u64), ("DNS".to_owned(), 21), ("SSH".to_owned(), 6), ("NTP".to_owned(), 4), ("<b>x</b>".to_owned(), 3), ("a".to_owned(), 2), ("b".to_owned(), 2)];
        let shares = share_bars(&rows).into_string();
        inert(&shares);
        assert!(shares.contains("class=\"bar grow\" y=\"2\" width=\"62%\"") && shares.contains("<span class=\"num\">62%</span>"));
        // What a machine named is text, never markup; the rest is one "Other" row.
        assert!(shares.contains("&lt;b&gt;x&lt;/b&gt;") && !shares.contains("<b>x</b>"));
        assert!(shares.contains("<span>Other</span>") && shares.contains("class=\"bar dim grow\" y=\"2\" width=\"4%\""));
        assert_eq!(shares.matches("role=\"listitem\"").count(), 6);
        assert!(share_bars(&[]).into_string().contains("Nothing was counted."));
        assert!(share_bars(&[("x".to_owned(), 1), ("y".to_owned(), 999)]).into_string().contains("&lt;1%"));
    }

    /// Every number an attribute `name` holds in `html` (a share of the width is not one).
    fn numbers_of(html: &str, name: &str) -> Vec<f64> {
        let key = format!(" {name}=\"");
        html.match_indices(&key).filter_map(|(at, _)| html[at + key.len()..].split('"').next().and_then(|v| v.parse::<f64>().ok())).collect()
    }

    #[test]
    fn the_top_of_a_scale_is_never_below_the_largest_figure_so_nothing_is_drawn_off_its_plot() {
        // Round while a round number can be had, and the figure itself past the last of them.
        let last_round = 2_000_000_000_000_000_000u64;
        assert_eq!((nice_top(1_000_000_000_000_000_001), nice_top(last_round)), (last_round, last_round));
        assert_eq!((nice_top(last_round + 1), nice_top(u64::MAX - 1), nice_top(u64::MAX)), (last_round + 1, u64::MAX - 1, u64::MAX));
        for n in [0, 1, 5, 6, 999, 1_000, u64::MAX / 16, u64::MAX / 16 + 1, u64::MAX / 2, last_round - 1, last_round + 1, u64::MAX] {
            assert!(nice_top(n) >= n, "{n}");
        }
        // The day's plot: the busiest hour at the top of the plot box (y 42 to 178), never above it.
        let mut hours = vec![7u64; 24];
        hours[20] = u64::MAX;
        let plot = day_plot(Some(&hours), "Connections").into_string();
        inert(&plot);
        let ys = numbers_of(&plot, "cy");
        assert_eq!(ys.len(), 25, "{ys:?}");
        assert!(ys.iter().all(|y| y.is_finite() && (42.0..=178.0).contains(y)), "{ys:?}");
        assert!(plot.contains("class=\"dot\" cx=\"85.42%\" cy=\"42\"") && plot.contains("busiest at 20:00 with 18,446,744,073,709,551,615"));
        // The line and the wash under it stay inside the inner box (0 to 100 high).
        for d in plot.match_indices(" d=\"").map(|(at, _)| plot[at + 4..].split('"').next().unwrap()) {
            let inside = d.split(['M', 'L', 'Z', ' ']).filter(|n| !n.is_empty()).all(|n| n.parse::<f64>().is_ok_and(|n| n.is_finite() && (0.0..=100.0).contains(&n)));
            assert!(inside && !d.contains('-') && !d.contains("NaN") && !d.contains("inf"), "{d}");
        }
        // The week of verdicts: the tallest day ends at the top line (y 12.5), never above it.
        let mut days = week();
        days[3].routine = u64::MAX;
        let html = verdict_week(&days).into_string();
        inert(&html);
        let tops = numbers_of(&html, "y");
        assert!(tops.iter().all(|y| y.is_finite() && *y >= 0.0) && tops.contains(&12.5), "{tops:?}");
        let heights = numbers_of(&html, "height");
        assert!(heights.iter().all(|h| h.is_finite() && *h >= 0.0 && *h <= 122.0), "{heights:?}");
        assert!(html.contains("<text class=\"s\" x=\"0\" y=\"9\">18446744073709551615</text>"));
    }

    #[test]
    fn every_icon_is_decoration_and_the_gradient_is_written_once() {
        for which in [Icon::Overview, Icon::Machines, Icon::Traffic, Icon::Ai, Icon::Playbooks, Icon::Brief, Icon::Settings, Icon::Lock, Icon::Open, Icon::Shield, Icon::Go] {
            let html = icon(which).into_string();
            inert(&html);
            assert!(html.starts_with("<svg class=\"ic\" viewBox=\"0 0 20 20\" aria-hidden=\"true\" focusable=\"false\">"), "{which:?}");
        }
        let defs = defs().into_string();
        assert!(defs.matches("id=\"sg-wash\"").count() == 1 && defs.contains("aria-hidden=\"true\""));
    }

    /// Wave 30E: a pair that was not measured, or whose sum overflows, is a dashed unknown line;
    /// a measured zero is the plain axis; two groups are two parts with a cut at the boundary.
    #[test]
    fn a_pair_bar_draws_unknown_zero_and_two_parts_honestly() {
        let none = pair_bar(None, "f-bad", "f-warn", "not known").into_string();
        let overflow = pair_bar(Some((u64::MAX, 1)), "f-bad", "f-warn", "too many").into_string();
        for html in [&none, &overflow] {
            assert!(html.contains("<line class=\"o-unk\"") && !html.contains("<rect"), "{html}");
        }
        let zero = pair_bar(Some((0, 0)), "f-bad", "f-warn", "0 waiting").into_string();
        assert!(zero.contains("<line class=\"axis\"") && !zero.contains("<rect") && zero.contains("aria-label=\"0 waiting\""), "{zero}");
        let two = pair_bar(Some((3, 1)), "f-bad", "f-warn", "3 urgent, 1 other").into_string();
        assert_eq!(two.matches("<rect").count(), 2, "{two}");
        assert!(two.contains("<rect class=\"f-bad\"") && two.contains("<rect class=\"f-warn\""), "{two}");
        assert!(two.contains("<line class=\"part-cut\" x1=\"75%\" x2=\"75%\""), "{two}");
        let one = pair_bar(Some((0, 2)), "f-bad", "f-warn", "2 other").into_string();
        assert!(!one.contains("part-cut") && one.matches("<rect").count() == 1, "{one}");
        let unknown_limit = budget_pips_known(Some(4), None, "4 calls, limit not known").into_string();
        assert!(unknown_limit.contains("<line class=\"o-unk\"") && !unknown_limit.contains("<text"), "{unknown_limit}");
        for html in [none, overflow, zero, two, one, unknown_limit] {
            inert(&html);
        }
    }

    /// Wave 31: a freshness class is the largest bound under what is left, and none under 15 s.
    #[test]
    fn a_reading_moves_only_while_it_is_fresh() {
        for (left, class) in [(None, None), (Some(0), None), (Some(14), None), (Some(15), Some("sg-fresh-15")), (Some(59), Some("sg-fresh-30")),
                              (Some(60), Some("sg-fresh-60")), (Some(299), Some("sg-fresh-120")), (Some(300), Some("sg-fresh-300")), (Some(u64::MAX), Some("sg-fresh-300"))] {
            assert_eq!(fresh_class(left), class, "{left:?}");
        }
    }

    /// Wave 31: the dial draws one segment a sensor up to 48 and one arc a state above; the strip
    /// one cell a recorder up to 32, and keeps every state above. Unknown is never drawn as fine.
    #[test]
    fn the_dial_and_the_strip_count_what_they_draw() {
        let segs = |m: FleetMarks| fleet_dial(Some(&m)).into_string().matches("<path class=\"seg-").count();
        assert_eq!(segs(FleetMarks { ok: 20, look: 3, bad: 1, unknown: 3 }), 27);
        assert_eq!(segs(FleetMarks { ok: 48, ..FleetMarks::default() }), 48);
        assert_eq!(segs(FleetMarks { ok: 90, look: 0, bad: 1, unknown: 9 }), 3, "one arc a state above 48");
        let one = fleet_dial(Some(&FleetMarks { unknown: 1, ..FleetMarks::default() })).into_string();
        assert!(one.contains("<circle class=\"seg-unk\"") && !one.contains("seg-ok"), "{one}");
        assert!(fleet_dial(None).into_string().contains("dial-none") && fleet_dial(None).into_string().contains("not known"));
        let cells = |r, s, u| { let h = led_strip(r, s, u, true, "x").into_string(); (h.matches("led-on").count(), h.matches("led-stop").count(), h.matches("led-unk").count()) };
        assert_eq!(cells(16, 0, 0), (16, 0, 0));
        assert_eq!(cells(10, 2, 1), (10, 2, 1));
        let (on, stop, unk) = cells(200, 1, 1);
        assert_eq!((on + stop + unk, stop >= 1, unk >= 1), (32, true, true));
        assert!(led_strip(0, 0, 0, false, "not known").into_string().contains("led-none"));
    }

    /// Wave 32 pass 2: the dial's middle says the real healthy count of the total, hidden from a
    /// screen reader (the spoken label says it all); an empty fleet says "none" and an unknown
    /// one "unknown", never a made-up figure.
    #[test]
    fn the_dial_s_middle_says_the_real_count() {
        let counted = fleet_dial(Some(&FleetMarks { ok: 11, look: 1, bad: 0, unknown: 0 })).into_string();
        assert!(counted.contains("<text class=\"dial-val\" x=\"60\" y=\"58\" text-anchor=\"middle\" aria-hidden=\"true\">11/12</text>"), "{counted}");
        assert!(counted.contains("<text class=\"dial-cap\" x=\"60\" y=\"74\" text-anchor=\"middle\" aria-hidden=\"true\">reporting</text>"), "{counted}");
        assert!(counted.contains("aria-label=\"Of 12 sensors, 11 healthy, 1 worth a look"), "{counted}");
        let one = fleet_dial(Some(&FleetMarks { bad: 1, ..FleetMarks::default() })).into_string();
        assert!(one.contains(">0/1</text>"), "{one}");
        let none = fleet_dial(Some(&FleetMarks::default())).into_string();
        assert!(none.contains("<text class=\"dial-val\" x=\"60\" y=\"60\" text-anchor=\"middle\" aria-hidden=\"true\">\u{2014}</text>"), "{none}");
        assert!(none.contains(">none</text>") && !none.contains("/0<"), "{none}");
        let unknown = fleet_dial(None).into_string();
        assert!(unknown.contains(">\u{2014}</text>") && unknown.contains("<text class=\"dial-cap\" x=\"60\" y=\"75\" text-anchor=\"middle\" aria-hidden=\"true\">unknown</text>"), "{unknown}");
        for html in [counted, one, none, unknown] {
            assert_eq!(html.matches("<text ").count(), html.matches("aria-hidden=\"true\">").count(), "{html}");
            assert_eq!(html.matches("<text ").count(), 2, "{html}");
        }
    }
}
