// SPDX-License-Identifier: MIT
//
// The emblem artwork in this module (the path data of `provider_art`) is supplied under the MIT
// licence below. It covers the artwork only; the rest of the repository keeps its own licence.
// Provider names identify their services; no emblem is a provider's logo or mark.
//
// MIT License
//
// Copyright (c) 2026 SpudGuard contributors
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

//! The provider studio's small instrument symbols (Wave 30E): one original emblem for each of the
//! 38 providers of the manager's catalog and for the owner's own OAuth or OIDC app, and one
//! fixed fallback for any other valid id the manager sends.
//!
//! An emblem only helps tell the tiles apart at a glance. The visible name beside it identifies
//! the provider; an emblem carries no meaning of affiliation, connection, trust or state, and is
//! hidden from assistive technology. Each is one literal path in a 24-unit box, stroked in the
//! current colour; its accent is one of four fixed classes the stylesheet paints from the
//! palette's own tokens. Nothing of an id, a name or any other value is put into a class or the
//! geometry: an id outside the map gets the same fallback, whatever it is.

use maud::{Markup, html};

/// The accent class and the path of a provider's emblem. Every id the map does not hold gets the
/// unassigned module.
fn provider_art(id: &str) -> (&'static str, &'static str) {
    match id {
        "openrouter" => ("em-signal", "M3 12H8C13 12 11 5 16 5H21M8 12C13 12 11 19 16 19H21M18 2L21 5L18 8M18 16L21 19L18 22"), // split junction
        "github" => ("em-ink", "M5 4V16Q5 20 9 20H12M5 9H14Q18 9 18 5V3M12 17V21M15 3H21M3 4H7"), // offset forks
        "vercel" => ("em-slate", "M3 18H21M4 14H9V10H14V6H20M4 6H7M4 10H5"), // stepped landing
        "huggingface" => ("em-signal", "M3 6V11A9 9 0 0 0 21 11V6M7 6V11A5 5 0 0 0 17 11V6M12 4V9"), // nested cradles
        "orcarouter" => ("em-cool", "M3 6H10A8 8 0 0 1 18 14V21M3 11H10A3 3 0 0 1 13 14V21M16 3L21 8M21 3V8H16"), // channel bend
        "chatgpt" => ("em-slate", "M3 4H16V12H9L5 15V12H3ZM10 16H15L19 20V16H21V8H20M7 8H12"), // reply slips
        "grok" => ("em-ink", "M3 7Q12 21 21 7M7 4Q12 12 17 4M12 14V20M8 20H16"), // two receivers
        "openai" => ("em-signal", "M4 18V6H10V18ZM14 6H20V11H14ZM14 15H20V18H14Z"), // window fan
        "anthropic" => ("em-slate", "M4 19V9H8V19M10 19H21M13 15V4H17V15M3 5H8"), // measured posts
        "gemini" => ("em-cool", "M3 7H7M13 7H21M7 4H13V10H7ZM3 17H11M17 17H21M11 14H17V20H11Z"), // twin sliders
        "xai" => ("em-ink", "M3 9V4H9M15 4H21V9M21 15V20H15M9 20H3V15M7 12H17M12 9V15"), // scan gate
        "deepseek" => ("em-signal", "M4 4V20H20M8 7H19M8 12H16M8 17H12"), // depth marks
        "gateway" => ("em-slate", "M3 20V10A9 8 0 0 1 21 10V20M8 20V11A4 4 0 0 1 16 11V20M3 20H8M16 20H21"), // double portal
        "mistral" => ("em-cool", "M3 6H14Q18 6 18 3M6 12H21M3 18H13Q17 18 17 21M3 12H3.2"), // air ducts
        "groq" => ("em-ink", "M4 4H20V9H9V15H20V20H4Z"), // folded channel
        "together" => ("em-signal", "M10 4H6A4 4 0 0 0 2 8V16A4 4 0 0 0 6 20H10M14 4H18A4 4 0 0 1 22 8V16A4 4 0 0 1 18 20H14M7 12H17M9 9L6 12L9 15M15 9L18 12L15 15"), // clasp
        "fireworks" => ("em-cool", "M12 3V9M4 6L8 10M20 6L16 10M3 14H7M17 14H21M12 14V21M6 20L8 17M18 20L16 17"), // three flares
        "deepinfra" => ("em-slate", "M3 5H21V9H3ZM3 15H21V19H3ZM7 9V15M17 9V15"), // supported decks
        "baseten" => ("em-ink", "M3 5H21M3 19H21M5 5V19M19 5V19M9 9V15M12 9V15M15 9V15"), // counting frame
        "cerebras" => ("em-signal", "M5 5H19V19H5ZM9 2V5M15 2V5M9 19V22M15 19V22M2 9H5M2 15H5M19 9H22M19 15H22M9 14V10H15"), // routed chip
        "nvidia" => ("em-slate", "M3 19L8 5H12L7 19ZM12 19L17 5H21L16 19Z"), // parallel blades
        "nous" => ("em-cool", "M5 4H19M12 4V12M12 12A4 4 0 1 0 12 20A4 4 0 1 0 12 12M4 9L6 12M20 9L18 12"), // pendulum
        "opencode" => ("em-ink", "M8 4H3V20H8M16 4H21V20H16M8 9L11 12L8 15M13 15H16"), // open console
        "opencode-go" => ("em-signal", "M8 4H3V20H8M16 4H21V20H16M7 12H17M13 8L17 12L13 16"), // forward console
        "zai" => ("em-slate", "M3 4H17L13 9H3ZM21 20H7L11 15H21Z"), // opposed ramps
        "minimax" => ("em-cool", "M4 17H10M7 14V20M14 7H20M17 4V10M4 7H9M15 17H20"), // level poles
        "qwen" => ("em-signal", "M19 17A8.5 8.5 0 1 0 5 17M12 12L16 7M9 20H15M5 12H7M17 12H19"), // pivot dial
        "kimi" => ("em-ink", "M4 13A8 8 0 0 1 12 5H20M20 11A8 8 0 0 1 12 19H4M9 12H15"), // orbital steps
        "bedrock" => ("em-slate", "M3 6L9 4L15 6L21 4V9L15 11L9 9L3 11ZM3 15L9 13L15 15L21 13M3 20L9 18L15 20L21 18"), // strata
        "azure" => ("em-cool", "M3 17H21M6 20V4M18 20V4M3 8L6 5Q12 16 18 5L21 8M12 11V17"), // suspended bridge
        "cloudflare" => ("em-signal", "M3 16H21M5 20H19M6 12A6 6 0 0 1 18 12M12 2V3M4 5L5 6M20 5L19 6"), // horizon filter
        "vertex" => ("em-ink", "M3 3H9V9H3ZM15 15H21V21H15ZM9 6H18V11M15 18H6V13"), // linked corners
        "ollama" => ("em-cool", "M3 4H21V16H3ZM12 16V20M8 20H16M7 9H10M7 12H15"), // desktop unit
        "lmstudio" => ("em-signal", "M4 8V16M8 4V20M12 9V15M16 6V18M20 10V14"), // sound rack
        "llamacpp" => ("em-slate", "M3 5H11V19H3ZM15 5H21V19H15ZM6 9H8M6 15H8M18 9V15"), // paired sockets
        "vllm" => ("em-ink", "M4 3H20V10H4ZM4 14H20V21H4ZM10 6.5H14M10 17.5H14"), // stacked drawers
        "litellm" => ("em-signal", "M3 5H21L15 12V18L9 21V12ZM9 9H15"), // signal taper
        "custom" => ("em-ink", "M5 3V9M5 15V21M2 9H8V15H2ZM12 3V5M12 11V21M9 5H15V11H9ZM19 3V13M19 19V21M16 13H22V19H16Z"), // tuning plate
        "custom-oauth" => ("em-cool", "M4 12A5 5 0 1 0 14 12A5 5 0 1 0 4 12M14 12H22M18 12V16M21 12V15M8 12H9"), // keyed passage
        _ => FALLBACK, // unassigned module
    }
}

/// The emblem of an id the map does not hold: a plain module, the same for every such id.
const FALLBACK: (&str, &str) = ("em-slate", "M4 4H20V20H4ZM8 12H8.2M12 12H12.2M16 12H16.2");

/// A provider's emblem: a 40 px square around a 28 px symbol, hidden from assistive technology
/// (the provider's name is always beside it). Drawn on a tile, on the owner's own app's tile and
/// at the head of the open drawer.
pub fn provider_emblem(id: &str) -> Markup {
    let (accent, path_data) = provider_art(id);
    html! {
        span class={ "emblem " (accent) } aria-hidden="true" {
            svg.provider-glyph viewBox="0 0 24 24" width="28" height="28" aria-hidden="true" focusable="false" {
                path d=(path_data) {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The 38 providers of the manager's catalog (`spud-ai`'s `provider_catalog.rs`) and the
    /// owner's own app's tile.
    const NAMED: [&str; 39] = [
        "openrouter", "github", "vercel", "huggingface", "orcarouter", "chatgpt", "grok", "openai", "anthropic", "gemini", "xai",
        "deepseek", "gateway", "mistral", "groq", "together", "fireworks", "deepinfra", "baseten", "cerebras", "nvidia", "nous",
        "opencode", "opencode-go", "zai", "minimax", "qwen", "kimi", "bedrock", "azure", "cloudflare", "vertex", "ollama",
        "lmstudio", "llamacpp", "vllm", "litellm", "custom", "custom-oauth",
    ];

    #[test]
    fn every_provider_has_its_own_emblem_and_every_other_id_the_one_fallback() {
        // The map is the catalog's: every provider of it is named here, and nothing else is.
        assert_eq!(crate::bridges::catalog::PROVIDERS.len() + 1, NAMED.len());
        for (id, ..) in crate::bridges::catalog::PROVIDERS {
            assert!(NAMED.contains(&id), "{id} is in the catalog but has no emblem");
        }
        let mut paths = std::collections::BTreeSet::new();
        for id in NAMED {
            let (accent, path) = provider_art(id);
            assert_ne!((accent, path), FALLBACK, "{id} has no emblem of its own");
            assert!(["em-signal", "em-ink", "em-slate", "em-cool"].contains(&accent), "{id}: {accent}");
            // One path of plain drawing commands and numbers: nothing else can reach the markup.
            assert!(path.starts_with('M') && path.bytes().all(|b| b"MLHVCQAZ0123456789. ".contains(&b)), "{id}: {path}");
            assert!(paths.insert(path), "{id} shares its emblem");
        }
        // Any other id, however it is written, gets the same fallback and none of its own text.
        for other in ["new-provider", "x", "<b>", "\" onload=\"x"] {
            assert_eq!(provider_art(other), FALLBACK);
            let html = provider_emblem(other).into_string();
            assert!(!html.contains(other) || other == "x", "{html}");
        }
    }

    #[test]
    fn an_emblem_is_silent_drawn_and_local() {
        for id in NAMED.into_iter().chain(["not-in-the-map"]) {
            let html = provider_emblem(id).into_string();
            assert!(html.starts_with("<span class=\"emblem em-") && html.contains("aria-hidden=\"true\""), "{html}");
            assert!(html.contains("<svg class=\"provider-glyph\" viewBox=\"0 0 24 24\" width=\"28\" height=\"28\" aria-hidden=\"true\" focusable=\"false\"><path d=\""), "{html}");
            assert_eq!(html.matches("<path").count(), 1);
            for never in ["<title", "<a ", "href", "http", "url(", "<use", "<image", " style=", "<script", " on"] {
                assert!(!html.contains(never), "{id}: {never}");
            }
        }
    }
}
