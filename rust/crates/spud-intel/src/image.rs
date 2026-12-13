//! Container images, matched by immutable digest (BN-08).
//!
//! A tag can be moved to other content at any time, so a tag never selects a package inventory:
//! an image known only by its tag is *unknown* ([`UnknownReason::MutableImageTag`]). An image is
//! compared only when its `sha256:` manifest digest equals the one a package census was taken of
//! (`image_digest` in the census header). Use the digest of the platform's own manifest: an index
//! digest covers several architectures, and an image id is a different hash that matches nothing.
//!
//! Nothing here talks to a container runtime or a registry. Both documents are supplied.

use crate::context::Authority;
use crate::engine::IntelEngine;
use crate::error::{IntelError, Result, codes};
use crate::inventory::{Inventory, PackageRow};
use crate::limits::*;
use crate::matcher::{InventoryReport, UnknownReason};
use crate::text::{is_sha256_hex, is_token};
use serde::{Deserialize, Serialize};
use spud_proto::strict::Limits;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Image snapshot schema.
pub const IMAGE_DOC_SCHEMA: &str = "spudguard.inventory.images.v1";

/// `sha256:` and 64 lower-case hex digits. No other algorithm is accepted.
pub fn is_image_digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(is_sha256_hex)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawImages {
    schema: String,
    device_id: String,
    collected_at: i64,
    complete: bool,
    images: Vec<RawImage>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawImage {
    image: String,
    #[serde(default)]
    digest: Option<String>,
}

/// One image in use on a device.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct ImageRef {
    /// Name and tag as declared, without any digest. Display only: never matched on.
    pub image: String,
    /// Manifest digest, when known.
    pub digest: Option<String>,
}

impl ImageRef {
    /// Read a reference (`name[:tag][@sha256:hex]`) and a separately stated digest, which must
    /// agree when both are present.
    pub fn parse(image: &str, digest: Option<&str>) -> Result<Self> {
        let bad = IntelError::rejected(codes::BAD_IMAGE);
        let (name, pinned) = match image.split_once('@') {
            Some((n, d)) => (n, Some(d)),
            None => (image, None),
        };
        let name_ok = name.len() <= MAX_IMAGE_NAME_BYTES
            && name.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'));
        // `://` would be a URL, which can carry credentials.
        if !name_ok || name.contains("//") || !pinned.into_iter().chain(digest).all(is_image_digest) {
            return Err(bad);
        }
        if let (Some(a), Some(b)) = (pinned, digest)
            && a != b
        {
            return Err(bad);
        }
        Ok(ImageRef { image: name.to_owned(), digest: digest.or(pinned).map(str::to_owned) })
    }
}

/// The images in use on one device.
#[derive(Clone, Debug)]
pub struct ImageSnapshot {
    /// Device the snapshot describes.
    pub device_id: String,
    /// Collection time (unix seconds).
    pub collected_at: i64,
    /// The source states nothing was left out.
    pub complete: bool,
    /// Distinct images, ordered.
    pub images: Vec<ImageRef>,
}

impl ImageSnapshot {
    /// Parse an image snapshot document.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let limits = Limits {
            max_bytes: MAX_IMAGE_DOC_BYTES,
            max_depth: 5,
            max_string_bytes: 384,
            max_container_items: MAX_IMAGES + 1,
            max_total_values: MAX_IMAGES * 4 + 64,
            allow_floats: false,
        };
        let raw: RawImages = spud_proto::from_slice(bytes, &limits)?;
        if raw.schema != IMAGE_DOC_SCHEMA || !is_token(&raw.device_id, MAX_TOKEN_BYTES) || raw.collected_at < 0 {
            return Err(IntelError::rejected(codes::IMAGE_SCHEMA));
        }
        if raw.images.len() > MAX_IMAGES {
            return Err(IntelError::rejected(codes::TOO_MANY_IMAGES));
        }
        let images: BTreeSet<ImageRef> =
            raw.images.iter().map(|i| ImageRef::parse(&i.image, i.digest.as_deref())).collect::<Result<_>>()?;
        Ok(ImageSnapshot {
            device_id: raw.device_id,
            collected_at: raw.collected_at,
            complete: raw.complete,
            images: images.into_iter().collect(),
        })
    }
}

/// Package censuses of images, keyed by manifest digest.
#[derive(Debug, Default)]
pub struct ImageCatalog {
    by_digest: BTreeMap<String, Inventory>,
    rows: usize,
}

impl ImageCatalog {
    /// Add an image's census. A host census (no digest) is refused. One digest is one content, so a
    /// second census of it must list the same packages.
    pub fn insert(&mut self, inv: Inventory) -> Result<()> {
        let Some(digest) = inv.header.image_digest.clone().filter(|d| is_image_digest(d)) else {
            return Err(IntelError::rejected(codes::IMAGE_DIGEST_REQUIRED));
        };
        if let Some(held) = self.by_digest.get_mut(&digest) {
            let set = |i: &Inventory| i.rows.iter().cloned().collect::<HashSet<PackageRow>>();
            let same = held.header.ecosystem == inv.header.ecosystem
                && held.header.release == inv.header.release
                && held.header.arch == inv.header.arch
                && set(held) == set(&inv);
            return if same { Ok(()) } else { Err(IntelError::rejected(codes::CONFLICTING_DUPLICATE)) };
        }
        let rows = self.rows.saturating_add(inv.rows.len());
        if self.by_digest.len() >= MAX_IMAGE_CENSUSES {
            return Err(IntelError::rejected(codes::TOO_MANY_IMAGES));
        }
        if rows > MAX_INVENTORY_ROWS {
            return Err(IntelError::rejected(codes::TOO_MANY_ROWS));
        }
        self.rows = rows;
        self.by_digest.insert(digest, inv);
        Ok(())
    }

    /// The census of the image with this digest.
    pub fn get(&self, digest: &str) -> Option<&Inventory> {
        self.by_digest.get(digest)
    }
}

/// What could be said about one image.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ImageState {
    /// Its packages were compared: see the report with this digest, whose coverage states what
    /// stayed unknown. This is not a statement that the image is fixed.
    Compared,
    /// Nothing can be said.
    Unknown {
        /// Why.
        reason: UnknownReason,
    },
}

/// One image and what could be said about it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ImageResult {
    /// The image.
    #[serde(flatten)]
    pub image: ImageRef,
    /// Result.
    #[serde(flatten)]
    pub state: ImageState,
}

/// The report for one device's images.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ImageReport {
    /// Device.
    pub device_id: String,
    /// Collection time of the image snapshot (unix seconds).
    pub collected_at: i64,
    /// The snapshot was complete. When false, images may be missing from this report.
    pub complete: bool,
    /// Every image in the snapshot.
    pub images: Vec<ImageResult>,
    /// Images nothing could be said about.
    pub images_unknown: u64,
    /// One report for each compared digest, ordered by digest.
    pub reports: Vec<InventoryReport>,
    /// Always [`Authority::None`].
    pub authority: Authority,
}

impl IntelEngine {
    /// Match one device's images against the live advisories, by digest only.
    pub fn match_images(&self, snapshot: &ImageSnapshot, catalog: &ImageCatalog, now: i64) -> ImageReport {
        let mut reports: BTreeMap<&str, InventoryReport> = BTreeMap::new();
        let mut images = Vec::with_capacity(snapshot.images.len());
        let (mut findings_left, mut unknowns_left) = (MAX_FINDINGS, MAX_UNKNOWNS);
        for image in &snapshot.images {
            let state = match image.digest.as_deref() {
                None => ImageState::Unknown { reason: UnknownReason::MutableImageTag },
                Some(d) => match catalog.get(d) {
                    None => ImageState::Unknown { reason: UnknownReason::ImageNotInventoried },
                    Some(inv) => {
                        let report = reports.entry(d).or_insert_with(|| {
                            let mut r = self.match_inventory(inv, None, now);
                            r.truncate(findings_left, unknowns_left);
                            findings_left -= r.findings.len();
                            unknowns_left -= r.unknowns.len();
                            r
                        });
                        match report.coverage.advisory_gap {
                            Some(reason) => ImageState::Unknown { reason },
                            None => ImageState::Compared,
                        }
                    }
                },
            };
            images.push(ImageResult { image: image.clone(), state });
        }
        ImageReport {
            device_id: snapshot.device_id.clone(),
            collected_at: snapshot.collected_at,
            complete: snapshot.complete,
            images_unknown: images.iter().filter(|i| i.state != ImageState::Compared).count() as u64,
            images,
            reports: reports.into_values().collect(),
            authority: Authority::None,
        }
    }
}
