//! A dataset directory as the server and the CLI read it: the manifest, its signature when a public key is given,
//! and the snapshot it names, checked against its SHA-256. Loading is all or nothing.

use crate::build::sha256_hex;
use crate::model::*;
use crate::rules::{CONTEXTS, INTENTS, LEVELS, STATES, WHENS};
use std::path::{Path, PathBuf};

pub struct Dataset {
    pub manifest: Manifest,
    /// The manifest exactly as stored, so a client can check its signature.
    pub manifest_bytes: Vec<u8>,
    pub signature: Option<Vec<u8>>,
    pub snapshot: Snapshot,
    /// The snapshot file as stored, and gzipped once on first use (the server sends these bytes).
    pub snapshot_bytes: Vec<u8>,
    pub snapshot_gz: std::sync::OnceLock<Vec<u8>>,
    pub dir: PathBuf,
}

impl Dataset {
    /// Loads `dir`; with `pubkey`, refuses a manifest without a valid signature.
    pub fn load(dir: &Path, pubkey: Option<&str>) -> Result<Dataset, String> {
        let dir = dir.canonicalize().map_err(|e| format!("{}: {e}", dir.display()))?;
        let read = |p: &str| std::fs::read(dir.join(p)).map_err(|e| format!("{}: {e}", dir.join(p).display()));
        let manifest_bytes = read("manifest.json")?;
        let signature = std::fs::read(dir.join("manifest.json.sig")).ok();
        if let Some(pk) = pubkey {
            let sig = signature.as_deref().ok_or("manifest.json.sig is missing")?;
            crate::sign::verify(pk, &manifest_bytes, sig)?;
        }
        let manifest: Manifest = serde_json::from_slice(&manifest_bytes).map_err(|e| format!("manifest.json: {e}"))?;
        if manifest.schema != SCHEMA || manifest.layout != "snapshot" {
            return Err(format!("manifest schema {} layout {} (this build reads {SCHEMA}, snapshot)", manifest.schema, manifest.layout));
        }
        let p = &manifest.snapshot.path;
        if p.contains('/') || p.contains("..") {
            return Err(format!("snapshot path {p:?} leaves the dataset"));
        }
        let bytes = read(p)?;
        if sha256_hex(&bytes) != manifest.snapshot.sha256 {
            return Err(format!("{p}: SHA-256 differs from the manifest"));
        }
        let snapshot: Snapshot = serde_json::from_slice(&bytes).map_err(|e| format!("{p}: {e}"))?;
        check(&snapshot)?;
        Ok(Dataset { manifest, manifest_bytes, signature, snapshot, snapshot_bytes: bytes, snapshot_gz: Default::default(), dir })
    }
}

/// Every relation names a finding and a variant set of the snapshot; every variant uses known words and an existing
/// template.
fn check(s: &Snapshot) -> Result<(), String> {
    if s.schema != SCHEMA {
        return Err(format!("snapshot schema {}", s.schema));
    }
    if s.findings.windows(2).any(|w| w[0].id >= w[1].id) {
        return Err("snapshot findings are not sorted by id".into());
    }
    for set in &s.variants {
        for v in set {
            let ok = v.contexts.iter().all(|c| CONTEXTS.contains(&c.as_str()))
                && v.states.iter().all(|c| STATES.contains(&c.as_str()))
                && v.intents.iter().all(|c| INTENTS.contains(&c.as_str()))
                && LEVELS.contains(&v.level.as_str())
                && WHENS.contains(&v.when.as_str())
                && s.templates.contains_key(&v.template);
            if !ok {
                return Err(format!("variant of rule {} uses an unknown word or template", v.rule));
            }
        }
    }
    for (k, rels) in &s.relations {
        for r in rels {
            if r.finding >= s.findings.len() || r.v >= s.variants.len() {
                return Err(format!("relation of {k} names a finding or variant set the snapshot lacks"));
            }
        }
    }
    Ok(())
}
