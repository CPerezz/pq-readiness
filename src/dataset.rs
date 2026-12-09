//! A dataset directory as the server and the CLI read it: the manifest, its signatures (`manifest.signed.json`,
//! checked when public keys are given), and the snapshot it names, checked against its SHA-256. Loading is all or
//! nothing.

use crate::build::sha256_hex;
use crate::model::*;
use crate::rules::{CONTEXTS, INTENTS, LEVELS, STATES, WHENS};
use std::path::{Path, PathBuf};

pub struct Dataset {
    pub manifest: Manifest,
    /// The manifest exactly as stored, so a client can check its signature.
    pub manifest_bytes: Vec<u8>,
    /// (public key, signature) pairs over `manifest_bytes`, in hex.
    pub sigs: Vec<(String, String)>,
    /// `manifest.signed.json` as served: the manifest's text and its signatures.
    pub envelope: Vec<u8>,
    pub snapshot: Snapshot,
    /// The snapshot file as stored, and gzipped once on first use (the server sends these bytes).
    pub snapshot_bytes: Vec<u8>,
    pub snapshot_gz: std::sync::OnceLock<Vec<u8>>,
    pub dir: PathBuf,
}

impl Dataset {
    /// Loads `dir`; with `pubkeys` (hex, comma-separated), refuses a manifest no pinned key signed.
    pub fn load(dir: &Path, pubkeys: Option<&str>) -> Result<Dataset, String> {
        let dir = dir.canonicalize().map_err(|e| format!("{}: {e}", dir.display()))?;
        let read = |p: &str| std::fs::read(dir.join(p)).map_err(|e| format!("{}: {e}", dir.join(p).display()));
        let manifest_bytes = read("manifest.json")?;
        let (sigs, envelope) = match std::fs::read(dir.join("manifest.signed.json")) {
            Ok(b) => {
                let env: crate::build::Envelope = serde_json::from_slice(&b).map_err(|e| format!("manifest.signed.json: {e}"))?;
                if env.manifest.as_bytes() != manifest_bytes.as_slice() {
                    return Err("manifest.signed.json carries another manifest".into());
                }
                (env.sigs.into_iter().map(|s| (s.key, s.sig)).collect::<Vec<_>>(), b)
            }
            Err(_) => (vec![], crate::build::envelope(&manifest_bytes, &[])?),
        };
        if let Some(pks) = pubkeys {
            let keys: Vec<&str> = pks.split(',').map(str::trim).filter(|k| !k.is_empty()).collect();
            if !sigs.iter().any(|(_, s)| keys.iter().any(|k| crate::sign::verify(k, &manifest_bytes, s.as_bytes()).is_ok())) {
                return Err("no signature by a pinned key".into());
            }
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
        Ok(Dataset { manifest, manifest_bytes, sigs, envelope, snapshot, snapshot_bytes: bytes, snapshot_gz: Default::default(), dir })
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
