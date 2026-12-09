//! `pqready build`: the registry's SQLite copy (`tools/ingest.py`), the code-family map and the curated links in;
//! a snapshot, its manifest and a diff against the published dataset out, in `out/<version>/`. Publishing is a
//! separate step (`publish`), taken by a person after reading the diff.

use crate::model::*;
use crate::rules::{rank, Rules, LEVELS, LIMITS};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

pub struct Opts {
    pub registry_db: PathBuf,
    pub families: Option<PathBuf>,
    pub links: Option<PathBuf>,
    pub rules: PathBuf,
    pub out: PathBuf,
    /// Accept a registry database built from another branch than `main` (development only).
    pub any_branch: bool,
    pub now_secs: i64,
}

const EXPIRES_AFTER_SECS: i64 = 14 * 86400;
/// Functions whose result, when it is a card's address, means the caller relies on that card's contract.
const RELIANCE: [(&str, &str); 21] = [
    ("verifier", "verifier"), ("plonkVerifier", "verifier"), ("getVerifier", "verifier"), ("verifiers", "verifier"),
    ("depositVerifier", "verifier"), ("zkVerifiers", "verifier"), ("WITHDRAW_VERIFIER", "verifier"),
    ("pessimisticVKeyRoutes", "verifier"), ("rollupIDToRollupDataV2Deserialized", "verifier"),
    ("lightClient", "light client"), ("oracle", "oracle"), ("largeOracle", "oracle"), ("aggregator", "price feed"),
    ("sigsVerifier", "signature checker"), ("bridgeConfig", "signature checker"), ("authModule", "signature checker"),
    ("bridgeContract", "message bridge"), ("localMessageTransmitter", "message bridge"), ("custodian", "custodian"),
    ("getDAValidatorPair", "data validator"), ("managedContracts", "gatekeeper"),
];

pub fn is_address(s: &str) -> bool {
    s.len() == 42 && s.starts_with("0x") && s[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn is_hash(s: &str) -> bool {
    s.len() == 66 && s.starts_with("0x") && s[2..].bytes().all(|b| b.is_ascii_hexdigit())
}

/// Zero, burn and precompile addresses: never a party.
pub fn is_special(a: &str) -> bool {
    let h = &a[2..];
    h == "000000000000000000000000000000000000dead" || (h[..37].bytes().all(|b| b == b'0'))
}

pub fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

/// "tornado-cash" -> "Tornado Cash"; "0xbow" stays.
pub fn humanize(slug: &str) -> String {
    slug.split(['-', '_'])
        .filter(|w| !w.is_empty())
        .map(|w| {
            let mut c = w.chars();
            match c.next() {
                Some(f) if f.is_ascii_alphabetic() => f.to_ascii_uppercase().to_string() + c.as_str(),
                Some(f) => f.to_string() + c.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn plain(s: &str) -> String {
    s.replace(['`', '*'], "").split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The role of an account a card's check names, from the check's own words, the function that returned it and the
/// pattern. `None` for parties that are not keys the contract trusts or can be fixed by (senders, relayers, sample
/// holders of replayed transactions) and for wording we cannot place.
pub fn party_role(says: &str, func: &str, pattern: &str) -> Option<&'static str> {
    let s = says.to_ascii_lowercase();
    let f = func.split('(').next().unwrap_or("").to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| s.contains(w) || f.contains(w));
    if pattern == "PQ-18" || has(&["sender", "relayer", "gas limit", "holder", "bundler", "tight", "caller", "recipient", "payee", "depositor", "user "]) {
        return None;
    }
    if s.contains("recovered in the latest signature check") {
        return Some("signer");
    }
    let owners = ["owner 0", "owner 1", "owner 2", "owner 3", "owner 4", "owner 5", "owner 6", "owner 7", "owner 8", "owner 9", "owner 0x", "owners", "first owner", "second owner", "third owner", "of the owner safe", "this owner"];
    if owners.iter().any(|w| s.contains(w)) || ["getowners", "owners", "ownersarr", "ownerat", "ownerAtIndex"].iter().any(|w| f == w.to_ascii_lowercase()) {
        return Some("owner");
    }
    if has(&["signer", "signing", "signature key", "validator", "guardian", "attester", "oracle", "member", "committee", "kms", "verifier", "secret", "cosigner", "notary", "the key", "key 0x"]) {
        return Some(if has(&["validator", "guardian", "member", "committee", "attester", "oracle"]) { "member" } else { "signer" });
    }
    if has(&["owner", "admin", "governor", "governance"]) {
        return Some(if pattern == "PQ-12" { "owner" } else { "fixer" });
    }
    None
}

/// A relation while building, by finding id.
struct Link {
    finding: String,
    kind: Kind,
    role: Option<String>,
    note: Option<String>,
    v: usize,
}

struct Card {
    finding: Finding,
    header: Value,
    proxy_of: Option<String>,
    admin: Option<String>,
}

struct Raw {
    cards: Vec<Card>,
    commit: String,
    branch: String,
    as_of: String,
}

fn read_cards(db: &Path) -> Result<Raw, String> {
    let con = rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("open {}: {e}", db.display()))?;
    let meta: HashMap<String, String> = {
        let mut st = con.prepare("SELECT key, value FROM meta").map_err(|e| e.to_string())?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|e| e.to_string())?;
        rows.filter_map(Result::ok).collect()
    };
    let mut st = con
        .prepare(
            "SELECT f.id, f.title, f.level, f.severity, f.category, f.category_name, f.pattern, f.pattern_words,
                    f.what_happens, f.action, f.impact, f.address, f.project, f.name, f.family, f.copies, f.as_of,
                    f.evidence_level, f.admin, f.proxy_of, t.header
             FROM finding f JOIN finding_text t ON t.finding_id = f.id
             WHERE f.level IN ('confirmed', 'reproduced') ORDER BY f.id",
        )
        .map_err(|e| e.to_string())?;
    let mut cards = Vec::new();
    let mut rows = st.query([]).map_err(|e| e.to_string())?;
    while let Some(r) = rows.next().map_err(|e| e.to_string())? {
        let g = |i: usize| -> Option<String> { r.get::<_, Option<String>>(i).ok().flatten().filter(|s| !s.is_empty()) };
        let id = g(0).ok_or("a finding without id")?;
        let address = g(11).unwrap_or_default().to_ascii_lowercase();
        if !is_address(&address) {
            return Err(format!("{id}: contract address {address:?} is not an address"));
        }
        let header: Value = serde_json::from_str(&g(20).unwrap_or_default()).map_err(|e| format!("{id}: header: {e}"))?;
        let mut by = BTreeSet::new();
        for list in ["sources", "reviews"] {
            for e in header.get(list).and_then(Value::as_array).into_iter().flatten() {
                if let Some(b) = e.get("by").and_then(Value::as_str) {
                    by.insert(b.to_string());
                }
            }
        }
        let category = g(4).unwrap_or_default();
        let token = is_token(&id, &address, &header);
        let finding = Finding {
            id: id.clone(),
            title: plain(&g(1).unwrap_or_default()),
            status: g(2).unwrap_or_default(),
            severity: g(3).unwrap_or_default(),
            depends_on: if category == "quantum-exposure" { vec![] } else { vec!["eip-8151".into()] },
            category,
            category_name: g(5),
            pattern: g(6).unwrap_or_default(),
            pattern_words: g(7),
            what_happens: g(8).map(|s| plain(&s)),
            team_action: g(9).map(|s| plain(&s)),
            impact: g(10),
            address,
            project: g(12),
            contract_name: g(13),
            family: g(14),
            copies: r.get::<_, Option<i64>>(15).ok().flatten().unwrap_or(1).max(1) as u64,
            token,
            as_of: g(16),
            evidence: Evidence {
                level: g(17),
                reviews: header.get("reviews").and_then(Value::as_array).map_or(0, |a| a.len() as u32),
                by: by.into_iter().collect(),
            },
        };
        cards.push(Card {
            finding,
            header,
            proxy_of: g(19).map(|s| s.to_ascii_lowercase()).filter(|s| is_address(s)),
            admin: g(18).map(|s| s.to_ascii_lowercase()).filter(|s| is_address(s)),
        });
    }
    Ok(Raw {
        cards,
        commit: meta.get("commit").cloned().unwrap_or_default(),
        branch: meta.get("branch").cloned().unwrap_or_default(),
        as_of: meta.get("committed_at").cloned().unwrap_or_default(),
    })
}

/// A token: the card's issue is a permit, or its checks read the contract's supply, symbol or decimals, or look for
/// a permit selector.
fn is_token(id: &str, address: &str, header: &Value) -> bool {
    if id.contains("-permit") {
        return true;
    }
    header.get("checks").and_then(Value::as_array).into_iter().flatten().any(|c| {
        let own = c.get("call").and_then(Value::as_str).is_some_and(|t| t.eq_ignore_ascii_case(address));
        let func = c.get("fn").and_then(Value::as_str).unwrap_or("").split('(').next().unwrap_or("");
        let has = c.get("has").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
        (own && matches!(func, "symbol" | "totalSupply" | "decimals")) || has == "d505accf" || has == "8fcbaf0c"
    })
}

fn strs(v: Option<&Value>, out: &mut Vec<String>) {
    match v {
        Some(Value::String(s)) => out.push(s.to_ascii_lowercase()),
        Some(Value::Array(a)) => a.iter().for_each(|x| strs(Some(x), out)),
        _ => {}
    }
}

/// (key, kind, role, note) links of one card, each backed by the card's own fields or checks.
fn card_links(card: &Card) -> Vec<(String, Kind, Option<String>, Option<String>)> {
    let f = &card.finding;
    let me = f.address.as_str();
    let checks = card.header.get("checks").and_then(Value::as_array).cloned().unwrap_or_default();
    let mut out = vec![(me.to_string(), Kind::Contract, None, None)];
    if let Some(p) = &card.proxy_of {
        if p != me {
            out.push((p.clone(), Kind::Runs, None, None));
        }
    }
    // Who returned which address: function names for the party classifier.
    let mut returned_by: HashMap<String, String> = HashMap::new();
    for c in &checks {
        let (Some(target), Some(func)) = (c.get("call").and_then(Value::as_str), c.get("fn").and_then(Value::as_str)) else { continue };
        let target = target.to_ascii_lowercase();
        let mut vals = Vec::new();
        strs(c.get("is"), &mut vals);
        let name = func.split('(').next().unwrap_or("");
        if target == me || Some(&target) == card.proxy_of.as_ref() {
            for v in vals.iter().filter(|v| is_address(v)) {
                returned_by.entry(v.clone()).or_insert_with(|| func.to_string());
            }
        } else if vals.iter().any(|v| v == me) {
            if let Some((_, word)) = RELIANCE.iter().find(|(n, _)| *n == name) {
                out.push((target, Kind::Component, None, Some(word.to_string())));
            }
        }
    }
    for c in &checks {
        let (Some(addr), Some(is)) = (c.get("code").and_then(Value::as_str), c.get("is").and_then(Value::as_str)) else { continue };
        let addr = addr.to_ascii_lowercase();
        if addr == me {
            if is == "delegation" {
                if let Some(t) = c.get("target").and_then(Value::as_str).map(str::to_ascii_lowercase).filter(|t| is_address(t)) {
                    out.push((t, Kind::Runs, None, None));
                }
            }
            continue;
        }
        if !matches!(is, "empty" | "delegation") || !is_address(&addr) || is_special(&addr) {
            continue;
        }
        let says = c.get("says").and_then(Value::as_str).unwrap_or("");
        let func = returned_by.get(&addr).map(String::as_str).unwrap_or("");
        if let Some(role) = party_role(says, func, &f.pattern) {
            out.push((addr, Kind::Party, Some(role.into()), None));
        }
    }
    if let Some(a) = card.admin.as_ref().filter(|a| *a != me && !is_special(a)) {
        out.push((a.clone(), Kind::Party, Some("fixer".into()), None));
    }
    // One role per party and card: a key the contract trusts outranks a fixer.
    let order = |r: &Option<String>| match r.as_deref() {
        Some("signer") => 0,
        Some("owner") => 1,
        Some("member") => 2,
        _ => 3,
    };
    out.sort_by(|a, b| (&a.0, a.1, order(&a.2)).cmp(&(&b.0, b.1, order(&b.2))));
    out.dedup_by(|b, a| a.0 == b.0 && a.1 == b.1);
    out
}

pub struct Built {
    pub manifest: Manifest,
    pub dir: PathBuf,
    pub diff: Diff,
}

#[derive(serde::Serialize, serde::Deserialize, Default, Debug)]
pub struct Diff {
    pub against: Option<String>,
    pub keys_before: u64,
    pub keys_after: u64,
    /// (key, finding, highest level it can reach) entries that are new, gone, or changed level.
    pub added: BTreeMap<String, u64>,
    pub removed: BTreeMap<String, u64>,
    pub new_critical: Vec<String>,
    pub relevelled: u64,
    pub warning_or_above_before: u64,
}

impl Diff {
    /// Why a person has to look before this dataset is published, if anything.
    pub fn needs_ack(&self) -> Vec<String> {
        let mut why = Vec::new();
        if !self.new_critical.is_empty() {
            why.push(format!("{} new links can reach critical", self.new_critical.len()));
        }
        let changed = self.relevelled + self.added.get("warning").unwrap_or(&0) + self.removed.get("warning").unwrap_or(&0);
        if self.warning_or_above_before > 0 && changed as f64 > 0.05 * self.warning_or_above_before as f64 {
            why.push(format!("{changed} of {} warning-or-above links change", self.warning_or_above_before));
        }
        if (self.keys_after as f64) < 0.8 * self.keys_before as f64 {
            why.push(format!("keys drop from {} to {}", self.keys_before, self.keys_after));
        }
        why
    }
}

fn peaks(s: &Snapshot) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    for (k, rels) in &s.relations {
        for r in rels {
            let top = s.variants[r.v].iter().map(|v| v.level.as_str()).min_by_key(|l| rank(&LEVELS, l)).unwrap_or("info");
            m.insert(format!("{k} {} {}", s.findings[r.finding].id, r.kind.as_str()), top.to_string());
        }
    }
    m
}

pub fn diff(old: Option<&Snapshot>, old_version: Option<String>, new: &Snapshot) -> Diff {
    let (a, b) = (old.map(peaks).unwrap_or_default(), peaks(new));
    let mut d = Diff {
        against: old_version,
        keys_before: old.map_or(0, |s| s.relations.len() as u64),
        keys_after: new.relations.len() as u64,
        warning_or_above_before: a.values().filter(|l| *l != "info").count() as u64,
        ..Default::default()
    };
    for (k, l) in &b {
        match a.get(k) {
            None => {
                *d.added.entry(l.clone()).or_default() += 1;
                if l == "critical" {
                    d.new_critical.push(k.clone());
                }
            }
            Some(o) if o != l => {
                d.relevelled += 1;
                if l == "critical" {
                    d.new_critical.push(k.clone());
                }
            }
            _ => {}
        }
    }
    for (k, l) in &a {
        if !b.contains_key(k) {
            *d.removed.entry(l.clone()).or_default() += 1;
        }
    }
    d
}

fn validate_texts(rules: &Rules, findings: &BTreeMap<String, Finding>) -> Result<(), String> {
    let longest = |it: &mut dyn Iterator<Item = String>| it.max_by_key(|s| s.chars().count()).unwrap_or_default();
    let name = longest(&mut findings.values().filter_map(|f| f.project.clone()));
    let category = longest(&mut findings.values().filter_map(|f| f.category_name.clone()));
    let mut params = crate::compose::params_for(&name, "0x1234567890123456789012345678901234567890", "0x1234567890123456789012345678901234567890", Some("member"), Some("signature checker"), &category, "2026-11-18", 999);
    params.insert("name".into(), crate::compose::clip(&name, 32));
    for (id, t) in &rules.templates {
        let (h, b, a) = crate::rules::render(t, &params, 2);
        let (h1, _, _) = crate::rules::render(t, &params, 1);
        for ((field, max), text) in LIMITS.iter().zip([&h, &b, &a]).chain([(&LIMITS[0], &h1)]) {
            if text.chars().count() > *max {
                return Err(format!("template {id}: {field} reaches {} characters with the longest values (limit {max}): {text}", text.chars().count()));
            }
        }
    }
    for f in findings.values() {
        let hexy = |p: &str| p.match_indices("0x").any(|(i, _)| p[i + 2..].chars().take(8).filter(char::is_ascii_hexdigit).count() == 8);
        if f.project.as_ref().is_some_and(|p| !p.is_ascii() || p.contains("http") || hexy(p) || p.len() > 40) {
            return Err(format!("{}: project {:?} is not a plain name", f.id, f.project));
        }
    }
    Ok(())
}

/// Builds `out/<version>/` (snapshot, manifest, diff). Publishing is `publish`.
pub fn build(o: &Opts) -> Result<Built, String> {
    let rules = Rules::from_toml(&std::fs::read_to_string(&o.rules).map_err(|e| format!("read {}: {e}", o.rules.display()))?)?;
    let raw = read_cards(&o.registry_db)?;
    if raw.branch != "main" && !o.any_branch {
        return Err(format!("the registry database was built from branch {:?}, not main (--any-branch for development)", raw.branch));
    }
    let mut links: Vec<(String, String, Kind, Option<String>, Option<String>)> = Vec::new();
    let mut families: HashMap<String, Vec<String>> = HashMap::new();
    for c in &raw.cards {
        for (k, kind, role, note) in card_links(c) {
            links.push((k, c.finding.id.clone(), kind, role, note));
        }
        if let Some(fam) = c.finding.family.clone().filter(|_| c.finding.copies > 1) {
            families.entry(fam).or_default().push(c.finding.id.clone());
        }
    }
    let findings: BTreeMap<String, Finding> = raw
        .cards
        .into_iter()
        .map(|mut c| {
            c.finding.project = c.finding.project.map(|p| rules.names.get(&p).cloned().unwrap_or_else(|| humanize(&p)));
            (c.finding.id.clone(), c.finding)
        })
        .collect();
    if let Some(path) = &o.families {
        let file = std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
        for (i, line) in BufReader::new(flate2::read::GzDecoder::new(file)).lines().enumerate() {
            let line = line.map_err(|e| format!("{}: {e}", path.display()))?;
            let (Some(h), Some(fam)) = line.split_once(',').map(|(a, b)| (Some(a), Some(b))).unwrap_or((None, None)) else { continue };
            if i == 0 && h == "code_hash" {
                continue;
            }
            let h = h.to_ascii_lowercase();
            if !is_hash(&h) {
                return Err(format!("{}:{}: {h:?} is not a code hash", path.display(), i + 1));
            }
            for id in families.get(fam.trim()).into_iter().flatten() {
                links.push((h.clone(), id.clone(), Kind::Runs, None, None));
            }
        }
    }
    if let Some(path) = &o.links {
        let text = std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        for (i, line) in text.lines().enumerate() {
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            let cols: Vec<&str> = line.split('\t').collect();
            let [addr, fid, note, evidence] = cols[..] else {
                return Err(format!("{}:{}: want address, finding, note, evidence (tab-separated)", path.display(), i + 1));
            };
            let addr = addr.to_ascii_lowercase();
            if !is_address(&addr) || !findings.contains_key(fid) || !note.is_ascii() || note.len() > 40 || evidence.trim().is_empty() {
                return Err(format!("{}:{}: bad row (address, a published finding, an ASCII note of at most 40 characters, evidence)", path.display(), i + 1));
            }
            links.push((addr, fid.into(), Kind::Component, None, Some(note.into())));
        }
    }

    // Resolve the rules once per distinct (kind, role, finding-side facts) and share identical variant sets.
    let mut sets: Vec<Vec<Variant>> = Vec::new();
    let mut set_of: HashMap<Vec<Variant>, usize> = HashMap::new();
    let mut memo: HashMap<String, Option<usize>> = HashMap::new();
    let mut relations: BTreeMap<String, Vec<Link>> = BTreeMap::new();
    for (key, fid, kind, role, note) in links {
        let f = &findings[&fid];
        let sig = Rules::facts(kind, role.as_deref(), f);
        let v = *memo.entry(sig).or_insert_with(|| {
            let vs = rules.variants(kind, role.as_deref(), f);
            if vs.is_empty() {
                return None;
            }
            Some(*set_of.entry(vs.clone()).or_insert_with(|| {
                sets.push(vs);
                sets.len() - 1
            }))
        });
        let Some(v) = v else { continue };
        let rel = Link { finding: fid, kind, role, note, v };
        let list = relations.entry(key).or_default();
        if !list.iter().any(|r| r.finding == rel.finding && r.kind == rel.kind) {
            list.push(rel);
        }
    }
    let used: BTreeSet<&String> = relations.values().flatten().map(|r| &r.finding).collect();
    let findings: BTreeMap<String, Finding> = findings.into_iter().filter(|(id, _)| used.contains(id)).collect();
    validate_texts(&rules, &findings)?;
    let index: HashMap<&String, usize> = findings.keys().enumerate().map(|(i, id)| (id, i)).collect();
    let relations: BTreeMap<String, Vec<Rel>> = relations
        .iter()
        .map(|(k, rs)| (k.clone(), rs.iter().map(|r| Rel { finding: index[&r.finding], kind: r.kind, role: r.role.clone(), note: r.note.clone(), v: r.v }).collect()))
        .collect();

    let snapshot = Snapshot {
        schema: SCHEMA,
        chain_id: 1,
        registry_commit: raw.commit.clone(),
        as_of: findings.values().filter_map(|f| f.as_of.clone()).max().unwrap_or_default(),
        changes: rules.changes.clone(),
        indicators: rules.indicators.clone(),
        templates: rules.templates.clone(),
        variants: sets,
        findings: findings.into_values().collect(),
        relations,
    };
    let bytes = serde_json::to_vec(&snapshot).map_err(|e| e.to_string())?;
    let sha = sha256_hex(&bytes);
    let version = sha[..16].to_string();

    let previous = crate::dataset::Dataset::load(&o.out.join("current"), None).ok();
    let serial = (o.now_secs as u64).max(previous.as_ref().map_or(0, |p| p.manifest.serial + 1));
    let mut counts = BTreeMap::new();
    counts.insert("findings".into(), snapshot.findings.len() as u64);
    counts.insert("keys".into(), snapshot.relations.len() as u64);
    counts.insert("variant_sets".into(), snapshot.variants.len() as u64);
    for k in [Kind::Contract, Kind::Runs, Kind::Party, Kind::Component] {
        counts.insert(format!("links.{}", k.as_str()), snapshot.relations.values().flatten().filter(|r| r.kind == k).count() as u64);
    }
    for role in ["signer", "owner", "member", "fixer"] {
        counts.insert(format!("party.{role}"), snapshot.relations.values().flatten().filter(|r| r.role.as_deref() == Some(role)).count() as u64);
    }
    let manifest = Manifest {
        schema: SCHEMA,
        version: version.clone(),
        serial,
        built_at: crate::rfc3339(o.now_secs),
        expires_at: crate::rfc3339(o.now_secs + EXPIRES_AFTER_SECS),
        chain_id: 1,
        registry_commit: raw.commit,
        registry_as_of: raw.as_of,
        layout: "snapshot".into(),
        snapshot: FileRef { path: format!("snapshot.{}.json", &sha[..16]), sha256: sha, bytes: bytes.len() as u64 },
        changes: snapshot.changes.clone(),
        counts,
    };
    let d = diff(previous.as_ref().map(|p| &p.snapshot), previous.as_ref().map(|p| p.manifest.version.clone()), &snapshot);

    std::fs::create_dir_all(&o.out).map_err(|e| e.to_string())?;
    let tmp = o.out.join(format!(".build-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    let w = |name: &str, b: &[u8]| std::fs::write(tmp.join(name), b).map_err(|e| format!("write {name}: {e}"));
    w(&manifest.snapshot.path, &bytes)?;
    w("manifest.json", &serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?)?;
    w("diff.json", &serde_json::to_vec_pretty(&d).map_err(|e| e.to_string())?)?;
    crate::dataset::Dataset::load(&tmp, None)?;
    let dest = o.out.join(&version);
    let _ = std::fs::remove_dir_all(&dest);
    std::fs::rename(&tmp, &dest).map_err(|e| e.to_string())?;
    Ok(Built { manifest, dir: dest, diff: d })
}

/// Signs `out/<version>/manifest.json` (when a key is given) and points `out/current` at it with one rename, so a
/// reader sees the old dataset or the new one. Refuses a dataset whose diff needs a person's look, unless `ack`.
pub fn publish(out: &Path, version: &str, key: Option<&Path>, ack: bool) -> Result<(), String> {
    let dir = out.join(version);
    crate::dataset::Dataset::load(&dir, None)?;
    if let Ok(d) = std::fs::read(dir.join("diff.json")) {
        let d: Diff = serde_json::from_slice(&d).map_err(|e| e.to_string())?;
        let why = d.needs_ack();
        if !why.is_empty() && !ack {
            return Err(format!("read {}/diff.json first ({}); then publish with --ack", dir.display(), why.join("; ")));
        }
    }
    if let Some(k) = key {
        let m = std::fs::read(dir.join("manifest.json")).map_err(|e| e.to_string())?;
        std::fs::write(dir.join("manifest.json.sig"), crate::sign::sign(k, &m)?).map_err(|e| e.to_string())?;
    }
    let link = out.join(format!(".current-{}", std::process::id()));
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(version, &link).map_err(|e| e.to_string())?;
    std::fs::rename(&link, out.join("current")).map_err(|e| e.to_string())
}
