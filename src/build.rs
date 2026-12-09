//! `pqready build`: the registry's SQLite copy (`tools/ingest.py`), the code-family map and the curated links in;
//! a snapshot, its manifest and a diff against the published dataset out, in `out/<serial>-<version>/`. Publishing is a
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
    /// Curated facts about cards the registry has no field for (`facts.tsv`).
    pub facts: Option<PathBuf>,
    /// Findings this repository keeps itself, for contracts the registry does not list (`curated/findings.sql`: the
    /// registry's database format, as SQL).
    pub curated: Option<PathBuf>,
    pub rules: PathBuf,
    pub out: PathBuf,
    /// Accept a registry database built from another branch than `main` (development only).
    pub any_branch: bool,
    pub now_secs: i64,
}

const EXPIRES_AFTER_SECS: i64 = 14 * 86400;
/// The canonical registry; a database imported from a fork or another branch is refused unless told otherwise.
const REGISTRY_REPO: &str = "https://github.com/ethereum/pq-chain-analysis";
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

/// "celer-network" -> "Celer Network"; "0xbow" stays.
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

/// Generic top-level domains a card's text could carry in a deployer-chosen name ("abc.com holders ..."); every
/// two-letter label (a country code) counts as well.
const TLDS: [&str; 52] = [
    "com", "org", "net", "gov", "edu", "info", "biz", "xyz", "finance", "app", "exchange", "cash", "eth", "network",
    "money", "lol", "vip", "club", "pro", "tech", "link", "site", "online", "top", "store", "shop", "bet", "game",
    "games", "fun", "art", "wtf", "nft", "dao", "crypto", "wallet", "bank", "capital", "trade", "market", "global",
    "world", "today", "space", "zone", "digital", "tokens", "coin", "dev", "page", "live", "social",
];

/// `name.tld` somewhere in the word, with a known top-level domain not followed by a letter or digit.
fn domain_like(w: &str) -> bool {
    let b = w.as_bytes();
    w.match_indices('.').any(|(i, _)| {
        let name = i > 0 && b[i - 1].is_ascii_alphanumeric();
        let end = b[i + 1..].iter().position(|c| !c.is_ascii_alphanumeric()).map_or(b.len(), |n| i + 1 + n);
        let label = w[i + 1..end].to_ascii_lowercase();
        name && ((label.len() == 2 && label.bytes().all(|c| c.is_ascii_alphabetic())) || TLDS.contains(&label.as_str()))
    })
}

/// A card's text as wallets may show it: no Markdown marks, ASCII only (common punctuation mapped), and every web
/// address or domain-like word (`name.tld`) masked, since names in card texts can come from deployers.
pub fn plain(s: &str) -> String {
    let ascii: String = s
        .chars()
        .filter_map(|c| match c {
            '`' | '*' => None,
            '\u{2018}' | '\u{2019}' => Some('\''),
            '\u{201c}' | '\u{201d}' => Some('"'),
            '\u{2013}' | '\u{2014}' => Some('-'),
            '\u{2026}' => Some('.'),
            c if c.is_ascii() => Some(c),
            _ => Some(' '),
        })
        .collect();
    ascii
        .split_whitespace()
        .map(|w| if w.contains("://") || domain_like(w) { "(name removed)".to_string() } else { w.to_string() })
        .collect::<Vec<_>>()
        .join(" ")
}

/// `w` in `s` as a whole word (an `s` plural allowed): "signer" is in "the claim signer" and "signers", not in
/// "setsigner". A word ending in a space or "0x" needs only its left edge.
fn word(s: &str, w: &str) -> bool {
    let b = s.as_bytes();
    s.match_indices(w).any(|(i, _)| {
        let j = i + w.len();
        let left = i == 0 || !b[i - 1].is_ascii_alphanumeric();
        let open = w.ends_with(' ') || w.ends_with("0x");
        let edge = |k: usize| k >= b.len() || !b[k].is_ascii_alphanumeric();
        left && (open || edge(j) || (b[j] == b's' && edge(j + 1)))
    })
}

/// The role of an account a card's check names, from the check's own words (whole words only), the function that
/// returned it (only to exclude, or for an owners list) and the pattern. `None` for parties that are not keys the
/// contract trusts or can be fixed by (senders, relayers, sample holders of replayed transactions) and for wording
/// we cannot place. A function name alone never makes a trusted key: `getRoleMember` returns admins too.
// ponytail: reads roles from wording, so a key whose check uses words outside these lists gets no link (`build`
// lists those findings; `facts.tsv` takes curated ones). A registry file naming each finding's parties replaces this.
pub fn party_role(says: &str, func: &str, pattern: &str) -> Option<&'static str> {
    let s = says.to_ascii_lowercase();
    let f = func.split('(').next().unwrap_or("").to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| word(&s, w));
    let trust = [
        "signer", "signing", "signature key", "validator", "guardian", "attester", "attestor", "oracle", "member", "committee", "kms", "verifier", "secret",
        "cosigner", "notary", "the key", "key 0x", "peer", "peers", "mpc key", "stored key", "server key",
    ];
    let excluded = ["sender", "relayer", "gas limit", "holder", "bundler", "tight", "caller", "recipient", "payee", "depositor", "user "];
    // The check's own words outrank the name of the function that returned the address.
    if pattern == "PQ-18" || has(&excluded) || (!has(&trust) && excluded.iter().any(|w| f.contains(w.trim()))) {
        return None;
    }
    // A key read from a past transaction, not from the contract's state: said as such.
    if s.contains("recovered in the latest signature check") {
        return Some("recent");
    }
    // An owner of another contract (a Safe's owner Safe, a manager) is not a key this contract trusts. The only
    // qualifiers the registry puts before an owner's number are these and ordinals (registry `d02272d`).
    if s.contains("owner safe") || s.contains("manager owner") {
        return None;
    }
    let owners = ["owner 0x", "owner 0", "owner 1", "owner 2", "owner 3", "owner 4", "owner 5", "owner 6", "owner 7", "owner 8", "owner 9", "owners", "first owner", "second owner", "third owner", "this owner"];
    // A function that lists owners names a wallet's owners on a wallet card only (a module's getOwners can return
    // its one recovery key).
    if owners.iter().any(|w| word(&s, w)) || (pattern == "PQ-12" && ["getowners", "owners", "ownersarr", "ownerat", "owneratindex"].contains(&f.as_str())) {
        return Some("owner");
    }
    if has(&trust) {
        return Some(if has(&["member", "committee", "peers"]) { "member" } else { "signer" });
    }
    // A check's "owner" or "admin" is a wallet owner on a wallet card; elsewhere it names someone the card does not
    // say the contract trusts (an admin comes from the card's own `admin` field; trusted owners are in facts.tsv).
    if pattern == "PQ-12" && has(&["owner"]) {
        return Some("owner");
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
    /// Everything the card says (sections, action, Reviewer notes, header): where a curated fact's words must be.
    text: String,
}

struct Raw {
    cards: Vec<Card>,
    commit: String,
    branch: String,
    repo_url: String,
    as_of: String,
}

fn open(db: &Path) -> Result<rusqlite::Connection, String> {
    rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| format!("open {}: {e}", db.display()))
}

fn read_cards(con: &rusqlite::Connection) -> Result<Raw, String> {
    let meta: HashMap<String, String> = {
        let mut st = con.prepare("SELECT key, value FROM meta").map_err(|e| e.to_string())?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?))).map_err(|e| e.to_string())?;
        rows.filter_map(Result::ok).collect()
    };
    let mut st = con
        .prepare(
            "SELECT f.id, f.title, f.level, f.severity, f.category, f.category_name, f.pattern, f.pattern_words,
                    f.what_happens, f.action, f.impact, f.address, f.project, f.name, f.family, f.copies, f.as_of,
                    f.evidence_level, f.admin, f.proxy_of, t.header, f.upgradeable, t.notes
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
        let pattern = g(6).unwrap_or_default();
        let i = issue(&id, &address);
        // ponytail: a fixed signer from the issue slug, or a PQ-12 wallet whose card says its code and settings
        // cannot change; a registry field ("who can replace the key") would replace both.
        let key_fixed = i.contains("fixed-signer")
            || (pattern == "PQ-12" && (i.contains("walletsimple") || (g(21).as_deref() == Some("no") && !i.contains("validator"))));
        let permit = has_permit(&g(1).unwrap_or_default(), &header);
        let finding = Finding {
            id: id.clone(),
            title: plain(&g(1).unwrap_or_default()),
            status: g(2).unwrap_or_default(),
            severity: g(3).unwrap_or_default(),
            depends_on: if category == "quantum-exposure" { vec![] } else { vec!["eip-8151".into()] },
            category,
            category_name: g(5).map(|s| plain(&s)),
            pattern,
            pattern_words: g(7).map(|s| plain(&s)),
            what_happens: g(8).map(|s| plain(&s)),
            team_action: g(9).map(|s| plain(&s)),
            impact: g(10),
            address,
            project: g(12),
            contract_name: g(13).map(|s| plain(&s)),
            family: g(14),
            copies: r.get::<_, Option<i64>>(15).ok().flatten().unwrap_or(1).max(1) as u64,
            token,
            permit,
            key_fixed,
            other_keys: false,
            other_exit: false,
            curated: false,
            as_of: g(16),
            evidence: Evidence {
                level: g(17),
                // A review that accepted the card; one that refuted an earlier version is no review of this one.
                reviews: header.get("reviews").and_then(Value::as_array).map_or(0, |a| a.iter().filter(|r| r.get("verdict").and_then(Value::as_str) == Some("confirmed")).count() as u32),
                by: by.into_iter().collect(),
            },
        };
        let text = [g(8), g(9), g(22), g(20)].into_iter().flatten().collect::<Vec<_>>().join("\n");
        cards.push(Card {
            text,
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
        repo_url: meta.get("repo_url").cloned().unwrap_or_default(),
        as_of: meta.get("committed_at").cloned().unwrap_or_default(),
    })
}

/// The card's issue: its id after `<name>-<first 8 hex of the address>-`.
fn issue<'a>(id: &'a str, address: &str) -> &'a str {
    let tag = format!("-{}-", &address[2..10]);
    id.find(&tag).map_or(id, |i| &id[i + tag.len()..])
}

/// A token: the card's issue is a permit (not a sale's or a claim's), or its checks read the contract's supply,
/// symbol or decimals, or look for a permit selector.
fn is_token(id: &str, address: &str, header: &Value) -> bool {
    let i = issue(id, address);
    // ponytail: words of the issue slug; a registry field for "is a token" would replace this.
    if i.contains("permit") && !i.contains("sale") && !i.contains("claim") {
        return true;
    }
    header.get("checks").and_then(Value::as_array).into_iter().flatten().any(|c| {
        let own = c.get("call").and_then(Value::as_str).is_some_and(|t| t.eq_ignore_ascii_case(address));
        let func = c.get("fn").and_then(Value::as_str).unwrap_or("").split('(').next().unwrap_or("");
        let has = c.get("has").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
        (own && matches!(func, "symbol" | "totalSupply" | "decimals")) || has == "d505accf" || has == "8fcbaf0c"
    })
}

/// The card's signed path is a token permit: its title says so, or a check finds a permit selector (EIP-2612 or
/// DAI's) or a `permit(` function in the verified source. A signed vote delegation or relayed call is not one.
fn has_permit(title: &str, header: &Value) -> bool {
    if word(&title.to_ascii_lowercase(), "permit") {
        return true;
    }
    header.get("checks").and_then(Value::as_array).into_iter().flatten().any(|c| {
        // `absent` is written as `true` or as "true".
        let present = !matches!(c.get("absent"), Some(Value::Bool(true))) && c.get("absent").and_then(Value::as_str) != Some("true");
        let sel = [c.get("has"), c.get("selector")].into_iter().flatten().filter_map(Value::as_str).any(|h| matches!(h.trim_start_matches("0x").to_ascii_lowercase().as_str(), "d505accf" | "8fcbaf0c"));
        let src = c.get("source").is_some() && c.get("has").and_then(Value::as_str).is_some_and(|h| {
            let h = h.to_ascii_lowercase();
            h.match_indices("permit").any(|(i, _)| (i == 0 || !h.as_bytes()[i - 1].is_ascii_alphanumeric()) && h[i + 6..].trim_start().starts_with('('))
        });
        present && (sel || src)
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
        Some("recent") => 3,
        _ => 4,
    };
    out.sort_by(|a, b| (&a.0, a.1, order(&a.2)).cmp(&(&b.0, b.1, order(&b.2))));
    out.dedup_by(|b, a| a.0 == b.0 && a.1 == b.1);
    out
}

/// The card names an account with no code other than its own contract (a check of kind `code`).
fn names_plain_key(c: &Card) -> bool {
    c.header.get("checks").and_then(Value::as_array).into_iter().flatten().any(|k| {
        k.get("code").and_then(Value::as_str).map(str::to_ascii_lowercase).is_some_and(|a| a != c.finding.address && is_address(&a) && !is_special(&a))
            && matches!(k.get("is").and_then(Value::as_str), Some("empty" | "delegation"))
    })
}

pub struct Built {
    pub manifest: Manifest,
    /// The release: `<serial>-<version>`, the directory under `out`.
    pub release: String,
    pub dir: PathBuf,
    pub diff: Diff,
    /// Things a person should know before publishing (cards a rule cannot reach as it should).
    pub warnings: Vec<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Default, Debug)]
pub struct Diff {
    pub against: Option<String>,
    pub keys_before: u64,
    pub keys_after: u64,
    /// Links (key, finding, kind) by the highest level they can reach: new, gone, or changed level. `diff.tsv` lists
    /// each one.
    pub added: BTreeMap<String, u64>,
    pub removed: BTreeMap<String, u64>,
    pub new_critical: Vec<String>,
    pub relevelled: u64,
    pub warning_or_above_before: u64,
    /// Project names that reach our sentences for the first time.
    pub names_added: Vec<String>,
    /// Templates whose words changed, appeared or went away.
    pub templates_changed: Vec<String>,
    /// Protocol changes whose status moved ("eip-8151: draft -> scheduled").
    pub changes_moved: Vec<String>,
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
        if !self.names_added.is_empty() {
            why.push(format!("{} project names appear in sentences for the first time", self.names_added.len()));
        }
        if !self.templates_changed.is_empty() {
            why.push(format!("the words of {} templates change", self.templates_changed.len()));
        }
        if !self.changes_moved.is_empty() {
            why.push(format!("a protocol change moved: {}", self.changes_moved.join(", ")));
        }
        why
    }
}

/// (key, finding, kind) -> (highest level, project) of every link.
fn peaks(s: &Snapshot) -> BTreeMap<(String, String, &'static str), (String, String)> {
    let mut m = BTreeMap::new();
    for (k, rels) in &s.relations {
        for r in rels {
            let top = s.variants[r.v].iter().map(|v| v.level.as_str()).min_by_key(|l| rank(&LEVELS, l)).unwrap_or("info");
            let f = &s.findings[r.finding];
            m.insert((k.clone(), f.id.clone(), r.kind.as_str()), (top.to_string(), f.project.clone().unwrap_or_default()));
        }
    }
    m
}

/// What changes for users between two snapshots, with one TSV line per changed link.
pub fn diff(old: Option<&Snapshot>, old_version: Option<String>, new: &Snapshot) -> (Diff, String) {
    let (a, b) = (old.map(peaks).unwrap_or_default(), peaks(new));
    let mut d = Diff {
        against: old_version,
        keys_before: old.map_or(0, |s| s.relations.len() as u64),
        keys_after: new.relations.len() as u64,
        warning_or_above_before: a.values().filter(|(l, _)| l != "info").count() as u64,
        ..Default::default()
    };
    let mut tsv = String::from("change\tkey\tfinding\tkind\tproject\tbefore\tafter\n");
    let mut line = |c: &str, (k, f, kind): &(String, String, &str), p: &str, o: &str, n: &str| tsv.push_str(&format!("{c}\t{k}\t{f}\t{kind}\t{p}\t{o}\t{n}\n"));
    for (k, (l, p)) in &b {
        match a.get(k) {
            None => {
                *d.added.entry(l.clone()).or_default() += 1;
                if l == "critical" {
                    d.new_critical.push(format!("{} {}", k.0, k.1));
                }
                line("added", k, p, "", l);
            }
            Some((o, _)) if o != l => {
                d.relevelled += 1;
                if l == "critical" {
                    d.new_critical.push(format!("{} {}", k.0, k.1));
                }
                line("relevelled", k, p, o, l);
            }
            _ => {}
        }
    }
    for (k, (l, p)) in &a {
        if !b.contains_key(k) {
            *d.removed.entry(l.clone()).or_default() += 1;
            line("removed", k, p, l, "");
        }
    }
    let names = |s: Option<&Snapshot>| -> BTreeSet<String> { s.into_iter().flat_map(|s| s.findings.iter().filter_map(|f| f.project.clone())).collect() };
    d.names_added = names(Some(new)).difference(&names(old)).cloned().collect();
    let empty = BTreeMap::new();
    let (ta, tb) = (old.map_or(&empty, |s| &s.templates), &new.templates);
    d.templates_changed = ta.keys().chain(tb.keys()).filter(|k| ta.get(*k) != tb.get(*k)).cloned().collect::<BTreeSet<_>>().into_iter().collect();
    for (name, c) in &new.changes {
        let before = old.and_then(|s| s.changes.get(name)).map_or("none", |c| c.status.as_str());
        if before != c.status {
            d.changes_moved.push(format!("{name}: {before} -> {}", c.status));
        }
    }
    (d, tsv)
}

/// Every template, folded or not, stays within the limits with the longest values the snapshot can give it.
fn validate_texts(rules: &Rules, findings: &BTreeMap<String, Finding>) -> Result<(), String> {
    let name = findings.values().filter_map(|f| f.project.clone()).max_by_key(|s| s.chars().count()).unwrap_or_default();
    let category = crate::compose::CATEGORY_WORDS.iter().map(|(_, w)| *w).max_by_key(|w| w.len()).unwrap_or("");
    let a = "0x1234567890123456789012345678901234567890";
    let params = crate::compose::params_for(&name, a, a, Some("member"), Some(&"n".repeat(40)), category, "2026-11-18", 999);
    for (id, t) in &rules.templates {
        for count in [1, 2] {
            let (h, b, a) = crate::rules::render(t, &params, count);
            for ((field, max), text) in LIMITS.iter().zip([&h, &b, &a]) {
                if text.chars().count() > *max {
                    return Err(format!("template {id}: {field} reaches {} characters with the longest values (limit {max}): {text}", text.chars().count()));
                }
            }
        }
    }
    for f in findings.values() {
        let hexy = |p: &str| p.match_indices("0x").any(|(i, _)| p[i + 2..].chars().take(8).filter(char::is_ascii_hexdigit).count() == 8);
        if f.project.as_ref().is_some_and(|p| !p.is_ascii() || p.contains("http") || hexy(p) || p.len() > 40 || plain(p) != *p) {
            return Err(format!("{}: project {:?} is not a plain name", f.id, f.project));
        }
    }
    Ok(())
}

/// The serial a new release gets: after every release under `out` and not before `now`.
/// The release with the highest serial under `out`, as (serial, directory name).
fn newest_release(out: &Path) -> Option<(u64, String)> {
    std::fs::read_dir(out)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|d| {
            let name = d.file_name().to_string_lossy().into_owned();
            Some((name.split_once('-')?.0.parse::<u64>().ok()?, name))
        })
        .max()
}

/// The name of the newest release under `out`: what `publish` takes when none is named.
pub fn newest(out: &Path) -> Option<String> {
    newest_release(out).map(|(_, name)| name)
}

fn next_serial(out: &Path, now: i64) -> u64 {
    (now as u64).max(newest_release(out).map_or(0, |(serial, _)| serial) + 1)
}

/// Writes a release directory `out/<serial>-<version>` (never over an existing one) with one rename.
fn write_release(out: &Path, manifest: &Manifest, snapshot: &[u8], extra: &[(&str, Vec<u8>)]) -> Result<(String, PathBuf), String> {
    let release = format!("{}-{}", manifest.serial, manifest.version);
    let dest = out.join(&release);
    if dest.exists() {
        return Err(format!("{} exists; a release is never rewritten", dest.display()));
    }
    std::fs::create_dir_all(out).map_err(|e| e.to_string())?;
    let tmp = out.join(format!(".build-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).map_err(|e| e.to_string())?;
    let w = |name: &str, b: &[u8]| std::fs::write(tmp.join(name), b).map_err(|e| format!("write {name}: {e}"));
    w(&manifest.snapshot.path, snapshot)?;
    w("manifest.json", &serde_json::to_vec_pretty(manifest).map_err(|e| e.to_string())?)?;
    for (name, b) in extra {
        w(name, b)?;
    }
    crate::dataset::Dataset::load(&tmp, None)?;
    std::fs::rename(&tmp, &dest).map_err(|e| e.to_string())?;
    Ok((release, dest))
}

/// Builds a release `out/<serial>-<version>/` (snapshot, manifest, diff against what `current` serves). Publishing
/// is `publish`.
pub fn build(o: &Opts) -> Result<Built, String> {
    let read = |p: &Path| std::fs::read(p).map_err(|e| format!("read {}: {e}", p.display()));
    let rules_bytes = read(&o.rules)?;
    let rules = Rules::from_toml(std::str::from_utf8(&rules_bytes).map_err(|e| e.to_string())?)?;
    let mut raw = read_cards(&open(&o.registry_db)?)?;
    if (raw.branch != "main" || raw.repo_url.trim_end_matches(".git") != REGISTRY_REPO) && !o.any_branch {
        return Err(format!("the registry database was built from {} branch {:?}, not {REGISTRY_REPO} main (--any-branch for development)", raw.repo_url, raw.branch));
    }
    let mut inputs = BTreeMap::new();
    inputs.insert("rules_version".to_string(), rules.version.clone());
    inputs.insert("rules_sha256".to_string(), sha256_hex(&rules_bytes));
    let mut warnings = Vec::new();
    if let Some(path) = &o.curated {
        let sql = read(path)?;
        inputs.insert("curated_sha256".to_string(), sha256_hex(&sql));
        let at = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
        let con = rusqlite::Connection::open_in_memory().map_err(|e| at(&e))?;
        con.execute_batch(std::str::from_utf8(&sql).map_err(|e| at(&e))?).map_err(|e| at(&e))?;
        for mut c in read_cards(&con).map_err(|e| at(&e))?.cards {
            if raw.cards.iter().any(|r| r.finding.id == c.finding.id) {
                warnings.push(format!("{}: the registry lists {} again; its curated copy is unused", path.display(), c.finding.id));
                continue;
            }
            c.finding.curated = true;
            raw.cards.push(c);
        }
    }
    let mut links: Vec<(String, String, Kind, Option<String>, Option<String>)> = Vec::new();
    let mut families: HashMap<String, Vec<String>> = HashMap::new();
    let texts: HashMap<String, String> = raw.cards.iter().map(|c| (c.finding.id.clone(), c.text.clone())).collect();
    // PQ-17 cards that name a key with no code and link no key they trust: those keys hear nothing.
    let mut unplaced: BTreeSet<String> = BTreeSet::new();
    for c in &raw.cards {
        let cl = card_links(c);
        if c.finding.pattern == "PQ-17" && !cl.iter().any(|l| l.1 == Kind::Party && l.2.as_deref() != Some("fixer")) && names_plain_key(c) {
            unplaced.insert(c.finding.id.clone());
        }
        for (k, kind, role, note) in cl {
            links.push((k, c.finding.id.clone(), kind, role, note));
        }
        if let Some(fam) = c.finding.family.clone().filter(|_| c.finding.copies > 1) {
            families.entry(fam).or_default().push(c.finding.id.clone());
        }
    }
    let mut findings: BTreeMap<String, Finding> = raw
        .cards
        .into_iter()
        .map(|mut c| {
            c.finding.project = c.finding.project.map(|p| rules.names.get(&p).cloned().unwrap_or_else(|| humanize(&p)));
            (c.finding.id.clone(), c.finding)
        })
        .collect();
    let mut curated: Vec<(String, String, Kind, Option<String>, Option<String>)> = Vec::new();
    if let Some(path) = &o.facts {
        let bytes = read(path)?;
        inputs.insert("facts_sha256".to_string(), sha256_hex(&bytes));
        let text = String::from_utf8(bytes).map_err(|e| format!("{}: {e}", path.display()))?;
        for (i, line) in text.lines().enumerate() {
            if line.trim().is_empty() || line.starts_with('#') {
                continue;
            }
            let at = format!("{}:{}", path.display(), i + 1);
            let cols: Vec<&str> = line.split('\t').collect();
            let [fid, fact, evidence] = cols[..] else {
                return Err(format!("{at}: want a finding id, a fact and the card's words (tab-separated)"));
            };
            let Some(f) = findings.get_mut(fid) else {
                warnings.push(format!("{at}: {fid} is not a published card; the fact is unused"));
                continue;
            };
            // The card's own words, verbatim: a fact whose words leave the card stops the build.
            if evidence.trim().len() < 20 || !texts.get(fid).is_some_and(|t| t.contains(evidence)) {
                return Err(format!("{at}: the card {fid} does not say {evidence:?}"));
            }
            match fact.split(':').collect::<Vec<_>>()[..] {
                ["other_keys"] => f.other_keys = true,
                ["other_exit"] => f.other_exit = true,
                ["party", role @ ("signer" | "owner" | "member"), addr] if is_address(addr) && addr == addr.to_ascii_lowercase() => {
                    curated.push((addr.to_string(), fid.to_string(), Kind::Party, Some(role.to_string()), None));
                    unplaced.remove(fid);
                }
                _ => return Err(format!("{at}: unknown fact {fact:?} (other_keys, other_exit, party:<signer|owner|member>:<address>)")),
            }
        }
    }
    // A curated party outranks what the classifier read (an admin's `fixer` link on the same card, say).
    links.splice(0..0, curated);
    if !unplaced.is_empty() {
        warnings.push(format!(
            "{} PQ-17 cards name an account with no code and link no key they trust, so no key hears about them (facts.tsv party rows): {}",
            unplaced.len(),
            unplaced.iter().cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    if let Some(path) = &o.families {
        inputs.insert("families_sha256".to_string(), sha256_hex(&read(path)?));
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
        let bytes = read(path)?;
        inputs.insert("links_sha256".to_string(), sha256_hex(&bytes));
        let text = String::from_utf8(bytes).map_err(|e| format!("{}: {e}", path.display()))?;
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
        // A code hash is only ever looked up for the account itself: keep the links that can speak there.
        if is_hash(&key) && !sets[v].iter().any(|x| x.contexts.iter().any(|c| c == "self" || c == "delegate")) {
            continue;
        }
        let rel = Link { finding: fid, kind, role, note, v };
        let list = relations.entry(key).or_default();
        if !list.iter().any(|r| r.finding == rel.finding && r.kind == rel.kind) {
            list.push(rel);
        }
    }
    let used: BTreeSet<&String> = relations.values().flatten().map(|r| &r.finding).collect();
    let findings: BTreeMap<String, Finding> = findings.into_iter().filter(|(id, _)| used.contains(id)).collect();
    validate_texts(&rules, &findings)?;
    let relied_on: BTreeSet<&String> = relations.values().flatten().filter(|r| r.kind == Kind::Component).map(|r| &r.finding).collect();
    warnings.extend(
        findings
            .values()
            .filter(|f| f.category == "quantum-exposure" && f.severity == "CRITICAL" && f.impact.as_deref() == Some("funds-loss") && !relied_on.contains(&f.id))
            .map(|f| format!("{}: no contract that relies on it is linked (links.tsv), so a deposit there is not flagged", f.id)),
    );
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
    let mut counts = BTreeMap::new();
    counts.insert("findings".into(), snapshot.findings.len() as u64);
    counts.insert("keys".into(), snapshot.relations.len() as u64);
    counts.insert("variant_sets".into(), snapshot.variants.len() as u64);
    for k in [Kind::Contract, Kind::Runs, Kind::Party, Kind::Component] {
        counts.insert(format!("links.{}", k.as_str()), snapshot.relations.values().flatten().filter(|r| r.kind == k).count() as u64);
    }
    for role in ["signer", "owner", "member", "recent", "fixer"] {
        counts.insert(format!("party.{role}"), snapshot.relations.values().flatten().filter(|r| r.role.as_deref() == Some(role)).count() as u64);
    }
    let manifest = Manifest {
        schema: SCHEMA,
        version: version.clone(),
        serial: next_serial(&o.out, o.now_secs),
        built_at: crate::rfc3339(o.now_secs),
        expires_at: crate::rfc3339(o.now_secs + EXPIRES_AFTER_SECS),
        chain_id: 1,
        registry_commit: raw.commit,
        registry_as_of: raw.as_of,
        layout: "snapshot".into(),
        snapshot: FileRef { path: format!("snapshot.{}.json", &sha[..16]), sha256: sha, bytes: bytes.len() as u64 },
        changes: snapshot.changes.clone(),
        counts,
        inputs,
    };
    let (d, tsv) = diff(previous.as_ref().map(|p| &p.snapshot), previous.as_ref().map(|p| p.manifest.version.clone()), &snapshot);
    let extra = [("diff.json", serde_json::to_vec_pretty(&d).map_err(|e| e.to_string())?), ("diff.tsv", tsv.into_bytes())];
    let (release, dir) = write_release(&o.out, &manifest, &bytes, &extra)?;
    Ok(Built { manifest, release, dir, diff: d, warnings })
}

/// A new release of an existing release's snapshot: a new serial and a new expiry, nothing else. This is how a
/// dataset is kept alive when nothing changed, and how a rollback reaches clients that already saw a later serial.
pub fn reissue(out: &Path, from: &str, now: i64) -> Result<String, String> {
    let old = crate::dataset::Dataset::load(&out.join(from), None)?;
    let bytes = std::fs::read(old.dir.join(&old.manifest.snapshot.path)).map_err(|e| e.to_string())?;
    let manifest = Manifest { serial: next_serial(out, now), built_at: crate::rfc3339(now), expires_at: crate::rfc3339(now + EXPIRES_AFTER_SECS), ..old.manifest };
    Ok(write_release(out, &manifest, &bytes, &[])?.0)
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct Signature {
    pub key: String,
    pub sig: String,
}

/// The one file a client fetches to learn the current release: the manifest's exact text and its signatures (more
/// than one while a key is rotated).
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Envelope {
    pub manifest: String,
    pub sigs: Vec<Signature>,
}

pub fn envelope(manifest: &[u8], sigs: &[(String, String)]) -> Result<Vec<u8>, String> {
    let manifest = std::str::from_utf8(manifest).map_err(|_| "manifest.json is not UTF-8")?.to_string();
    let sigs = sigs.iter().map(|(key, sig)| Signature { key: key.clone(), sig: sig.clone() }).collect();
    serde_json::to_vec(&Envelope { manifest, sigs }).map_err(|e| e.to_string())
}

/// A release needs this much life left to be published: clients refuse an expired one.
const MIN_LIFE_SECS: i64 = 3 * 86400;
/// No release may claim more life than this (the SDK refuses more than 30 days too).
const MAX_LIFE_SECS: i64 = 30 * 86400;

pub struct PublishOpts<'a> {
    pub release: &'a str,
    /// Keys that sign (more than one while rotating). None only with `unsigned`.
    pub keys: &'a [PathBuf],
    /// Hex public keys wallets pin (comma-separated): the release must verify with one of them.
    pub pubkeys: Option<&'a str>,
    pub ack: bool,
    /// Development: publish without a signature.
    pub unsigned: bool,
    /// Tests and fixtures: skip the checks against the real clock (expiring within three days, built in the
    /// future, claiming more than 30 days).
    pub allow_stale: bool,
}

/// Signs `out/<release>/manifest.json`, checks it against the pinned keys, and points `out/current` at it with one
/// rename, so a reader sees the old dataset or the new one. Refuses what a pinning client would refuse (no
/// signature, an expired or nearly expired release, a serial not above the published one: reissue it) and a diff
/// against what is published now that needs a person's look, unless `ack`.
pub fn publish(out: &Path, o: &PublishOpts) -> Result<Diff, String> {
    let release = o.release;
    let dir = out.join(release);
    let ds = crate::dataset::Dataset::load(&dir, None)?;
    if o.keys.is_empty() && !o.unsigned {
        return Err("publish needs --sign-key (or --unsigned, for development)".into());
    }
    let pubkeys = match (o.keys.is_empty(), o.pubkeys) {
        (false, None) => return Err("--sign-key needs --pubkey: the keys wallets pin, which the release must verify with".into()),
        (_, p) => p,
    };
    let now = crate::real_now_secs();
    if !o.allow_stale && ds.manifest.expires_at < crate::rfc3339(now + MIN_LIFE_SECS) {
        return Err(format!("{release} expires at {}, within three days: reissue it", ds.manifest.expires_at));
    }
    if !o.allow_stale && (ds.manifest.built_at > crate::rfc3339(now + 3600) || ds.manifest.expires_at > crate::rfc3339(now + MAX_LIFE_SECS)) {
        return Err(format!("{release} was built at {} and expires at {}: not by this clock (a wrong clock or SOURCE_DATE_EPOCH)", ds.manifest.built_at, ds.manifest.expires_at));
    }
    let live = crate::dataset::Dataset::load(&out.join("current"), None).ok();
    if let Some(l) = &live {
        if ds.manifest.serial <= l.manifest.serial {
            return Err(format!("{release} has serial {}, not above the published {}: `pqready reissue --release {release}` makes a new one", ds.manifest.serial, l.manifest.serial));
        }
    }
    let (d, tsv) = diff(live.as_ref().map(|l| &l.snapshot), live.as_ref().map(|l| l.manifest.version.clone()), &ds.snapshot);
    std::fs::write(dir.join("diff.json"), serde_json::to_vec_pretty(&d).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    std::fs::write(dir.join("diff.tsv"), tsv).map_err(|e| e.to_string())?;
    let why = d.needs_ack();
    if !why.is_empty() && !o.ack {
        return Err(format!("read {0}/diff.json and {0}/diff.tsv first ({1}); then publish with --ack", dir.display(), why.join("; ")));
    }
    let mut sigs = Vec::new();
    for k in o.keys {
        let sig = String::from_utf8(crate::sign::sign(k, &ds.manifest_bytes)?).map_err(|e| e.to_string())?;
        sigs.push((crate::sign::public_key(k)?, sig));
    }
    if let Some(pks) = pubkeys {
        let pinned: Vec<&str> = pks.split(',').map(str::trim).filter(|k| !k.is_empty()).collect();
        if !sigs.iter().any(|(_, sig)| pinned.iter().any(|k| crate::sign::verify(k, &ds.manifest_bytes, sig.as_bytes()).is_ok())) {
            return Err("the release does not verify with any key wallets pin".into());
        }
    }
    std::fs::write(dir.join("manifest.signed.json"), envelope(&ds.manifest_bytes, &sigs)?).map_err(|e| e.to_string())?;
    let link = out.join(format!(".current-{}", std::process::id()));
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(release, &link).map_err(|e| e.to_string())?;
    std::fs::rename(&link, out.join("current")).map_err(|e| e.to_string())?;
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::{party_role, plain};

    #[test]
    fn roles_come_from_whole_words_of_the_check_never_from_a_function_name() {
        let role = "getRoleMember(bytes32,uint256)(address)";
        let cases = [
            // An admin comes from the card's `admin` field only: a check's "admin" or "owner" is no role here.
            ("the admin account has no code", role, "PQ-19", None),
            ("the admin is a plain account", role, "PQ-17", None),
            ("the role admin is an account without code", role, "PQ-17", None),
            ("the owner is an account with no code", role, "PQ-14", None),
            ("the owner is an account without code, so it can call setSigner", "owner()(address)", "PQ-17", None),
            ("the owner is an account without code, so a live key can call setSigner", "owner()(address)", "PQ-17", None),
            ("that domain is owned by the account that sent the transaction", "", "PQ-19", None),
            ("the signer key is a plain account today", role, "PQ-17", Some("signer")),
            ("the platform signer's account has no code at the block", role, "PQ-17", Some("signer")),
            ("the claim signer is an account without code", "claimSigner()(address)", "PQ-17", Some("signer")),
            ("validator 0x666ee8bd69bc7f09f1f596b257407704d38ffe37 is an account without code", "", "PQ-17", Some("signer")),
            ("committee member 3 has no code", "", "PQ-17", Some("member")),
            ("the guardian key's account has no code", "", "PQ-17", Some("signer")),
            // The check's words outrank the getter's name.
            ("the signer it keeps in storage is a plain account", "relayer()(address)", "PQ-17", Some("signer")),
            ("all three signers are plain accounts", "", "PQ-17", Some("signer")),
            ("owner 0x24bbc568 has no code", "getOwners()(address[])", "PQ-12", Some("owner")),
            // An owner by number is the contract's own; the owners of a manager or of an owner Safe are not keys this
            // contract trusts.
            ("owner 0x26a688a1d9c0a8b4f0d5c9b9b6a6a1c6b5a42894 has no code at the block", "", "PQ-17", Some("owner")),
            ("manager owner 1 has no code", "", "PQ-17", None),
            ("an owner of the owner Safe has no code", "getOwners()(address[])", "PQ-12", None),
            ("the address recovered in the latest signature check on record has no code", "", "PQ-17", Some("recent")),
            ("the relayer has no code", "", "PQ-17", None),
            ("a sample holder has no code", "", "PQ-19", None),
        ];
        for (says, func, pattern, want) in cases {
            assert_eq!(party_role(says, func, pattern), want, "{says} / {func}");
        }
    }

    #[test]
    fn card_texts_lose_web_addresses_and_non_ascii() {
        assert_eq!(plain("abc.com holders whose accounts take real code lose"), "(name removed) holders whose accounts take real code lose");
        assert_eq!(plain("Fair.xyz mint signer key"), "(name removed) mint signer key");
        assert_eq!(plain("see https://x.io/a, then `call`"), "see (name removed) then call");
        assert_eq!(plain("DEx.top's admin submits trades"), "(name removed) admin submits trades");
        assert_eq!(plain("Alien.gov and Token.Store and Identity.MD"), "(name removed) and (name removed) and (name removed)");
        assert_eq!(plain("BETH.spendCoin calls spendVerifier.verifyProof (e.g. v1.0)"), "BETH.spendCoin calls spendVerifier.verifyProof (e.g. v1.0)");
        assert_eq!(plain("it\u{2019}s \u{201c}fixed\u{201d} \u{2013} caf\u{e9}"), "it's \"fixed\" - caf");
    }
}
