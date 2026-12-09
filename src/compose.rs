//! From a request to a report: the subjects to look up and in which context, the variant each link falls in, one
//! alert per finding, folded and ordered. `sdk/src/lookup.ts` is the same procedure; `spec/vectors.json` keeps
//! the two equal.

use crate::build::{is_address, is_hash, sha256_hex};
use crate::model::*;
use crate::rules::{rank, render, INTENTS, LEVELS, STATES};
use std::collections::{BTreeMap, HashMap};

const SEVERITY: [&str; 5] = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"];
/// Which context speaks for a finding matched twice at one level: the delegate's wording names the logic itself.
const PREFERENCE: [&str; 7] = ["delegate", "self", "new_delegate", "target", "verifying", "approved", "holding"];
/// Most subjects one request may ask about.
pub const MAX_SUBJECTS: usize = 200;

struct Subject {
    context: &'static str,
    via: Option<&'static str>,
    key: String,
}

/// Selector -> (argument index, role) of the address arguments a user should know about.
fn decoded_args(selector: &[u8]) -> &'static [(usize, &'static str)] {
    match selector {
        [0x09, 0x5e, 0xa7, 0xb3] => &[(0, "spender")],                    // approve(address,uint256)
        [0x39, 0x50, 0x93, 0x51] => &[(0, "spender")],                    // increaseAllowance(address,uint256)
        [0xa2, 0x2c, 0xb4, 0x65] => &[(0, "operator")],                   // setApprovalForAll(address,bool)
        [0xa9, 0x05, 0x9c, 0xbb] => &[(0, "recipient")],                  // transfer(address,uint256)
        [0x23, 0xb8, 0x72, 0xdd] => &[(1, "recipient")],                  // transferFrom(address,address,uint256)
        [0x42, 0x84, 0x2e, 0x0e] | [0xb8, 0x8d, 0x4f, 0xde] => &[(1, "recipient")], // safeTransferFrom (ERC-721)
        [0xf2, 0x42, 0x43, 0x2a] => &[(1, "recipient")],                  // safeTransferFrom (ERC-1155)
        [0x87, 0x51, 0x7c, 0x45] => &[(1, "spender")],                    // Permit2 approve(address,address,uint160,uint48)
        _ => &[],
    }
}

fn hex_bytes(s: &str) -> Option<Vec<u8>> {
    let h = s.strip_prefix("0x")?;
    if h.len() % 2 != 0 || !h.is_ascii() {
        return None;
    }
    (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).ok()).collect()
}

pub fn address_args(data: &str) -> Vec<(&'static str, String)> {
    let Some(b) = hex_bytes(&data.to_ascii_lowercase()) else { return vec![] };
    if b.len() < 4 {
        return vec![];
    }
    decoded_args(&b[..4])
        .iter()
        .filter_map(|(i, role)| {
            let w = b.get(4 + i * 32..4 + (i + 1) * 32)?;
            if w[..12].iter().any(|x| *x != 0) {
                return None;
            }
            Some((*role, format!("0x{}", w[12..].iter().map(|x| format!("{x:02x}")).collect::<String>())))
        })
        .collect()
}

pub fn short(a: &str) -> String {
    if a.len() > 13 {
        format!("{}...{}", &a[..6], &a[a.len() - 4..])
    } else {
        a.to_string()
    }
}

/// At most `n` characters, the last three dots when cut.
pub fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n - 3).collect::<String>() + "..."
    }
}

fn role_word(r: Option<&str>) -> &'static str {
    match r {
        Some("signer") => "signer",
        Some("owner") => "owner",
        Some("member") => "committee member",
        Some("recent") => "signer",
        Some("fixer") => "admin",
        _ => "key",
    }
}

/// `{category}` in our words, never the card's.
pub const CATEGORY_WORDS: [(&str, &str); 4] = [
    ("quantum-exposure", "quantum exposure"),
    ("breaks-at-activation", "would break if EIP-8151 activates"),
    ("voided-by-migration", "signatures it checks could be voided"),
    ("migration-notice", "a key it trusts must be replaced before it is turned off"),
];

pub fn category_words(c: &str) -> &'static str {
    CATEGORY_WORDS.iter().find(|(k, _)| *k == c).map_or("registry finding", |(_, w)| w)
}

/// The parameters a template may use, all of them safe: a humanised project slug, short addresses, fixed words.
#[allow(clippy::too_many_arguments)]
pub fn params_for(project: &str, contract: &str, key: &str, role: Option<&str>, note: Option<&str>, category: &str, date: &str, count: usize) -> BTreeMap<String, String> {
    let name = if project.is_empty() { "the contract".to_string() } else { clip(project, 32) };
    let cap = if project.is_empty() { "The contract".to_string() } else { name.clone() };
    BTreeMap::from([
        ("name".to_string(), name),
        ("Name".to_string(), cap),
        ("contract".to_string(), short(contract)),
        // A code hash is not an address: say what it is.
        ("key".to_string(), if is_hash(key) { "the code of a listed contract".to_string() } else { short(key) }),
        ("role".to_string(), role_word(role).to_string()),
        ("a_role".to_string(), format!("{} {}", if role_word(role).starts_with(['a', 'e', 'i', 'o', 'u']) { "an" } else { "a" }, role_word(role))),
        ("note".to_string(), note.unwrap_or("dependency").to_string()),
        ("category".to_string(), category.to_string()),
        ("date".to_string(), date.to_string()),
        ("count".to_string(), count.to_string()),
    ])
}

/// The account's state (and its delegate, when its code names one), from what the request says.
pub fn account_state(a: &Account, indicators: &[Indicator]) -> Result<(&'static str, Option<String>), String> {
    if let Some(s) = &a.state {
        let s = STATES.iter().find(|x| **x == s.as_str()).ok_or_else(|| format!("account.state: {s:?} is not one of {STATES:?}"))?;
        return Ok((s, a.delegate.clone()));
    }
    if let Some(code) = &a.code {
        let c = code.to_ascii_lowercase();
        if hex_bytes(&c).is_none() {
            return Err("account.code: not 0x-prefixed hex".into());
        }
        if c == "0x" {
            return Ok(("eoa", None));
        }
        for ind in indicators {
            if c.starts_with(&ind.prefix) && (c.len() - 2) / 2 == ind.len {
                let st = STATES.iter().find(|x| **x == ind.state.as_str()).ok_or("indicator with an unknown state")?;
                let d = (ind.delegate && c.len() >= 48).then(|| format!("0x{}", &c[8..48]));
                return Ok((st, a.delegate.clone().or(d)));
            }
        }
        return Ok(("contract", a.delegate.clone()));
    }
    Ok(if a.delegate.is_some() { ("delegated", a.delegate.clone()) } else { ("unknown", None) })
}

fn intent_of(req: &CheckRequest) -> Result<&'static str, String> {
    match req.intent.as_deref() {
        None if req.tx.is_some() => Ok("transact"),
        None if req.typed_data.is_some() => Ok("sign"),
        None => Ok("view"),
        Some(i) => INTENTS.iter().find(|x| **x == i).copied().ok_or_else(|| format!("intent: {i:?} is not one of {INTENTS:?}")),
    }
}

/// The subjects of a request, and how many optional ones (holdings, approvals, a signature's spenders) were left
/// out because they are not addresses.
fn subjects(req: &CheckRequest, state: &str, delegate: Option<&str>, intent: &str) -> Result<(Vec<Subject>, u32), String> {
    let mut skipped = 0;
    let mut optional = |out: &mut Vec<Subject>, context: &'static str, via: Option<&'static str>, v: &serde_json::Value| {
        match v.as_str().map(str::to_ascii_lowercase).filter(|v| is_address(v)) {
            Some(key) => out.push(Subject { context, via, key }),
            None => skipped += 1,
        }
    };
    let addr = |field: &str, v: &str| -> Result<String, String> {
        let v = v.to_ascii_lowercase();
        if is_address(&v) { Ok(v) } else { Err(format!("{field}: {v:?} is not a 0x-prefixed 20-byte address")) }
    };
    let mut out = vec![Subject { context: "self", via: None, key: addr("account.address", &req.account.address)? }];
    // What the account runs: its delegate's code for a delegated or key-off account, else its own.
    let runs_ctx = if matches!(state, "delegated" | "key-off") { "delegate" } else { "self" };
    let destination = req.migration.as_ref().filter(|m| m.delegate.is_some() && intent == "migrate");
    if let Some(m) = destination {
        out.push(Subject { context: "delegate", via: None, key: addr("migration.delegate", m.delegate.as_deref().unwrap_or(""))? });
        for r in &m.running {
            out.push(Subject { context: "delegate", via: None, key: addr("migration.running[]", r)? });
        }
        for h in &m.code_hashes {
            let h = h.to_ascii_lowercase();
            if !is_hash(&h) {
                return Err(format!("migration.code_hashes[]: {h:?} is not a 32-byte hash"));
            }
            out.push(Subject { context: "delegate", via: None, key: h });
        }
    } else {
        if let Some(d) = delegate {
            out.push(Subject { context: "delegate", via: None, key: addr("account.delegate", d)? });
        }
        for r in &req.account.running {
            out.push(Subject { context: runs_ctx, via: None, key: addr("account.running[]", r)? });
        }
        for h in &req.account.code_hashes {
            let h = h.to_ascii_lowercase();
            if !is_hash(&h) {
                return Err(format!("account.code_hashes[]: {h:?} is not a 32-byte hash"));
            }
            out.push(Subject { context: runs_ctx, via: None, key: h });
        }
    }
    if let Some(tx) = &req.tx {
        if let Some(to) = &tx.to {
            out.push(Subject { context: "target", via: Some("to"), key: addr("tx.to", to)? });
        }
        if let Some(data) = &tx.data {
            if hex_bytes(&data.to_ascii_lowercase()).is_none() {
                return Err("tx.data: not 0x-prefixed hex".into());
            }
            for (via, a) in address_args(data) {
                let context = if matches!(via, "spender" | "operator") { "approved" } else { "target" };
                out.push(Subject { context, via: Some(via), key: a });
            }
        }
        for a in &tx.authorization_list {
            out.push(Subject { context: "new_delegate", via: None, key: addr("tx.authorization_list[].address", &a.address)? });
        }
    }
    if let Some(td) = &req.typed_data {
        if let Some(v) = &td.verifying_contract {
            out.push(Subject { context: "verifying", via: None, key: addr("typed_data.verifying_contract", v)? });
        }
        for a in &td.addresses {
            optional(&mut out, "approved", Some("message"), a);
        }
    }
    for h in &req.holdings {
        optional(&mut out, "holding", None, h);
    }
    for h in &req.approved {
        optional(&mut out, "approved", None, h);
    }
    if out.len() > MAX_SUBJECTS {
        return Err(format!("{} subjects in one request (limit {MAX_SUBJECTS})", out.len()));
    }
    Ok((out, skipped))
}

pub fn surface(context: &str, intent: &str) -> &'static str {
    if intent == "migrate" {
        "migration"
    } else if matches!(context, "target" | "verifying" | "approved" | "new_delegate") && intent != "view" {
        "signing"
    } else {
        "account"
    }
}

/// Changes when anything a user saw changes: level, time frame, template, the card's shown fields, and which
/// findings fold into the line. The same string as `revInput` in `sdk/src/lookup.ts`.
pub fn rev_input(v: &Variant, f: &Finding, folded: &[&str]) -> String {
    [&v.level, &v.when, &v.template, &f.id, &f.severity, &f.status, &f.title, f.what_happens.as_deref().unwrap_or(""), f.team_action.as_deref().unwrap_or(""), &folded.join(",")]
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>()
        .join("|")
}

pub fn check(s: &Snapshot, version: &str, req: &CheckRequest) -> Result<Report, String> {
    let (state, delegate) = account_state(&req.account, &s.indicators)?;
    let intent = intent_of(req)?;
    let (subs, skipped) = subjects(req, state, delegate.as_deref(), intent)?;
    let info = DatasetInfo { version: version.to_string(), registry_commit: s.registry_commit.clone(), as_of: s.as_of.clone() };
    let coverage = Coverage { as_of: Some(s.as_of.clone()), state_unknown: state == "unknown", state: state.to_string(), skipped };
    if req.chain_id != s.chain_id {
        return Ok(Report { schema: SCHEMA, status: "unsupported_chain".into(), verdict: None, dataset: info, coverage, alerts: vec![], findings: BTreeMap::new() });
    }
    // One candidate per finding: the highest level, then the most specific context.
    let mut best: HashMap<usize, (&Variant, &Subject, &Rel)> = HashMap::new();
    for sub in &subs {
        for rel in s.relations.get(&sub.key).into_iter().flatten() {
            let Some(v) = s.variants[rel.v].iter().find(|v| {
                v.contexts.iter().any(|c| c == sub.context) && v.states.iter().any(|x| x == state) && v.intents.iter().any(|i| i == intent)
            }) else {
                continue;
            };
            let order = |v: &Variant, sub: &Subject| (rank(&LEVELS, &v.level), rank(&PREFERENCE, sub.context));
            match best.get(&rel.finding) {
                Some((ov, os, _)) if order(ov, os) <= order(v, sub) => {}
                _ => {
                    best.insert(rel.finding, (v, sub, rel));
                }
            }
        }
    }
    // A finding through shared code says nothing new when the account's own card (or its delegate's) has the same
    // pattern.
    let own: Vec<&str> = best
        .iter()
        .filter(|(_, (_, sub, r))| r.kind == Kind::Contract && matches!(sub.context, "self" | "delegate"))
        .map(|(fi, _)| s.findings[*fi].pattern.as_str())
        .collect();
    best.retain(|fi, (_, _, r)| r.kind != Kind::Runs || !own.contains(&s.findings[*fi].pattern.as_str()));
    // Fold: one line per template (and per subject, unless the template folds across subjects).
    let mut groups: BTreeMap<(usize, String, String, &str, String), Vec<(&Finding, &Variant, &Subject, &Rel)>> = BTreeMap::new();
    for (fi, (v, sub, rel)) in best {
        let f = &s.findings[fi];
        let fold = s.templates.get(&v.template).is_some_and(|t| t.fold);
        let key = (rank(&LEVELS, &v.level), v.template.clone(), v.when.clone(), sub.context, if fold { String::new() } else { sub.key.clone() });
        groups.entry(key).or_default().push((f, v, sub, rel));
    }
    let mut alerts = Vec::new();
    let mut findings = BTreeMap::new();
    for (_, mut items) in groups {
        items.sort_by(|a, b| (rank(&SEVERITY, &a.0.severity), &a.0.id).cmp(&(rank(&SEVERITY, &b.0.severity), &b.0.id)));
        let (f, v, sub, rel) = items[0];
        let t = &s.templates[&v.template];
        let params = params_for(
            f.project.as_deref().unwrap_or(""),
            &f.address,
            &sub.key,
            rel.role.as_deref(),
            rel.note.as_deref(),
            category_words(&f.category),
            f.as_of.as_deref().unwrap_or(""),
            items.len(),
        );
        let (headline, body, action) = render(t, &params, items.len());
        for (g, _, _, _) in &items {
            findings.insert(g.id.clone(), (*g).clone());
        }
        alerts.push(Alert {
            id: format!("{}:{}:{}", f.id, sub.context, surface(sub.context, intent)),
            rev: sha256_hex(rev_input(v, f, &items.iter().map(|x| x.0.id.as_str()).collect::<Vec<_>>()).as_bytes())[..12].to_string(),
            level: v.level.clone(),
            when: v.when.clone(),
            surface: surface(sub.context, intent).into(),
            template: v.template.clone(),
            params,
            headline,
            body,
            action,
            rule: v.rule.clone(),
            relation: Relation { context: sub.context.into(), via: sub.via.map(String::from), kind: rel.kind, role: rel.role.clone(), key: sub.key.clone() },
            depends_on: f.depends_on.clone(),
            finding: f.id.clone(),
            also: items[1..].iter().map(|x| x.0.id.clone()).collect(),
        });
    }
    let sev = |a: &Alert| rank(&SEVERITY, &findings[&a.finding].severity);
    alerts.sort_by(|a, b| (rank(&LEVELS, &a.level), sev(a), &a.finding).cmp(&(rank(&LEVELS, &b.level), sev(b), &b.finding)));
    let verdict = Some(alerts.first().map_or("none".to_string(), |a| a.level.clone()));
    Ok(Report { schema: SCHEMA, status: "ok".into(), verdict, dataset: info, coverage, alerts, findings })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_spender_and_recipient_and_ignores_dirty_words() {
        let spender = "1111111111111111111111111111111111111111";
        let approve = format!("0x095ea7b3{:0>64}{:0>64}", spender, "ff");
        assert_eq!(address_args(&approve), vec![("spender", format!("0x{spender}"))]);
        let from = "2222222222222222222222222222222222222222";
        let tf = format!("0x23b872dd{:0>64}{:0>64}{:0>64}", from, spender, "01");
        assert_eq!(address_args(&tf), vec![("recipient", format!("0x{spender}"))]);
        let dirty = format!("0x095ea7b3{}{:0>64}", "f".repeat(64), "ff");
        assert!(address_args(&dirty).is_empty());
        assert!(address_args("0x095ea7").is_empty());
        assert!(address_args("0xdeadbeef").is_empty());
    }

    #[test]
    fn classifies_account_code_by_indicator() {
        let ind = vec![
            Indicator { prefix: "0xef0100".into(), len: 23, state: "delegated".into(), delegate: true },
            Indicator { prefix: "0xef0101".into(), len: 23, state: "key-off".into(), delegate: true },
            Indicator { prefix: "0xef01018141".into(), len: 5, state: "keyed".into(), delegate: false },
        ];
        let d = "5a7fc11397e9a8ad41bf10bf13f22b0a63f96f6d";
        let acc = |code: &str| Account { address: "0x".to_string() + &"1".repeat(40), code: Some(code.into()), ..Default::default() };
        assert_eq!(account_state(&acc(&format!("0xef0100{d}")), &ind).unwrap(), ("delegated", Some(format!("0x{d}"))));
        assert_eq!(account_state(&acc(&format!("0xEF0101{d}")), &ind).unwrap(), ("key-off", Some(format!("0x{d}"))));
        assert_eq!(account_state(&acc("0xef01018141"), &ind).unwrap(), ("keyed", None));
        assert_eq!(account_state(&acc("0x"), &ind).unwrap(), ("eoa", None));
        assert_eq!(account_state(&acc("0x6080604052"), &ind).unwrap(), ("contract", None));
        assert!(account_state(&acc("0xzz"), &ind).is_err());
    }
}
