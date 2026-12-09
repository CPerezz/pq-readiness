//! `rules.toml`: an ordered list of rules over a link (its kind and role, its card's category, pattern, severity and
//! impact) and a request (context, account state, intent); the protocol changes the cards depend on and the caps
//! their status sets; the account-state indicators; the templates. `variants` resolves the rules for one link into
//! disjoint request regions, which is all a client ever evaluates.

use crate::model::{Change, Finding, Indicator, Kind, Template, Variant};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub const CONTEXTS: [&str; 7] = ["self", "delegate", "new_delegate", "target", "verifying", "approved", "holding"];
pub const STATES: [&str; 6] = ["eoa", "delegated", "key-off", "keyed", "contract", "unknown"];
pub const INTENTS: [&str; 4] = ["view", "transact", "sign", "migrate"];
pub const LEVELS: [&str; 3] = ["critical", "warning", "info"];
pub const WHENS: [&str; 4] = ["now", "before-key-off", "before-fork", "long-term"];
pub const STATUSES: [&str; 3] = ["draft", "scheduled", "live"];
pub const PARAMS: [&str; 10] = ["name", "Name", "contract", "key", "role", "a_role", "note", "category", "date", "count"];
pub const LIMITS: [(&str, usize); 3] = [("headline", 90), ("body", 330), ("action", 170)];

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Rules {
    pub version: String,
    pub changes: BTreeMap<String, Change>,
    pub indicators: Vec<Indicator>,
    #[serde(rename = "rule")]
    pub rules: Vec<Rule>,
    #[serde(rename = "template")]
    pub templates: BTreeMap<String, Template>,
    /// How a project's slug is written where the slug alone gets it wrong ("opensea" -> "OpenSea").
    #[serde(default)]
    pub names: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    #[serde(default)]
    pub kind: Vec<Kind>,
    #[serde(default)]
    pub role: Vec<String>,
    #[serde(default)]
    pub category: Vec<String>,
    #[serde(default)]
    pub pattern: Vec<String>,
    #[serde(default)]
    pub severity: Vec<String>,
    #[serde(default)]
    pub impact: Vec<String>,
    /// Whether the card's contract is a token (true) or not (false); absent accepts either.
    #[serde(default)]
    pub token: Option<bool>,
    /// Whether nothing can replace the key the card's contract trusts; absent accepts either.
    #[serde(default)]
    pub key_fixed: Option<bool>,
    /// Whether the card's signed path is a token permit; absent accepts either.
    #[serde(default)]
    pub permit: Option<bool>,
    /// Whether the card's logic takes other keys once the account adds them; absent accepts either.
    #[serde(default)]
    pub other_keys: Option<bool>,
    /// Whether the card names another way out than the account's own signature; absent accepts either.
    #[serde(default)]
    pub other_exit: Option<bool>,
    #[serde(default)]
    pub context: Vec<String>,
    #[serde(default)]
    pub state: Vec<String>,
    #[serde(default)]
    pub intent: Vec<String>,
    #[serde(default)]
    pub drop: bool,
    pub level: Option<String>,
    pub when: Option<String>,
    pub template: Option<String>,
}

fn any(list: &[String], v: Option<&str>) -> bool {
    list.is_empty() || v.is_some_and(|v| list.iter().any(|x| x == v))
}

pub fn rank(list: &[&str], v: &str) -> usize {
    list.iter().position(|x| *x == v).unwrap_or(list.len())
}

impl Rules {
    pub fn from_toml(src: &str) -> Result<Rules, String> {
        let r: Rules = toml::from_str(src).map_err(|e| format!("rules: {e}"))?;
        r.check()?;
        Ok(r)
    }

    /// Unique ids, known words everywhere, every kept rule with a level, a time frame and an existing template,
    /// templates in plain ASCII with known placeholders only.
    pub fn check(&self) -> Result<(), String> {
        for (name, c) in &self.changes {
            if !STATUSES.contains(&c.status.as_str()) {
                return Err(format!("change {name}: status must be one of {STATUSES:?}"));
            }
        }
        let mut ids = HashSet::new();
        for r in &self.rules {
            if !ids.insert(&r.id) {
                return Err(format!("rule {}: id used twice", r.id));
            }
            let vocab: [(&str, &[String], &[&str]); 3] = [("context", &r.context, &CONTEXTS), ("state", &r.state, &STATES), ("intent", &r.intent, &INTENTS)];
            for (name, vals, allowed) in vocab {
                if let Some(v) = vals.iter().find(|v| !allowed.contains(&v.as_str())) {
                    return Err(format!("rule {}: {name} {v:?} is not one of {allowed:?}", r.id));
                }
            }
            if r.drop {
                if r.level.is_some() || r.when.is_some() || r.template.is_some() {
                    return Err(format!("rule {}: a dropping rule has no level, time frame or template", r.id));
                }
                continue;
            }
            if !r.level.as_deref().is_some_and(|l| LEVELS.contains(&l)) {
                return Err(format!("rule {}: level must be one of {LEVELS:?}", r.id));
            }
            if !r.when.as_deref().is_some_and(|w| WHENS.contains(&w)) {
                return Err(format!("rule {}: when must be one of {WHENS:?}", r.id));
            }
            if !r.template.as_ref().is_some_and(|t| self.templates.contains_key(t)) {
                return Err(format!("rule {}: template {:?} does not exist", r.id, r.template));
            }
        }
        for (name, t) in &self.templates {
            for text in [Some(&t.headline), t.headline_many.as_ref(), Some(&t.body), t.body_many.as_ref(), Some(&t.action), t.action_many.as_ref()].into_iter().flatten() {
                for p in placeholders(text) {
                    if !PARAMS.contains(&p) {
                        return Err(format!("template {name}: unknown placeholder {{{p}}}"));
                    }
                }
                if !text.is_ascii() || text.contains(['<', '>']) || text.contains("http") {
                    return Err(format!("template {name}: plain ASCII text only, no markup or links"));
                }
            }
        }
        Ok(())
    }

    fn cap(&self, f: &Finding, intent: &str, level: &str, when: &str) -> (String, String) {
        let (mut level, mut when) = (level.to_string(), when.to_string());
        for dep in &f.depends_on {
            match self.changes.get(dep).map(|c| c.status.as_str()).unwrap_or("draft") {
                "draft" => {
                    // Turning the key off is the step the migration flow previews: only what that step changes may
                    // stand higher there.
                    let cap = if intent == "migrate" && when == "before-key-off" { "warning" } else { "info" };
                    if rank(&LEVELS, &level) < rank(&LEVELS, cap) {
                        level = cap.into();
                    }
                }
                "live" if when == "before-fork" => when = "now".into(),
                _ => {}
            }
        }
        (level, when)
    }

    /// Everything about a link that `variants` reads: links with equal facts get equal variants.
    pub fn facts(kind: Kind, role: Option<&str>, f: &Finding) -> String {
        format!("{}|{role:?}|{}|{}|{}|{:?}|{}|{}|{}|{}|{}|{:?}", kind.as_str(), f.category, f.pattern, f.severity, f.impact, f.token, f.key_fixed, f.permit, f.other_keys, f.other_exit, f.depends_on)
    }

    /// The disjoint request regions where a link of this kind and role to this finding becomes an alert, with the
    /// caps of its protocol changes applied. Reads only what `facts` names.
    pub fn variants(&self, kind: Kind, role: Option<&str>, f: &Finding) -> Vec<Variant> {
        let candidates: Vec<&Rule> = self
            .rules
            .iter()
            .filter(|r| {
                (r.kind.is_empty() || r.kind.contains(&kind))
                    && any(&r.role, role)
                    && any(&r.category, Some(&f.category))
                    && any(&r.pattern, Some(&f.pattern))
                    && any(&r.severity, Some(&f.severity))
                    && any(&r.impact, f.impact.as_deref())
                    && r.token.is_none_or(|t| t == f.token)
                    && r.key_fixed.is_none_or(|k| k == f.key_fixed)
                    && r.permit.is_none_or(|p| p == f.permit)
                    && r.other_keys.is_none_or(|k| k == f.other_keys)
                    && r.other_exit.is_none_or(|k| k == f.other_exit)
            })
            .collect();
        let mut regions: BTreeMap<(String, String, String, String), BTreeSet<(usize, usize, usize)>> = BTreeMap::new();
        for (ci, c) in CONTEXTS.iter().enumerate() {
            for (si, s) in STATES.iter().enumerate() {
                for (ii, i) in INTENTS.iter().enumerate() {
                    let hit = candidates.iter().find(|r| any(&r.context, Some(c)) && any(&r.state, Some(s)) && any(&r.intent, Some(i)));
                    let Some(r) = hit.filter(|r| !r.drop) else { continue };
                    let (level, when) = self.cap(f, i, r.level.as_deref().unwrap(), r.when.as_deref().unwrap());
                    regions.entry((level, when, r.template.clone().unwrap(), r.id.clone())).or_default().insert((ci, si, ii));
                }
            }
        }
        let mut out = Vec::new();
        for ((level, when, template, rule), cells) in regions {
            // Per context, states that share one set of intents form a rectangle; merge contexts with equal rectangles.
            let mut rects: BTreeMap<(Vec<usize>, Vec<usize>), Vec<usize>> = BTreeMap::new();
            for ci in 0..CONTEXTS.len() {
                let mut by_intents: BTreeMap<Vec<usize>, Vec<usize>> = BTreeMap::new();
                for si in 0..STATES.len() {
                    let intents: Vec<usize> = (0..INTENTS.len()).filter(|ii| cells.contains(&(ci, si, *ii))).collect();
                    if !intents.is_empty() {
                        by_intents.entry(intents).or_default().push(si);
                    }
                }
                for (intents, states) in by_intents {
                    rects.entry((states, intents)).or_default().push(ci);
                }
            }
            for ((states, intents), contexts) in rects {
                out.push(Variant {
                    contexts: contexts.iter().map(|i| CONTEXTS[*i].to_string()).collect(),
                    states: states.iter().map(|i| STATES[*i].to_string()).collect(),
                    intents: intents.iter().map(|i| INTENTS[*i].to_string()).collect(),
                    level: level.clone(),
                    when: when.clone(),
                    template: template.clone(),
                    rule: rule.clone(),
                });
            }
        }
        out.sort();
        out
    }
}

fn placeholders(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find('{') {
        let Some(j) = rest[i..].find('}') else { break };
        out.push(&rest[i + 1..i + j]);
        rest = &rest[i + j + 1..];
    }
    out
}

/// Fills `{param}` in one pass (a value is never read as a placeholder) and collapses whitespace.
pub fn fill(text: &str, params: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        match tail.find('}') {
            Some(j) if params.contains_key(&tail[1..j]) => {
                out.push_str(&params[&tail[1..j]]);
                rest = &tail[j + 1..];
            }
            _ => {
                out.push('{');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn render(t: &Template, params: &BTreeMap<String, String>, count: usize) -> (String, String, String) {
    let many = count > 1;
    let headline = t.headline_many.as_ref().filter(|_| many).unwrap_or(&t.headline);
    let body = t.body_many.as_ref().filter(|_| many).unwrap_or(&t.body);
    let action = t.action_many.as_ref().filter(|_| many).unwrap_or(&t.action);
    (fill(headline, params), fill(body, params), fill(action, params))
}
