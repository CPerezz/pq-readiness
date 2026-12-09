//! The snapshot a wallet holds, the request it sends and the report it gets. Every word that reaches a user is a
//! template of `rules.toml`; card fields travel in `Finding`, marked as registry text.
//!
//! "Card" is the registry's name for the file that holds one finding. In this code the two words mean the same.

use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeMap;

pub const SCHEMA: u32 = 1;

/// A card as wallets may see it: public fields only (no Reviewer notes, no `checks`, no `admin`). Its texts are
/// plain ASCII with web addresses masked.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Finding {
    pub id: String,
    pub title: String,
    pub status: String,
    pub severity: String,
    pub category: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub category_name: Option<String>,
    pub pattern: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub pattern_words: Option<String>,
    /// Registry text, written for the contract's team: never put into our sentences.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub what_happens: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub team_action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub impact: Option<String>,
    pub address: String,
    /// The registry's project slug, humanised ("celer-network" -> "Celer Network"); the only name our sentences use.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub project: Option<String>,
    /// The deployer's contract name: shown by a wallet as such, never inside a sentence.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub contract_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub family: Option<String>,
    pub copies: u64,
    /// The card's contract is a token (its checks read its supply or symbol, or its issue is a permit).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub token: bool,
    /// The card's signed path is a token permit (not a vote delegation or a relayed call).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub permit: bool,
    /// Nothing can replace the key the card's contract trusts (a fixed signer, a wallet whose signers cannot change).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub key_fixed: bool,
    /// The card's logic takes other keys once the account adds them (curated in `facts.tsv`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub other_keys: bool,
    /// The card names another way out than the account's own signature (curated in `facts.tsv`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub other_exit: bool,
    /// A finding this repository keeps itself (`curated/`), for a contract the registry does not list. A wallet links
    /// it to `curated/README.md`, not to the registry's site.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub curated: bool,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub as_of: Option<String>,
    /// Protocol changes the card's effect needs (`eip-8151` for every category but quantum exposure).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub depends_on: Vec<String>,
    pub evidence: Evidence,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Evidence {
    /// The card's `evidence_level`: source, bytecode, onchain, trace, executed.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub level: Option<String>,
    /// Reviews by someone other than the reporter.
    pub reviews: u32,
    /// Who reported and reviewed it (`ai-assisted`, `project-team`, `other`).
    pub by: Vec<String>,
}

/// How a key (an address or a code hash) is tied to a finding.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// The key is the card's contract.
    Contract,
    /// The key is the code the card's contract runs: its EIP-7702 delegate, its implementation, or a code hash of
    /// its family.
    Runs,
    /// An account the card's checks name: a key the contract trusts, or one that can fix it (`role`).
    Party,
    /// A contract that relies on the card's contract (its verifier, oracle, ...).
    Component,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Contract => "contract",
            Kind::Runs => "runs",
            Kind::Party => "party",
            Kind::Component => "component",
        }
    }
}

/// One link of a key to a finding, with the variants that decide what a request sees.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Rel {
    /// Index into `Snapshot::findings`.
    #[serde(rename = "f")]
    pub finding: usize,
    #[serde(rename = "k")]
    pub kind: Kind,
    #[serde(rename = "r", skip_serializing_if = "Option::is_none", default)]
    pub role: Option<String>,
    /// For a component: what the contract uses the finding's contract as ("verifier"). Written by us.
    #[serde(rename = "n", skip_serializing_if = "Option::is_none", default)]
    pub note: Option<String>,
    /// Index into `Snapshot::variants`.
    pub v: usize,
}

/// Where a link becomes an alert: the request's context, account state and intent must each be in the lists.
/// The variants of one set never overlap.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Variant {
    pub contexts: Vec<String>,
    pub states: Vec<String>,
    pub intents: Vec<String>,
    pub level: String,
    pub when: String,
    pub template: String,
    pub rule: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Template {
    pub headline: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub headline_many: Option<String>,
    pub body: String,
    /// The body when several findings fold into one alert.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub body_many: Option<String>,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub action_many: Option<String>,
    /// Alerts of this template fold into one line (holdings, many contracts).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fold: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Change {
    /// draft | scheduled | live
    pub status: String,
}

/// Code of at most 23 bytes that says something about the account's key.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Indicator {
    pub prefix: String,
    pub len: usize,
    pub state: String,
    /// The account's delegate is the 20 bytes after the 3-byte prefix.
    #[serde(default)]
    pub delegate: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Snapshot {
    pub schema: u32,
    pub chain_id: u64,
    pub registry_commit: String,
    pub as_of: String,
    pub changes: BTreeMap<String, Change>,
    pub indicators: Vec<Indicator>,
    pub templates: BTreeMap<String, Template>,
    pub variants: Vec<Vec<Variant>>,
    /// Sorted by id; relations point at them by index.
    pub findings: Vec<Finding>,
    pub relations: BTreeMap<String, Vec<Rel>>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Manifest {
    pub schema: u32,
    /// Content hash of the snapshot (first 16 hex digits of its SHA-256).
    pub version: String,
    /// Grows with every build; clients refuse a lower one.
    pub serial: u64,
    pub built_at: String,
    pub expires_at: String,
    pub chain_id: u64,
    pub registry_commit: String,
    pub registry_as_of: String,
    pub layout: String,
    pub snapshot: FileRef,
    pub changes: BTreeMap<String, Change>,
    pub counts: BTreeMap<String, u64>,
    /// What the snapshot was built from (the rules' version, SHA-256 of rules, links and families), so anyone can
    /// rebuild it from public inputs.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub inputs: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct FileRef {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
}

// ---------- requests and reports ----------

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
pub struct Account {
    pub address: String,
    /// eoa | delegated | key-off | keyed | contract | unknown. Or give `code` (at most 23 bytes) and let us classify.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegate: Option<String>,
    /// Addresses of the code the account runs: implementation, the delegate's implementation.
    #[serde(default, deserialize_with = "nullable", skip_serializing_if = "Vec::is_empty")]
    pub running: Vec<String>,
    /// Code hashes (`eth_getProof`) of the code the account runs.
    #[serde(default, deserialize_with = "nullable", skip_serializing_if = "Vec::is_empty")]
    pub code_hashes: Vec<String>,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
pub struct Migration {
    /// The logic the account will run once its key is off, when it changes.
    #[serde(default)]
    pub delegate: Option<String>,
    /// What that logic runs (its implementation) and its code hashes, as `resolve` reads them.
    #[serde(default, deserialize_with = "nullable", skip_serializing_if = "Vec::is_empty")]
    pub running: Vec<String>,
    #[serde(default, deserialize_with = "nullable", skip_serializing_if = "Vec::is_empty")]
    pub code_hashes: Vec<String>,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
pub struct Tx {
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub data: Option<String>,
    #[serde(default, deserialize_with = "nullable")]
    pub authorization_list: Vec<Authorization>,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
pub struct Authorization {
    pub address: String,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
pub struct TypedData {
    #[serde(default)]
    pub verifying_contract: Option<String>,
    /// Spenders and operators the signature names (fields `spender`, `operator`). Entries that are not addresses
    /// are skipped, as in the SDK.
    #[serde(default, deserialize_with = "nullable")]
    pub addresses: Vec<serde_json::Value>,
}

#[derive(Deserialize, Serialize, Clone, Debug, Default)]
pub struct CheckRequest {
    #[serde(default = "mainnet")]
    pub chain_id: u64,
    pub account: Account,
    /// view | transact | sign | migrate
    #[serde(default)]
    pub intent: Option<String>,
    #[serde(default)]
    pub migration: Option<Migration>,
    #[serde(default)]
    pub tx: Option<Tx>,
    #[serde(default)]
    pub typed_data: Option<TypedData>,
    /// Token and position contracts the wallet shows for the account. Entries that are not addresses are skipped.
    #[serde(default, deserialize_with = "nullable")]
    pub holdings: Vec<serde_json::Value>,
    /// Spenders the account has approved. Entries that are not addresses are skipped.
    #[serde(default, deserialize_with = "nullable")]
    pub approved: Vec<serde_json::Value>,
}

fn mainnet() -> u64 {
    1
}

/// `null` reads as an empty list, as the SDK reads it.
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de> + Default>(d: D) -> Result<T, D::Error> {
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Relation {
    /// self | delegate | new_delegate | target | verifying | approved | holding
    pub context: String,
    /// What put the address in the request: to | recipient | spender | operator | message
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub via: Option<String>,
    pub kind: Kind,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub role: Option<String>,
    /// The address or code hash that matched.
    pub key: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Alert {
    pub id: String,
    pub rev: String,
    pub level: String,
    pub when: String,
    /// account | signing | migration
    pub surface: String,
    pub template: String,
    pub params: BTreeMap<String, String>,
    pub headline: String,
    pub body: String,
    pub action: String,
    pub rule: String,
    pub relation: Relation,
    pub depends_on: Vec<String>,
    pub finding: String,
    /// Other findings folded into this line.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct DatasetInfo {
    pub version: String,
    pub registry_commit: String,
    pub as_of: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Coverage {
    /// The date of the chain state every card was read at.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub as_of: Option<String>,
    /// The account's state could not be read, so delegate and key-off notes may be missing.
    pub state_unknown: bool,
    /// The account state the report was decided for.
    pub state: String,
    /// Holdings, approvals or spenders of the request that were not addresses and were left out.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub skipped: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Report {
    pub schema: u32,
    /// ok | unsupported_chain
    pub status: String,
    /// none | info | warning | critical; only when `status` is ok. Never a positive state.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub verdict: Option<String>,
    pub dataset: DatasetInfo,
    pub coverage: Coverage,
    pub alerts: Vec<Alert>,
    pub findings: BTreeMap<String, Finding>,
}
