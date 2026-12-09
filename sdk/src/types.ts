/** The request and report of `spec/` (and of `src/model.rs`). */

export type Level = 'critical' | 'warning' | 'info';
export type When = 'now' | 'before-key-off' | 'before-fork' | 'long-term';
export type Surface = 'account' | 'signing' | 'migration';
export type State = 'eoa' | 'delegated' | 'key-off' | 'keyed' | 'contract' | 'unknown';
export type Intent = 'view' | 'transact' | 'sign' | 'migrate';
export type Kind = 'contract' | 'runs' | 'party' | 'component';

export interface Account {
  address: string;
  state?: State;
  /** The account's code when it is at most 23 bytes; the state is read from it. */
  code?: string;
  delegate?: string;
  /** Addresses of the code the account runs (implementation, the delegate's implementation). */
  running?: string[];
  /** `codeHash` (eth_getProof) of the code the account runs. */
  code_hashes?: string[];
}

export interface Tx {
  to?: string;
  data?: string;
  authorization_list?: { address: string }[];
}

export interface TypedDataRef {
  verifying_contract?: string;
  /** Spenders and operators the signature names (fields `spender`, `operator`). */
  addresses?: unknown[];
}

export interface CheckRequest {
  chain_id?: number;
  account: Account;
  intent?: Intent;
  /** The logic the account will run once its key is off, when that changes, with what it runs and its code hashes. */
  migration?: { delegate?: string; running?: string[]; code_hashes?: string[] };
  tx?: Tx;
  typed_data?: TypedDataRef;
  /** Token and position contracts the wallet shows for the account. Entries that are not addresses are skipped. */
  holdings?: unknown[];
  /** Spenders the account approved. Entries that are not addresses are skipped. */
  approved?: unknown[];
}

export interface Finding {
  id: string;
  title: string;
  status: string;
  severity: string;
  category: string;
  category_name?: string;
  pattern: string;
  pattern_words?: string;
  /** Registry text written for the contract's team: show it labelled as such, never inside our sentences. */
  what_happens?: string;
  team_action?: string;
  impact?: string;
  address: string;
  project?: string;
  /** The deployer's contract name. */
  contract_name?: string;
  family?: string;
  copies: number;
  token?: boolean;
  /** The card's signed path is a token permit. */
  permit?: boolean;
  /** Nothing can replace the key the card's contract trusts. */
  key_fixed?: boolean;
  /** The card's logic takes other keys once the account adds them. */
  other_keys?: boolean;
  other_exit?: boolean;
  /** A finding this repository keeps itself (`curated/`), for a contract the registry does not list. */
  curated?: boolean;
  as_of?: string;
  depends_on?: string[];
  evidence: { level?: string; reviews: number; by: string[] };
}

export interface Alert {
  /** Stable across datasets: store a dismissal under it. */
  id: string;
  /** Changes when what the user saw changes: show a dismissed alert again on a new rev. */
  rev: string;
  level: Level;
  when: When;
  surface: Surface;
  /** Template id and parameters, for a wallet that words alerts itself. */
  template: string;
  params: Record<string, string>;
  headline: string;
  body: string;
  action: string;
  rule: string;
  relation: { context: string; via?: string; kind: Kind; role?: string; key: string };
  depends_on: string[];
  finding: string;
  also?: string[];
}

export interface Report {
  schema: number;
  status: 'ok' | 'unsupported_chain';
  /** Only when status is ok. Never a positive state: `none` means no note, not "safe". */
  verdict?: 'none' | Level;
  dataset: { version: string; registry_commit: string; as_of: string };
  /** `skipped`: holdings, approvals or spenders of the request that were not addresses and were left out. */
  coverage: { as_of?: string; state_unknown: boolean; state: State; skipped?: number };
  alerts: Alert[];
  findings: Record<string, Finding>;
}

export interface Unavailable {
  status: 'unavailable';
  reason: string;
  alerts: [];
}

export type Result = Report | Unavailable;
