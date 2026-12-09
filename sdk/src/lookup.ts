/**
 * The decision of `src/compose.rs`, on the device: the subjects of a request, the variant each link falls in, one
 * alert per finding, folded and ordered. `spec/vectors.json` holds cases both must answer alike.
 */
import type { Account, Alert, CheckRequest, Finding, Kind, Report, State } from './types.js';

export interface Rel {
  f: number;
  k: Kind;
  r?: string;
  n?: string;
  v: number;
}

export interface Variant {
  contexts: string[];
  states: string[];
  intents: string[];
  level: Alert['level'];
  when: Alert['when'];
  template: string;
  rule: string;
}

export interface Template {
  headline: string;
  headline_many?: string;
  body: string;
  body_many?: string;
  action_many?: string;
  action: string;
  fold?: boolean;
}

export interface Indicator {
  prefix: string;
  len: number;
  state: string;
  delegate?: boolean;
}

export interface Snapshot {
  schema: number;
  chain_id: number;
  registry_commit: string;
  as_of: string;
  changes: Record<string, { status: string }>;
  indicators: Indicator[];
  templates: Record<string, Template>;
  variants: Variant[][];
  findings: Finding[];
  relations: Record<string, Rel[]>;
}

export class BadRequest extends Error {}

const STATES: State[] = ['eoa', 'delegated', 'key-off', 'keyed', 'contract', 'unknown'];
const INTENTS = ['view', 'transact', 'sign', 'migrate'];
const LEVELS = ['critical', 'warning', 'info'];
/** Which context speaks for a finding matched twice at one level (as in compose.rs). */
const PREFERENCE = ['delegate', 'self', 'new_delegate', 'target', 'verifying', 'approved', 'holding'];
const SEVERITY = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFORMATIONAL'];
const MAX_SUBJECTS = 200;
const ADDRESS = /^0x[0-9a-f]{40}$/;
const HASH = /^0x[0-9a-f]{64}$/;
const HEX = /^0x([0-9a-f]{2})*$/;

const rank = (list: readonly string[], v: string) => {
  const i = list.indexOf(v);
  return i < 0 ? list.length : i;
};

/** Selector -> [argument index, role] of the address arguments a user should know about (as in compose.rs). */
const DECODED: Record<string, [number, string][]> = {
  '0x095ea7b3': [[0, 'spender']],
  '0x39509351': [[0, 'spender']],
  '0xa22cb465': [[0, 'operator']],
  '0xa9059cbb': [[0, 'recipient']],
  '0x23b872dd': [[1, 'recipient']],
  '0x42842e0e': [[1, 'recipient']],
  '0xb88d4fde': [[1, 'recipient']],
  '0xf242432a': [[1, 'recipient']],
  '0x87517c45': [[1, 'spender']],
};

export function addressArgs(data: string): [string, string][] {
  const d = data.toLowerCase();
  if (!HEX.test(d) || d.length < 10) return [];
  const out: [string, string][] = [];
  for (const [i, role] of DECODED[d.slice(0, 10)] ?? []) {
    const w = d.slice(10 + i * 64, 10 + (i + 1) * 64);
    if (w.length === 64 && /^0{24}/.test(w)) out.push([role, '0x' + w.slice(24)]);
  }
  return out;
}

export function short(a: string): string {
  return a.length > 13 ? `${a.slice(0, 6)}...${a.slice(-4)}` : a;
}

export function clip(s: string, n: number): string {
  const c = [...s];
  return c.length <= n ? s : c.slice(0, n - 3).join('') + '...';
}

const ROLE_WORD: Record<string, string> = { signer: 'signer', owner: 'owner', member: 'committee member', recent: 'signer', fixer: 'admin' };

/** `{category}` in our words, never the card's (as in compose.rs). */
const CATEGORY_WORDS: Record<string, string> = {
  'quantum-exposure': 'quantum exposure',
  'breaks-at-activation': 'would break if EIP-8151 activates',
  'voided-by-migration': 'signatures it checks could be voided',
  'migration-notice': 'a key it trusts must be replaced before it is turned off',
};
const categoryWords = (c: string) => (Object.prototype.hasOwnProperty.call(CATEGORY_WORDS, c) ? CATEGORY_WORDS[c] : 'registry finding');

export function paramsFor(project: string, contract: string, key: string, role: string | undefined, note: string | undefined, category: string, date: string, count: number): Record<string, string> {
  const name = project === '' ? 'the contract' : clip(project, 32);
  return {
    name,
    Name: project === '' ? 'The contract' : name,
    contract: short(contract),
    key: HASH.test(key) ? 'the code of a listed contract' : short(key),
    role: (role !== undefined && ROLE_WORD[role]) || 'key',
    a_role: `${/^[aeiou]/.test((role !== undefined && ROLE_WORD[role]) || 'key') ? 'an' : 'a'} ${(role !== undefined && ROLE_WORD[role]) || 'key'}`,
    note: note ?? 'dependency',
    category,
    date,
    count: String(count),
  };
}

export function fill(text: string, params: Record<string, string>): string {
  return text
    .replace(/\{([^{}]*)\}/g, (m, k: string) => (Object.prototype.hasOwnProperty.call(params, k) ? params[k] : m))
    .split(/\s+/)
    .filter(Boolean)
    .join(' ');
}

/** The account's state, and its delegate when the code names one. */
export function accountState(a: Account, indicators: Indicator[]): [State, string | undefined] {
  if (a.state != null) {
    if (!STATES.includes(a.state)) throw new BadRequest(`account.state: ${JSON.stringify(a.state)} is not one of ${STATES.join(', ')}`);
    return [a.state, a.delegate ?? undefined];
  }
  if (a.code != null) {
    const c = a.code.toLowerCase();
    if (!HEX.test(c)) throw new BadRequest('account.code: not 0x-prefixed hex');
    if (c === '0x') return ['eoa', undefined];
    for (const ind of indicators) {
      if (c.startsWith(ind.prefix) && (c.length - 2) / 2 === ind.len) {
        if (!STATES.includes(ind.state as State)) throw new BadRequest(`indicator with an unknown state ${ind.state}`);
        const d = ind.delegate && c.length >= 48 ? '0x' + c.slice(8, 48) : undefined;
        return [ind.state as State, a.delegate ?? d];
      }
    }
    return ['contract', a.delegate ?? undefined];
  }
  return a.delegate != null ? ['delegated', a.delegate] : ['unknown', undefined];
}

function intentOf(req: CheckRequest): string {
  if (req.intent == null) return req.tx ? 'transact' : req.typed_data ? 'sign' : 'view';
  if (!INTENTS.includes(req.intent)) throw new BadRequest(`intent: ${JSON.stringify(req.intent)} is not one of ${INTENTS.join(', ')}`);
  return req.intent;
}

interface Subject {
  context: string;
  via?: string;
  key: string;
}

/** The subjects of a request, and how many optional ones (holdings, approvals, a signature's spenders) were left
 * out because they are not addresses. */
function subjects(req: CheckRequest, state: string, delegate: string | undefined, intent: string): [Subject[], number] {
  const addr = (field: string, v: unknown) => {
    const a = String(v).toLowerCase();
    if (!ADDRESS.test(a)) throw new BadRequest(`${field}: ${JSON.stringify(a)} is not a 0x-prefixed 20-byte address`);
    return a;
  };
  let skipped = 0;
  const optional = (out: Subject[], context: string, via: string | undefined, v: unknown) => {
    const a = typeof v === 'string' ? v.toLowerCase() : '';
    if (ADDRESS.test(a)) out.push({ context, ...(via ? { via } : {}), key: a });
    else skipped++;
  };
  const out: Subject[] = [{ context: 'self', key: addr('account.address', req.account.address) }];
  const runsCtx = state === 'delegated' || state === 'key-off' ? 'delegate' : 'self';
  const m = intent === 'migrate' && req.migration?.delegate != null ? req.migration : undefined;
  if (m) {
    out.push({ context: 'delegate', key: addr('migration.delegate', m.delegate) });
    for (const r of m.running ?? []) out.push({ context: 'delegate', key: addr('migration.running[]', r) });
    for (const h of m.code_hashes ?? []) {
      const x = String(h).toLowerCase();
      if (!HASH.test(x)) throw new BadRequest(`migration.code_hashes[]: ${JSON.stringify(x)} is not a 32-byte hash`);
      out.push({ context: 'delegate', key: x });
    }
  } else {
    if (delegate != null) out.push({ context: 'delegate', key: addr('account.delegate', delegate) });
    for (const r of req.account.running ?? []) out.push({ context: runsCtx, key: addr('account.running[]', r) });
    for (const h of req.account.code_hashes ?? []) {
      const x = String(h).toLowerCase();
      if (!HASH.test(x)) throw new BadRequest(`account.code_hashes[]: ${JSON.stringify(x)} is not a 32-byte hash`);
      out.push({ context: runsCtx, key: x });
    }
  }
  const tx = req.tx;
  if (tx) {
    if (tx.to != null) out.push({ context: 'target', via: 'to', key: addr('tx.to', tx.to) });
    if (tx.data != null) {
      if (!HEX.test(tx.data.toLowerCase())) throw new BadRequest('tx.data: not 0x-prefixed hex');
      for (const [via, a] of addressArgs(tx.data)) out.push({ context: via === 'spender' || via === 'operator' ? 'approved' : 'target', via, key: a });
    }
    for (const a of tx.authorization_list ?? []) out.push({ context: 'new_delegate', key: addr('tx.authorization_list[].address', a.address) });
  }
  const td = req.typed_data;
  if (td) {
    if (td.verifying_contract != null) out.push({ context: 'verifying', key: addr('typed_data.verifying_contract', td.verifying_contract) });
    for (const a of td.addresses ?? []) optional(out, 'approved', 'message', a);
  }
  for (const h of req.holdings ?? []) optional(out, 'holding', undefined, h);
  for (const h of req.approved ?? []) optional(out, 'approved', undefined, h);
  if (out.length > MAX_SUBJECTS) throw new BadRequest(`${out.length} subjects in one request (limit ${MAX_SUBJECTS})`);
  return [out, skipped];
}

export function surface(context: string, intent: string): Alert['surface'] {
  if (intent === 'migrate') return 'migration';
  return intent !== 'view' && ['target', 'verifying', 'approved', 'new_delegate'].includes(context) ? 'signing' : 'account';
}

export type Sha256 = (text: string) => Promise<string>;

/** What changes when anything a user saw changes, and which findings fold into the line (as in compose.rs). */
export function revInput(v: Variant, f: Finding, folded: string[]): string {
  return [v.level, v.when, v.template, f.id, f.severity, f.status, f.title, f.what_happens ?? '', f.team_action ?? '', folded.join(',')].join('|');
}

export async function decide(s: Snapshot, version: string, req: CheckRequest, sha256: Sha256): Promise<Report> {
  const [state, delegate] = accountState(req.account, s.indicators);
  const intent = intentOf(req);
  const [subs, skipped] = subjects(req, state, delegate, intent);
  const dataset = { version, registry_commit: s.registry_commit, as_of: s.as_of };
  const coverage = { as_of: s.as_of, state_unknown: state === 'unknown', state, ...(skipped ? { skipped } : {}) };
  if ((req.chain_id ?? 1) !== s.chain_id) return { schema: 1, status: 'unsupported_chain', dataset, coverage, alerts: [], findings: {} };

  const best = new Map<number, { v: Variant; sub: Subject; rel: Rel }>();
  const order = (v: Variant, sub: Subject) => [rank(LEVELS, v.level), rank(PREFERENCE, sub.context)];
  for (const sub of subs) {
    for (const rel of s.relations[sub.key] ?? []) {
      const v = s.variants[rel.v]?.find((x) => x.contexts.includes(sub.context) && x.states.includes(state) && x.intents.includes(intent));
      if (!v) continue;
      const old = best.get(rel.f);
      if (old) {
        const [a, b] = [order(old.v, old.sub), order(v, sub)];
        if (a[0] < b[0] || (a[0] === b[0] && a[1] <= b[1])) continue;
      }
      best.set(rel.f, { v, sub, rel });
    }
  }
  // A finding through shared code says nothing new when the account's own card (or its delegate's) has the same
  // pattern.
  const own = new Set([...best].filter(([, x]) => x.rel.k === 'contract' && (x.sub.context === 'self' || x.sub.context === 'delegate')).map(([fi]) => s.findings[fi].pattern));
  for (const [fi, x] of [...best]) if (x.rel.k === 'runs' && own.has(s.findings[fi].pattern)) best.delete(fi);
  const groups = new Map<string, { f: Finding; v: Variant; sub: Subject; rel: Rel }[]>();
  for (const [fi, x] of best) {
    const fold = s.templates[x.v.template]?.fold === true;
    const key = JSON.stringify([rank(LEVELS, x.v.level), x.v.template, x.v.when, x.sub.context, fold ? '' : x.sub.key]);
    const g = groups.get(key) ?? [];
    g.push({ f: s.findings[fi], ...x });
    groups.set(key, g);
  }
  const alerts: Alert[] = [];
  const findings: Record<string, Finding> = {};
  for (const items of groups.values()) {
    items.sort((a, b) => rank(SEVERITY, a.f.severity) - rank(SEVERITY, b.f.severity) || (a.f.id < b.f.id ? -1 : a.f.id > b.f.id ? 1 : 0));
    const { f, v, sub, rel } = items[0];
    const t = s.templates[v.template];
    const params = paramsFor(f.project ?? '', f.address, sub.key, rel.r, rel.n, categoryWords(f.category), f.as_of ?? '', items.length);
    for (const it of items) findings[it.f.id] = it.f;
    alerts.push({
      id: `${f.id}:${sub.context}:${surface(sub.context, intent)}`,
      rev: (await sha256(revInput(v, f, items.map((x) => x.f.id)))).slice(0, 12),
      level: v.level,
      when: v.when,
      surface: surface(sub.context, intent),
      template: v.template,
      params,
      headline: fill(items.length > 1 && t.headline_many ? t.headline_many : t.headline, params),
      body: fill(items.length > 1 && t.body_many ? t.body_many : t.body, params),
      action: fill(items.length > 1 && t.action_many ? t.action_many : t.action, params),
      rule: v.rule,
      relation: { context: sub.context, ...(sub.via ? { via: sub.via } : {}), kind: rel.k, ...(rel.r ? { role: rel.r } : {}), key: sub.key },
      depends_on: f.depends_on ?? [],
      finding: f.id,
      ...(items.length > 1 ? { also: items.slice(1).map((x) => x.f.id) } : {}),
    });
  }
  const sev = (a: Alert) => rank(SEVERITY, findings[a.finding].severity);
  alerts.sort((a, b) => rank(LEVELS, a.level) - rank(LEVELS, b.level) || sev(a) - sev(b) || (a.finding < b.finding ? -1 : a.finding > b.finding ? 1 : 0));
  return { schema: 1, status: 'ok', verdict: alerts[0]?.level ?? 'none', dataset, coverage, alerts, findings };
}
