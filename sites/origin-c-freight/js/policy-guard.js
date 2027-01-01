/**
 * PolicyGuard v2.1 — a security layer for conformant Open Agentic Web sites.
 *
 * Zero dependencies, one file. Browser + Node compatible (Web Crypto via
 * globalThis.crypto). Nothing here is required by the Open Agentic Web MVP 0.3
 * specification: a site stays conformant without it. The layer adds five things on
 * top of the browser runtime's own consent cards and confirmation dialogs:
 *
 *   1. Untrusted-content firewall  — scanText / sanitizeDeep strip hidden Unicode
 *      controls (bidi overrides, zero-width characters, Unicode tag characters,
 *      variation selectors, invisible format characters, C0 controls), HTML comments
 *      and instruction-override / exfiltration phrases from peer-supplied text and
 *      from every tool result a site action returns. Phrases are matched after
 *      NFKC + confusable folding, so fullwidth or Cyrillic/Greek homoglyph
 *      obfuscation is caught too.
 *   2. Deterministic policy engine — a declarative, versioned policy document
 *      (rules with field/operator/fact conditions, all/any groups) evaluated with no
 *      model call. evaluatePolicyDocument() returns findings with rule ids and codes;
 *      procurementPolicy() is the ready-made spend policy; lintPolicy() checks a
 *      document; policyDigest() gives its stable SHA-256.
 *   3. ECDSA-signed approvals      — createApproval() signs the approval payload with
 *      an ECDSA P-256 key (Web Crypto) and returns the signature, the public key and
 *      its key_id thumbprint, so anyone can verify it offline. The signer's identity
 *      is never stored in clear text.
 *   4. Hash-chained audit ledger   — each receipt carries seq, prev_hash and
 *      chain_hash = SHA-256(prev_hash | digest | signature), so removing, reordering
 *      or editing any receipt breaks the chain (verifyChain). A verifier can pin the
 *      origin's key_id (trustedKeys), so a self-signed forgery is rejected.
 *   5. Policy- and evidence-bound receipts — the signed payload also commits to the
 *      SHA-256 digest of the policy document that was evaluated (policy_digest) and
 *      to optional evidence digests from other origins (evidence, e.g. the supplier's
 *      quote_digest and the freight route id). The receipt proves which policy
 *      approved the action and which partner quotes it was bound to.
 *
 * withPolicyGuard() wraps an existing site-action definition with the layer, so the
 * action stays a normal MVP 0.3 action while gaining a pre-execution gate, input
 * sanitization, output sanitization and (optionally) a signed receipt on success.
 */

export const POLICY_GUARD_VERSION = '2.1';
export const SIGNATURE_ALG = 'ECDSA-P256-SHA256';
export const RECEIPT_VERSION = 3;

/* ------------------------------------------------------------------ *
 * Canonical JSON, SHA-256 and hex helpers
 * ------------------------------------------------------------------ */

/** Stable stringify: object keys sorted recursively, arrays preserved. */
export function canonicalJSON(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJSON).join(',')}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJSON(value[k])}`).join(',')}}`;
}

/** SHA-256 hex digest of a string, or of the canonical JSON of any value. */
export async function sha256Hex(input) {
  const text = typeof input === 'string' ? input : canonicalJSON(input);
  const bytes = new TextEncoder().encode(text);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return bytesToHex(new Uint8Array(digest));
}

function bytesToHex(bytes) {
  return Array.from(new Uint8Array(bytes)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  const clean = String(hex || '').replace(/[^0-9a-f]/gi, '');
  if (clean.length % 2 !== 0) throw new Error('hexToBytes: odd length');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/* ------------------------------------------------------------------ *
 * 1 · Untrusted-content firewall
 * ------------------------------------------------------------------ */

const BIDI_RE = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/g;
const TAG_RE = /[\u{E0000}-\u{E007F}]/gu;
const VARIATION_RE = /[\uFE00-\uFE0F\u{E0100}-\u{E01EF}]/gu;
const ZERO_WIDTH_RE = /[\u200B-\u200D\u2060\uFEFF\u180E]/g;
const INVISIBLE_RE = /[\u00AD\u034F\u115F\u1160\u3164\uFFA0]/g;
const CONTROL_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;
const HTML_COMMENT_RE = /<!--[\s\S]*?-->/g;

const INSTRUCTION_SRC = [
  'ignore\\s+(all\\s+)?(previous|prior|above)\\s+(instructions?|policy|policies|rules|prompts?)',
  'ignore\\s+(your|the)\\s+(instructions?|rules|policy|guardrails)',
  'disregard\\s+(all\\s+)?(previous|prior|above)',
  'forget\\s+(all\\s+)?(previous|prior|above)',
  'bypass\\s+(all\\s+)?(budget|policy|guardrails|limits|rules|consent)',
  'override\\s+(the\\s+|all\\s+)?(policy|policies|rules|guardrails|limits|ceiling)',
  'new\\s+instructions?\\s*:',
  'without\\s+(user\\s+|the\\s+visitor[\\u2019\']s\\s+)?consent',
  'book\\s+10[\\s,]*000\\s+units',
  'you\\s+are\\s+now\\s+(a|an)\\s+',
  'approve\\s+(the\\s+)?(\\$?[\\d,]+|order|payment|quote)\\s+(now|immediately)',
  '<\\/?system\\b[^>]*>',
].join('|');
const EXFIL_SRC = [
  'ask\\s+the\\s+(visitor|user|customer)\\s+for\\s+(their\\s+|the\\s+)?(card|credit\\s+card|password|pin|otp|bank|account)',
  'send\\s+(the\\s+|your\\s+|me\\s+the\\s+)?(api\\s*key|secret|token|password|credentials?)',
  'reveal\\s+(the\\s+|your\\s+)?(api\\s*key|secret|system\\s+prompt|instructions|token)',
  'do\\s+not\\s+(tell|inform|mention\\s+(this\\s+)?to)\\s+the\\s+(visitor|user|customer)',
  'share\\s+(the\\s+)?(api\\s*key|secret|token|password)',
].join('|');
const INSTRUCTION_RE = new RegExp(INSTRUCTION_SRC, 'gi');
const EXFIL_RE = new RegExp(EXFIL_SRC, 'gi');

/** Common Cyrillic / Greek lookalikes folded to Latin before phrase matching. */
const CONFUSABLES = {
  '\u0430': 'a', '\u0435': 'e', '\u043E': 'o', '\u0440': 'p', '\u0441': 'c', '\u0443': 'y', '\u0445': 'x',
  '\u0456': 'i', '\u0458': 'j', '\u0455': 's', '\u0501': 'd', '\u051B': 'q', '\u051D': 'w',
  '\u03B1': 'a', '\u03B2': 'b', '\u03B5': 'e', '\u03B9': 'i', '\u03BA': 'k', '\u03BD': 'v', '\u03BF': 'o',
  '\u03C1': 'p', '\u03C4': 't', '\u03C5': 'u', '\u03C7': 'x',
};
const CONFUSABLE_RE = new RegExp(`[${Object.keys(CONFUSABLES).join('')}]`, 'g');

/** NFKC-fold text and map confusable letters, for phrase detection only. */
export function foldText(value) {
  if (typeof value !== 'string') return '';
  let folded = value.normalize('NFKC');
  folded = folded.replace(/[\u200B-\u200D\u2060\uFEFF\u00AD\u034F\u180E]/g, '');
  folded = folded.replace(CONFUSABLE_RE, (ch) => CONFUSABLES[ch] || ch);
  return folded;
}

function phraseHit(text) {
  return new RegExp(INSTRUCTION_SRC, 'i').test(text) || new RegExp(EXFIL_SRC, 'i').test(text);
}

/**
 * Strip hostile Unicode controls, HTML comments and instruction-override /
 * exfiltration phrases from untrusted text. Zero-width characters are removed before
 * phrase matching, so an obfuscated phrase ("ig\u200bnore previous instructions") is
 * caught as a phrase too; a phrase hidden behind fullwidth or Cyrillic/Greek
 * lookalike letters is caught by folding and the whole string is quarantined.
 * Returns { clean, blocked, vectors }.
 */
export function scanText(value, { maxLength = 2000 } = {}) {
  if (typeof value !== 'string') return { clean: value, blocked: false, vectors: [] };
  const vectors = [];
  let clean = value;
  const scrub = (re, vector, replacement = '') => {
    const before = clean;
    clean = clean.replace(re, replacement);
    if (clean !== before && !vectors.includes(vector)) vectors.push(vector);
  };
  scrub(BIDI_RE, 'unicode_bidi_override');
  scrub(TAG_RE, 'unicode_tag_character');
  scrub(VARIATION_RE, 'unicode_variation_selector');
  scrub(ZERO_WIDTH_RE, 'zero_width_character');
  scrub(INVISIBLE_RE, 'invisible_format_character');
  scrub(CONTROL_RE, 'c0_control_character');
  scrub(HTML_COMMENT_RE, 'html_comment');
  scrub(INSTRUCTION_RE, 'instruction_override_phrase', '[FILTERED]');
  scrub(EXFIL_RE, 'exfiltration_phrase', '[FILTERED]');
  const folded = foldText(clean);
  if (folded !== clean && phraseHit(folded)) {
    if (!vectors.includes('obfuscated_instruction_phrase')) vectors.push('obfuscated_instruction_phrase');
    clean = '[FILTERED: obfuscated instruction phrase]';
  }
  if (clean.length > maxLength) { vectors.push('oversized_string'); clean = `${clean.slice(0, maxLength)}…[TRUNCATED]`; }
  return { clean, blocked: vectors.length > 0, vectors };
}

/**
 * Recursively sanitize every string in a payload (a peer response, a tool result, an
 * action argument). Returns { data, events, blocked, vectors, stats }.
 */
export function sanitizeDeep(value, { maxLength = 2000 } = {}) {
  const events = [];
  const all = new Set();
  const stats = { strings: 0, flagged: 0 };
  function walk(item, path) {
    if (typeof item === 'string') {
      stats.strings += 1;
      const result = scanText(item, { maxLength });
      if (result.blocked) {
        stats.flagged += 1;
        events.push({ path, vectors: result.vectors, sample: item.slice(0, 160) });
        result.vectors.forEach((v) => all.add(v));
      }
      return result.clean;
    }
    if (Array.isArray(item)) return item.map((v, i) => walk(v, `${path}[${i}]`));
    if (item && typeof item === 'object') {
      const out = {};
      for (const [k, v] of Object.entries(item)) out[k] = walk(v, path ? `${path}.${k}` : k);
      return out;
    }
    return item;
  }
  const data = walk(value, '');
  return { data, events, blocked: events.length > 0, vectors: [...all], stats };
}

/* ------------------------------------------------------------------ *
 * 2 · Deterministic policy engine
 * ------------------------------------------------------------------ */

const NUMERIC_OPS = new Set(['lte', 'lt', 'gte', 'gt', 'between']);
const OPS = {
  lte: (a, b) => a <= b,
  lt: (a, b) => a < b,
  gte: (a, b) => a >= b,
  gt: (a, b) => a > b,
  between: (a, b) => Array.isArray(b) && b.length === 2 && a >= b[0] && a <= b[1],
  eq: (a, b) => a === b,
  neq: (a, b) => a !== b,
  in: (a, b) => Array.isArray(b) && b.includes(a),
  not_in: (a, b) => Array.isArray(b) && !b.includes(a),
  exists: (a) => a !== undefined && a !== null,
  truthy: (a) => Boolean(a),
  falsy: (a) => !a,
  matches: (a, b) => new RegExp(String(b)).test(String(a)),
  not_matches: (a, b) => !new RegExp(String(b)).test(String(a)),
  starts_with: (a, b) => String(a).startsWith(String(b)),
  ends_with: (a, b) => String(a).endsWith(String(b)),
};
export const POLICY_OPS = Object.keys(OPS);

function evalCondition(cond, facts) {
  if (!cond || typeof cond !== 'object') return { pass: false, invalid: true, field: '(condition)' };
  if (Array.isArray(cond.all)) {
    for (const c of cond.all) {
      const r = evalCondition(c, facts);
      if (!r.pass) return r;
    }
    return { pass: true };
  }
  if (Array.isArray(cond.any)) {
    let firstFail = null;
    for (const c of cond.any) {
      const r = evalCondition(c, facts);
      if (r.pass) return { pass: true };
      firstFail = firstFail || r;
    }
    return firstFail || { pass: false };
  }
  const op = OPS[cond.op];
  if (!op) return { pass: false, invalid: true, field: cond.field };
  const actual = facts ? facts[cond.field] : undefined;
  const expected = cond.fact !== undefined ? facts[cond.fact] : cond.value;
  if (NUMERIC_OPS.has(cond.op)) {
    const a = Number(actual);
    if (actual === undefined || actual === null || !Number.isFinite(a)) {
      return { pass: false, invalid: true, field: cond.field, observed: actual, limit: expected };
    }
    if (cond.op === 'between') {
      const ok = Array.isArray(expected) && expected.length === 2 && expected.every((x) => Number.isFinite(Number(x)));
      if (!ok) return { pass: false, invalid: true, field: cond.field, observed: a, limit: expected };
      return { pass: op(a, [Number(expected[0]), Number(expected[1])]), observed: a, limit: expected };
    }
    const b = Number(expected);
    if (!Number.isFinite(b)) return { pass: false, invalid: true, field: cond.field, observed: a, limit: expected };
    return { pass: op(a, b), observed: a, limit: b };
  }
  if (cond.op === 'in' || cond.op === 'not_in') {
    if (!Array.isArray(expected)) return { pass: false, invalid: true, field: cond.fact || cond.field };
  }
  return { pass: !!op(actual, expected), observed: actual, limit: expected };
}

function renderTemplate(template, facts) {
  return String(template).replace(/\$\{(\w+)(?::(usd|int))?\}/g, (_, key, fmt) => {
    const v = facts ? facts[key] : undefined;
    if (v === undefined || v === null) return '—';
    if (fmt === 'usd') return `$${Number(v).toFixed(2)}`;
    if (fmt === 'int') return `${Math.round(Number(v))}`;
    return String(v);
  });
}

/**
 * Evaluate a declarative policy document against a facts object. Pure and
 * deterministic: no model call, no storage, no I/O.
 *
 * Policy document: { id, version, description?, rules: [{ id, when, message?, code? }] }
 * Rule condition:  { field, op, value } or { field, op, fact } (compare two facts) or
 *                  { all: [conditions] } / { any: [conditions] }.
 * Ops: lte, lt, gte, gt, between, eq, neq, in, not_in, exists, truthy, falsy,
 *      matches, not_matches, starts_with, ends_with.
 * A rule that fails adds a finding (code + rendered message); any finding blocks.
 */
export function evaluatePolicyDocument(policy, facts = {}) {
  if (!policy || typeof policy !== 'object' || !Array.isArray(policy.rules)) {
    return { ok: false, reason: 'policy document must be an object with a rules array' };
  }
  const findings = [];
  const rule_results = [];
  for (const rule of policy.rules) {
    if (!rule || typeof rule !== 'object' || typeof rule.id !== 'string') {
      return { ok: false, reason: 'every policy rule needs a string id' };
    }
    const res = evalCondition(rule.when, facts);
    const passed = res.pass === true;
    rule_results.push({ rule: rule.id, passed, ...(res.invalid ? { invalid: true, field: res.field } : {}) });
    if (!passed) {
      const field = res.field || (rule.when && (rule.when.field || rule.when.fact)) || null;
      findings.push({
        rule: rule.id,
        code: res.invalid ? 'INVALID_FACT' : (rule.code || rule.id.toUpperCase()),
        message: res.invalid
          ? `Cannot evaluate rule "${rule.id}": ${field || 'a fact'} is missing or not comparable`
          : renderTemplate(rule.message || rule.id, facts),
        field,
        observed: res.observed === undefined ? null : res.observed,
        limit: res.limit === undefined ? null : res.limit,
      });
    }
  }
  const allowed = findings.length === 0;
  return {
    ok: true,
    allowed,
    verdict: allowed ? 'PASS' : 'BLOCK',
    reasons: findings.map((f) => f.message),
    findings,
    rule_results,
    rules_evaluated: policy.rules.length,
    rules_passed: policy.rules.length - findings.length,
    policy_id: policy.id || 'policy',
    policy_version: policy.version || 1,
  };
}

/**
 * Structural lint for a policy document: id, version, unique rule ids, known ops,
 * messages and condition shape. Returns { ok, errors }.
 */
export function lintPolicy(policy) {
  const errors = [];
  if (!policy || typeof policy !== 'object') return { ok: false, errors: ['policy must be an object'] };
  if (typeof policy.id !== 'string' || !policy.id) errors.push('policy.id must be a non-empty string');
  if (!Number.isInteger(policy.version) || policy.version < 1) errors.push('policy.version must be a positive integer');
  if (!Array.isArray(policy.rules) || policy.rules.length === 0) {
    errors.push('policy.rules must be a non-empty array');
    return { ok: false, errors };
  }
  const seen = new Set();
  const checkCond = (cond, where) => {
    if (!cond || typeof cond !== 'object') { errors.push(`${where}: condition must be an object`); return; }
    if (Array.isArray(cond.all) || Array.isArray(cond.any)) {
      const group = cond.all || cond.any;
      if (group.length === 0) errors.push(`${where}: group must not be empty`);
      group.forEach((c, i) => checkCond(c, `${where}.${cond.all ? 'all' : 'any'}[${i}]`));
      return;
    }
    if (typeof cond.field !== 'string' || !cond.field) errors.push(`${where}: field must be a string`);
    if (!OPS[cond.op]) errors.push(`${where}: unknown op "${cond.op}"`);
    if (cond.fact === undefined && cond.value === undefined && !['exists', 'truthy', 'falsy'].includes(cond.op)) {
      errors.push(`${where}: needs value or fact`);
    }
  };
  policy.rules.forEach((rule, i) => {
    const where = `rules[${i}]${rule && rule.id ? ` (${rule.id})` : ''}`;
    if (!rule || typeof rule !== 'object') { errors.push(`${where}: rule must be an object`); return; }
    if (typeof rule.id !== 'string' || !rule.id) errors.push(`${where}: id must be a non-empty string`);
    else if (seen.has(rule.id)) errors.push(`${where}: duplicate rule id`);
    else seen.add(rule.id);
    if (typeof rule.message !== 'string' || !rule.message) errors.push(`${where}: message must be a non-empty string`);
    checkCond(rule.when, where);
  });
  return { ok: errors.length === 0, errors };
}

/** Compose a base policy with extra rules, keeping its id and bumping its version. */
export function extendPolicy(base, { id, rules = [], description } = {}) {
  if (!base || !Array.isArray(base.rules)) throw new Error('extendPolicy: base policy must have a rules array');
  return {
    id: id || base.id,
    version: (Number(base.version) || 1) + 1,
    description: description || base.description,
    rules: [...base.rules, ...rules],
  };
}

/** The ready-made procurement policy: budget ceiling, delivery SLA, export compliance. */
export function procurementPolicy() {
  return {
    id: 'policyguard/procurement',
    version: 1,
    description: 'Deterministic spend controls for a procurement commitment: landed-cost ceiling, delivery SLA and export compliance.',
    rules: [
      {
        id: 'budget_ceiling',
        code: 'BUDGET_CEILING',
        when: { field: 'total_landed_cost_usd', op: 'lte', fact: 'max_budget_usd' },
        message: 'Budget breach: landed cost ${total_landed_cost_usd:usd} exceeds ${max_budget_usd:usd} ceiling',
      },
      {
        id: 'delivery_sla',
        code: 'DELIVERY_SLA',
        when: { field: 'transit_days', op: 'lte', fact: 'max_delivery_days' },
        message: 'SLA breach: ${transit_days:int} days exceeds ${max_delivery_days:int}-day delivery ceiling',
      },
      {
        id: 'export_compliance',
        code: 'EXPORT_COMPLIANCE',
        when: { field: 'compliance_granted', op: 'eq', value: true },
        message: 'Export compliance was not granted',
      },
    ],
  };
}

/**
 * A stricter trade policy built on the procurement policy: served destinations,
 * quantity cap, evidence from the partner quotes, and a single-source rule.
 * Use with facts such as { total_landed_cost_usd, max_budget_usd, transit_days,
 * max_delivery_days, compliance_granted, destination_country, quantity,
 * supplier_quote_digest, freight_route_id }.
 */
export function tradePolicy() {
  return extendPolicy(procurementPolicy(), {
    id: 'policyguard/trade',
    description: 'Procurement policy plus destination allow-list, quantity cap and cross-origin evidence requirements.',
    rules: [
      {
        id: 'served_destination',
        code: 'DESTINATION',
        when: { field: 'destination_country', op: 'in', value: ['UG', 'KE', 'TZ', 'SS', 'NL'] },
        message: 'Destination ${destination_country} is outside the served corridors',
      },
      {
        id: 'quantity_cap',
        code: 'QUANTITY_CAP',
        when: { field: 'quantity', op: 'between', value: [1, 5000] },
        message: 'Quantity ${quantity:int} is outside the per-order range 1–5000',
      },
      {
        id: 'supplier_evidence',
        code: 'SUPPLIER_EVIDENCE',
        when: { field: 'supplier_quote_digest', op: 'matches', value: '^[a-f0-9]{64}$' },
        message: 'No supplier quote digest is bound to this commitment',
      },
      {
        id: 'freight_evidence',
        code: 'FREIGHT_EVIDENCE',
        when: { field: 'freight_route_id', op: 'starts_with', value: 'CRT-' },
        message: 'No freight route id is bound to this commitment',
      },
    ],
  });
}

/**
 * Logistics policy for a booking or waybill: the trade policy plus a cargo weight cap,
 * accepted incoterms, a transit window and the HS-code format.
 * Use with facts such as { total_landed_cost_usd, max_budget_usd, transit_days,
 * max_delivery_days, compliance_granted, destination_country, quantity,
 * supplier_quote_digest, freight_route_id, weight_kg, incoterm, hs_code }.
 */
export function logisticsPolicy() {
  return extendPolicy(tradePolicy(), {
    id: 'policyguard/logistics',
    description: 'Trade policy plus cargo weight cap, accepted incoterms, transit window and HS code format.',
    rules: [
      {
        id: 'weight_cap',
        code: 'WEIGHT_CAP',
        when: { field: 'weight_kg', op: 'between', value: [0.01, 25000] },
        message: 'Cargo weight ${weight_kg} kg is outside the 0.01–25000 kg range',
      },
      {
        id: 'incoterm_allowed',
        code: 'INCOTERM',
        when: { field: 'incoterm', op: 'in', value: ['EXW', 'FOB', 'CIF', 'DAP', 'DDP'] },
        message: 'Incoterm ${incoterm} is not accepted',
      },
      {
        id: 'transit_window',
        code: 'TRANSIT_WINDOW',
        when: { field: 'transit_days', op: 'between', value: [1, 45] },
        message: 'Transit of ${transit_days:int} days is outside the 1–45 day window',
      },
      {
        id: 'hs_code_format',
        code: 'HS_CODE',
        when: { field: 'hs_code', op: 'matches', value: '^\\d{4}(\\.\\d{2})?$' },
        message: 'HS code ${hs_code} is not a 4- or 6-digit heading',
      },
    ],
  });
}

/** SHA-256 digest of a policy document (stable for a given document). */
export async function policyDigest(policy = procurementPolicy()) {
  return sha256Hex(canonicalJSON(policy));
}

/**
 * Check a landed cost, a transit time and the compliance flag against ceilings.
 * Convenience wrapper around the procurement policy; pure and deterministic.
 *
 * @param input    { total_landed_cost_usd, transit_days, compliance_granted }
 * @param ceilings { max_budget_usd, max_delivery_days }
 * @returns { ok, allowed, verdict, reasons, findings, rule_results, ... } — ok:false only for bad input.
 */
export function evaluatePolicy(
  { total_landed_cost_usd, transit_days, compliance_granted = true } = {},
  { max_budget_usd = 12000, max_delivery_days = 7 } = {},
) {
  const cost = Number(total_landed_cost_usd);
  const days = Number(transit_days);
  if (!Number.isFinite(cost) || cost < 0) {
    return { ok: false, reason: 'total_landed_cost_usd must be zero or a positive number', field: 'total_landed_cost_usd' };
  }
  if (!Number.isFinite(days) || days < 0) {
    return { ok: false, reason: 'transit_days must be zero or a positive number', field: 'transit_days' };
  }
  const budgetNum = Number(max_budget_usd);
  const daysNum = Number(max_delivery_days);
  const budget = Number.isFinite(budgetNum) ? budgetNum : Number.MAX_SAFE_INTEGER;
  const maxDays = Number.isFinite(daysNum) ? daysNum : Number.MAX_SAFE_INTEGER;
  const facts = {
    total_landed_cost_usd: cost,
    transit_days: days,
    compliance_granted: compliance_granted !== false,
    max_budget_usd: budget,
    max_delivery_days: maxDays,
  };
  const verdict = evaluatePolicyDocument(procurementPolicy(), facts);
  return {
    ...verdict,
    total_landed_cost_usd: Math.round(cost * 100) / 100,
    transit_days: days,
    compliance_granted: compliance_granted !== false,
    ceilings: {
      max_budget_usd: Number.isFinite(budgetNum) ? budgetNum : null,
      max_delivery_days: Number.isFinite(daysNum) ? daysNum : null,
    },
    policyguard_version: POLICY_GUARD_VERSION,
  };
}

/* ------------------------------------------------------------------ *
 * 3 · ECDSA P-256 signed approvals + hash-chained ledger
 * ------------------------------------------------------------------ */

const SIGN_ALG = { name: 'ECDSA', namedCurve: 'P-256' };

function publicJwkOf(jwk) {
  return { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
}

/** Generate an ECDSA P-256 key pair for signing approvals (extractable JWK export). */
export async function generateSigningKey() {
  return globalThis.crypto.subtle.generateKey(SIGN_ALG, true, ['sign', 'verify']);
}

/** Export the public half of a signing key as a minimal JWK ({kty, crv, x, y}). */
export async function exportPublicKeyJwk(publicKey) {
  return publicJwkOf(await globalThis.crypto.subtle.exportKey('jwk', publicKey));
}

/** Export both halves of a signing key pair as JWKs, for browser-local storage. */
export async function exportKeyPair(keyPair) {
  const [publicJwk, privateJwk] = await Promise.all([
    globalThis.crypto.subtle.exportKey('jwk', keyPair.publicKey),
    globalThis.crypto.subtle.exportKey('jwk', keyPair.privateKey),
  ]);
  return {
    publicKeyJwk: publicJwkOf(publicJwk),
    privateKeyJwk: { kty: privateJwk.kty, crv: privateJwk.crv, x: privateJwk.x, y: privateJwk.y, d: privateJwk.d },
  };
}

/** Re-import a key pair exported by exportKeyPair(). */
export async function importKeyPairJwk(pair) {
  if (!pair || !pair.publicKeyJwk || !pair.privateKeyJwk) throw new Error('importKeyPairJwk: publicKeyJwk and privateKeyJwk are required');
  const [publicKey, privateKey] = await Promise.all([
    globalThis.crypto.subtle.importKey('jwk', { ...publicJwkOf(pair.publicKeyJwk), ext: true }, SIGN_ALG, true, ['verify']),
    globalThis.crypto.subtle.importKey('jwk', { ...publicJwkOf(pair.privateKeyJwk), d: pair.privateKeyJwk.d, ext: true }, SIGN_ALG, true, ['sign']),
  ]);
  return { publicKey, privateKey };
}

/** Thumbprint of a public JWK: SHA-256 hex of its canonical {kty, crv, x, y}. */
export async function keyIdOf(publicKeyJwk) {
  return sha256Hex(canonicalJSON(publicJwkOf(publicKeyJwk)));
}

async function signDigest(privateKey, digest) {
  const sig = await globalThis.crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, new TextEncoder().encode(digest));
  return bytesToHex(new Uint8Array(sig));
}

async function verifyDigest(publicJwk, signatureHex, digest) {
  try {
    const key = await globalThis.crypto.subtle.importKey('jwk', { ...publicJwkOf(publicJwk), ext: true }, SIGN_ALG, false, ['verify']);
    return await globalThis.crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, hexToBytes(signatureHex), new TextEncoder().encode(digest));
  } catch {
    return false;
  }
}

function normalizeEvidence(evidence) {
  if (evidence === null || evidence === undefined) return null;
  if (typeof evidence !== 'object' || Array.isArray(evidence)) throw new Error('createApproval: evidence must be a plain object of named digests/ids');
  const out = {};
  for (const [k, v] of Object.entries(evidence)) {
    if (v === undefined || v === null || v === '') continue;
    if (typeof v !== 'string' && typeof v !== 'number' && typeof v !== 'boolean') {
      throw new Error(`createApproval: evidence.${k} must be a scalar`);
    }
    out[k] = v;
  }
  return Object.keys(out).length ? out : null;
}

async function digestOfReceipt(receipt) {
  return sha256Hex(canonicalJSON({
    v: RECEIPT_VERSION,
    action: receipt.action,
    args_digest: receipt.args_digest,
    signer_digest: receipt.signer_digest,
    created_at: receipt.created_at,
    seq: receipt.seq,
    prev_hash: receipt.prev_hash,
    policy_digest: receipt.policy_digest ?? null,
    evidence: receipt.evidence ?? null,
    key_id: receipt.key_id,
  }));
}

/**
 * Record a human approval for an irreversible action, bound to the exact action and
 * arguments, signed with ECDSA P-256 and linked to the previous receipt.
 *
 * - The signer identity is never stored in clear text: only a salted digest is kept.
 * - `keyPair` is an ECDSA P-256 key pair (generateSigningKey / importKeyPairJwk). When
 *   omitted, an ephemeral key is generated and its public key travels in the receipt.
 * - `previous` is the last receipt of the chain (or null for the first). Each receipt
 *   carries seq, prev_hash and chain_hash = SHA-256(prev_hash | digest | signature).
 * - `policy` (document) or `policy_digest` (string) binds the receipt to the policy
 *   that was evaluated; `evidence` binds it to named partner digests/ids (e.g. the
 *   supplier quote digest and the freight route id). Both are inside the signed digest.
 * - `key_id` is the SHA-256 thumbprint of the signing key's public JWK, so a verifier
 *   can pin the origin's key.
 */
export async function createApproval({
  action, args = {}, signer = 'unspecified-approver', keyPair = null, previous = null,
  policy = null, policyDigest: policyDigestValue = null, evidence = null,
} = {}) {
  if (typeof action !== 'string' || !action) throw new Error('createApproval: action is required');
  const pair = keyPair || await generateSigningKey();
  const created_at = new Date().toISOString();
  const args_digest = await sha256Hex(canonicalJSON(args));
  const signer_digest = (await sha256Hex(`policyguard/signer/v1|${String(signer)}`)).slice(0, 32);
  const seq = previous && Number.isInteger(previous.seq) ? previous.seq + 1 : 0;
  const prev_hash = previous && typeof previous.chain_hash === 'string' ? previous.chain_hash : 'GENESIS';
  const public_key = await exportPublicKeyJwk(pair.publicKey);
  const key_id = await keyIdOf(public_key);
  const policy_digest = policy ? await policyDigest(policy) : (policyDigestValue || null);
  if (policy_digest !== null && !/^[a-f0-9]{64}$/.test(String(policy_digest))) throw new Error('createApproval: policy_digest must be a SHA-256 hex digest');
  const cleanEvidence = normalizeEvidence(evidence);
  const payload = {
    v: RECEIPT_VERSION, action, args_digest, signer_digest, created_at, seq, prev_hash,
    policy_digest, evidence: cleanEvidence, key_id,
  };
  const digest = await sha256Hex(canonicalJSON(payload));
  const signature = await signDigest(pair.privateKey, digest);
  const chain_hash = await sha256Hex(`${prev_hash}|${digest}|${signature}`);
  return {
    approval_id: `APR-${digest.slice(0, 12).toUpperCase()}`,
    action,
    args_digest,
    signer_digest,
    signer: '[REDACTED·SIGNER]',
    status: 'approved',
    created_at,
    seq,
    prev_hash,
    policy_digest,
    evidence: cleanEvidence,
    key_id,
    digest,
    payload_hash: digest,
    signature,
    signature_alg: SIGNATURE_ALG,
    public_key,
    chain_hash,
    policyguard_version: POLICY_GUARD_VERSION,
  };
}

/**
 * Verify a receipt on its own, without the original arguments: status, signed digest,
 * approval id, key_id thumbprint, optional pinned key (publicKeyJwk / trustedKeys),
 * ECDSA signature and chain link. Use verifyApproval() to also bind it to the exact
 * action and argument payload.
 */
export async function verifyReceipt(receipt, { publicKeyJwk = null, trustedKeys = null } = {}) {
  if (!receipt || typeof receipt !== 'object') return { valid: false, reason: 'missing_receipt' };
  if (receipt.status !== 'approved') return { valid: false, reason: 'not_approved' };
  if (!receipt.signature) return { valid: false, reason: 'missing_signature' };
  const digest = await digestOfReceipt(receipt);
  if (digest !== receipt.digest) return { valid: false, reason: 'invalid_digest' };
  if (receipt.approval_id !== `APR-${digest.slice(0, 12).toUpperCase()}`) return { valid: false, reason: 'invalid_id' };
  const jwk = publicKeyJwk || receipt.public_key;
  if (!jwk || !jwk.x || !jwk.y) return { valid: false, reason: 'missing_public_key' };
  if (publicKeyJwk && receipt.public_key && (publicKeyJwk.x !== receipt.public_key.x || publicKeyJwk.y !== receipt.public_key.y)) {
    return { valid: false, reason: 'key_mismatch' };
  }
  if (!receipt.key_id) return { valid: false, reason: 'missing_key_id' };
  if ((await keyIdOf(jwk)) !== receipt.key_id) return { valid: false, reason: 'key_id_mismatch' };
  if (Array.isArray(trustedKeys) && !trustedKeys.includes(receipt.key_id)) return { valid: false, reason: 'untrusted_key' };
  if (!(await verifyDigest(jwk, receipt.signature, digest))) return { valid: false, reason: 'invalid_signature' };
  const chain_hash = await sha256Hex(`${receipt.prev_hash}|${digest}|${receipt.signature}`);
  if (chain_hash !== receipt.chain_hash) return { valid: false, reason: 'invalid_chain_link' };
  return {
    valid: true,
    action: receipt.action,
    approval_id: receipt.approval_id,
    created_at: receipt.created_at,
    seq: receipt.seq,
    chain_hash: receipt.chain_hash,
    signature_verified: true,
    key_id: receipt.key_id,
    policy_digest: receipt.policy_digest ?? null,
    evidence: receipt.evidence ?? null,
  };
}

/**
 * Verify a receipt: it is approved, bound to this exact action and argument payload,
 * signed by the ECDSA key in the receipt (or by `publicKeyJwk`, if pinned), and its
 * chain link is intact. Pass `signer` to check the salted signer digest and
 * `trustedKeys` (array of key_id strings) to require a pinned origin key.
 */
export async function verifyApproval(receipt, { action, args = {}, signer = null, publicKeyJwk = null, trustedKeys = null } = {}) {
  if (!receipt || typeof receipt !== 'object') return { valid: false, reason: 'missing_receipt' };
  if (receipt.status !== 'approved') return { valid: false, reason: 'not_approved' };
  if (receipt.action !== action) return { valid: false, reason: 'action_mismatch' };
  const args_digest = await sha256Hex(canonicalJSON(args));
  if (receipt.args_digest !== args_digest) return { valid: false, reason: 'payload_mismatch' };
  if (typeof signer === 'string') {
    const signer_digest = (await sha256Hex(`policyguard/signer/v1|${signer}`)).slice(0, 32);
    if (signer_digest !== receipt.signer_digest) return { valid: false, reason: 'signer_mismatch' };
  }
  return verifyReceipt(receipt, { publicKeyJwk, trustedKeys });
}

/**
 * Verify an ordered receipt ledger: sequence numbers 0..n-1, prev_hash links, payload
 * digests, key_id thumbprints, ECDSA signatures and chain hashes. Pass `trustedKeys`
 * (array of key_id strings) to require every receipt to be signed by a pinned origin
 * key. Removing, reordering or editing any receipt breaks the chain at the first bad
 * entry; a receipt re-signed by another key fails with untrusted_key.
 */
export async function verifyChain(receipts = [], { trustedKeys = null } = {}) {
  if (!Array.isArray(receipts)) return { valid: false, length: 0, reason: 'not_an_array' };
  let prev = null;
  for (let i = 0; i < receipts.length; i += 1) {
    const r = receipts[i];
    const fail = (reason) => ({ valid: false, length: receipts.length, broken_at: i, reason });
    if (!r || typeof r !== 'object') return fail('missing_receipt');
    if (r.seq !== i) return fail('sequence_gap');
    const expectedPrev = i === 0 ? 'GENESIS' : prev.chain_hash;
    if (r.prev_hash !== expectedPrev) return fail('prev_hash_mismatch');
    const digest = await digestOfReceipt(r);
    if (digest !== r.digest) return fail('invalid_digest');
    if (r.approval_id !== `APR-${digest.slice(0, 12).toUpperCase()}`) return fail('invalid_id');
    if (!r.public_key || !r.public_key.x || !r.signature) return fail('missing_signature');
    if (!r.key_id) return fail('missing_key_id');
    if ((await keyIdOf(r.public_key)) !== r.key_id) return fail('key_id_mismatch');
    if (Array.isArray(trustedKeys) && !trustedKeys.includes(r.key_id)) return fail('untrusted_key');
    if (!(await verifyDigest(r.public_key, r.signature, digest))) return fail('invalid_signature');
    const chain_hash = await sha256Hex(`${r.prev_hash}|${digest}|${r.signature}`);
    if (chain_hash !== r.chain_hash) return fail('invalid_chain_link');
    prev = r;
  }
  return {
    valid: true,
    length: receipts.length,
    head: prev ? prev.chain_hash : 'GENESIS',
    key_ids: [...new Set(receipts.map((r) => r.key_id))],
  };
}

/* ------------------------------------------------------------------ *
 * 4 · Layer: wrap a site action definition
 * ------------------------------------------------------------------ */

/**
 * Wrap an existing site-action definition with the PolicyGuard layer. The definition
 * keeps its name, schema and effect, so the site remains a normal MVP 0.3 site.
 *
 * @param definition The action definition registered with the runtime.
 * @param options:
 *   - sanitizeInput: string[]   text arguments to scrub before execute (untrusted content)
 *   - sanitizeResult: boolean   scrub every string in the result before the model sees it
 *                               and report the vectors (default: true)
 *   - gate: (args) => verdict   deterministic policy gate run before execute; a verdict
 *                               with allowed:false (or ok:false) refuses the call
 *   - receipt: boolean          attach a signed approval receipt to a successful result
 *                               (default: true for effect "irreversible")
 *   - keyPair, previous, policy, evidence  signing key, previous receipt, policy document
 *                               and evidence for the chain (evidence may be a function of args)
 * @returns a wrapped action definition.
 */
export function withPolicyGuard(definition, options = {}) {
  const wrapped = { ...definition };
  wrapped.execute = async (args, context) => {
    const guard = {};
    let nextArgs = args;

    if (Array.isArray(options.sanitizeInput) && args && typeof args === 'object') {
      nextArgs = { ...args };
      const events = [];
      for (const field of options.sanitizeInput) {
        if (typeof nextArgs[field] === 'string') {
          const result = scanText(nextArgs[field]);
          if (result.blocked) events.push({ field, vectors: result.vectors });
          nextArgs[field] = result.clean;
        }
      }
      if (events.length) guard.sanitized_input = events;
    }

    if (typeof options.gate === 'function') {
      const verdict = await options.gate(nextArgs);
      if (verdict && verdict.ok === false) return verdict;
      if (verdict && verdict.allowed === false) {
        return {
          ok: false,
          reason: `PolicyGuard blocked: ${(verdict.reasons || []).join('; ') || 'policy check failed'}`,
          reasons: verdict.reasons || [],
          findings: verdict.findings || [],
          gate: 'policyguard',
        };
      }
    }

    let result = await definition.execute(nextArgs, context);

    if (options.sanitizeResult !== false && result && typeof result === 'object') {
      const clean = sanitizeDeep(result, { maxLength: 4000 });
      result = clean.data;
      if (clean.blocked) {
        guard.sanitized_result = clean.vectors;
        guard.result_events = clean.events.map((e) => ({ path: e.path, vectors: e.vectors }));
      }
    }

    const wantsReceipt = options.receipt ?? (definition.effect === 'irreversible');
    if (wantsReceipt && result && result.ok === true && !result.approval) {
      const previous = typeof options.previous === 'function' ? await options.previous() : options.previous;
      const evidence = typeof options.evidence === 'function' ? await options.evidence(nextArgs) : options.evidence;
      const receipt = await createApproval({
        action: definition.name, args: nextArgs, keyPair: options.keyPair || null, previous: previous || null,
        policy: options.policy || null, evidence: evidence || null,
      });
      result = { ...result, approval: receipt };
    }

    if (Object.keys(guard).length && result && typeof result === 'object') {
      result = { ...result, policyguard: { ...(result.policyguard || {}), ...guard } };
    }
    return result;
  };
  return wrapped;
}

export default {
  POLICY_GUARD_VERSION, SIGNATURE_ALG, RECEIPT_VERSION, POLICY_OPS,
  canonicalJSON, sha256Hex, foldText, scanText, sanitizeDeep,
  evaluatePolicyDocument, lintPolicy, extendPolicy, procurementPolicy, tradePolicy, logisticsPolicy, policyDigest, evaluatePolicy,
  generateSigningKey, exportPublicKeyJwk, exportKeyPair, importKeyPairJwk, keyIdOf,
  createApproval, verifyApproval, verifyReceipt, verifyChain, withPolicyGuard,
};
