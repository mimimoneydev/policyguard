/**
 * Origin C :: Riftline Freight & Customs Broker — business logic.
 *
 * Shared by the storefront page, the assistant's site actions and the partner
 * action bridge. Pure ES module: no DOM access.
 *
 * PolicyGuard is layered on top of this conformant site: the irreversible waybill
 * booking issues an ECDSA P-256 signed, hash-chained human-approval receipt (bound to
 * the exact route, value and reference) through js/policy-guard.js.
 *
 * Real data anchors (see data/reference.json): the HS chapter titles come from the
 * WCO Harmonized System 2022 nomenclature, and freight quotes are also converted to
 * the destination currency with a live USD reference rate (ExchangeRate-API open
 * endpoint, cached 12 h) with a dated snapshot as the offline fallback. Corridor
 * rates and duty percentages remain synthetic demo data.
 */
import {
  canonicalJSON, sha256Hex, createApproval, verifyChain, evaluatePolicyDocument,
  generateSigningKey, exportKeyPair, importKeyPairJwk, exportPublicKeyJwk, keyIdOf,
  SIGNATURE_ALG, POLICY_GUARD_VERSION,
} from './policy-guard.js';

const MEMORY = new Map();
const storage = () => (typeof localStorage !== 'undefined' ? localStorage : {
  getItem: (k) => (MEMORY.has(k) ? MEMORY.get(k) : null),
  setItem: (k, v) => MEMORY.set(k, String(v)),
});

const WAYBILLS_KEY = 'freight_waybills';
const SIGNING_KEY = 'policyguard_signing_key_v1';
const FX_CACHE_KEY = 'policyguard_fx_v1';
const FX_URL = 'https://open.er-api.com/v6/latest/USD';
const FX_TTL_MS = 12 * 60 * 60 * 1000;
const FX_QUOTE = { UG: 'UGX', KE: 'KES' };
const LPI_URL = 'https://api.worldbank.org/v2/country/{ISO3}/indicator/LP.LPI.OVRL.XQ?format=json&per_page=60';
const LPI_TTL_MS = 24 * 60 * 60 * 1000;
const LPI_CACHE_KEY = 'policyguard_lpi_v1';
const ISO2_TO_ISO3 = { KE: 'KEN', UG: 'UGA', TZ: 'TZA', NL: 'NLD', SS: 'SSD' };
const round2 = (n) => Math.round(n * 100) / 100;

/* ------------------------------------------------------------------ *
 * Corridor registry + reference data
 * ------------------------------------------------------------------ */

let registryCache = null;
let referenceCache = null;

async function loadJson(rel, what) {
  const url = new URL(rel, import.meta.url);
  if (typeof process !== 'undefined' && process.versions?.node) {
    const { readFile } = await import('node:fs/promises');
    return JSON.parse(await readFile(url, 'utf8'));
  }
  const res = await fetch(url, { cache: 'no-store' });
  if (!res.ok) throw new Error(`${what} fetch failed: HTTP ${res.status}`);
  return res.json();
}

export async function registry() {
  if (registryCache) return registryCache;
  registryCache = await loadJson('../data/corridors.json', 'corridor registry');
  return registryCache;
}

export async function reference() {
  if (referenceCache) return referenceCache;
  referenceCache = await loadJson('../data/reference.json', 'reference data');
  return referenceCache;
}

/* ------------------------------------------------------------------ *
 * State helpers
 * ------------------------------------------------------------------ */

export function today() {
  const now = new Date();
  const iso = now.toISOString().slice(0, 10);
  const label = now.toLocaleDateString('en-US', { weekday: 'short', year: 'numeric', month: 'short', day: 'numeric' });
  return { iso, label };
}

export function listWaybills() {
  try {
    const rows = JSON.parse(storage().getItem(WAYBILLS_KEY) || '[]');
    return Array.isArray(rows) ? rows : [];
  } catch {
    return [];
  }
}

function emitChange() {
  if (typeof window !== 'undefined' && typeof window.dispatchEvent === 'function') {
    window.dispatchEvent(new CustomEvent('freight:changed'));
  }
}

function findCorridor(reg, originPort, destinationCity) {
  const a = String(originPort || '').toLowerCase().trim();
  const b = String(destinationCity || '').toLowerCase().trim();
  return reg.corridors.find((c) =>
    c.origin_port.toLowerCase() === a && c.destination_city.toLowerCase() === b);
}

/* ------------------------------------------------------------------ *
 * Real data anchors: live FX reference + HS nomenclature
 * ------------------------------------------------------------------ */

/**
 * USD -> destination currency reference rate. In the browser this calls the
 * ExchangeRate-API open endpoint (cached for 12 h in this origin's storage); offline,
 * or when the endpoint fails, it falls back to the dated snapshot in
 * data/reference.json. Under Node the snapshot is used unless POLICYGUARD_FX_LIVE=1.
 */
export async function getFxRate(quote) {
  const ref = await reference();
  const snap = ref.fx_snapshot || {};
  const snapshotRate = snap.rates ? snap.rates[quote] : undefined;
  if (!quote || !Number.isFinite(Number(snapshotRate))) return null;

  let cached = null;
  try { cached = JSON.parse(storage().getItem(FX_CACHE_KEY) || 'null'); } catch { cached = null; }
  if (cached && cached.rates && Number.isFinite(Number(cached.rates[quote])) && (Date.now() - cached.fetched_ms) < FX_TTL_MS) {
    return { base: 'USD', quote, rate: Number(cached.rates[quote]), source: 'live', as_of: cached.as_of, provider: snap.provider || 'open.er-api.com', cached: true };
  }

  const inBrowser = typeof window !== 'undefined' && typeof fetch === 'function';
  const liveAllowed = inBrowser || (typeof process !== 'undefined' && process.env?.POLICYGUARD_FX_LIVE === '1');
  if (liveAllowed) {
    let timer = null;
    try {
      const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
      if (controller) timer = setTimeout(() => controller.abort(), 3500);
      const res = await fetch(FX_URL, { cache: 'no-store', signal: controller ? controller.signal : undefined });
      if (timer) clearTimeout(timer);
      if (res.ok) {
        const data = await res.json();
        const rate = data && data.result === 'success' && data.rates ? Number(data.rates[quote]) : NaN;
        if (Number.isFinite(rate) && rate > 0) {
          const record = { rates: { [quote]: rate }, as_of: data.time_last_update_utc || new Date().toISOString(), fetched_ms: Date.now() };
          storage().setItem(FX_CACHE_KEY, JSON.stringify(record));
          return { base: 'USD', quote, rate, source: 'live', as_of: record.as_of, provider: snap.provider || 'open.er-api.com', cached: false };
        }
      }
    } catch { /* fall back to the snapshot below */ }
    if (timer) clearTimeout(timer);
  }
  return { base: 'USD', quote, rate: Number(snapshotRate), source: 'snapshot', as_of: snap.date, provider: snap.provider || 'open.er-api.com', cached: false };
}

/** WCO HS 2022 chapter for an HS code, from the curated table in data/reference.json. */
export async function hsChapter(hsCode) {
  const ref = await reference();
  const hs = String(hsCode || '').trim();
  const chapter = hs.slice(0, 2);
  return { chapter, title: (ref.hs_chapters || {})[chapter] || null, nomenclature: ref.nomenclature || 'WCO HS 2022' };
}

/**
 * World Bank Logistics Performance Index overall score (1–5) for a country. In the
 * browser this calls the World Bank API (cached 24 h in this origin's storage); offline,
 * or when the call fails, it falls back to the dated snapshot in data/reference.json.
 * Under Node the snapshot is used unless POLICYGUARD_LPI_LIVE=1.
 */
export async function getLogisticsIndex(country) {
  const iso2 = String(country || '').trim().toUpperCase();
  const iso3 = ISO2_TO_ISO3[iso2];
  if (!iso3) return null;
  const ref = await reference();
  const snap = (ref.lpi_snapshot && ref.lpi_snapshot.scores) || {};
  const snapshot = snap[iso3] || null;
  const provider = (ref.lpi_snapshot && ref.lpi_snapshot.provider) || 'World Bank LPI';

  let cached = null;
  try { cached = JSON.parse(storage().getItem(LPI_CACHE_KEY) || 'null'); } catch { cached = null; }
  if (cached && cached.scores && cached.scores[iso3] && (Date.now() - cached.fetched_ms) < LPI_TTL_MS) {
    return { country: iso2, iso3, score: cached.scores[iso3].score, year: cached.scores[iso3].year, source: 'live', provider, cached: true };
  }

  const inBrowser = typeof window !== 'undefined' && typeof fetch === 'function';
  const liveAllowed = inBrowser || (typeof process !== 'undefined' && process.env?.POLICYGUARD_LPI_LIVE === '1');
  if (liveAllowed) {
    let timer = null;
    try {
      const controller = typeof AbortController !== 'undefined' ? new AbortController() : null;
      if (controller) timer = setTimeout(() => controller.abort(), 3500);
      const res = await fetch(LPI_URL.replace('{ISO3}', iso3), { cache: 'no-store', signal: controller ? controller.signal : undefined });
      if (timer) clearTimeout(timer);
      if (res.ok) {
        const data = await res.json();
        const rows = Array.isArray(data) ? (data[1] || []) : [];
        const valid = rows.filter((r) => r && r.value !== null && r.value !== undefined).sort((a, b) => Number(b.date) - Number(a.date));
        if (valid.length) {
          const latest = { score: Number(valid[0].value), year: Number(valid[0].date) };
          const scores = { ...(cached && cached.scores ? cached.scores : {}), [iso3]: latest };
          storage().setItem(LPI_CACHE_KEY, JSON.stringify({ scores, fetched_ms: Date.now() }));
          return { country: iso2, iso3, score: latest.score, year: latest.year, source: 'live', provider, cached: false };
        }
      }
    } catch { /* fall back to the snapshot below */ }
    if (timer) clearTimeout(timer);
  }
  if (!snapshot) return { country: iso2, iso3, score: null, year: null, source: 'none', provider };
  return { country: iso2, iso3, score: snapshot.score, year: snapshot.year, source: 'snapshot', provider };
}

/**
 * Riftline's deterministic booking policy, evaluated before a waybill is booked and
 * bound into the signed receipt (policy_digest).
 */
export function bookingPolicy() {
  return {
    id: 'policyguard/freight-booking',
    version: 1,
    description: 'Deterministic guardrails for a waybill booking: a corridor route id, a positive declared cargo value and a non-empty reference.',
    rules: [
      { id: 'known_route', code: 'ROUTE_REQUIRED', when: { field: 'route_id', op: 'starts_with', value: 'CRT-' }, message: 'Booking must name a corridor route id (CRT-…)' },
      { id: 'cargo_value_range', code: 'CARGO_VALUE_RANGE', when: { field: 'cargo_value_usd', op: 'between', value: [0.01, 100000000] }, message: 'Declared cargo value ${cargo_value_usd:usd} is outside the bookable range' },
      { id: 'reference_present', code: 'REFERENCE_REQUIRED', when: { field: 'reference', op: 'matches', value: '\\S' }, message: 'Booking must carry a reference, such as the buyer quote id' },
    ],
  };
}

/* ------------------------------------------------------------------ *
 * Read actions
 * ------------------------------------------------------------------ */

export async function getState() {
  const reg = await registry();
  const ref = await reference();
  const waybills = listWaybills();
  return {
    today: today().iso,
    today_label: today().label,
    registry_version: reg.registry_version,
    currency: reg.currency || 'USD',
    customs_union: reg.customs_union,
    corridors: reg.corridors,
    restricted_hs_prefixes: reg.restricted_hs_prefixes || [],
    waybills,
    reference: {
      version: ref.reference_version,
      nomenclature: ref.nomenclature,
      hs_chapters: ref.hs_chapters,
      fx_snapshot: ref.fx_snapshot,
      lpi_snapshot: ref.lpi_snapshot,
      sources: ref.sources,
      note: ref.note,
    },
    page_facts: {
      name: 'Riftline Freight & Customs Broker',
      role: 'Independent cross-border logistics node in the PolicyGuard reference mesh',
      notes: 'Freight is quoted per corridor from the published base rate plus a per-kilogram rate. Duty is a share of the declared cargo value. Quotes also carry a local-currency reference conversion (live USD rate, dated snapshot fallback), the World Bank Logistics Performance Index score for the destination country (live, snapshot fallback), UN/LOCODE port and city codes and the WCO HS 2022 chapter for the HS code. Corridor rates and duty percentages are demo data; waybills are booked in this browser only.',
    },
  };
}

export async function calculateFreightAndDuty({ origin_port, destination_city, weight_kg, cargo_value_usd } = {}) {
  const reg = await registry();
  const corridor = findCorridor(reg, origin_port, destination_city);
  if (!corridor) {
    return {
      ok: false,
      reason: `No corridor for ${origin_port} → ${destination_city}. Available lanes: ${reg.corridors.map((c) => `${c.origin_port} → ${c.destination_city}`).join('; ')}`,
      field: 'origin_port',
    };
  }
  const weight = Number(weight_kg);
  const value = Number(cargo_value_usd);
  if (!Number.isFinite(weight) || weight <= 0) {
    return { ok: false, reason: 'weight_kg must be a positive number', field: 'weight_kg' };
  }
  if (!Number.isFinite(value) || value < 0) {
    return { ok: false, reason: 'cargo_value_usd must be zero or a positive number', field: 'cargo_value_usd' };
  }
  const freight_cost_usd = round2(corridor.base_freight_usd + corridor.per_kg_usd * weight);
  const customs_duty_usd = round2(value * corridor.duty_rate);

  // Real data anchors: local-currency conversion (live rate or snapshot) and the
  // World Bank Logistics Performance Index score of the destination country.
  const quoteCurrency = FX_QUOTE[corridor.destination_country] || null;
  const fx = quoteCurrency ? await getFxRate(quoteCurrency) : null;
  const logistics_index = await getLogisticsIndex(corridor.destination_country);

  return {
    ok: true,
    route_id: corridor.route_id,
    carrier_route: corridor.carrier_route,
    origin_port: corridor.origin_port,
    destination_city: corridor.destination_city,
    origin_locode: corridor.origin_locode || null,
    destination_locode: corridor.destination_locode || null,
    origin_country: corridor.origin_country,
    destination_country: corridor.destination_country,
    weight_kg: weight,
    cargo_value_usd: value,
    freight_cost_usd,
    customs_duty_usd,
    duty_rate: corridor.duty_rate,
    transit_days: corridor.transit_days,
    required_certificates: corridor.required_certificates || [],
    fx,
    cargo_value_local: fx ? round2(value * fx.rate) : null,
    freight_local: fx ? round2(freight_cost_usd * fx.rate) : null,
    duty_local: fx ? round2(customs_duty_usd * fx.rate) : null,
    logistics_index,
  };
}

export async function verifyExportCompliance({ hs_code, origin_country, destination_country } = {}) {
  const reg = await registry();
  const hs = String(hs_code || '').trim();
  if (!hs) return { ok: false, reason: 'hs_code is required', field: 'hs_code' };
  if (!/^\d{4}(\.\d{2})?$/.test(hs)) {
    return { ok: false, reason: 'hs_code must be a 4-digit HS heading, optionally with a 2-digit subheading, such as 9026.20', field: 'hs_code' };
  }
  const from = String(origin_country || '').trim().toUpperCase();
  const to = String(destination_country || '').trim().toUpperCase();
  if (!/^[A-Z]{2}$/.test(from) || !/^[A-Z]{2}$/.test(to)) {
    return { ok: false, reason: 'origin_country and destination_country must be two-letter ISO country codes', field: 'origin_country' };
  }
  const hsRef = await hsChapter(hs);
  const restricted = (reg.restricted_hs_prefixes || []).some((p) => hs.startsWith(p));
  const corridor = reg.corridors.find((c) => c.origin_country === from && c.destination_country === to);
  const required_certificates = corridor?.required_certificates || [
    'Commercial Invoice', 'Certificate of Origin', 'PVoC Conformity Certificate',
  ];
  if (restricted) {
    return {
      ok: true,
      hs_code: hs,
      hs_chapter: hsRef.chapter,
      hs_chapter_title: hsRef.title,
      nomenclature: hsRef.nomenclature,
      origin_country: from,
      destination_country: to,
      clearance_granted: false,
      required_certificates: [...required_certificates, 'Export Control Licence'],
      reason: `HS ${hs} falls under restricted export-control prefixes`,
    };
  }
  return {
    ok: true,
    hs_code: hs,
    hs_chapter: hsRef.chapter,
    hs_chapter_title: hsRef.title,
    nomenclature: hsRef.nomenclature,
    origin_country: from,
    destination_country: to,
    clearance_granted: true,
    required_certificates,
    reason: corridor ? `Cleared under ${corridor.route_id}` : 'Cleared under default EAC/COMESA schedule',
  };
}

/* ------------------------------------------------------------------ *
 * Irreversible write: book a waybill slot
 * ------------------------------------------------------------------ */

/** Read-only check used before the visitor confirms. Returns the refusal or the details. */
export async function checkWaybill({ route_id, cargo_value_usd, reference } = {}) {
  const reg = await registry();
  const corridor = reg.corridors.find((c) => c.route_id === route_id);
  if (!corridor) {
    return { ok: false, reason: `Unknown route_id: ${route_id}. Use a route id from website_get_freight_state.`, field: 'route_id' };
  }
  const value = Number(cargo_value_usd);
  if (!Number.isFinite(value) || value <= 0) {
    return { ok: false, reason: 'cargo_value_usd must be a positive number', field: 'cargo_value_usd' };
  }
  const ref = String(reference || '').trim();
  if (!ref) return { ok: false, reason: 'reference is required, such as the buyer quote id', field: 'reference' };
  return {
    ok: true,
    route_id: corridor.route_id,
    carrier_route: corridor.carrier_route,
    origin_port: corridor.origin_port,
    destination_city: corridor.destination_city,
    transit_days: corridor.transit_days,
    cargo_value_usd: value,
    reference: ref,
  };
}

/** This origin's ECDSA P-256 signing key pair (generated once, kept in this origin's storage). */
export async function getSigningKey() {
  let stored = null;
  try { stored = JSON.parse(storage().getItem(SIGNING_KEY) || 'null'); } catch { stored = null; }
  if (stored && stored.publicKeyJwk && stored.privateKeyJwk) {
    try { return await importKeyPairJwk(stored); } catch { /* regenerate below */ }
  }
  const pair = await generateSigningKey();
  storage().setItem(SIGNING_KEY, JSON.stringify(await exportKeyPair(pair)));
  return pair;
}

/** key_id thumbprint (SHA-256 of the public JWK) of this origin's signing key. */
export async function getKeyId() {
  const pair = await getSigningKey();
  return keyIdOf(await exportPublicKeyJwk(pair.publicKey));
}

export async function bookWaybillSlot({ route_id, cargo_value_usd, reference } = {}) {
  const check = await checkWaybill({ route_id, cargo_value_usd, reference });
  if (!check.ok) return check;
  // Deterministic policy gate before any waybill is booked (no model call).
  const verdict = evaluatePolicyDocument(bookingPolicy(), { route_id, cargo_value_usd: check.cargo_value_usd, reference: check.reference });
  if (!verdict.allowed) {
    return { ok: false, reason: `PolicyGuard blocked: ${verdict.reasons.join('; ')}`, reasons: verdict.reasons, findings: verdict.findings, gate: 'policyguard' };
  }
  const waybills = listWaybills();
  const previous = waybills.length ? waybills[waybills.length - 1].approval : null;
  const args = { route_id, cargo_value_usd: check.cargo_value_usd, reference: check.reference };
  // PolicyGuard layer: the visitor confirmed in the runtime dialog; record a receipt
  // bound to the exact booking arguments, the booking policy digest and the reference,
  // signed with ECDSA P-256 and linked to the previous booking's receipt.
  const approval = await createApproval({
    action: 'book_waybill_slot', args, signer: 'freight page visitor',
    keyPair: await getSigningKey(), previous,
    policy: bookingPolicy(),
    evidence: { route_id, reference: check.reference },
  });
  const waybill_number = `WB-${(await sha256Hex(canonicalJSON({ ...args, approval_id: approval.approval_id }))).slice(0, 12).toUpperCase()}`;
  const record = {
    waybill_number,
    route_id,
    carrier_route: check.carrier_route,
    origin_port: check.origin_port,
    destination_city: check.destination_city,
    transit_days: check.transit_days,
    cargo_value_usd: check.cargo_value_usd,
    reference: check.reference,
    status: 'booked',
    approval_id: approval.approval_id,
    approval_digest: approval.digest,
    args_digest: approval.args_digest,
    signer_digest: approval.signer_digest,
    policy_digest: approval.policy_digest,
    evidence: approval.evidence,
    key_id: approval.key_id,
    signature: approval.signature,
    signature_alg: approval.signature_alg,
    seq: approval.seq,
    chain_hash: approval.chain_hash,
    approval,
    created_at: approval.created_at,
  };
  waybills.push(record);
  storage().setItem(WAYBILLS_KEY, JSON.stringify(waybills));
  emitChange();
  return { ok: true, ...record };
}

/** Verify the signature, pinned key and hash-chain of every waybill receipt in this browser. */
export async function verifyWaybillChain() {
  const rows = listWaybills().map((r) => r.approval).filter(Boolean);
  const trustedKeys = [await getKeyId()];
  return { ...(await verifyChain(rows, { trustedKeys })), signature_alg: SIGNATURE_ALG, policyguard_version: POLICY_GUARD_VERSION, pinned_key: trustedKeys[0] };
}

export default {
  registry, reference, today, listWaybills, getState, calculateFreightAndDuty, getFxRate, hsChapter, getLogisticsIndex,
  verifyExportCompliance, checkWaybill, bookWaybillSlot, verifyWaybillChain, getSigningKey, getKeyId, bookingPolicy,
};
