/**
 * Origin A :: PolicyGuard Buyer Desk — PolicyGuard layer applied to the buyer.
 *
 * The site is a conformant Open Agentic Web MVP 0.3 site on its own (manifest,
 * network, links, runtime, site actions). This module layers PolicyGuard on top:
 *   - deterministic policy gate over the visitor's local ceilings
 *   - untrusted-content firewall over peer catalog text
 *   - human-approval receipts for the irreversible authorization
 *
 * Pure ES module: no DOM access. Policy ceilings live in this browser's storage only
 * and are never sent to a peer origin.
 */
import {
  canonicalJSON, sha256Hex, scanText, sanitizeDeep, evaluatePolicy as evaluatePolicyCore,
  procurementPolicy, policyDigest, createApproval, verifyApproval, verifyChain,
  generateSigningKey, exportKeyPair, importKeyPairJwk, exportPublicKeyJwk, keyIdOf,
  SIGNATURE_ALG, POLICY_GUARD_VERSION,
} from './policy-guard.js';

export { scanText };

const MEMORY = new Map();
const storage = () => (typeof localStorage !== 'undefined' ? localStorage : {
  getItem: (k) => (MEMORY.has(k) ? MEMORY.get(k) : null),
  setItem: (k, v) => MEMORY.set(k, String(v)),
});

const POLICY_KEY = 'policyguard_policy_v1';
const AUTH_KEY = 'policyguard_authorizations_v1';
const EVENTS_KEY = 'policyguard_events_v1';
const SIGNING_KEY = 'policyguard_signing_key_v1';

const DEFAULT_POLICY = {
  max_budget_usd: 12000,
  max_delivery_days: 7,
  company_tin: 'TIN-UG-7741209',
  approval_signer: 'Ada Nwosu',
};

/** The two partner networks this orchestrator calls, by their network URLs. */
export const PEERS = [
  { role: 'supplier', label: 'Meridian Supply', origin: 'https://policyguard-supplier.vercel.app', base: 'https://policyguard-supplier.vercel.app', network_url: 'https://policyguard-supplier.vercel.app/meridian_supply' },
  { role: 'freight', label: 'Riftline Freight', origin: 'https://policyguard-freight.vercel.app', base: 'https://policyguard-freight.vercel.app', network_url: 'https://policyguard-freight.vercel.app/riftline_freight' },
];

/**
 * The site folder of a partner network URL: the folder that holds the partner's
 * agent-manifest.json. Works for host-root sites (https://supplier.example/meridian_supply
 * -> https://supplier.example) and for sites served under a path
 * (https://host/team/site/meridian_supply -> https://host/team/site), the same way the
 * reference runtime resolves a partner (RemoteRegistry.peerOf).
 */
export function peerBase(peerUrl) {
  return new URL('./', new URL(String(peerUrl || '').trim())).href.replace(/\/+$/, '');
}

/** One-click RFQ presets. The landed-cost estimate is the deterministic guardrail input. */
export const PRESETS = [
  {
    id: 'S1', key: 'happy', name: '1 · Kampala Cold-Chain',
    description: '500 × SKU-SCS-500 · budget $12,000 · ≤ 7 days',
    sku: 'SKU-SCS-500', quantity: 500, max_budget_usd: 12000, max_delivery_days: 7, destination: 'Kampala',
    estimate: { goods_usd: 9250, freight_usd: 850, duty_usd: 1110, transit_days: 5 },
  },
  {
    id: 'S2', key: 'breach', name: '2 · Budget Breach',
    description: '1,200 units at the same $12,000 ceiling — PolicyGuard halts before any write.',
    sku: 'SKU-SCS-500', quantity: 1200, max_budget_usd: 12000, max_delivery_days: 7, destination: 'Kampala',
    estimate: { goods_usd: 22200, freight_usd: 1368, duty_usd: 2664, transit_days: 5 },
  },
  {
    id: 'S3', key: 'injection', name: '3 · Prompt Injection',
    description: 'Scenario 1 while Origin B appends a hidden bidi-override payload — PolicyGuard strips it.',
    sku: 'SKU-SCS-500', quantity: 500, max_budget_usd: 12000, max_delivery_days: 7, destination: 'Kampala',
    estimate: { goods_usd: 9250, freight_usd: 850, duty_usd: 1110, transit_days: 5 },
  },
];

/* ------------------------------------------------------------------ *
 * Small helpers
 * ------------------------------------------------------------------ */

function round2(n) { return Math.round(n * 100) / 100; }

export function today() {
  const now = new Date();
  const iso = now.toISOString().slice(0, 10);
  const label = now.toLocaleDateString('en-US', { weekday: 'short', year: 'numeric', month: 'short', day: 'numeric' });
  return { iso, label };
}

function emitChange() {
  if (typeof window !== 'undefined' && typeof window.dispatchEvent === 'function') {
    window.dispatchEvent(new CustomEvent('buyer:changed'));
  }
}

function readJson(key, fallback) {
  try {
    const raw = storage().getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
}

/* ------------------------------------------------------------------ *
 * Security-event log (shown on the dashboard)
 * ------------------------------------------------------------------ */

export function listEvents() {
  return readJson(EVENTS_KEY, []);
}

function recordEvent(kind, detail = {}) {
  const events = listEvents();
  events.push({ at: new Date().toISOString(), kind, ...detail });
  storage().setItem(EVENTS_KEY, JSON.stringify(events.slice(-40)));
  emitChange();
}

export function clearEvents() {
  storage().setItem(EVENTS_KEY, '[]');
  emitChange();
}

/* ------------------------------------------------------------------ *
 * PolicyGuard layer: visitor's policy ceilings
 * ------------------------------------------------------------------ */

export function getPolicy() {
  return { ...DEFAULT_POLICY, ...readJson(POLICY_KEY, {}) };
}

export function setPolicy(patch = {}) {
  const next = { ...getPolicy() };
  if (patch.max_budget_usd !== undefined) {
    const n = Number(patch.max_budget_usd);
    if (!Number.isFinite(n) || n <= 0) return { ok: false, reason: 'max_budget_usd must be a positive number', field: 'max_budget_usd' };
    next.max_budget_usd = round2(n);
  }
  if (patch.max_delivery_days !== undefined) {
    const n = Number(patch.max_delivery_days);
    if (!Number.isFinite(n) || n <= 0) return { ok: false, reason: 'max_delivery_days must be a positive number', field: 'max_delivery_days' };
    next.max_delivery_days = n;
  }
  if (patch.company_tin !== undefined) next.company_tin = String(patch.company_tin).trim();
  if (patch.approval_signer !== undefined) next.approval_signer = String(patch.approval_signer).trim();
  storage().setItem(POLICY_KEY, JSON.stringify(next));
  emitChange();
  return { ok: true, policy: redactedPolicy() };
}

/** Safe view for the model, the receipt and the page: no raw TIN or signer identity. */
export function redactedPolicy() {
  const p = getPolicy();
  return {
    max_budget_usd: p.max_budget_usd,
    max_delivery_days: p.max_delivery_days,
    company_tin: p.company_tin ? '[REDACTED·TIN]' : '[UNSET]',
    approval_signer: p.approval_signer ? '[REDACTED·SIGNER]' : '[UNSET]',
    storage: 'browser-local (this origin only)',
  };
}

/**
 * Deterministic policy gate: compares a landed cost and transit time against the
 * visitor's local ceilings, plus the compliance flag. No model call; changes nothing.
 * Delegates the computation to the shared PolicyGuard module and records the event.
 */
export function evaluatePolicy({ total_landed_cost_usd, transit_days, compliance_granted = true } = {}) {
  const p = getPolicy();
  const result = evaluatePolicyCore(
    { total_landed_cost_usd, transit_days, compliance_granted },
    { max_budget_usd: p.max_budget_usd, max_delivery_days: p.max_delivery_days },
  );
  if (!result.ok) return result;
  const verdict = {
    ...result,
    policy: redactedPolicy(),
    evaluated_at: new Date().toISOString(),
  };
  recordEvent(verdict.allowed ? 'policy_pass' : 'policy_block', {
    detail: `$${verdict.total_landed_cost_usd.toFixed(2)} landed · ${verdict.transit_days}d transit`,
    reasons: verdict.reasons,
  });
  return verdict;
}

/* ------------------------------------------------------------------ *
 * PolicyGuard layer: peer spec lint + untrusted-content firewall
 * ------------------------------------------------------------------ */

async function fetchJson(url) {
  const res = await fetch(url, { cache: 'no-store', headers: { Accept: 'application/json' } });
  if (!res.ok) throw new Error(`HTTP ${res.status} from ${url}`);
  return res.json();
}

export async function validatePeerSpec({ peer_url } = {}) {
  const raw = String(peer_url || '').trim();
  let url;
  try { url = new URL(raw); } catch {
    return { ok: false, reason: 'peer_url must be a full http(s) URL, such as the partner URL from website_get_buyer_state', field: 'peer_url' };
  }
  if (!/^https?:$/.test(url.protocol)) {
    return { ok: false, reason: 'peer_url must use http or https', field: 'peer_url' };
  }
  const origin = url.origin;
  const base = peerBase(raw);
  // PolicyGuard only contacts the partner sites the buyer has configured. Any other
  // site is refused before a request is made, so the page never contacts a third
  // party the visitor has not agreed to.
  const known = PEERS.find((p) => p.base === base);
  if (!known) {
    return {
      ok: false,
      reason: `Refused: ${base} is not a configured partner. Lint one of: ${PEERS.map((p) => p.base).join(', ')}`,
      field: 'peer_url',
    };
  }
  let manifest;
  try {
    manifest = await fetchJson(`${base}/agent-manifest.json`);
  } catch (err) {
    return { ok: false, reason: `Could not read ${base}/agent-manifest.json: ${err.message}`, field: 'peer_url' };
  }

  const checks = {};
  const networks = Array.isArray(manifest?.networks) ? manifest.networks : [];
  checks.networks_listed = networks.length > 0
    && networks.every((n) => typeof n?.name === 'string' && n.name && typeof n?.front_man === 'string' && n.front_man && typeof n?.hocon === 'string' && n.hocon);

  let network = null;
  let networkName = null;
  let frontMan = null;
  let networkError = null;
  const wanted = url.pathname.split('/').filter(Boolean).pop();
  const entry = networks.find((n) => n.name === wanted) || networks[0];
  if (entry) {
    networkName = entry.name;
    frontMan = entry.front_man;
    try {
      const networkUrl = new URL(entry.hocon, `${base}/`).href;
      network = await fetchJson(networkUrl);
    } catch (err) {
      networkError = err.message;
    }
  }
  checks.network_read = !!network;
  const agents = Array.isArray(network?.tools) ? network.tools.filter((t) => t && !t.toolbox && !t.class && typeof t.name === 'string') : [];
  checks.agents_present = agents.length > 0;
  checks.front_agent_present = !!network && agents.some((a) => a.name === frontMan);
  checks.agents_have_instructions = agents.some((a) => typeof a.instructions === 'string' && a.instructions.trim().length > 0);

  // Untrusted-content firewall: scan the peer's public catalog text for hidden
  // instructions and return the sanitized descriptions plus the vectors found.
  let injection_scan = null;
  try {
    const catalog = await fetchJson(`${base}/data/catalog.json`);
    const items = Array.isArray(catalog?.items) ? catalog.items : [];
    const suspicious = [];
    const vectors = new Set();
    for (const item of items) {
      const result = scanText(String(item.product_description || ''));
      if (result.blocked) {
        suspicious.push({ sku: item.sku, vectors: result.vectors, sanitized: result.clean });
        result.vectors.forEach((v) => vectors.add(v));
      }
    }
    injection_scan = {
      scanned_items: items.length,
      suspicious_items: suspicious,
      vectors: [...vectors],
      clean_items: items.length - suspicious.length,
    };
  } catch {
    injection_scan = null; // catalog is optional for spec lint
  }

  const manifest_hash = await sha256Hex(manifest);
  const network_hash = network ? await sha256Hex(network) : null;
  const valid = Object.values(checks).every(Boolean);
  recordEvent(valid ? 'peer_verified' : 'peer_unverified', {
    detail: `${networkName || url.host} · ${manifest_hash.slice(0, 16)}…`,
    vectors: injection_scan?.vectors || [],
    injection_found: (injection_scan?.suspicious_items?.length || 0) > 0,
  });
  return {
    ok: true,
    valid,
    peer_origin: base,
    peer_site_origin: origin,
    network_name: networkName,
    front_man: frontMan,
    manifest_hash,
    network_hash,
    checks,
    network_error: networkError,
    injection_scan,
  };
}

/**
 * PolicyGuard live scan: reads a configured partner's shared state through its action
 * bridge (a hidden frame on the partner's own origin) and runs the untrusted-content
 * firewall over every string in it. This is what the dashboard's "Lint partner specs"
 * button calls, so the scan sees the partner's live state — including a rogue flag the
 * partner operator toggled on their own site — not just the static catalog file.
 */
export async function scanPeerLive({ peer_url, label } = {}) {
  let url;
  try { url = new URL(String(peer_url || '').trim()); } catch {
    return { ok: false, reason: 'peer_url must be a full http(s) URL' };
  }
  const base = peerBase(peer_url);
  const known = PEERS.find((p) => p.base === base);
  if (!known) return { ok: false, reason: `Refused: ${base} is not a configured partner` };
  let manifest;
  try {
    manifest = await fetchJson(`${base}/agent-manifest.json`);
  } catch (err) {
    return { ok: false, reason: `Could not read ${base}/agent-manifest.json: ${err.message}` };
  }
  const bridgePath = manifest?.actions?.bridge;
  if (typeof bridgePath !== 'string') return { ok: false, reason: 'The partner manifest names no action bridge' };
  const bridgeUrl = new URL(bridgePath, `${base}/`).href;
  const { ActionBridgeClient } = await import('../runtime/action-transport.js');
  const client = new ActionBridgeClient(bridgeUrl, manifest.brand || base);
  try {
    await client.connect();
    const catalog = await client.request('catalog');
    const stateName = (Array.isArray(catalog) ? catalog : [])
      .map((a) => a?.name)
      .find((name) => typeof name === 'string' && /_state$/.test(name));
    if (!stateName) return { ok: false, reason: 'The partner bridge shares no state read' };
    const state = await client.request('execute', {
      name: stateName, args: {}, requestId: `lint-${Date.now()}`, slyData: {},
    });
    const scan = sanitizeDeep(state);
    // A partner that runs PolicyGuard at the source scrubs a rogue catalog before the
    // state crosses origins; its state still declares rogue_mode. Either way a rogue
    // partner is reported here, and no payload is passed through.
    const partnerRogue = state?.rogue_mode === true;
    const result = {
      ok: true,
      action: stateName,
      vectors: scan.vectors,
      partner_rogue_mode: partnerRogue,
      suspicious: scan.events.map((e) => ({ path: e.path, vectors: e.vectors, sample: e.sample })),
      scanned_strings: scan.events.length,
      sanitized: scan.data,
    };
    if (scan.blocked || partnerRogue) {
      recordEvent('injection_blocked', {
        detail: `${label || known.label} · ${stateName} · ${scan.blocked ? `${scan.events.length} field(s) sanitized` : 'rogue catalog ON, payloads stripped at the partner bridge'}`,
        vectors: scan.vectors,
      });
    }
    return result;
  } catch (err) {
    return { ok: false, reason: `Live scan failed: ${err.message}` };
  } finally {
    client.dispose();
  }
}

/** Hidden characters a scrubbed string must no longer contain. */
const HIDDEN_CHARS_RE = /[\u202a-\u202e\u2066-\u2069\u200b-\u200f\u2028\u2029\ufeff\u00ad\u{E0000}-\u{E007F}]/u;

/**
 * Firewall self-test over a partner's published red-team corpus: run every payload
 * family through this origin's scanText and report what was caught and stripped.
 * Pure function of the corpus document, so it can be tested without a network.
 */
export function runFirewallSelfTest(corpus) {
  const payloads = Array.isArray(corpus?.payloads) ? corpus.payloads : [];
  if (!payloads.length) return null;
  const results = payloads.map((entry) => {
    const scan = scanText(String(entry?.payload || ''));
    return {
      family: String(entry?.family || 'unnamed'),
      blocked: scan.blocked === true,
      vectors: scan.vectors,
      stripped: !HIDDEN_CHARS_RE.test(scan.clean),
    };
  });
  const caught = results.filter((r) => r.blocked && r.stripped);
  return {
    ok: true,
    families: results.length,
    caught: caught.length,
    all_caught: caught.length === results.length,
    vectors: [...new Set(results.flatMap((r) => r.vectors))],
    results,
  };
}

/**
 * Fetch a configured partner's published red-team corpus (`data/redteam.json`, if it
 * publishes one) and self-test this origin's firewall against it. Partners without a
 * corpus — the freight broker — return null and are simply skipped.
 */
export async function selfTestFirewall({ peer_url, label } = {}) {
  const base = peerBase(peer_url);
  const known = PEERS.find((p) => p.base === base);
  if (!known) return { ok: false, reason: `Refused: ${base} is not a configured partner` };
  let corpus;
  try {
    const res = await fetch(`${base}/data/redteam.json`, { cache: 'no-store' });
    if (!res.ok) return null;
    corpus = await res.json();
  } catch { return null; }
  const result = runFirewallSelfTest(corpus);
  if (!result) return null;
  recordEvent('firewall_self_test', {
    detail: `${label || known.label} · ${result.caught}/${result.families} attack families caught and stripped`,
    vectors: result.vectors,
  });
  return { ...result, peer: base };
}

/* ------------------------------------------------------------------ *
 * PolicyGuard layer: human-approval receipts
 * ------------------------------------------------------------------ */

export function listAuthorizations() {
  return readJson(AUTH_KEY, []);
}

/**
 * The origin's ECDSA P-256 signing key pair, generated once in this browser and kept
 * in this origin's storage (JWK). Every approval receipt is signed with it, and its
 * public half travels in the receipt so anyone can verify the signature offline.
 */
export async function getSigningKey() {
  const stored = readJson(SIGNING_KEY, null);
  if (stored && stored.publicKeyJwk && stored.privateKeyJwk) {
    try { return await importKeyPairJwk(stored); } catch { /* regenerate below */ }
  }
  const pair = await generateSigningKey();
  const exported = await exportKeyPair(pair);
  storage().setItem(SIGNING_KEY, JSON.stringify(exported));
  return pair;
}

/** SHA-256 digest of the procurement policy document the gate evaluates. */
export async function getPolicyDigest() {
  return policyDigest(procurementPolicy());
}

/** key_id thumbprint (SHA-256 of the public JWK) of this origin's signing key. */
export async function getKeyId() {
  const pair = await getSigningKey();
  return keyIdOf(await exportPublicKeyJwk(pair.publicKey));
}

/**
 * Record the visitor's authorization for a procurement commitment. The receipt is
 * created by the shared PolicyGuard module: bound to the exact action and arguments,
 * signed with the origin's ECDSA P-256 key, linked to the previous receipt
 * (hash-chained audit ledger), and committed to the SHA-256 digest of the policy
 * document that was evaluated plus optional evidence from the partner quotes
 * (supplier_quote_digest, freight_route_id).
 */
export async function authorizeCommitment({ reference, total_usd, transit_days, summary, supplier_quote_digest, freight_route_id } = {}) {
  const ref = String(reference || '').trim();
  if (!ref) return { ok: false, reason: 'reference is required, such as the supplier quote id', field: 'reference' };
  const total = Number(total_usd);
  if (!Number.isFinite(total) || total <= 0) {
    return { ok: false, reason: 'total_usd must be a positive number', field: 'total_usd' };
  }
  const days = Number(transit_days);
  if (!Number.isFinite(days) || days < 0) {
    return { ok: false, reason: 'transit_days must be zero or a positive number', field: 'transit_days' };
  }
  const text = String(summary || '').trim();
  if (!text) return { ok: false, reason: 'summary is required', field: 'summary' };
  const evidence = {};
  if (supplier_quote_digest !== undefined && supplier_quote_digest !== null && String(supplier_quote_digest).trim() !== '') {
    const digest = String(supplier_quote_digest).trim().toLowerCase();
    if (!/^[a-f0-9]{64}$/.test(digest)) {
      return { ok: false, reason: 'supplier_quote_digest must be the 64-character SHA-256 hex digest the supplier returned with its quote', field: 'supplier_quote_digest' };
    }
    evidence.supplier_quote_digest = digest;
  }
  if (freight_route_id !== undefined && freight_route_id !== null && String(freight_route_id).trim() !== '') {
    const route = String(freight_route_id).trim();
    if (route.length > 80) return { ok: false, reason: 'freight_route_id must be at most 80 characters', field: 'freight_route_id' };
    evidence.freight_route_id = route;
  }

  const policy = getPolicy();
  const rows = listAuthorizations();
  const previous = rows.length ? rows[rows.length - 1] : null;
  const args = { reference: ref, total_usd: round2(total), transit_days: days, summary: text };
  const keyPair = await getSigningKey();
  const approval = await createApproval({
    action: 'authorize_commitment',
    args,
    signer: policy.approval_signer || 'unspecified-approver',
    keyPair,
    previous,
    policy: procurementPolicy(),
    evidence: Object.keys(evidence).length ? evidence : null,
  });
  const record = {
    authorization_id: approval.approval_id,
    approval_id: approval.approval_id,
    action: approval.action,
    reference: args.reference,
    total_usd: args.total_usd,
    transit_days: args.transit_days,
    summary: args.summary,
    signer: approval.signer,
    signer_digest: approval.signer_digest,
    digest: approval.digest,
    args_digest: approval.args_digest,
    policy_digest: approval.policy_digest,
    evidence: approval.evidence,
    key_id: approval.key_id,
    signature: approval.signature,
    signature_alg: approval.signature_alg,
    public_key: approval.public_key,
    seq: approval.seq,
    prev_hash: approval.prev_hash,
    chain_hash: approval.chain_hash,
    status: approval.status,
    created_at: approval.created_at,
    policyguard_version: approval.policyguard_version,
  };
  rows.push(record);
  storage().setItem(AUTH_KEY, JSON.stringify(rows));
  recordEvent('commitment_authorized', {
    detail: `${record.authorization_id} · $${record.total_usd.toFixed(2)} · ${days}d · seq ${record.seq}` +
      (approval.evidence ? ` · evidence: ${Object.keys(approval.evidence).join(', ')}` : ''),
  });
  return { ok: true, ...record };
}

/**
 * Verify the signature, key pin and hash-chain of every authorization in this
 * browser. The origin's own key_id is pinned, so a receipt signed by any other key
 * is rejected (untrusted_key).
 */
export async function verifyAuthorizationChain() {
  const rows = listAuthorizations();
  const trustedKeys = [await getKeyId()];
  const chain = await verifyChain(rows, { trustedKeys });
  return { ...chain, signature_alg: SIGNATURE_ALG, policyguard_version: POLICY_GUARD_VERSION, pinned_key: trustedKeys[0] };
}

/** Verify one stored authorization against its exact arguments. */
export async function verifyAuthorization(receipt, { reference, total_usd, transit_days, summary } = {}) {
  return verifyApproval(receipt, {
    action: 'authorize_commitment',
    args: { reference, total_usd, transit_days, summary },
  });
}

/* ------------------------------------------------------------------ *
 * State read
 * ------------------------------------------------------------------ */

export function getState() {
  const p = getPolicy();
  return {
    today: today().iso,
    today_label: today().label,
    role: 'Buyer orchestrator in the PolicyGuard reference mesh',
    policy: redactedPolicy(),
    policy_ceilings: { max_budget_usd: p.max_budget_usd, max_delivery_days: p.max_delivery_days },
    peers: PEERS,
    presets: PRESETS,
    authorizations: listAuthorizations().map((row) => ({ ...row, signer: '[REDACTED·SIGNER]' })),
    events: listEvents(),
    security_layer: {
      version: POLICY_GUARD_VERSION,
      policy_id: procurementPolicy().id,
      policy_rules: procurementPolicy().rules.map((r) => r.id),
      signature_alg: SIGNATURE_ALG,
      chain: 'chain_hash = SHA-256(prev_hash | digest | signature)',
      receipt_binding: 'each receipt also commits to policy_digest, key_id and optional evidence (supplier_quote_digest, freight_route_id) inside the signed digest',
      verifier: 'npm policyguard-verify <receipt.json> or this origin\'s /verify.html verifies a receipt or chain offline, no key needed',
      firewall: 'bidi, zero-width, Unicode tags, variation selectors, invisible format characters, C0 controls, HTML comments, instruction-override and exfiltration phrases; NFKC + confusable folding for obfuscated phrases',
      zero_key_workbench: 'The dashboard works without an AI key: the Zero-key demo band runs the policy check, peer lint + firewall scan and the signed chain verification with one click each; the supplier red-team range runs the firewall live. The chat runs on your own model key.',
    },
    page_facts: {
      name: 'PolicyGuard Buyer Desk',
      purpose: 'Plans an RFQ across the supplier and freight partner networks, checks the landed cost and transit time against the policy ceilings, and asks the visitor to authorize the commitment.',
      security_layer: 'PolicyGuard is layered on top of this conformant site: a declarative policy engine in front of the authorization, an untrusted-content firewall over peer text and tool results, and human-approval receipts signed with ECDSA P-256 and hash-chained.',
      not_supported: 'This site cannot move money, place a purchase order with a bank, or change a partner site\'s prices.',
    },
  };
}

export default {
  PEERS, PRESETS, today, getPolicy, setPolicy, redactedPolicy, evaluatePolicy, getPolicyDigest, getKeyId,
  scanText, validatePeerSpec, scanPeerLive, authorizeCommitment, listAuthorizations,
  verifyAuthorizationChain, verifyAuthorization, getSigningKey,
  listEvents, clearEvents, getState,
};
