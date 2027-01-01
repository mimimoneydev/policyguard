/**
 * agent-spec-lint :: validator.js
 * Zero-dependency validator for the Open Agentic Web MVP 0.3 public files:
 *   agent-manifest.json  — networks[] with name, front_man and hocon
 *   links.json           — peer-network link map
 *   <network>.network.json — Neuro SAN agent-network JSON (agents, instructions, tools)
 *
 * Browser and Node compatible. Every exported function is pure and deterministic, so
 * the same file produces the same SHA-256 fingerprint everywhere.
 */

export const SPEC_PROFILE = 'worldwide-agentic-web-mvp-0.3';

/* ------------------------------------------------------------------ *
 * Canonical JSON + hashing
 * ------------------------------------------------------------------ */

/** Stable stringify: object keys sorted recursively, arrays preserved. */
export function canonicalJSON(value) {
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJSON).join(',')}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJSON(value[k])}`).join(',')}}`;
}

function isNode() {
  return typeof process !== 'undefined' && !!process.versions && !!process.versions.node;
}

/** SHA-256 hex digest of a string, or of the canonical JSON of any value. */
export async function sha256Hex(input) {
  const text = typeof input === 'string' ? input : canonicalJSON(input);
  if (isNode()) {
    const { createHash } = await import('node:crypto');
    return createHash('sha256').update(text, 'utf8').digest('hex');
  }
  const bytes = new TextEncoder().encode(text);
  const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

/** Fingerprint of an Agentic Web document (order-independent). */
export async function fingerprint(obj) {
  return sha256Hex(canonicalJSON(obj));
}

/* ------------------------------------------------------------------ *
 * Helpers
 * ------------------------------------------------------------------ */

const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const isStr = (v) => typeof v === 'string' && v.length > 0;

function requireField(obj, key, errors, path, predicate = isStr) {
  if (!predicate(obj?.[key])) errors.push(`${path}.${key}: missing or invalid`);
}

/* ------------------------------------------------------------------ *
 * agent-manifest.json
 * ------------------------------------------------------------------ */

export function validateManifest(doc) {
  const errors = [];
  if (!isObj(doc)) return { valid: false, errors: ['manifest: must be a JSON object'] };
  if (!Array.isArray(doc.networks) || doc.networks.length === 0) {
    errors.push('networks: must be a non-empty array of { name, front_man, hocon }');
  } else {
    const seen = new Set();
    doc.networks.forEach((n, i) => {
      const p = `networks[${i}]`;
      if (!isObj(n)) { errors.push(`${p}: must be an object`); return; }
      requireField(n, 'name', errors, p);
      requireField(n, 'front_man', errors, p);
      requireField(n, 'hocon', errors, p);
      if (isStr(n.name)) {
        if (seen.has(n.name)) errors.push(`${p}.name: duplicate "${n.name}"`);
        seen.add(n.name);
      }
    });
  }
  if (!isObj(doc.llm_router)) {
    errors.push('llm_router: missing (base_url and/or byok_router)');
  } else if (!isStr(doc.llm_router.base_url) && !isStr(doc.llm_router.byok_router)) {
    errors.push('llm_router: needs base_url or byok_router');
  }
  if (!Array.isArray(doc.allowed_peers)) errors.push('allowed_peers: must be an array of origins');
  if (!isObj(doc.peer_policy)) errors.push('peer_policy: missing');
  if (isObj(doc.actions)) {
    if (!Array.isArray(doc.actions.agentTools)) errors.push('actions.agentTools: must be an array of action names');
    else doc.actions.agentTools.forEach((name, i) => { if (!isStr(name)) errors.push(`actions.agentTools[${i}]: must be a non-empty string`); });
    requireField(doc.actions, 'module', errors, 'actions');
    requireField(doc.actions, 'bridge', errors, 'actions');
  }
  return { valid: errors.length === 0, errors };
}

/* ------------------------------------------------------------------ *
 * links.json
 * ------------------------------------------------------------------ */

export function validateLinks(doc, networkNames = []) {
  const errors = [];
  if (!isObj(doc)) return { valid: false, errors: ['links: must be a JSON object'] };
  if (!Number.isInteger(doc.version)) errors.push('links.version: must be an integer');
  if (!isObj(doc.networks)) errors.push('links.networks: must be an object');
  else {
    for (const [name, bindings] of Object.entries(doc.networks)) {
      if (!isObj(bindings)) errors.push(`links.networks.${name}: must be an object of symbolic name → URL`);
      if (networkNames.length && !networkNames.includes(name)) errors.push(`links.networks.${name}: not a network in agent-manifest.json`);
    }
  }
  return { valid: errors.length === 0, errors };
}

/* ------------------------------------------------------------------ *
 * <network>.network.json  (Neuro SAN agent-network JSON)
 * ------------------------------------------------------------------ */

const SPECIAL_TOOLS = new Set(['render_cruse']);

export function validateNetwork(doc, manifest = null) {
  const errors = [];
  if (!isObj(doc)) return { valid: false, errors: ['network: must be a JSON object'], agents: [], websiteActions: [] };
  if (!isObj(doc.metadata) || !isStr(doc.metadata.description)) {
    errors.push('metadata.description: missing');
  }
  if (!Array.isArray(doc.tools) || doc.tools.length === 0) {
    errors.push('tools: must be a non-empty array of agents and tools');
    return { valid: false, errors, agents: [], websiteActions: [] };
  }

  const names = new Set();
  const agents = [];
  const websiteActions = [];
  doc.tools.forEach((tool, i) => {
    const p = `tools[${i}]`;
    if (!isObj(tool)) { errors.push(`${p}: must be an object`); return; }
    requireField(tool, 'name', errors, p);
    if (!isStr(tool.name)) return;
    if (names.has(tool.name)) errors.push(`${p}.name: duplicate "${tool.name}"`);
    names.add(tool.name);
    if (isStr(tool.toolbox)) return;
    if (isStr(tool.class)) return;
    agents.push(tool);
    if (!isStr(tool.instructions)) errors.push(`${p}.instructions: agent "${tool.name}" needs instructions`);
    if (!isStr(tool.function?.description)) errors.push(`${p}.function.description: agent "${tool.name}" needs a description`);
    if (!Array.isArray(tool.tools)) errors.push(`${p}.tools: agent "${tool.name}" needs a tools array`);
    else {
      for (const ref of tool.tools) {
        if (typeof ref !== 'string') { errors.push(`${p}.tools: entries must be strings`); continue; }
        if (ref.startsWith('website_')) { websiteActions.push(ref.slice('website_'.length)); continue; }
        if (/^https?:\/\//i.test(ref)) continue; // partner network URL
        if (SPECIAL_TOOLS.has(ref)) continue;
        if (!doc.tools.some((t) => t?.name === ref)) errors.push(`${p}.tools: "${ref}" is not an agent or tool in this network`);
      }
    }
  });

  if (agents.length === 0) errors.push('tools: the network needs at least one agent (a tool with instructions and no toolbox/class)');

  const entries = Array.isArray(manifest?.networks) ? manifest.networks : [];
  for (const entry of entries) {
    const agent = agents.find((a) => a.name === entry.front_man);
    if (!agent) {
      errors.push(`front_man "${entry.front_man}" (network "${entry.name}") is not an agent in this network`);
      continue;
    }
    if (isObj(manifest?.actions) && Array.isArray(manifest.actions.agentTools)) {
      for (const action of manifest.actions.agentTools) {
        if (!websiteActions.includes(action)) errors.push(`actions.agentTools: "${action}" is not listed as website_${action} by any agent`);
      }
    }
  }

  return { valid: errors.length === 0, errors, agents: agents.map((a) => a.name), websiteActions: [...new Set(websiteActions)] };
}

/** Validate one origin from its manifest, links and network documents. */
export async function validateOrigin({ manifest, links = null, networks = {} }) {
  const manifestResult = validateManifest(manifest);
  const names = Array.isArray(manifest?.networks) ? manifest.networks.map((n) => n?.name).filter(isStr) : [];
  const linksResult = links ? validateLinks(links, names) : { valid: true, errors: [] };
  const networkResults = {};
  for (const [name, doc] of Object.entries(networks)) {
    networkResults[name] = validateNetwork(doc, manifest);
  }
  const errors = [
    ...manifestResult.errors.map((e) => `manifest: ${e}`),
    ...linksResult.errors.map((e) => `links: ${e}`),
    ...Object.entries(networkResults).flatMap(([name, r]) => r.errors.map((e) => `${name}: ${e}`)),
  ];
  const hashes = {
    manifest: manifest ? await fingerprint(manifest) : null,
    links: links ? await fingerprint(links) : null,
    networks: Object.fromEntries(await Promise.all(Object.entries(networks).map(async ([name, doc]) => [name, await fingerprint(doc)]))),
  };
  return { valid: errors.length === 0, errors, hashes, manifest_hash: hashes.manifest };
}

export default {
  SPEC_PROFILE, canonicalJSON, sha256Hex, fingerprint,
  validateManifest, validateLinks, validateNetwork, validateOrigin,
};
