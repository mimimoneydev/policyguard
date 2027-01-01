#!/usr/bin/env node
/**
 * Point the three origins at their public HTTPS base URLs and rebuild the networks.
 *
 *   node scripts/set-origins.mjs <buyerUrl> <supplierUrl> <freightUrl> [--no-build]
 *   node scripts/set-origins.mjs http://localhost:3001 http://localhost:3002 http://localhost:3003   # back to local
 *
 * A base URL is the site's folder URL (the folder that holds agent-manifest.json). The
 * network URL is that base plus the network name, e.g. https://supplier.example/meridian_supply.
 * The script rewrites:
 *   - sites/origin-a-buyer/policyguard_buyer.hocon  partner URLs in link_labels and in the
 *     front agent's tools (the tool name is the URL's last path segment, so it stays the same)
 *   - sites/origin-a-buyer/agent-manifest.json      allowed_peers = supplier and freight origins
 *   - sites/origin-a-buyer/js/buyer-core.js         PEERS origin + network_url for both partners
 *   - sites/origin-b-supplier/bridge/bridge-actions.js   CALLERS = buyer origin
 *   - sites/origin-c-freight/bridge/bridge-actions.js    CALLERS = buyer origin
 * then runs scripts/build-networks.mjs (unless --no-build).
 */
import { readFile, writeFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const LOOPBACK = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);

/** Validate a site base URL: HTTPS, or http only on loopback for local testing. */
export function normalizeBase(input, label) {
  let url;
  try { url = new URL(String(input || '').trim()); } catch {
    throw new Error(`${label}: not a valid URL: ${input}`);
  }
  const isLoopback = LOOPBACK.has(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && isLoopback)) {
    throw new Error(`${label}: must be an https:// URL (http is allowed only for localhost/127.0.0.1): ${input}`);
  }
  return `${url.origin}${url.pathname.replace(/\/+$/, '')}`;
}

export function originOf(base) {
  return new URL(base).origin;
}

/** The network URL for a site base: base + "/" + network name (the final path segment). */
export function networkUrl(base, networkName) {
  return `${normalizeBase(base, 'site').replace(/\/+$/, '')}/${networkName}`;
}

/**
 * Apply the three public base URLs to the files under `root`. Pure file work: no build.
 * @returns { buyer, supplier, freight, supplierNetworkUrl, freightNetworkUrl, allowedPeers, callers }
 */
export async function applyOrigins(root, { buyer, supplier, freight }) {
  const buyerBase = normalizeBase(buyer, 'buyer');
  const supplierBase = normalizeBase(supplier, 'supplier');
  const freightBase = normalizeBase(freight, 'freight');

  const supplierNetworkUrl = networkUrl(supplierBase, 'meridian_supply');
  const freightNetworkUrl = networkUrl(freightBase, 'riftline_freight');
  const buyerOrigin = originOf(buyerBase);
  const supplierOrigin = originOf(supplierBase);
  const freightOrigin = originOf(freightBase);

  // 1. Buyer HOCON: every partner URL in link_labels and tools.
  const hoconPath = path.join(root, 'sites/origin-a-buyer/policyguard_buyer.hocon');
  let hocon = await readFile(hoconPath, 'utf8');
  hocon = hocon.replace(/"https?:\/\/[^"\s]*\/meridian_supply"/g, JSON.stringify(supplierNetworkUrl));
  hocon = hocon.replace(/"https?:\/\/[^"\s]*\/riftline_freight"/g, JSON.stringify(freightNetworkUrl));
  await writeFile(hoconPath, hocon);

  // 2. Buyer manifest: allowed_peers are the partner origins.
  const manifestPath = path.join(root, 'sites/origin-a-buyer/agent-manifest.json');
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  manifest.allowed_peers = [...new Set([supplierOrigin, freightOrigin])];
  await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

  // 2b. Buyer dashboard peers (used by the zero-key workbench: lint, firewall scan, red-team link).
  // origin = the URL origin (for allowed_peers / bridge CALLERS); base = the site folder
  // (origin + path) that holds the partner's agent-manifest.json; network_url = base + name.
  const corePath = path.join(root, 'sites/origin-a-buyer/js/buyer-core.js');
  let core = await readFile(corePath, 'utf8');
  const beforeCore = core;
  core = core.replace(/\{\s*role:\s*'supplier'[^}]*\}/,
    `{ role: 'supplier', label: 'Meridian Supply', origin: '${supplierOrigin}', base: '${supplierBase}', network_url: '${supplierNetworkUrl}' }`);
  core = core.replace(/\{\s*role:\s*'freight'[^}]*\}/,
    `{ role: 'freight', label: 'Riftline Freight', origin: '${freightOrigin}', base: '${freightBase}', network_url: '${freightNetworkUrl}' }`);
  if (core === beforeCore) throw new Error('origin-a-buyer/js/buyer-core.js: could not find the PEERS entries');
  await writeFile(corePath, core);

  // 3. Partner bridges: only the buyer origin may call the shared reads.
  for (const site of ['origin-b-supplier', 'origin-c-freight']) {
    const bridgePath = path.join(root, 'sites', site, 'bridge/bridge-actions.js');
    let bridge = await readFile(bridgePath, 'utf8');
    if (!/const CALLERS = \[[^\]]*\];/.test(bridge)) {
      throw new Error(`${site}: could not find the CALLERS declaration in bridge/bridge-actions.js`);
    }
    bridge = bridge.replace(/const CALLERS = \[[^\]]*\];/, `const CALLERS = [${JSON.stringify(buyerOrigin)}];`);
    await writeFile(bridgePath, bridge);
  }

  return {
    buyer: buyerBase,
    supplier: supplierBase,
    freight: freightBase,
    supplierNetworkUrl,
    freightNetworkUrl,
    allowedPeers: manifest.allowed_peers,
    callers: [buyerOrigin],
  };
}

function isMain() {
  return process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
}

if (isMain()) {
  const args = process.argv.slice(2);
  const noBuild = args.includes('--no-build');
  const urls = args.filter((a) => !a.startsWith('--'));
  if (urls.length !== 3) {
    console.error('Usage: node scripts/set-origins.mjs <buyerUrl> <supplierUrl> <freightUrl> [--no-build]');
    console.error('Example: node scripts/set-origins.mjs https://policyguard-buyer.vercel.app https://policyguard-supplier.vercel.app https://policyguard-freight.vercel.app');
    process.exit(2);
  }
  try {
    const result = await applyOrigins(ROOT, { buyer: urls[0], supplier: urls[1], freight: urls[2] });
    console.log(`buyer    ${result.buyer}  (network ${result.buyer}/policyguard_buyer)`);
    console.log(`supplier ${result.supplier}  (network ${result.supplierNetworkUrl})`);
    console.log(`freight  ${result.freight}  (network ${result.freightNetworkUrl})`);
    console.log(`allowed_peers ${JSON.stringify(result.allowedPeers)} · bridge CALLERS ${JSON.stringify(result.callers)}`);
    if (!noBuild) {
      const build = spawnSync(process.execPath, [path.join(ROOT, 'scripts/build-networks.mjs')], { stdio: 'inherit', cwd: ROOT });
      if (build.status !== 0) process.exit(build.status ?? 1);
    }
    console.log('Next: npm run verify, then run the official check_site.mjs against the three public base URLs.');
  } catch (err) {
    console.error(`set-origins: ${err.message}`);
    process.exit(1);
  }
}
