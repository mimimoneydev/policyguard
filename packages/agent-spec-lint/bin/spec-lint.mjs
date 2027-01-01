#!/usr/bin/env node
/**
 * agent-spec-lint CLI
 *   node packages/agent-spec-lint/bin/spec-lint.mjs <dir|url> [more...]
 *
 * Validates the Open Agentic Web MVP 0.3 public files of each origin:
 * agent-manifest.json (networks[]), links.json and every <network>.network.json.
 * Prints SHA-256 fingerprints and exits non-zero on error. Zero dependencies.
 */
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  validateManifest, validateLinks, validateNetwork, fingerprint,
} from '../src/validator.js';

const C = {
  reset: '\x1b[0m', red: '\x1b[31m', green: '\x1b[32m',
  yellow: '\x1b[33m', dim: '\x1b[2m', bold: '\x1b[1m', cyan: '\x1b[36m',
};

async function readJson(target, label) {
  try {
    let text;
    if (/^https?:\/\//i.test(target)) {
      const res = await fetch(target, { headers: { Accept: 'application/json' } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      text = await res.text();
    } else {
      text = await readFile(target, 'utf8');
    }
    return { value: JSON.parse(text), source: target, label };
  } catch (err) {
    return { value: null, source: target, label, error: err.message };
  }
}

function resolveRef(base, ref) {
  if (/^https?:\/\//i.test(ref)) return ref;
  if (/^https?:\/\//i.test(base)) return new URL(ref, base.endsWith('/') ? base : `${base}/`).href;
  if (ref.startsWith('/')) return path.resolve(base, `.${ref}`);
  return path.resolve(base, ref);
}

async function loadOrigin(input) {
  const isUrl = /^https?:\/\//i.test(input);
  const base = isUrl ? input.replace(/\/+$/, '') : path.resolve(input);
  const manifestTarget = isUrl ? `${base}/agent-manifest.json` : path.join(base, 'agent-manifest.json');
  const manifest = await readJson(manifestTarget, 'manifest');
  const linksTarget = isUrl ? `${base}/links.json` : path.join(base, 'links.json');
  const links = await readJson(linksTarget, 'links');
  const networks = {};
  if (!manifest.error && Array.isArray(manifest.value?.networks)) {
    for (const entry of manifest.value.networks) {
      if (typeof entry?.hocon !== 'string') continue;
      const target = resolveRef(isUrl ? `${base}/` : base, entry.hocon);
      networks[entry.name || target] = await readJson(target, 'network');
    }
  }
  return { input, base, manifest, links, networks };
}

async function main() {
  const inputs = process.argv.slice(2);
  if (inputs.length === 0) {
    console.log(`${C.bold}agent-spec-lint${C.reset} — Open Agentic Web MVP 0.3 public-file validator\n`);
    console.log('Usage: node spec-lint.mjs <directory|url> [more...]');
    console.log('Example: node spec-lint.mjs sites/origin-a-buyer sites/origin-b-supplier sites/origin-c-freight');
    process.exitCode = 2;
    return;
  }

  let totalErrors = 0;
  let totalOrigins = 0;

  for (const input of inputs) {
    totalOrigins += 1;
    const origin = await loadOrigin(input);
    console.log(`\n${C.bold}${C.cyan}▍${origin.input}${C.reset}`);

    if (origin.manifest.error) {
      console.log(`  ${C.red}✗${C.reset} manifest  ${origin.manifest.error}`);
      totalErrors += 1;
      continue;
    }
    const mResult = validateManifest(origin.manifest.value);
    if (mResult.valid) {
      const hash = (await fingerprint(origin.manifest.value)).slice(0, 16);
      console.log(`  ${C.green}✓${C.reset} manifest  ${C.dim}${origin.manifest.source}${C.reset}  sha256:${hash}…`);
      for (const n of origin.manifest.value.networks) {
        console.log(`      ${C.dim}•${C.reset} network ${n.name} · front_man ${n.front_man} · ${n.hocon}`);
      }
    } else {
      totalErrors += mResult.errors.length;
      console.log(`  ${C.red}✗${C.reset} manifest  ${origin.manifest.source}`);
      for (const e of mResult.errors) console.log(`      ${C.red}→${C.reset} ${e}`);
    }

    if (!origin.links.error) {
      const lResult = validateLinks(origin.links.value, origin.manifest.value.networks.map((n) => n.name));
      if (lResult.valid) console.log(`  ${C.green}✓${C.reset} links     ${C.dim}${origin.links.source}${C.reset}`);
      else {
        totalErrors += lResult.errors.length;
        console.log(`  ${C.red}✗${C.reset} links     ${origin.links.source}`);
        for (const e of lResult.errors) console.log(`      ${C.red}→${C.reset} ${e}`);
      }
    } else if (origin.links.error) {
      console.log(`  ${C.yellow}!${C.reset} links     not published (optional unless a network uses named links)`);
    }

    for (const [name, net] of Object.entries(origin.networks)) {
      if (net.error) {
        console.log(`  ${C.red}✗${C.reset} network   ${name}: ${net.error}`);
        totalErrors += 1;
        continue;
      }
      const nResult = validateNetwork(net.value, origin.manifest.value);
      if (nResult.valid) {
        const hash = (await fingerprint(net.value)).slice(0, 16);
        console.log(`  ${C.green}✓${C.reset} network   ${C.dim}${net.source}${C.reset}  sha256:${hash}…`);
        console.log(`      ${C.dim}agents:${C.reset} ${nResult.agents.join(', ')}`);
        for (const a of nResult.websiteActions) console.log(`      ${C.dim}•${C.reset} website_${a}`);
      } else {
        totalErrors += nResult.errors.length;
        console.log(`  ${C.red}✗${C.reset} network   ${net.source}`);
        for (const e of nResult.errors) console.log(`      ${C.red}→${C.reset} ${e}`);
      }
    }
  }

  console.log(`\n${C.bold}Summary:${C.reset} ${totalOrigins} origin(s), ${totalErrors ? C.red : C.green}${totalErrors} error(s)${C.reset}`);
  if (totalErrors === 0) {
    console.log(`${C.green}✓ Public files conform to the MVP 0.3 structure${C.reset}`);
  } else {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(`${C.red}Fatal:${C.reset}`, err);
  process.exitCode = 1;
});
