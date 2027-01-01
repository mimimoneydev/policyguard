#!/usr/bin/env node
/**
 * Rebuild the three published network definitions from their HOCON sources with the
 * official agentify-website builder (vendored under tools/agentify, Apache-2.0).
 *
 *   node scripts/build-networks.mjs
 */
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const SITES = [
  { dir: 'sites/origin-a-buyer', hocon: 'policyguard_buyer.hocon' },
  { dir: 'sites/origin-b-supplier', hocon: 'meridian_supply.hocon' },
  { dir: 'sites/origin-c-freight', hocon: 'riftline_freight.hocon' },
];

let failed = false;
for (const site of SITES) {
  const hocon = path.join(ROOT, site.dir, site.hocon);
  const manifest = path.join(ROOT, site.dir, 'agent-manifest.json');
  const result = spawnSync(
    process.execPath,
    [path.join(ROOT, 'tools/agentify/scripts/build_network.mjs'), hocon, '--manifest', manifest],
    { stdio: 'inherit', cwd: ROOT },
  );
  if (result.status !== 0) failed = true;
}
process.exit(failed ? 1 : 0);
