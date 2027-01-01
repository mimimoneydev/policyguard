#!/usr/bin/env node
/**
 * Run the official Stage 1 checker (cognizant-ai-labs/agentic-web) against the three
 * public origins. Clones the official repository on first use (to a temp folder or
 * POLICYGUARD_CHECKER_DIR), then runs conformance/check_site.mjs once per origin.
 *
 *   npm run check:public
 *   CONFORMANCE_OTARI_API_KEY=otk_… npm run check:public   # also exercises P2 page.model
 *   CHROME_BIN=/path/to/chrome npm run check:public        # Chrome the checker should drive
 *
 * Exit code 0 only when all three origins print "Result: PASS".
 */
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const ORIGINS = [
  'https://policyguard-buyer.vercel.app',
  'https://policyguard-supplier.vercel.app',
  'https://policyguard-freight.vercel.app',
];
const OFFICIAL = 'https://github.com/cognizant-ai-labs/agentic-web.git';
const dir = process.env.POLICYGUARD_CHECKER_DIR || path.join(os.tmpdir(), 'policyguard-official-agentic-web');

if (!existsSync(path.join(dir, 'conformance', 'check_site.mjs'))) {
  mkdirSync(path.dirname(dir), { recursive: true });
  console.log(`cloning ${OFFICIAL} -> ${dir}`);
  const clone = spawnSync('git', ['clone', '--depth', '1', '-q', OFFICIAL, dir], { stdio: 'inherit' });
  if (clone.status !== 0) {
    console.error('Could not clone the official checker repository. Set POLICYGUARD_CHECKER_DIR to an existing checkout.');
    process.exit(1);
  }
}

const extra = [];
if (process.env.CHROME_BIN) extra.push('--chrome', process.env.CHROME_BIN);
const keySet = Boolean(process.env.CONFORMANCE_OTARI_API_KEY);
console.log(`checker: ${dir}`);
console.log(`P2 page.model: ${keySet ? 'CONFORMANCE_OTARI_API_KEY is set, the one real model request will run' : 'no CONFORMANCE_OTARI_API_KEY, P2 will be skipped'}`);

let failed = 0;
for (const origin of ORIGINS) {
  console.log(`\n=== ${origin}/`);
  const run = spawnSync(process.execPath, [path.join(dir, 'conformance', 'check_site.mjs'), `${origin}/`, ...extra], { stdio: 'inherit', env: process.env });
  if (run.status !== 0) failed += 1;
}
console.log(`\n${ORIGINS.length - failed}/${ORIGINS.length} origins PASS`);
process.exit(failed ? 1 : 0);
