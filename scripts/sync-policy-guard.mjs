#!/usr/bin/env node
/**
 * Copy the canonical PolicyGuard layer module into each origin's js/ folder.
 * The copies are byte-identical; tests/conformance.test.mjs asserts it.
 *
 *   node scripts/sync-policy-guard.mjs
 */
import { copyFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SOURCE = path.join(ROOT, 'packages/policy-guard/policy-guard.js');
const TARGETS = [
  'sites/origin-a-buyer/js/policy-guard.js',
  'sites/origin-b-supplier/js/policy-guard.js',
  'sites/origin-c-freight/js/policy-guard.js',
];

for (const target of TARGETS) {
  await copyFile(SOURCE, path.join(ROOT, target));
  console.log(`synced ${target}`);
}
