#!/usr/bin/env node
/**
 * Generate a static, verifiable sample receipt chain for /verify.html and the
 * policyguard-verify CLI:
 *   sites/origin-a-buyer/samples/receipt-chain.json      (2 chained receipts)
 *   sites/origin-a-buyer/samples/policy-procurement.json (the policy document)
 *   sites/origin-a-buyer/samples/args-0.json             (arguments of receipt #0)
 *
 *   node scripts/make-sample-chain.mjs
 *
 * The sample is signed by a throwaway demo key; it exists so a judge can verify a
 * signature, a policy digest, an evidence binding and a chain link with no key and
 * no setup. Regenerating it replaces the demo key and the signatures.
 */
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  generateSigningKey, createApproval, procurementPolicy, sha256Hex,
} from '../packages/policy-guard/policy-guard.js';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const OUT = path.join(ROOT, 'sites/origin-a-buyer/samples');
await mkdir(OUT, { recursive: true });

const keyPair = await generateSigningKey();
const policy = procurementPolicy();
const supplierQuoteDigest = await sha256Hex('sample supplier quote Q-7C2E9A41B0 · 500 × SKU-SCS-500 · $9,250 · Meridian Supply');

const args0 = {
  reference: 'Q-7C2E9A41B0',
  total_usd: 11210,
  transit_days: 5,
  summary: '500 × SKU-SCS-500 to Kampala: Meridian Supply quote, Riftline Freight Mombasa–Kampala lane, landed $11,210.00.',
};
const r0 = await createApproval({
  action: 'authorize_commitment', args: args0, signer: 'Ada Nwosu', keyPair,
  policy, evidence: { supplier_quote_digest: supplierQuoteDigest, freight_route_id: 'CRT-MBA-KLA-01' },
});
const args1 = {
  reference: 'Q-2F81D0C4A9',
  total_usd: 4990,
  transit_days: 4,
  summary: '200 × SKU-VAC-100 to Nairobi: follow-up order, landed $4,990.00.',
};
const r1 = await createApproval({
  action: 'authorize_commitment', args: args1, signer: 'Ada Nwosu', keyPair, previous: r0,
  policy, evidence: { supplier_quote_digest: await sha256Hex('sample supplier quote Q-2F81D0C4A9 · 200 × SKU-VAC-100 · $4,200'), freight_route_id: 'CRT-RTM-NBO-02' },
});

await writeFile(path.join(OUT, 'receipt-chain.json'), `${JSON.stringify([r0, r1], null, 2)}\n`);
await writeFile(path.join(OUT, 'policy-procurement.json'), `${JSON.stringify(policy, null, 2)}\n`);
await writeFile(path.join(OUT, 'args-0.json'), `${JSON.stringify(args0, null, 2)}\n`);
console.log(`wrote sample chain (2 receipts, key_id ${r0.key_id.slice(0, 16)}…) to ${path.relative(ROOT, OUT)}`);
