#!/usr/bin/env node
/**
 * policyguard-verify — verify a PolicyGuard receipt or receipt chain offline.
 *
 *   policyguard-verify <receipt-or-chain.json> [options]
 *
 *   --action <name>      bind a single receipt to this action (requires --args)
 *   --args <file.json>   argument payload to bind the receipt to
 *   --signer <name>      also check the salted signer digest
 *   --policy <file.json> check the receipt's policy_digest against this policy document
 *   --trusted <key_id>   pin the origin signing key (repeatable); others are rejected
 *   --json               print the result as JSON
 *
 * Exit code 0 when the receipt (or every receipt in the chain) verifies, 1 otherwise.
 */
import { readFileSync } from 'node:fs';
import {
  verifyApproval, verifyReceipt, verifyChain, policyDigest, POLICY_GUARD_VERSION,
} from './policy-guard.js';

function parseArgs(argv) {
  const out = { file: null, action: null, args: null, signer: null, policy: null, trusted: [], json: false };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--action') out.action = argv[++i];
    else if (a === '--args') out.args = argv[++i];
    else if (a === '--signer') out.signer = argv[++i];
    else if (a === '--policy') out.policy = argv[++i];
    else if (a === '--trusted') out.trusted.push(argv[++i]);
    else if (a === '--json') out.json = true;
    else if (!a.startsWith('--') && !out.file) out.file = a;
  }
  return out;
}

const readJson = (file) => JSON.parse(readFileSync(file, 'utf8'));

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (!opts.file) {
    console.error('Usage: policyguard-verify <receipt-or-chain.json> [--action name --args args.json] [--signer name] [--policy policy.json] [--trusted key_id]... [--json]');
    process.exit(2);
  }
  const data = readJson(opts.file);
  const trustedKeys = opts.trusted.length ? opts.trusted : null;
  const policyFile = opts.policy ? readJson(opts.policy) : null;
  const expectedPolicyDigest = policyFile ? await policyDigest(policyFile) : null;

  const receipts = Array.isArray(data) ? data : (Array.isArray(data?.receipts) ? data.receipts : null);
  let result;
  let rows = [];

  if (receipts) {
    result = await verifyChain(receipts, { trustedKeys });
    rows = receipts.map((r, i) => ({
      seq: r?.seq ?? i, action: r?.action, approval_id: r?.approval_id, key_id: r?.key_id,
      policy_digest: r?.policy_digest ?? null, evidence: r?.evidence ?? null,
    }));
    if (result.valid && expectedPolicyDigest) {
      const mismatch = receipts.findIndex((r) => r.policy_digest && r.policy_digest !== expectedPolicyDigest);
      if (mismatch !== -1) result = { valid: false, length: receipts.length, broken_at: mismatch, reason: 'policy_mismatch' };
      else result = { ...result, policy_digest_checked: expectedPolicyDigest };
    }
  } else if (data && typeof data === 'object') {
    const receipt = data.receipt || data;
    if (opts.action) {
      if (!opts.args) { console.error('--action needs --args <file.json>'); process.exit(2); }
      result = await verifyApproval(receipt, {
        action: opts.action, args: readJson(opts.args), signer: opts.signer, trustedKeys,
      });
    } else {
      result = await verifyReceipt(receipt, { trustedKeys });
    }
    rows = [{ seq: receipt.seq, action: receipt.action, approval_id: receipt.approval_id, key_id: receipt.key_id, policy_digest: receipt.policy_digest ?? null, evidence: receipt.evidence ?? null }];
    if (result.valid && expectedPolicyDigest) {
      if (receipt.policy_digest === expectedPolicyDigest) result = { ...result, policy_digest_checked: expectedPolicyDigest };
      else result = { valid: false, reason: 'policy_mismatch' };
    }
  } else {
    result = { valid: false, reason: 'unsupported_input' };
  }

  const output = { tool: 'policyguard-verify', policyguard_version: POLICY_GUARD_VERSION, input: opts.file, result, receipts: rows };
  if (opts.json) {
    console.log(JSON.stringify(output, null, 2));
  } else {
    console.log(`PolicyGuard verify (v${POLICY_GUARD_VERSION}) — ${opts.file}`);
    for (const r of rows) {
      console.log(`  #${r.seq} ${r.action} ${r.approval_id} key ${String(r.key_id || '').slice(0, 12)}…` +
        (r.policy_digest ? ` policy ${String(r.policy_digest).slice(0, 12)}…` : '') +
        (r.evidence ? ` evidence ${Object.keys(r.evidence).join(', ')}` : ''));
    }
    if (result.valid) {
      console.log(`  RESULT: VALID${receipts ? ` — ${result.length} receipt(s), chain head ${String(result.head).slice(0, 16)}…` : ` — ECDSA P-256 signature verified for ${result.approval_id}`}`);
      if (result.policy_digest_checked) console.log(`  policy_digest matches the supplied policy document (${result.policy_digest_checked.slice(0, 16)}…)`);
    } else {
      console.log(`  RESULT: INVALID — ${result.reason}${result.broken_at !== undefined ? ` (receipt #${result.broken_at})` : ''}`);
    }
  }
  process.exit(result.valid ? 0 : 1);
}

main().catch((err) => { console.error(`policyguard-verify: ${err.message}`); process.exit(1); });
