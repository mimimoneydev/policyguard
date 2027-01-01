# PolicyGuard — a security layer for conformant agentic sites

`policyguard-layer` is a **zero-dependency, single-file** ES module that sits **on top of**
an Open Agentic Web MVP 0.3 site. The site remains conformant without it: PolicyGuard
does not replace the specification, the browser runtime, the consent card or the
runtime's confirmation dialog for irreversible actions. It adds enforcement and audit
around the site's own actions:

| Layer | Functions | What it adds |
|---|---|---|
| Untrusted-content firewall | `scanText`, `sanitizeDeep`, `foldText` | strips bidi overrides, zero-width characters, soft hyphens, variation selectors, Unicode tag characters, HTML comments, invisible format characters and C0 controls, plus instruction-override and exfiltration phrases, from peer-supplied text **and from every tool result**; NFKC + Cyrillic/Greek confusable folding catches fullwidth and homoglyph obfuscation (`obfuscated_instruction_phrase`); returns the vectors it found |
| Deterministic policy engine | `evaluatePolicyDocument`, `lintPolicy`, `extendPolicy`, `procurementPolicy`, `tradePolicy`, `logisticsPolicy`, `evaluatePolicy`, `policyDigest` | a declarative, versioned policy document (`rules: [{ id, when, message }]`, conditions `{ field, op, value \| fact }`, ops `lte lt gte gt eq neq between in not_in exists truthy falsy matches not_matches starts_with ends_with`, `all` / `any` groups) evaluated with no model call, fail-closed on missing facts (`INVALID_FACT`); `lintPolicy` validates a document before you ship it; `procurementPolicy` (3 rules), `tradePolicy` (7 rules) and `logisticsPolicy` (11 rules: weight cap, incoterm, transit window, HS format) are ready-made examples composed with `extendPolicy` |
| Evidence- and policy-bound receipts | `createApproval({ policy, evidence })`, `verifyReceipt`, `verifyApproval`, `policyDigest`, `keyIdOf` | the signed payload carries `policy_digest` (the policy that was evaluated) and `evidence` (named partner digests/ids, e.g. the supplier quote digest and the freight route id), so a receipt proves *which policy allowed it* and *which partner document it refers to*; `key_id` is the SHA-256 thumbprint of the signing key so a verifier can pin it (`trustedKeys`) |
| ECDSA-signed approvals | `generateSigningKey`, `exportKeyPair`, `importKeyPairJwk`, `createApproval` | signs the receipt payload with an **ECDSA P-256** key (Web Crypto) and returns the signature plus the public JWK, so anyone can verify it offline; the signer's identity is stored only as a salted digest |
| Hash-chained audit ledger | `createApproval({ previous })`, `verifyChain` | every receipt carries `seq`, `prev_hash` and `chain_hash = SHA-256(prev_hash \| digest \| signature)`; removing, reordering or editing any receipt breaks the chain at the first bad entry (`missing_key_id`, `key_id_mismatch`, `untrusted_key`, `invalid_chain_link`, …) |
| Action wrapper | `withPolicyGuard(definition, options)` | wraps an existing site-action definition: scrub untrusted arguments, run a policy gate before `execute`, scrub the result before the model sees it, attach a signed receipt on success |
| Offline verifier | `verify.mjs` (bin `policyguard-verify`) | Node CLI that verifies a receipt or chain with no network and no site: `--action/--args`, `--signer`, `--policy`, `--trusted <key_id>`, `--json`; exit code 0/1, prints `RESULT: VALID` / `RESULT: INVALID` |

## Adopting it on any conformant site

1. Copy `policy-guard.js` next to the site's page modules (in this repo,
   `npm run sync:guard` copies it into each origin's `js/` folder).
2. In `site-actions.js`, wrap the actions that need the layer:

   ```js
   import { withPolicyGuard, procurementPolicy, evaluatePolicyDocument } from './js/policy-guard.js';

   // every action: results are scrubbed before the model reads them
   actions.register(withPolicyGuard(readAction, {}));

   // an irreversible action: scrub input, gate deterministically, sign + chain the approval
   actions.register(withPolicyGuard(irreversibleAction, {
     sanitizeInput: ['summary', 'reference'],
     gate: (args) => evaluatePolicyDocument(procurementPolicy(), { ...args, ...ceilings }),
     receipt: true,          // ECDSA P-256 signature + hash-chain link
     keyPair,                // persisted per origin (generateSigningKey / importKeyPairJwk)
     previous: () => ledgerHead(),
     policy: procurementPolicy(),                    // binds policy_digest into the receipt
     evidence: (args) => ({ quote_digest: args.supplier_quote_digest }),
   }));
   ```

3. In the site's core module, issue signed receipts yourself when the write happens:
   `createApproval({ action, args, signer, keyPair, previous, policy, evidence })`, store the
   returned receipt, and verify with `verifyReceipt(receipt, { trustedKeys: [await getKeyId()] })`,
   `verifyApproval(receipt, { action, args, trustedKeys })` or `verifyChain(receipts, { trustedKeys })`.
4. Keep the runtime's own `effect: "irreversible"` confirmation dialog and partner
   consent card as the user-facing gate. PolicyGuard is the layer that makes the
   refusal deterministic and the approval verifiable by a third party.

## API at a glance

```js
// firewall
scanText(text)                     // -> { clean, blocked, vectors }
sanitizeDeep(payload)              // -> { data, events, blocked, vectors, stats }
foldText(value)                    // -> NFKC + confusable-folded text used by the scanner

// policy engine
evaluatePolicyDocument(policy, facts)  // -> { allowed, verdict, reasons, findings, rule_results, policy_id, policy_version }
lintPolicy(policy)                 // -> { ok, errors, warnings }
extendPolicy(base, { id, rules })  // -> a new policy document composed on top of `base`
procurementPolicy()                // -> the default budget / SLA / compliance policy document (3 rules)
tradePolicy()                      // -> procurementPolicy + 4 trade rules (destination, quantity, supplier + freight evidence)
logisticsPolicy()                  // -> tradePolicy + 4 logistics rules (weight cap, incoterm, transit window, HS format)
policyDigest(policy)               // -> sha256 hex of the canonical policy document
evaluatePolicy(input, ceilings)    // -> convenience wrapper: { ok, allowed, verdict, reasons, findings, ... }

// signed approvals + ledger
const keyPair = await generateSigningKey();
const keyId = await keyIdOf(await exportPublicKeyJwk(keyPair.publicKey));
const r1 = await createApproval({ action, args, signer, keyPair, policy: procurementPolicy(), evidence: { quote_digest } });
const r2 = await createApproval({ action, args, signer, keyPair, previous: r1, policy: procurementPolicy(), evidence: { route_id } });
await verifyReceipt(r2, { trustedKeys: [keyId] });           // -> { valid: true, key_id, policy_digest, evidence, ... }
await verifyApproval(r2, { action, args, signer, trustedKeys: [keyId] });
await verifyChain([r1, r2], { trustedKeys: [keyId] });       // -> { valid: true, length: 2, head, key_ids }

// wrapper
withPolicyGuard(definition, { sanitizeInput, sanitizeResult, gate, receipt, keyPair, previous, policy, evidence })
```

Receipt shape (v3): `approval_id` (`APR-…`), `action`, `args_digest`, `signer_digest`,
`signer: '[REDACTED·SIGNER]'`, `status: 'approved'`, `created_at`, `seq`, `prev_hash`,
`policy_digest`, `evidence`, `key_id`, `digest`, `payload_hash`, `signature`,
`signature_alg: 'ECDSA-P256-SHA256'`, `public_key` (JWK `{kty, crv, x, y}`), `chain_hash`,
`policyguard_version: '2.1'`.

## Verifying offline

```bash
# a receipt chain shipped with a site (/samples/receipt-chain.json), with the policy pinned
npx policyguard-verify samples/receipt-chain.json --policy samples/policy-procurement.json

# a single receipt bound to its exact arguments and the origin's pinned key
npx policyguard-verify samples/receipt-0.json --action authorize_commitment \
  --args samples/args-0.json --trusted <key_id>
```

`npm run sample:chain` regenerates `sites/*/samples/` (two chained receipts, a throwaway
demo key, policy and evidence bound); every origin also ships `/verify.html`, which runs
the same checks in the browser against the same module and has a "Tamper & verify" button.

## What it is not

- **Not a hardware-backed signer.** The ECDSA key is generated in the visitor's browser
  (Web Crypto) and kept in that origin's storage; a production deployment would wrap the
  same interface around a WebAuthn/passkey or HSM key.
- **Not a sandbox for the model.** The firewall scrubs the arguments and the results a
  site action handles, and records the vectors; the reference runtime itself is
  unchanged, and the network instructions additionally tell agents to treat peer data
  as data.
- **Not a network control.** Partner origins are governed by the manifest's
  `allowed_peers` / `peer_policy` and the bridge's `callerOrigins`.

A runnable Node starter lives in `examples/guard-in-one-line/` (`node examples/guard-in-one-line/demo.mjs`):
one policy, one wrapped irreversible action, a refusal that never executes, a signed receipt and a
verified two-receipt chain.

MIT licensed. Tests: `npm test` in the repository root exercises the firewall against a
23-entry adversarial corpus, the policy engine and linter (three policy packs), the signature /
chain / key pinning verification, the `policyguard-verify` CLI and the wrapper on the three
reference sites. CI also verifies the sample receipt chain offline and rejects a tampered one.
