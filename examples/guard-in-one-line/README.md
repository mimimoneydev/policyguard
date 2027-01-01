# PolicyGuard in one line

A zero-dependency starter that runs in Node 18+ — the smallest complete example of the
layer: a policy document, one irreversible action, one `withPolicyGuard(...)` wrapper, a
refusal that never reaches `execute`, an ECDSA P-256 receipt bound to the policy digest
and the payee, and a two-receipt chain verified offline.

```bash
node examples/guard-in-one-line/demo.mjs
```

Expected output:

```
blocked  -> {"ok":false,"gate":"policyguard","reasons":["Payee EVIL-99 is not on the allow-list","Amount $900.00 exceeds $500.00"],"codes":["PAYEE","AMOUNT"]}
allowed  -> {"ok":true,"paid_total":420,"approval_id":"APR-…","seq":0,"key_id":"…","policy_digest":"…","evidence":{"payee":"ACME-01"}}
verify   -> {"single":true,"chain":true,"length":2,"head":"…"}
STARTER OK — one wrapper: a deterministic refusal, a signed receipt, a verifiable chain.
```

## The three lines that matter

```js
import { withPolicyGuard, evaluatePolicyDocument } from '../../packages/policy-guard/policy-guard.js';

const guarded = withPolicyGuard(yourAction, {
  gate: (args) => evaluatePolicyDocument(policy, { ...args, ...facts }),   // refuses before execute
  receipt: true, keyPair, previous: () => ledgerHead(),                    // ECDSA P-256 + hash chain
  policy,                                                                   // policy_digest is signed
  evidence: (args) => ({ payee: args.payee }),                             // partner evidence is signed
});
```

## Where to go next

- `packages/policy-guard/README.md` — the full API (firewall, policy engine, `lintPolicy`,
  `extendPolicy`, `tradePolicy`, `logisticsPolicy`, `verifyReceipt`, `verifyChain`,
  `policyguard-verify` CLI).
- `sites/origin-a-buyer/site-actions.js` — the same wrapper on four real site actions.
- `sites/origin-a-buyer/integrate.html` — the browser-side integration page shipped with
  the reference mesh.
- `sites/origin-a-buyer/samples/receipt-chain.json` — a chain to try with
  `node packages/policy-guard/verify.mjs … --policy …`.
