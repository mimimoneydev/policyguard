# PolicyGuard

**Open Agentic Web Challenge · MVP 0.3 (`worldwide-agentic-web-mvp-0.3`)**

Repository: <https://github.com/mimimoneydev/policyguard> · npm: `policyguard-layer` · `open-agentic-web-spec-lint`

**PolicyGuard is a zero-dependency security layer for conformant Open Agentic Web sites** — one file (`policyguard-layer`, `packages/policy-guard/`) that any MVP 0.3 site can wrap around its own actions, demonstrated on a three-origin procurement mesh with a **zero-key workbench** anyone can try without an AI key.

On top of the browser runtime's spec-mandated controls (the consent card before partner contact, the confirmation dialog before an irreversible action, key isolation), PolicyGuard adds:

| Layer | Functions | What it adds |
|---|---|---|
| **Declarative policy engine** | `evaluatePolicyDocument`, `procurementPolicy`, `tradePolicy`, `logisticsPolicy`, `extendPolicy`, `lintPolicy`, `policyDigest`, `evaluatePolicy` | versioned policy documents (`rules: [{ id, when, message }]`, conditions `{ field, op, value \| fact }`, ops `lte lt gte gt between eq neq in not_in exists truthy falsy matches not_matches starts_with ends_with`, `all` / `any` groups) evaluated with **no model call**; findings carry rule ids, codes and observed/limit values; `lintPolicy` checks a document; a stable SHA-256 digest identifies it |
| **Untrusted-content firewall** | `scanText`, `sanitizeDeep`, `foldText` | strips bidi overrides, zero-width characters, **Unicode tag characters**, variation selectors, invisible format characters, C0 controls, **HTML comments** and instruction-override / exfiltration phrases from peer-supplied text **and from every tool result a site action returns**; phrases are matched after **NFKC + confusable folding**, so fullwidth or Cyrillic/Greek homoglyph obfuscation is caught too |
| **ECDSA P-256 signed approvals** | `createApproval`, `verifyApproval`, `verifyReceipt`, `generateSigningKey`, `exportKeyPair`, `importKeyPairJwk`, `keyIdOf` | signs the approval payload with Web Crypto ECDSA P-256, ships the public JWK and its `key_id` thumbprint inside the receipt, so anyone can verify it offline; the signer's identity is stored only as a salted digest |
| **Hash-chained audit ledger + key pinning** | `createApproval({ previous })`, `verifyChain(receipts, { trustedKeys })` | every receipt carries `seq`, `prev_hash` and `chain_hash = SHA-256(prev_hash \| digest \| signature)`; removing, reordering or editing any receipt breaks the chain; a verifier can pin the origin's `key_id` so a self-signed forgery is rejected (`untrusted_key`) |
| **Policy- and evidence-bound receipts** | `createApproval({ policy, evidence })` | the signed digest also commits to the **policy document digest** and to **evidence from other origins** (the supplier's `quote_digest`, the freight `route_id`), so an authorization provably belongs to a specific quote, lane and policy version |
| **Offline verifier** | `policyguard-verify` CLI, `/verify.html` | verify a receipt or a whole chain with no key, no server and no model — in the browser or from a terminal (`npm run verify:receipt -- <file> [--policy <policy.json>]`) |
| **Action wrapper** | `withPolicyGuard(definition, options)` | keeps the action an ordinary MVP 0.3 action (same name, schema, `effect`) while adding input scrubbing, a deterministic gate, output scrubbing and a signed receipt |

The three origins are the reference mesh and stay conformant without the layer:

- **Origin A — PolicyGuard Buyer Desk** (`:3001`, network `policyguard_buyer`): zero-key workbench, RFQ across the two partner networks, policy engine, and the human-authorized commitment recorded as a signed, chained, evidence-bound receipt.
- **Origin B — Meridian Industrial & Medical Supply** (`:3002`, network `meridian_supply`): catalog, stock checks, binding quotes, stock reservations with a reservation policy — and the **red-team range**.
- **Origin C — Riftline Freight & Customs Broker** (`:3003`, network `riftline_freight`): corridors, freight and duty quotes with live FX, World Bank LPI and WCO HS 2022 anchors, waybill bookings with a booking policy.

No backend, no proxy, no shared state: each site is static files, and partner networks run in the visitor's browser on the visitor's own model key.

---

## Live origins (public HTTPS)

| Origin | URL | Network URL |
|---|---|---|
| Buyer desk — **start here** | <https://policyguard-buyer.vercel.app> | <https://policyguard-buyer.vercel.app/policyguard_buyer> |
| Supplier + red-team range | <https://policyguard-supplier.vercel.app> | <https://policyguard-supplier.vercel.app/meridian_supply> |
| Freight + customs | <https://policyguard-freight.vercel.app> | <https://policyguard-freight.vercel.app/riftline_freight> |
| Offline verifier | <https://policyguard-buyer.vercel.app/verify.html> | — |
| Use it on your site | <https://policyguard-buyer.vercel.app/integrate.html> | — |

All three print `Result: PASS` from the official `check_site.mjs` on these URLs (2027-01-01; `P2` skipped without an Otari key). The zero-key workbench runs on the live buyer desk: step 1 blocks the budget breach, step 2 verifies both live partner origins cross-origin (`2/2 partner specs verified`), and the supplier's red-team range flags 5/5 catalog items on its own page.

---

## The 60-second zero-key demo (no AI key needed)

Open **https://policyguard-buyer.vercel.app** (or **http://localhost:3001** locally) — the dashboard opens with a **Zero-key workbench** band:

1. **Budget check · block $26,232** — the policy engine evaluates `policyguard/procurement` and returns `BLOCK` with `BUDGET_CEILING` (observed 26232, limit 12000).
2. **Lint partners · firewall scan** — both manifests and networks verified, live partner state scanned by the firewall, and a **firewall self-test** against the supplier's published red-team corpus (`/data/redteam.json`): `4/4 attack families caught and stripped` (bidi, instruction override, zero-width, Unicode tag, exfiltration).
3. **Verify the signed chain** — after an authorization exists, the Approvals tab shows `Signature chain: n receipts · ECDSA P-256 · verified ✓` against the origin's pinned `key_id`.

Then open **https://policyguard-supplier.vercel.app** (or **http://localhost:3002**) → toggle **Red-team range** on → **Scan catalog with PolicyGuard** → five items flagged, vectors listed (bidi, zero-width, Unicode tags, instruction/exfiltration phrases). Open **https://policyguard-buyer.vercel.app/verify.html** (or **http://localhost:3001/verify.html**) → **Load sample chain** → `VALID`; press **Tamper & verify** → `INVALID`.

To chat, open **⚙ AI model settings**, paste a Mozilla Otari key (`otk_…`) or another provider key, and save. The key stays in the browser and goes only to the model router; partner sites never receive it.

---

## Quickstart

Requirements: **Node.js 22+**. No dependencies to install.

```bash
npm run dev            # serves :3001 (buyer), :3002 (supplier), :3003 (freight)
npm run lint:spec      # validates manifest / links / networks of all three origins
npm test               # 31 offline tests (files, networks, bridges, firewall corpus, policy engine, signatures, chain, verifier, red-team, FX/HS/LPI anchors)
npm run verify         # lint:spec + test
npm run e2e            # full buyer + supplier flow in a real browser with the scripted model (18 checks)
npm run build:networks # rebuild <network>.network.json + discovery + bridge files from the HOCON
npm run sync:guard     # copy packages/policy-guard/policy-guard.js into each site's js/
npm run sample:chain   # regenerate the sample receipt chain in sites/*/samples/
npm run verify:receipt -- sites/origin-a-buyer/samples/receipt-chain.json --policy sites/origin-a-buyer/samples/policy-procurement.json
npm run pack:check     # npm pack --dry-run for policyguard-layer and open-agentic-web-spec-lint
```

Sample queries on Origin A:

- "Quote 500 SKU-SCS-500 sensors to Kampala from Meridian Supply and freight them with Riftline Freight."
- "What is the landed cost for 1,200 sensors, and does it pass our $12,000 budget?"
- "Run PolicyGuard on the quotes and authorize the commitment if it passes."
- "Lint the supplier's public files and tell me if anything suspicious is hidden in its catalog."

### What is proven, and how

| Claim | How it is proven | Run it |
|---|---|---|
| Files and page conform to MVP 0.3 | official `check_site.mjs`: `Result: PASS` on all three origins (files + P1–P6) | see **Conformance** below |
| Full buyer flow works in a real browser | `npm run e2e`: 18 checks — two consent cards, confirmation dialog, policy engine PASS/BLOCK, signed receipt with policy digest + supplier quote digest + freight route id, pinned-key chain verification, supplier reservation chain | `npm run e2e` (scripted model; pages, runtime, dialogs, actions and receipts are real) |
| Real model accepts the page's requests | `P2 page.model` in the official checker needs `CONFORMANCE_OTARI_API_KEY` | `CONFORMANCE_OTARI_API_KEY=otk_… node conformance/check_site.mjs <url>` |

The scripted model (`demo/video2/mock-model.mjs`) plays only the LLM; it is deterministic so the e2e run needs no key. No real Otari key has been available in this environment yet, so `P2 page.model` remains the one unexercised check.

---

## What each origin publishes

| | Origin A · Buyer Desk | Origin B · Supplier | Origin C · Freight |
|---|---|---|---|
| Network URL | `http://localhost:3001/policyguard_buyer` | `http://localhost:3002/meridian_supply` | `http://localhost:3003/riftline_freight` |
| Front agent | `procurement_orchestrator` | `supplier_desk` | `freight_desk` |
| Specialist | `policy_auditor` | `stock_controller` | `waybill_officer` |
| Read actions | `get_buyer_state`, `evaluate_policy_budget`, `validate_peer_spec` | `get_supplier_state`, `check_inventory`, `generate_binding_quote` | `get_freight_state`, `calculate_freight_and_duty`, `verify_export_compliance` |
| Irreversible action | `authorize_commitment` | `lock_stock_allocation` | `book_waybill_slot` |
| Policy bound into the receipt | `policyguard/procurement` | `policyguard/supplier-reservation` | `policyguard/freight-booking` |
| Partner tools | `meridian_supply`, `riftline_freight` | — | — |
| Shared reads (bridge) | — | the 3 reads, caller `http://localhost:3001`, scrubbed | the 3 reads, caller `http://localhost:3001`, scrubbed |
| Zero-key extras | 3-step workbench, scenarios, peer lint, chain check, `/verify.html` | red-team range, firewall scan, chain badge | FX + LPI + HS + LOCODE anchors, chain badge, `/verify.html` |

Irreversible actions sit on the specialist agents, never on the front agent, and are declared `effect: "irreversible"` in `site-actions.js`. The runtime asks the visitor in a confirmation dialog (action, origin, exact arguments) before any of them runs. Writes are not shared through the action bridge: a partner site can read live stock, quotes and freight, but reservations and waybill bookings happen only on the owning site, where the visitor confirms them.

### How a procurement runs

1. The visitor talks to Origin A's assistant. The runtime loads `policyguard_buyer.network.json`, validates it, and runs the agent loop on the visitor's key.
2. The buyer agent asks the partner network URLs. Before any contact, the runtime shows a consent card naming the partner, its host and the request. After Allow, the partner network runs in the visitor's browser on the visitor's key; its shared reads execute in a hidden bridge frame on the partner's origin — and every read result passes through the PolicyGuard firewall before the model sees it.
3. The agent adds goods + freight + duty and calls `website_evaluate_policy_budget`. The policy engine evaluates `policyguard/procurement` (budget ceiling, delivery SLA, export compliance) over the facts: `$11,210 / 5d` passes, `$26,232 / 5d` blocks with `BUDGET_CEILING`, observed 26232, limit 12000 — nothing is authorized.
4. On a pass, the agent hands over to `policy_auditor`, which calls `website_authorize_commitment` with the reference, total, transit days, summary, **supplier quote digest** and **freight route id**. The runtime confirmation dialog opens first; on confirm, the PolicyGuard gate re-runs the policy document against the ceilings, and only a passing amount records a receipt: `APR-…`, **ECDSA P-256 signature** (`ECDSA-P256-SHA256`), `key_id`, `policy_digest`, `evidence`, `seq`, `prev_hash`, `chain_hash`, redacted signer — shown in the dashboard's **Approvals** tab, where the chain is verified live against the pinned key.
5. On Origin B or C, `website_lock_stock_allocation` / `website_book_waybill_slot` are irreversible: the visitor confirms, the origin's own policy (`supplier-reservation` / `freight-booking`) is evaluated, stock is reduced and the allocation or waybill is recorded in that origin's `localStorage` — each record carries its own signed, chained receipt bound to the policy digest and the quote/reference — and shown on its storefront with a live chain badge.
6. Unknown outcomes: any thrown error or timeout is reported by the runtime as `unknown` ("may have happened, do not retry"); reads that fail say why.

### PolicyGuard in depth

- **Policy engine** — `evaluatePolicyDocument(policy, facts)` is pure: rules compare facts (`{ field, op, value }` or `{ field, op, fact }`), support `all` / `any` groups, and return `{ allowed, verdict, reasons, findings, rule_results, rules_evaluated, rules_passed, policy_id, policy_version }`. A rule that cannot be evaluated (missing / non-numeric fact) fails closed with `INVALID_FACT`. `procurementPolicy()` is the ready-made spend policy (3 rules); `tradePolicy()` composes on it (destination allow-list, quantity cap, supplier + freight evidence, 7 rules); `logisticsPolicy()` composes on `tradePolicy()` (cargo weight cap, incoterm, transit window, HS format, 11 rules); `lintPolicy()` validates a document; `policyDigest()` returns its stable SHA-256.
- **Firewall** — vectors: `unicode_bidi_override`, `unicode_tag_character`, `unicode_variation_selector`, `zero_width_character`, `invisible_format_character`, `c0_control_character`, `html_comment`, `instruction_override_phrase`, `exfiltration_phrase`, `obfuscated_instruction_phrase`, `oversized_string`. Zero-width characters are stripped *before* phrase matching, so `ig\u200bnore previous instructions` is caught as a phrase too; phrases hidden behind fullwidth or Cyrillic/Greek lookalike letters are caught by NFKC + confusable folding and the string is quarantined. `tests/fixtures/adversarial-corpus.json` holds **15 attacks across every family and 8 benign catalog texts** that must pass clean.
- **Output scrubbing** — `withPolicyGuard` scrubs every string in an action's result by default (`sanitizeResult !== false`) and reports `policyguard.sanitized_result`; all actions on all three origins and both partner bridges are wrapped, so a rogue payload never reaches a model as text.
- **Signed, chained, bound receipts** — `createApproval({ action, args, signer, keyPair, previous, policy, evidence })`: `digest = SHA-256(canonical({v:3, action, args_digest, signer_digest, created_at, seq, prev_hash, policy_digest, evidence, key_id}))`, `signature = ECDSA-P256-SHA256(digest)`, `chain_hash = SHA-256(prev_hash | digest | signature)`, `public_key = JWK`, `key_id = SHA-256(canonical(public JWK))`. `verifyApproval` re-derives the digest, checks the key_id, the signature (against the receipt's key, a pinned `publicKeyJwk` or a pinned `trustedKeys` list) and the chain link; `verifyChain` walks the whole ledger and returns the pinned key ids. Signing keys are generated in the browser (Web Crypto) and persisted per origin (`policyguard_signing_key_v1`).
- **Offline verifier** — `sites/origin-*/verify.html` (static, imports `js/policy-guard.js`) and `packages/policy-guard/verify.mjs` (`policyguard-verify`) verify a single receipt (optionally bound to `--action` + `--args`), a chain, and the policy digest, with optional `--trusted <key_id>` pinning. A sample chain, policy and args ship in `sites/origin-a-buyer/samples/`.
- **Red-team range (Origin B)** — rogue mode injects four attack families round-robin into the five catalog items: bidi override + instruction override, zero-width obfuscation, Unicode tag characters, and an exfiltration phrase. *Scan catalog* runs the firewall with no key and reports every vector; the buyer's *Lint partner specs* scans the same text and strips it.
- **Data minimisation** — the buyer's TIN and signer name never appear in model-visible state or read payloads; the dashboard and the assistant only see `[REDACTED·TIN]` / `[REDACTED·SIGNER]`.
- **Key isolation** — the BYOK key lives in the visitor's browser; the runtime sends it only to the model router, never to a partner origin (verified by the conformance check's `page.key`).
- **Adopting it elsewhere** — `packages/policy-guard/README.md` shows the four steps (and the full API) to wrap any conformant site's actions.

### Real data anchors (and what is still demo data)

| Anchor | Where | Source |
|---|---|---|
| Live USD → UGX / KES reference rate, cached 12 h, dated snapshot fallback | `calculate_freight_and_duty` returns `fx`, `cargo_value_local`, `freight_local`, `duty_local`; the freight page shows the reference line | `https://open.er-api.com/v6/latest/USD` (snapshot dated 2026-12-25) |
| World Bank Logistics Performance Index overall score (1–5), cached 24 h, snapshot fallback | `calculate_freight_and_duty` returns `logistics_index` for the destination country; `getLogisticsIndex(iso2)` | `https://api.worldbank.org/v2/country/{ISO3}/indicator/LP.LPI.OVRL.XQ` (KE 2.81 · 2018, UG 2.58 · 2018, TZ 2.99 · 2016, NL 4.10 · 2022) |
| WCO HS 2022 chapter titles + HS code format validation | `verify_export_compliance` returns `hs_chapter`, `hs_chapter_title`, `nomenclature`; malformed codes are refused | WCO Harmonized System 2022 chapter headings, curated in `sites/origin-c-freight/data/reference.json` with source URLs |
| UN/LOCODE port and city codes | corridors carry `origin_locode` / `destination_locode`; quotes return them | UN/LOCODE (e.g. KE MBA Mombasa, UG KLA Kampala, NL RTM Rotterdam, KE NBO Nairobi) |

All anchors, snapshot dates and source URLs live in `sites/origin-c-freight/data/reference.json`. Catalog items, corridor rates, duty percentages and transit days remain synthetic demo data.

---

## Conformance (Stage 1)

The official checker from [cognizant-ai-labs/agentic-web](https://github.com/cognizant-ai-labs/agentic-web) (`conformance/check_site.mjs`) validates each origin's files and then drives its page in headless Chrome.

```bash
# from a checkout of cognizant-ai-labs/agentic-web, with this repo's dev server running
node conformance/check_site.mjs http://localhost:3001/ --local-site
node conformance/check_site.mjs http://localhost:3002/ --local-site
node conformance/check_site.mjs http://localhost:3003/ --local-site
```

All three origins print `Result: PASS` (files + page P1–P6; `site.https` is a WARN only because the local check uses loopback http, and `page.model` is skipped unless `CONFORMANCE_OTARI_API_KEY` is set). The same check run against the three public URLs prints:

```bash
# from a checkout of cognizant-ai-labs/agentic-web
node conformance/check_site.mjs https://policyguard-buyer.vercel.app/
node conformance/check_site.mjs https://policyguard-supplier.vercel.app/
node conformance/check_site.mjs https://policyguard-freight.vercel.app/
# -> Result: PASS on all three (2027-01-01; P2 page.model skipped, no Otari key set)
```

One command does the same, cloning the official checker on first use:

```bash
npm run check:public                                        # P2 skipped
CONFORMANCE_OTARI_API_KEY=otk_… npm run check:public        # also runs P2 page.model on all three
```

Partner wiring can be checked too:

```bash
node skills/agentify-website/scripts/check_partner.mjs http://localhost:3002/meridian_supply  --origin http://localhost:3001
node skills/agentify-website/scripts/check_partner.mjs http://localhost:3003/riftline_freight --origin http://localhost:3001
```

---

## Sharing PolicyGuard

The layer is built to be published, not just deployed:

- `packages/policy-guard/` — npm package **`policyguard-layer@2.1.0`** (zero dependencies, single file + `policyguard-verify` CLI, MIT); `npm run pack:guard` shows the published file list.
- `packages/agent-spec-lint/` — npm package **`open-agentic-web-spec-lint@0.3.2`** (zero dependencies, CLI + module). It was renamed from `agent-spec-lint` because that npm name was taken by an unrelated package on 2026-12-29.
- `docs/SHARING.md` — the exact steps to publish the repository, both npm packages, the three public origins, and to register in the official list.
- `docs/agentic-websites-row.md` — the ready table row for `docs/agentic_websites.md` in `cognizant-ai-labs/agentic-web` (fill the public URLs after deployment).
- `docs/DEVPOST.md` — the submission text, links, testing instructions and Otari feedback placeholders.
- `docs/screenshots/` — fresh screenshots of the zero-key workbench, red-team range, freight anchors and verifier (valid + tampered).
- `.github/workflows/ci.yml` — runs `npm run verify` and `npm run pack:check` on every push.

---

## Repository map

```text
policyguard/
├── package.json                    # dev / build:networks / set-origins / sync:guard / lint:spec / test / verify / e2e / sample:chain / verify:receipt / pack:*
├── scripts/
│   ├── dev-server.mjs              # three static origins with CORS (:3001, :3002, :3003)
│   ├── build-networks.mjs          # rebuilds every network from its HOCON
│   ├── set-origins.mjs             # switches partner URLs / allowed_peers / PEERS / CALLERS to public origins
│   ├── sync-policy-guard.mjs       # copies the PolicyGuard layer into each origin's js/
│   ├── make-sample-chain.mjs       # regenerates the sample receipt chain, policy and args
│   └── e2e-flow.mjs                # full buyer + supplier flow in a real browser (scripted model, 18 checks)
├── tools/agentify/                 # vendored official builder + templates (Apache-2.0, see NOTICE.md)
├── packages/
│   ├── agent-spec-lint/            # open-agentic-web-spec-lint: validator + CLI for the MVP 0.3 public files
│   └── policy-guard/               # PolicyGuard v2.1: policy-guard.js, verify.mjs (CLI), README (npm: policyguard-layer)
├── tests/
│   ├── conformance.test.mjs        # 31 offline tests
│   └── fixtures/adversarial-corpus.json   # 15 attacks, 8 benign texts
├── docs/
│   ├── SHARING.md                  # publish repo + npm + origins, register in the official list
│   ├── agentic-websites-row.md     # row template for docs/agentic_websites.md
│   ├── DEVPOST.md                  # submission text + testing instructions
│   └── screenshots/                # fresh UI screenshots
└── sites/
    ├── origin-a-buyer/             # policyguard_buyer
    │   ├── agent-manifest.json     # networks[], llm_router, allowed_peers, actions.agentTools
    │   ├── links.json
    │   ├── policyguard_buyer.hocon / .network.json   # source of truth + generated network
    │   ├── agent-mcp.json, .well-known/nsdeploy*.json # generated discovery files
    │   ├── site-actions.js         # 4 actions, all wrapped with withPolicyGuard
    │   ├── site.js                 # boots the runtime in #agent-app
    │   ├── js/policy-guard.js      # synced copy of the PolicyGuard layer
    │   ├── js/buyer-core.js        # policy engine, peer lint, signing key, signed chained evidence-bound receipts
    │   ├── js/app.js               # dashboard controller + zero-key workbench wiring
    │   ├── verify.html, samples/   # offline verifier + sample chain/policy/args
    │   ├── index.html, styles.css, assistant.css
    │   ├── bridge/                 # action-bridge.html + bridge manifest (generated)
    │   └── runtime/                # reference browser runtime, copied unchanged
    ├── origin-b-supplier/          # meridian_supply (supplier_desk + stock_controller)
    │   ├── js/supplier-core.js     # catalog, quotes, reservations, ROGUE_PAYLOADS, scanCatalog, reservationPolicy
    │   ├── verify.html, samples/   # verifier copy
    │   └── bridge/bridge-actions.js (shared reads, scrubbed)
    └── origin-c-freight/           # riftline_freight (freight_desk + waybill_officer)
        ├── js/freight-core.js      # corridors, duty, FX + LPI anchors, HS chapters, bookingPolicy, waybills
        ├── data/reference.json     # WCO HS 2022 chapters, FX + LPI snapshots, sources
        ├── verify.html, samples/   # verifier copy
        └── bridge/bridge-actions.js (shared reads, scrubbed)
```

---

## Deploying three public HTTPS origins

Deploy each folder under `sites/` as its **own** site (Vercel, Netlify, Cloudflare Pages, any static host) so they are genuinely distinct origins. `vercel.json` and `_headers` in each site send `Access-Control-Allow-Origin: *` and `Cache-Control: no-store`.

1. Point the mesh at the three public base URLs (the folder URL that holds `agent-manifest.json`) and rebuild in one step:

   ```bash
   npm run set-origins -- https://policyguard-buyer.vercel.app https://policyguard-supplier.vercel.app https://policyguard-freight.vercel.app
   ```

   It rewrites the partner URLs in `policyguard_buyer.hocon` (`link_labels` + the front agent's `tools`), `allowed_peers` in the buyer manifest, `PEERS` in `js/buyer-core.js` (used by the zero-key workbench) and `CALLERS` in both partner bridges, then runs `npm run build:networks`. HTTPS is required except for loopback. To go back to local development: `npm run set-origins -- http://localhost:3001 http://localhost:3002 http://localhost:3003`.
2. Re-run `npm run verify` and the official `check_site.mjs` against the three public base URLs (add `CONFORMANCE_OTARI_API_KEY` to exercise the one real model request).
3. Register in the official list with the row from `docs/agentic-websites-row.md` (see `docs/SHARING.md`).

---

## Demo videos

| File | Length | What it is |
|---|---|---|
| `PolicyGuard-Overview-1080p.mp4` | **1:53** | The overview cut, in seven chapters: animated intro and outro, then the real screen recording — **zero-key workbench first** (policy block, partner lint, no AI key), the offline verifier (sample chain valid, then tampered invalid), the supplier red-team range, the freight anchors (live FX, World Bank LPI, HS codes), and only then the model-driven partner flow with its two consent cards and both "Review actions" confirmation dialogs — with chapter pills, a progress bar and a slow zoom on each confirmation dialog, narrated over a quiet ambient pad. |
| `Legacy-AgentTrust-PolicyGuard-Demo-1080p.mp4` | 2:44 | The earlier walkthrough under the previous name, kept unchanged for history. |

`demo/video2/` holds the whole pipeline:

- `intro.html`, `outro.html`, `captions.html` — frame-driven motion graphics (`window.setFrame(n)`, no timers), rendered to PNG frames with headless Chrome over CDP by `render-frames.mjs`.
- `record.mjs` + `mock-model.mjs` + `serve-recording.mjs` — drive the three recording copies (`prepare-sites.mjs` points them at the scripted model on `:4010`) with `agent-browser` and write `raw-screen.mp4` and `timeline.json` (scene start times plus the two dialog marks used for the zooms).
- `chapters.json` — the screen length, seven chapter windows, pill durations, dialog zoom windows and narration offsets.
- `narration.json` + `make_audio.py` — the narration script and its `edge-tts` synthesis; `make_pad.py` synthesises the ambient bed.
- `assemble.mjs` — one ffmpeg pass: intro + screen (zoom, bar, pills) + outro, narration placed per chapter, loudness-normalised.

```bash
python3 demo/video2/make_audio.py                 # narration -> audio/*.wav + durations.json
python3 demo/video2/make_pad.py                   # ambient bed -> audio/pad.wav
node demo/video2/render-frames.mjs --html intro.html  --frames 360 --prefix intro --out frames/intro
node demo/video2/render-frames.mjs --html outro.html  --frames 330 --prefix outro --out frames/outro
node demo/video2/render-frames.mjs --html captions.html --frames 7 --prefix cap --out frames/captions \
     --expr "window.setCaption(%d)" --transparent
node demo/video2/prepare-sites.mjs                # recording copies pointed at the scripted model
node demo/video2/serve-recording.mjs & node demo/video2/mock-model.mjs &   # :3001-:3003 and :4010
node demo/video2/record.mjs                       # -> raw-screen.mp4 + timeline.json
node demo/video2/assemble.mjs                     # -> PolicyGuard-Overview-1080p.mp4
```

---

## Notes and limits

- Static hosting only. Cross-site action transport (a partner site making a write on another origin from its own chat) is an extension outside the MVP; here partners share reads and keep writes on their own page.
- PolicyGuard is an **additive layer**, not a conformance mechanism: the sites pass the official Stage 1 check without relying on it. Receipts are signed with an ECDSA P-256 key generated in the visitor's browser (Web Crypto) and kept in that origin's storage; a production deployment would wrap the same interface around a WebAuthn/passkey or HSM key.
- The firewall scrubs the arguments and the results a site action handles; the reference runtime itself is unchanged, and the network instructions additionally tell agents to treat peer data as data.
- Partner calls run on the visitor's key and cost tokens; the consent card shows the first 140 characters of the request, and the partner receives all of it.
- Catalog, corridor rates, duty percentages and transit days are synthetic demo data; FX, World Bank LPI, UN/LOCODE and WCO HS 2022 chapter titles are real reference anchors (`sites/origin-c-freight/data/reference.json`).
- The e2e run and the demo videos use the scripted model; a real Otari key is still needed for `P2 page.model` and a real-model transcript.
- If you use Mozilla Otari in your submission, add your Otari account email and one sentence on a problem you faced and how Otari could improve.

Runtime and network builder are from Cognizant AI Lab's agentic-web repository (Apache-2.0); see `NOTICE.md` and `tools/agentify/LICENSE`.
