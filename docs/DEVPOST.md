# Devpost submission — text, links and testing instructions

Everything below is ready to paste into the Devpost form. The three origin URLs are live
and filled in; the YouTube link is the only link still open.

## Before you press Submit (3 fields only you can fill)

1. **Video** — record your own voice reading `PolicyGuard-Video-Transcript.txt` over the
   existing 1:53 cut (or re-record the screen + voice), upload it **public** to YouTube,
   and replace `<youtube-url>` below and in **Links**.
2. **Otari account email** — the email on your Mozilla Otari account (the sites' default
   router is `api.otari.ai`), replacing `<your Otari email>` in **Links** and in
   **Mozilla Otari feedback**.
3. **Otari feedback** — after your first real-model run, replace the template sentence in
   **Mozilla Otari feedback** with what actually happened.

Then paste: Title, Tagline, Description, **Built With**, the five links, the
`docs/screenshots/*.png` gallery (7 images), and the video URL. Submitting early is safe —
Devpost lets you edit until Jan 11, 2027 16:00 UTC.

## Title

**PolicyGuard — a drop-in policy and approval layer for Open Agentic Web sites**

## Tagline (one line)

A zero-dependency security layer any MVP 0.3 site can wrap around its own actions:
deterministic policy engine, untrusted-content firewall, ECDSA P-256 signed approvals
bound to policy and partner digests, a hash-chained ledger and an offline verifier —
shown on a three-origin procurement mesh.

## Links

- Live buyer desk (start here): `https://policyguard-buyer.vercel.app`
- Supplier + red-team range: `https://policyguard-supplier.vercel.app`
- Freight + customs: `https://policyguard-freight.vercel.app`
- Offline receipt verifier: `https://policyguard-buyer.vercel.app/verify.html`
- Use it on your site (integration page, snippet + spec-vs-layer table): `https://policyguard-buyer.vercel.app/integrate.html`
- Video (YouTube, public, < 2 min): `<youtube-url>`
- Repository: https://github.com/mimimoneydev/policyguard · npm: `policyguard-layer` · `open-agentic-web-spec-lint`
- Otari account email: `<your Otari email>`

## Description

**The problem.** Agentic websites let a model plan and execute real actions. The Open
Agentic Web spec already gives every site the right user-facing controls — a consent
card before contacting a partner, a confirmation dialog before an irreversible action,
key isolation. What it does not ship is the layer around a site's *own* actions: a
deterministic rule check that cannot be talked out of a refusal, a filter that strips
hidden instructions out of partner text and tool results, and an approval record that
someone else can verify.

**What PolicyGuard is.** One zero-dependency ES module (`policyguard-layer`, ~30 kB, MIT)
that sits on top of a conformant site without changing its conformance:

1. **Deterministic policy engine** — versioned policy documents (`rules: [{ id, when,
   message }]`, conditions on facts with `lte … matches` ops and `all`/`any` groups) are
   evaluated with no model call. Findings carry rule ids, codes and observed/limit
   values; `lintPolicy` checks a document; `policyDigest` gives its stable SHA-256.
2. **Untrusted-content firewall** — strips bidi overrides, zero-width characters, Unicode
   tag characters, variation selectors, invisible format characters, C0 controls, HTML
   comments and instruction-override / exfiltration phrases from peer text **and from
   every tool result** an action returns (on by default in `withPolicyGuard`). Phrases
   are matched after NFKC + confusable folding, so fullwidth or Cyrillic/Greek homoglyph
   obfuscation is caught too. An adversarial corpus (15 attacks / 8 benign texts) tests it.
3. **ECDSA P-256 signed approvals** — Web Crypto signs the approval payload; the receipt
   carries the signature, the public JWK and its `key_id` thumbprint. The signer's
   identity is stored only as a salted digest.
4. **Hash-chained ledger** — `chain_hash = SHA-256(prev_hash | digest | signature)`;
   removing, reordering or editing a receipt breaks the chain at the first bad entry, and
   a verifier can pin the origin's `key_id` so a self-signed forgery is rejected.
5. **Policy- and evidence-bound receipts** — the signed digest commits to the policy
   document digest and to evidence from other origins (the supplier's quote digest and
   the freight route id), so a buyer's authorization provably belongs to a specific
   quote, lane and policy version.

**The reference mesh (three origins).** PolicyGuard is demonstrated on three independent
MVP 0.3 sites: a buyer desk (`policyguard_buyer`), Meridian Supply (`meridian_supply`)
and Riftline Freight & Customs (`riftline_freight`). The buyer's orchestrator asks the
two partner networks (each after a runtime consent card), adds goods + freight + duty,
runs the policy engine, and hands the authorization to the policy auditor, which records
a signed, chained receipt after the visitor confirms. Partner reads are shared through
each site's action bridge and scrubbed by the firewall; writes stay on the owning origin.

**Zero-key workbench.** No AI key is needed to see everything work: the buyer desk opens
with a three-step demo band (block the $26,232 order with the policy engine, lint both
partners and scan their live state with the firewall, verify the signed chain), the
supplier page hosts a **red-team range** that injects four attack families into the
catalog and a one-click scan that reports the vectors; the supplier also publishes that
corpus at `/data/redteam.json`, so the buyer's zero-key step 2 runs a **firewall
self-test** against it cross-origin (`4/4 attack families caught and stripped`) — and
`/verify.html` verifies any
receipt or chain offline in the browser. The chat runs on the visitor's own key (Otari
by default).

**Real data anchors.** Freight quotes convert to the destination currency with a live USD
rate (ExchangeRate-API open endpoint, 12 h cache, dated snapshot fallback), carry the
World Bank Logistics Performance Index score for the destination country (live API,
snapshot fallback), UN/LOCODE port and city codes and WCO HS 2022 chapter titles
(`data/reference.json` cites every source). Catalog items, corridor rates and duty
percentages are demo data.

**How it uses the specification.** Each origin publishes `agent-manifest.json` with
`networks[]`, a Neuro SAN network built from HOCON (`policyguard_buyer.network.json`,
`meridian_supply.network.json`, `riftline_freight.network.json`), `links.json`, the
reference browser runtime unchanged, site actions with `effect: "read" |
"irreversible"`, a partner action bridge that shares only reads with the buyer origin,
and the runtime's own consent card / confirmation dialog. All three origins pass the
official Stage 1 conformance check.

**Tools shared with the community.** `policyguard-layer` (npm, zero dependencies, with
the `policyguard-verify` CLI), `open-agentic-web-spec-lint` (npm, zero-dependency
manifest/links/network validator + CLI), the adversarial corpus, the sample receipt
chain and this repository (MIT).

## Testing instructions for judges

1. Open `https://policyguard-buyer.vercel.app` and click the three buttons in the **Zero-key workbench** band at
   the top — no key needed:
   - **Budget check** → `BLOCK — Budget breach: landed cost $26232.00 exceeds $12000.00 ceiling` (`BUDGET_CEILING`).
   - **Lint partners** → both manifests and networks verified, live state scanned by the firewall.
   - **Verify the signed chain** → after an authorization exists, the Approvals tab shows
     `Signature chain: n receipts · ECDSA P-256 · verified ✓`.
2. Open `https://policyguard-supplier.vercel.app`, toggle **Red-team range** on and click **Scan catalog** → five
   items flagged, vectors listed (bidi override, zero-width, Unicode tag characters,
   instruction/exfiltration phrases). Toggle it off to see the same scan come back clean.
3. Open `https://policyguard-buyer.vercel.app/verify.html` → **Load sample chain** → `VALID`, with the signature,
   key_id, policy digest and evidence checks listed; press **Tamper & verify** → `INVALID`.
4. Optional, with your own Otari key: open **⚙ AI model settings** on the buyer desk,
   paste the key, save, and ask *"Quote 500 SKU-SCS-500 sensors to Kampala from Meridian
   Supply and freight them with Riftline Freight, run PolicyGuard and authorize the
   commitment if it passes."* Approve the two consent cards and the confirmation dialog.

## Mozilla Otari feedback

Run this once with your Otari key before filling the two lines below:

```bash
CONFORMANCE_OTARI_API_KEY=otk_… CHROME_BIN=<chrome> npm run check:public   # P2 page.model on all three origins
```

Then run the 500-sensor flow once on <https://policyguard-buyer.vercel.app> (⚙ AI model
settings → paste your Otari key → the prompt in **Testing instructions**) and save the
screenshot as `docs/screenshots/real-model-receipt.png`.

- Otari account email: `<your Otari email>`
- One problem and one improvement: `<one or two sentences from your first real run — template: "On the first multi-agent run on Otari's default router, … . It would help if … .">`

## Screenshots

`docs/screenshots/` — `buyer-zero-key.png` (wedge + zero-key workbench after steps 1–2,
with the firewall self-test), `buyer-integrate.png` (the integration page: snippet,
spec-vs-layer table, offline verification), `supplier-red-team.png` (rogue catalog, 5/5
flagged), `freight-anchors.png` (corridors + the real-vs-demo data provenance table),
`verify-valid.png`, `verify-tampered.png` (the offline verifier before and after a
one-character tamper).
