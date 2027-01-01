# Row for `docs/agentic_websites.md`

The official list (`docs/agentic_websites.md` in
[cognizant-ai-labs/agentic-web](https://github.com/cognizant-ai-labs/agentic-web)) is a
Markdown table with the columns:

```
| URL | Name | Description | DevPost Team | Agent URL |
```

The three rows below are live (deployed on Vercel under the `mimi-87f7` team, project
`policyguard` on GitHub). They are appended to the end of the table in the pull request
against `cognizant-ai-labs/agentic-web`.

## Buyer desk (the entry to register)

```
|https://policyguard-buyer.vercel.app|PolicyGuard| A zero-dependency security layer for conformant agentic sites — declarative policy engine, untrusted-content firewall over peer text and tool results, ECDSA P-256 signed approvals bound to the policy digest and partner evidence, and a hash-chained audit ledger — shown on a three-origin procurement mesh: a buyer desk that calls a supplier and a freight broker only after a consent card, checks the landed cost deterministically, and records a signed, chained authorization after the visitor confirms. Zero-key workbench (no AI key): policy block, peer lint with firewall scan, chain verification and an offline receipt verifier. Source (MIT): github.com/mimimoneydev/policyguard. | mimimoneydev | [Link](https://policyguard-buyer.vercel.app/policyguard_buyer.network.json) |
```

## Supplier (second origin, optional but shows the mesh)

```
|https://policyguard-supplier.vercel.app|Meridian Supply| Independent supplier node in the PolicyGuard reference mesh: catalog, stock checks, binding quotes and stock reservations, plus a red-team range that flags four attack families (bidi override, zero-width obfuscation, Unicode tag characters, exfiltration phrase) in its own catalog and strips them before any partner read leaves the bridge. Reads are shared through the action bridge with the buyer origin only; the reservation is irreversible and carries an ECDSA-signed, hash-chained receipt. | mimimoneydev | [Link](https://policyguard-supplier.vercel.app/meridian_supply.network.json) |
```

## Freight broker (third origin, optional)

```
|https://policyguard-freight.vercel.app|Riftline Freight| Independent cross-border logistics node in the PolicyGuard reference mesh: corridor quotes with a live USD reference-rate conversion (dated snapshot fallback), WCO HS 2022 chapter checks for export compliance, and irreversible waybill bookings with ECDSA-signed, hash-chained receipts. Reads are shared with the buyer origin only. | mimimoneydev | [Link](https://policyguard-freight.vercel.app/riftline_freight.network.json) |
```

Checklist before opening the PR:

- [x] all three origins print `Result: PASS` from the official `check_site.mjs` on the public URLs (2027-01-01; `P2` skipped without an Otari key)
- [x] `npm run verify` is clean (spec lint + 31/31 tests)
- [ ] the repository is public (done: <https://github.com/mimimoneydev/policyguard>) and the npm packages are published (deferred)
- [x] the rows above use the public URLs and the Devpost handle, with no `<...>` placeholders left
