# Row for `docs/agentic_websites.md`

The official list (`docs/agentic_websites.md` in
[cognizant-ai-labs/agentic-web](https://github.com/cognizant-ai-labs/agentic-web)) is a
Markdown table with the columns:

```
| URL | Name | Description | DevPost Team | Agent URL |
```

Replace `<buyer-url>`, `<supplier-url>`, `<freight-url>` and `<devpost-username>` with the
live public URLs (no trailing slash) and your Devpost handle, then append the rows to the
end of the table in a pull request.

## Buyer desk (the entry to register)

```
|<buyer-url>|PolicyGuard| A zero-dependency security layer for conformant agentic sites — declarative policy engine, untrusted-content firewall over peer text and tool results, ECDSA P-256 signed approvals and a hash-chained audit ledger — shown on a three-origin procurement mesh: a buyer desk that calls a supplier and a freight broker only after a consent card, checks the landed cost deterministically, and records a signed, chained authorization after the visitor confirms. Zero-key workbench: policy check, peer lint, firewall scan and a red-team range run without an AI key. Layer on npm: policyguard-layer. | <devpost-username> | [Link](<buyer-url>/policyguard_buyer.network.json) |
```

## Supplier (second origin, optional but shows the mesh)

```
|<supplier-url>|Meridian Supply| Independent supplier node in the PolicyGuard reference mesh: catalog, stock checks, binding quotes and stock reservations, with a red-team range that injects four attack families (bidi override, zero-width obfuscation, Unicode tag characters, exfiltration phrase) so the buyer's firewall can be tested live. Reads are shared through the action bridge with the buyer origin only; the reservation is irreversible and carries an ECDSA-signed, hash-chained receipt. | <devpost-username> | [Link](<supplier-url>/meridian_supply.network.json) |
```

## Freight broker (third origin, optional)

```
|<freight-url>|Riftline Freight| Independent cross-border logistics node in the PolicyGuard reference mesh: corridor quotes with a live USD reference-rate conversion (dated snapshot fallback), WCO HS 2022 chapter checks for export compliance, and irreversible waybill bookings with ECDSA-signed, hash-chained receipts. Reads are shared with the buyer origin only. | <devpost-username> | [Link](<freight-url>/riftline_freight.network.json) |
```

Checklist before opening the PR:

- [ ] all three origins print `Result: PASS` from the official `check_site.mjs` on the public URLs
- [ ] `npm run verify` is clean (spec lint + the full test suite)
- [ ] the repository is public and the npm packages are published
- [ ] the rows above use the public URLs and the Devpost handle, with no `<...>` placeholders left
