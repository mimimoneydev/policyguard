# Sharing PolicyGuard with the community

PolicyGuard is built to be shared: one zero-dependency file that any conformant
Open Agentic Web site can adopt, plus a spec validator and the network builder.

**Status (2027-01-01):** the repository is public at
<https://github.com/mimimoneydev/policyguard>; the three origins are live at
<https://policyguard-buyer.vercel.app>, <https://policyguard-supplier.vercel.app> and
<https://policyguard-freight.vercel.app> (Vercel team `mimi-87f7`), each `Result: PASS`
from the official checker. The npm packages are not published yet (deferred); the PR to
the official list is open from the fork `mimimoneydev/agentic-web`.

## What is ready to publish

| Artifact | Path | Publish target |
|---|---|---|
| PolicyGuard layer (v2.1.0, zero deps, MIT) | `packages/policy-guard/` | npm package `policyguard-layer` (name checked free on 2027-01-01) |
| Spec validator + CLI (v0.3.2, zero deps, MIT) | `packages/agent-spec-lint/` | npm package `open-agentic-web-spec-lint` (bins: `open-agentic-web-spec-lint`, `agent-spec-lint`; the plain name `agent-spec-lint` was taken by an unrelated package on 2026-12-29) |
| Reference mesh (three origins + docs + tests) | repository root | public GitHub repository — **live:** <https://github.com/mimimoneydev/policyguard> |
| Network builder (vendored, Apache-2.0) | `tools/agentify/` | already in the repo, with `NOTICE.md` attribution |
| Demo video | `PolicyGuard-Overview-1080p.mp4` | YouTube (public) |
| Devpost write-up | `docs/DEVPOST.md` | Devpost submission form |
| Official list row | `docs/agentic-websites-row.md` | PR to `cognizant-ai-labs/agentic-web` `docs/agentic_websites.md` |
| Screenshots | `docs/screenshots/*.png` | Devpost gallery |

`npm run pack:check` runs `npm pack --dry-run` for both packages and prints the file
list that would be published.

## 1 · Publish the repository — done

Live at <https://github.com/mimimoneydev/policyguard> (public, `main`). CI
(`.github/workflows/ci.yml`) runs `npm run verify` and `npm run pack:check` on every
push. The three origins under `sites/` deploy as independent static sites.

To re-create it from scratch:

```bash
git init -b main
git add -A
git commit -m "PolicyGuard: security layer for conformant agentic sites (MVP 0.3)"
gh repo create policyguard --public --source=. --push
```

## 2 · Publish the two npm packages

```bash
npm login                                                          # once
(cd packages/policy-guard && npm publish --access public)          # policyguard-layer@2.1.0
(cd packages/agent-spec-lint && npm publish --access public)       # open-agentic-web-spec-lint@0.3.2
```

After that, any site can adopt the layer with:

```bash
npm install policyguard-layer
npx policyguard-verify receipt.json --policy policy.json --trusted <key_id>
```

or by copying the single `policy-guard.js` file.

## 3 · Deploy the three public origins — done (Vercel)

Live: `https://policyguard-buyer.vercel.app`, `https://policyguard-supplier.vercel.app`,
`https://policyguard-freight.vercel.app` — three Vercel projects (`policyguard-buyer`,
`policyguard-supplier`, `policyguard-freight`) under the `mimi-87f7` team, deployed as
static sites from `sites/origin-*` (each folder carries `vercel.json` with the CORS and
no-store headers). To redeploy after a change:

```bash
npm run set-origins -- https://policyguard-buyer.vercel.app https://policyguard-supplier.vercel.app https://policyguard-freight.vercel.app
npm run verify
# then deploy each sites/origin-* folder to its Vercel project
```

Run the official `conformance/check_site.mjs` (from cognizant-ai-labs/agentic-web) against
the three public URLs with `CONFORMANCE_OTARI_API_KEY` set, until each prints
`Result: PASS` (including `P2`, the one real model request):

```bash
CONFORMANCE_OTARI_API_KEY=otk_… npm run check:public
```

## 4 · Register in the official list

`docs/agentic-websites-row.md` holds the table row for
[`docs/agentic_websites.md`](https://github.com/cognizant-ai-labs/agentic-web/blob/main/docs/agentic_websites.md)
in the official repository. After the origins are live:

1. Fork `cognizant-ai-labs/agentic-web`.
2. Append the row (with the public URLs filled in) to the end of the table in
   `docs/agentic_websites.md`.
3. Open a pull request. Optional: also register the network URLs with MIT NANDA's index.

## 5 · Devpost submission extras

`docs/DEVPOST.md` has the title, tagline, full description, judge testing steps and the
screenshots list. Under **"additional tools or services shared with the community"**
(counted under Potential Impact), link:

- the public repository,
- `policyguard-layer` on npm and `packages/policy-guard/README.md` (the adoption guide),
- `open-agentic-web-spec-lint` on npm,
- the three live origins and their `/verify.html` pages.
