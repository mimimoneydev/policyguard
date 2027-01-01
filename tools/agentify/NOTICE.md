# Third-party components

This folder vendors files from the Cognizant AI Lab **agentic-web** repository
(https://github.com/cognizant-ai-labs/agentic-web), Apache License 2.0:

- `build_network.mjs` — `skills/agentify-website/scripts/build_network.mjs`
- `templates/network.hocon` — `skills/agentify-website/templates/network.hocon`
- `templates/bridge/action-bridge.html` — `skills/agentify-website/templates/bridge/action-bridge.html`

It builds each site's `<network>.network.json` from its `.hocon` source, runs the
reference runtime's validator, and writes `agent-mcp.json`, `.well-known/nsdeploy*.json`
and `bridge/action-bridge.html` / `bridge/agent-manifest.json`.

Each site's `runtime/` folder is also copied unchanged from
`skills/agentify-website/runtime/` in the same repository (Apache License 2.0; see
`sites/*/runtime/LICENSE.txt`).
