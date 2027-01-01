# Third-party components

- `sites/origin-*/runtime/` — the nsdeploy browser runtime with the agentify-website
  edits, copied unchanged from the Cognizant AI Lab **agentic-web** repository
  (`skills/agentify-website/runtime/`), Apache License 2.0. See each folder's
  `LICENSE.txt`.
- `tools/agentify/` — `build_network.mjs`, `templates/network.hocon` and
  `templates/bridge/action-bridge.html` from the same repository
  (`skills/agentify-website/`), Apache License 2.0. See `tools/agentify/LICENSE`.
- The official conformance checker (`conformance/check_site.mjs`) is **not** vendored;
  run it from a checkout of https://github.com/cognizant-ai-labs/agentic-web.

Everything else in this repository is original work under the root `LICENSE` (MIT).
