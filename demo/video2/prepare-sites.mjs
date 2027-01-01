#!/usr/bin/env node
/**
 * Build a recording copy of the three sites that talks to the local scripted model
 * (demo/video2/mock-model.mjs) instead of a hosted router.
 *
 *   node demo/video2/prepare-sites.mjs
 *
 * The real sites under sites/ are never touched. In the copy, each manifest's
 * llm_router becomes a publisher-funded local endpoint:
 *   { base_url: "http://localhost:4010/v1", mock: false, publisher_funded: true,
 *     byok_router: "http://localhost:4010/v1" }
 * so the browser runtime runs the published networks without a visitor key.
 */
import { cp, readFile, rm, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '../..');
const SRC = path.join(ROOT, 'sites');
const DST = path.join(HERE, 'recording-sites');

const MOCK_ROUTER = {
  base_url: 'http://localhost:4010/v1',
  mock: false,
  publisher_funded: true,
  byok_router: 'http://localhost:4010/v1',
};

await rm(DST, { recursive: true, force: true });
await cp(SRC, DST, { recursive: true });

for (const site of ['origin-a-buyer', 'origin-b-supplier', 'origin-c-freight']) {
  const manifestPath = path.join(DST, site, 'agent-manifest.json');
  const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
  manifest.llm_router = { ...MOCK_ROUTER };
  await writeFile(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);
  console.log(`patched ${site}/agent-manifest.json -> ${MOCK_ROUTER.base_url}`);
}
console.log(`recording copies ready in ${DST}`);
