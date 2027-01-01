#!/usr/bin/env node
/**
 * End-to-end proof of the full buyer flow in a real browser, with the real runtime
 * and the real three origins: buyer desk -> consent card -> supplier network (quote) ->
 * consent card -> freight network (quote, compliance) -> policy engine PASS ->
 * policy auditor -> confirmation dialog -> signed, chained, evidence-bound receipt ->
 * chain verification with the pinned key.
 *
 * The model is scripted (demo/video2/mock-model.mjs) so the run is deterministic and
 * needs no API key; every other part — pages, runtime, consent cards, dialogs, site
 * actions, PolicyGuard — runs for real. For a real-model run set CONFORMANCE_OTARI_API_KEY
 * and run the official conformance checker (see README).
 *
 *   node scripts/e2e-flow.mjs
 *
 * Spawns prepare-sites, the recording static server (:3001-:3003) and the scripted
 * model (:4010) itself, drives the pages with agent-browser, then shuts them down.
 */
import { spawn, spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const HERE = path.join(ROOT, 'demo/video2');
process.env.PATH = `${path.join(ROOT, '.video-tools')}:${process.env.PATH}`;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ab = (...args) => spawnSync('agent-browser', args, { encoding: 'utf8' });
const js = (code) => {
  const raw = String(ab('eval', code).stdout || '').trim();
  try {
    const v = JSON.parse(raw);
    return typeof v === 'string' ? v : JSON.stringify(v);
  } catch {
    return raw.replace(/^"|"$/g, '');
  }
};
let failures = 0;
function check(ok, label, detail = '') {
  console.log(`  ${ok ? 'PASS' : 'FAIL'}  ${label}${detail ? ` — ${detail}` : ''}`);
  if (!ok) failures += 1;
}
async function waitFor(expr, timeoutMs = 15000, step = 250) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (js(expr) === 'true') return true;
    await sleep(step);
  }
  return false;
}
async function waitPort(url, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try { const r = await fetch(url); if (r.status < 500) return true; } catch {}
    await sleep(200);
  }
  return false;
}

async function main() {
  console.log('PolicyGuard e2e flow — real browser, real runtime, real origins, scripted model\n');
  const prep = spawnSync(process.execPath, [path.join(HERE, 'prepare-sites.mjs')], { cwd: ROOT, encoding: 'utf8' });
  if (prep.status !== 0) throw new Error(prep.stderr || prep.stdout);

  const children = [];
  const cleanup = () => { for (const c of children) { try { c.kill('SIGKILL'); } catch {} } try { ab('close', '--all'); } catch {} };
  try {
    const server = spawn(process.execPath, [path.join(HERE, 'serve-recording.mjs')], { cwd: ROOT, stdio: 'ignore' });
    children.push(server);
    const mock = spawn(process.execPath, [path.join(HERE, 'mock-model.mjs')], { cwd: ROOT, stdio: 'ignore', env: { ...process.env, MOCK_DELAY_MS: '120' } });
    children.push(mock);
    if (!(await waitPort('http://localhost:3001/agent-manifest.json'))) throw new Error('static server did not start');
    if (!(await waitPort('http://localhost:4010/v1/models'))) throw new Error('mock model did not start');

    ab('close', '--all');
    for (const port of [3001, 3002, 3003]) {
      ab('open', `http://localhost:${port}/`);
      await sleep(500);
      js('localStorage.clear(); sessionStorage.clear(); true');
    }
    ab('open', 'http://localhost:3001/');
    ab('set', 'viewport', '1440', '900');
    await sleep(2200);

    // --- zero-key workbench before any chat: step 1 blocks the breach, step 2 lints partners
    js("document.getElementById('zk-policy').click(); true");
    await sleep(400);
    const step1 = js("document.getElementById('zk-status').innerText");
    check(/BLOCK/.test(step1) && /26232\.00/.test(step1), 'zero-key step 1: policy engine blocks $26,232', step1.slice(0, 90));
    js("document.getElementById('zk-lint').click(); true");
    await waitFor("document.querySelectorAll('#lint-list .origin-card').length === 2", 12000);
    const step2 = js("document.getElementById('zk-status').innerText");
    check(/2\/2 partner specs verified/.test(step2), 'zero-key step 2: both partners linted, live state scanned', step2.slice(0, 90));

    // --- the chat flow with the scripted model
    js("document.querySelector('#assistant').scrollIntoView({ block: 'start' }); true");
    await sleep(700);
    ab('fill', '#ns-input', 'Quote 500 SKU-SCS-500 sensors to Kampala from Meridian Supply, freight them with Riftline Freight, run PolicyGuard, and authorize the commitment if it passes.');
    await sleep(600);
    ab('click', '#ns-send');

    let consents = 0; let confirmed = 0;
    const started = Date.now();
    while (Date.now() - started < 45000) {
      if (js("document.querySelectorAll('.ns-consent button[data-d=allow]').length") === '1') {
        js("document.querySelector('.ns-consent button[data-d=allow]').click(); true");
        consents += 1;
        await sleep(600);
      }
      if (js("document.querySelector('dialog') && /Confirm actions/.test(document.querySelector('dialog').innerText) ? 'true' : 'false'") === 'true') {
        js("Array.from(document.querySelectorAll('dialog button')).find(b => b.textContent === 'Confirm actions').click(); true");
        confirmed += 1;
        await sleep(800);
      }
      if (js("JSON.parse(localStorage.getItem('policyguard_authorizations_v1') || '[]').length") >= '1') break;
      await sleep(300);
    }
    check(consents === 2, 'two partner consent cards approved (supplier, freight)', `consents=${consents}`);
    check(confirmed === 1, 'one confirmation dialog approved for the irreversible authorization', `confirmed=${confirmed}`);

    const raw = js("localStorage.getItem('policyguard_authorizations_v1') || '[]'");
    const rows = JSON.parse(raw);
    check(rows.length === 1, 'one authorization recorded in the buyer origin', `count=${rows.length}`);
    const rec = rows[0] || {};
    check(rec.signature_alg === 'ECDSA-P256-SHA256' && /^[0-9a-f]{128}$/.test(rec.signature || ''), 'receipt is signed with ECDSA P-256', String(rec.signature || '').slice(0, 16) + '…');
    check(/^[0-9a-f]{64}$/.test(rec.policy_digest || ''), 'receipt commits to the procurement policy digest', String(rec.policy_digest || '').slice(0, 16) + '…');
    check(/^[0-9a-f]{64}$/.test(rec.key_id || ''), 'receipt carries the origin key_id thumbprint', String(rec.key_id || '').slice(0, 16) + '…');
    check(rec.evidence && /^[0-9a-f]{64}$/.test(rec.evidence.supplier_quote_digest || ''), 'receipt binds the supplier quote digest from the partner reply', String(rec.evidence?.supplier_quote_digest || '').slice(0, 16) + '…');
    check(rec.evidence && rec.evidence.freight_route_id === 'CRT-MBA-KLA-01', 'receipt binds the freight route id from the partner reply', String(rec.evidence?.freight_route_id));
    check(rec.seq === 0 && rec.prev_hash === 'GENESIS', 'first receipt starts the chain at GENESIS');

    // --- chain verification with the pinned origin key, run inside the page
    const chain = JSON.parse(js("(async () => JSON.stringify(await (await import('./js/buyer-core.js')).verifyAuthorizationChain()))()"));
    check(chain.valid === true && chain.length === 1, 'verifyAuthorizationChain: valid with the origin key pinned', `pinned=${String(chain.pinned_key || '').slice(0, 12)}…`);
    const policyDigestNow = JSON.parse(js("(async () => JSON.stringify(await (await import('./js/buyer-core.js')).getPolicyDigest()))()"));
    check(policyDigestNow === rec.policy_digest, 'policy digest in the receipt matches the live procurement policy document');

    // --- zero-key step 3 now reports the verified chain
    js("document.getElementById('zk-chain').click(); true");
    await sleep(900);
    const step3 = js("document.getElementById('zk-status').innerText");
    check(/verified ✓/.test(step3) && /1 receipt/.test(step3), 'zero-key step 3: signature chain verified', step3.slice(0, 100));

    // --- supplier side: quote + reserve, signed and chained
    ab('open', 'http://localhost:3002/');
    await sleep(1600);
    js("document.querySelector('#assistant').scrollIntoView({ block: 'start' }); true");
    await sleep(500);
    ab('fill', '#ns-input', 'Quote 500 SKU-SCS-500 for Meridian Health Group, then reserve the stock.');
    await sleep(500);
    ab('click', '#ns-send');
    let sConfirmed = 0;
    const sStart = Date.now();
    while (Date.now() - sStart < 30000) {
      if (js("document.querySelector('dialog') && /Confirm actions/.test(document.querySelector('dialog').innerText) ? 'true' : 'false'") === 'true') {
        js("Array.from(document.querySelectorAll('dialog button')).find(b => b.textContent === 'Confirm actions').click(); true");
        sConfirmed += 1;
        await sleep(800);
      }
      if (js("JSON.parse(localStorage.getItem('supplier_allocations') || '[]').length") >= '1') break;
      await sleep(300);
    }
    const allocs = JSON.parse(js("localStorage.getItem('supplier_allocations') || '[]'"));
    check(sConfirmed === 1 && allocs.length === 1, 'supplier reservation confirmed and recorded', `allocs=${allocs.length}`);
    const a0 = allocs[0] || {};
    check(/^APR-[0-9A-F]{12}$/.test(a0.approval_id || '') && /^[0-9a-f]{128}$/.test(a0.signature || ''), 'allocation carries an ECDSA P-256 signed receipt', String(a0.approval_id));
    check(/^[0-9a-f]{64}$/.test(a0.policy_digest || '') && a0.evidence?.quote_digest, 'allocation receipt commits to the reservation policy and the quote digest');
    const sChain = JSON.parse(js("(async () => JSON.stringify(await (await import('./js/supplier-core.js')).verifyAllocationChain()))()"));
    check(sChain.valid === true && sChain.length === 1, 'verifyAllocationChain: valid with the supplier key pinned');

    console.log(`\n${failures === 0 ? 'E2E PASS' : `E2E FAIL (${failures} check${failures === 1 ? '' : 's'})`} — full buyer + supplier flow in a real browser (scripted model; every page, runtime, dialog, action and receipt is real)`);
  } finally {
    cleanup();
  }
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((err) => { console.error(err.message || err); process.exit(1); });
