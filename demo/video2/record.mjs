#!/usr/bin/env node
/**
 * Choreograph and screen-record the demo/video2 screen part (1920x1080, 30 fps).
 * Drives the three recording sites with agent-browser while the scripted model
 * (mock-model.mjs) plays the model. Writes raw-screen.mp4 and timeline.json with the
 * actual scene start times and dialog-zoom marks, which chapters.json / assemble.mjs use.
 *
 * Order of the cut: the zero-key workbench is the primary path — no model, no key —
 * then the offline verifier, the supplier red-team range, the freight anchors, and
 * only then the model-driven partner flow with its consent cards and confirm dialogs.
 *
 * Prerequisites: mock-model.mjs (:4010) and serve-recording.mjs (:3001-:3003) running.
 */
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '../..');
const RAW = path.join(HERE, 'raw-screen.mp4');
// agent-browser's recorder needs ffmpeg on PATH; the repo bundles one in .video-tools.
process.env.PATH = `${path.join(ROOT, '.video-tools')}:${process.env.PATH}`;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ab = (...args) => spawnSync('agent-browser', args, { encoding: 'utf8' });
const js = (code) => {
  const r = ab('eval', code);
  return String(r.stdout || '').trim().replace(/^"|"$/g, '');
};

async function waitFor(expr, timeoutMs = 12000, step = 200) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (js(expr) === 'true') return true;
    await sleep(step);
  }
  return false;
}

const marks = {};
let t0 = 0;
const now = () => (Date.now() - t0) / 1000;

async function holdUntil(scene, endAt) {
  const remaining = endAt - now();
  if (remaining > 0) await sleep(remaining * 1000);
  else console.log(`  ! ${scene} overran its slot by ${(-remaining).toFixed(2)}s`);
  console.log(`  ${scene.padEnd(9)} start=${marks[scene].toFixed(2)}s end=${now().toFixed(2)}s`);
}

/* ------------------------------------------------------------------ *
 * Reset state
 * ------------------------------------------------------------------ */
ab('close', '--all');
for (const port of [3001, 3002, 3003]) {
  ab('open', `http://localhost:${port}/`);
  await sleep(600);
  js('localStorage.clear(); sessionStorage.clear(); true');
}
ab('open', 'http://localhost:3001/');
ab('set', 'viewport', '1920', '1080');
await sleep(2500);

/* ------------------------------------------------------------------ *
 * Scene plan (seconds). The recording runs continuously; each scene's
 * actions are followed by holdUntil() so the narration fits the scene.
 * Keep in sync with chapters.json (screen = 90.0).
 * ------------------------------------------------------------------ */
const D = {
  zerokey: 16.0,
  verify: 9.5,
  redteam: 11.5,
  freight: 7.0,
  flow1: 17.5,
  flow2: 16.5,
  reserve: 12.0,
};

const rec = ab('record', 'start', RAW, '--fps', '30');
console.log(rec.stdout.trim() || rec.stderr.trim());
t0 = Date.now();

/* ---------------- 1 · zero-key workbench: step 1 policy block, step 2 lint + firewall, security log ---------------- */
marks.zerokey = now();
await sleep(2200);
ab('click', '#zk-policy');
await sleep(2200);
ab('click', '#zk-lint');
await sleep(2800);
ab('click', '[data-tab="security"]');
await sleep(1600);
js("window.scrollTo({top: 380, behavior: 'smooth'}); true");
await sleep(2400);
js("window.scrollTo({top: 0, behavior: 'smooth'}); true");
await holdUntil('zerokey', marks.zerokey + D.zerokey);

/* ---------------- 2 · offline verifier: sample chain VALID, then Tamper & verify INVALID ---------------- */
marks.verify = now();
ab('open', 'http://localhost:3001/verify.html');
await sleep(1800);
ab('click', '#btn-sample');
await sleep(2800);
ab('click', '#btn-tamper');
await sleep(2800);
await holdUntil('verify', marks.verify + D.verify);

/* ---------------- 3 · red-team range: rogue catalog on, scan, firewall strips every payload ---------------- */
marks.redteam = now();
ab('open', 'http://localhost:3002/');
await sleep(2200);
ab('click', '#rogue-toggle');
await sleep(1700);
ab('click', '#scan-catalog');
await sleep(2400);
js("window.scrollTo({top: 260, behavior: 'smooth'}); true");
await sleep(2200);
await holdUntil('redteam', marks.redteam + D.redteam);

/* ---------------- 4 · freight: live USD rate, World Bank LPI, HS codes, corridors ---------------- */
marks.freight = now();
ab('open', 'http://localhost:3003/');
await sleep(3200);
js("window.scrollTo({top: 240, behavior: 'smooth'}); true");
await sleep(1800);
await holdUntil('freight', marks.freight + D.freight);

/* ---------------- 5 · flow1: chat RFQ, two consent cards, supplier + freight agents ---------------- */
marks.flow1 = now();
ab('open', 'http://localhost:3001/');
await sleep(1500);
js("document.querySelector('#assistant').scrollIntoView({block:'start'}); true");
await sleep(1000);
ab('fill', '#ns-input', 'Quote 500 SKU-SCS-500 sensors to Kampala from Meridian Supply, freight them with Riftline Freight, run PolicyGuard, and authorize the commitment if it passes.');
await sleep(1400);
ab('click', '#ns-send');
await waitFor("document.querySelectorAll('.ns-consent button[data-d=allow]').length === 1", 8000);
await sleep(1500);
ab('click', '.ns-consent button[data-d=allow]');
await sleep(3200);
await waitFor("document.querySelectorAll('.ns-consent button[data-d=allow]').length === 1", 8000);
await sleep(1400);
ab('click', '.ns-consent button[data-d=allow]');
await sleep(3400);
await holdUntil('flow1', marks.flow1 + D.flow1);

/* ---------------- 6 · flow2: PolicyGuard PASS, confirm dialog, approval receipt, tabs ---------------- */
marks.flow2 = now();
await sleep(1400);
await waitFor("document.querySelector('dialog') && /Confirm actions/.test(document.querySelector('dialog').innerText) ? true : false", 12000);
marks.zoom1 = now();
await sleep(3000);
js("Array.from(document.querySelectorAll('dialog button')).find(b=>b.textContent==='Confirm actions').click(); true");
await sleep(1500);
await sleep(2600);
js("window.scrollTo({top:0}); true");
await sleep(700);
ab('click', '[data-tab="receipt"]');
await sleep(2800);
ab('click', '[data-tab="security"]');
await holdUntil('flow2', marks.flow2 + D.flow2);

/* ---------------- 7 · reserve: supplier page, quote + reservation with confirm dialog ---------------- */
marks.reserve = now();
ab('open', 'http://localhost:3002/');
await sleep(1200);
if (js("document.getElementById('rogue-toggle').classList.contains('on')") === 'true') {
  ab('click', '#rogue-toggle');
  await sleep(800);
}
js("document.querySelector('#assistant').scrollIntoView({block:'start'}); true");
await sleep(800);
ab('fill', '#ns-input', 'Quote 500 SKU-SCS-500 for Meridian Health Group, then reserve the stock.');
await sleep(1300);
ab('click', '#ns-send');
await waitFor("document.querySelector('dialog') && /Confirm actions/.test(document.querySelector('dialog').innerText) ? true : false", 12000);
marks.zoom2 = now();
await sleep(2700);
js("Array.from(document.querySelectorAll('dialog button')).find(b=>b.textContent==='Confirm actions').click(); true");
await sleep(1600);
js("window.scrollTo({top:0}); true");
await holdUntil('reserve', marks.reserve + D.reserve);

/* ------------------------------------------------------------------ *
 * Stop
 * ------------------------------------------------------------------ */
const stop = ab('record', 'stop');
console.log(stop.stdout.trim() || stop.stderr.trim());
const duration = now();

const scenes = {};
for (const k of ['zerokey', 'verify', 'redteam', 'freight', 'flow1', 'flow2', 'reserve']) scenes[k] = marks[k];
const timeline = {
  duration: Number(duration.toFixed(2)),
  scenes,
  dialogs: { zoom1: marks.zoom1, zoom2: marks.zoom2 },
};
writeFileSync(path.join(HERE, 'timeline.json'), JSON.stringify(timeline, null, 2));
console.log(`\nraw screen: ${duration.toFixed(2)}s`);
for (const [k, v] of Object.entries(marks)) console.log(`  ${k.padEnd(9)} ${v.toFixed(2)}s`);
console.log(`planned end: ${(D.zerokey + D.verify + D.redteam + D.freight + D.flow1 + D.flow2 + D.reserve).toFixed(2)}s`);
ab('close', '--all');
