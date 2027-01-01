#!/usr/bin/env node
/**
 * Render a frame-driven HTML animation to PNG frames with headless Chrome over CDP.
 *
 * The page must expose window.setFrame(n) (a pure function of the frame number, no
 * timers or CSS transitions) so every frame is deterministic and repeatable.
 *
 *   node render-frames.mjs --html intro.html --frames 360 --prefix intro --out frames/intro
 *   node render-frames.mjs --html captions.html --frames 6 --prefix cap --out frames/captions \
 *        --expr "window.setCaption(%d)" --transparent
 *   node render-frames.mjs --html intro.html --frames 360 --prefix intro --out /tmp/preview --only 30,60,90
 */
import { spawn } from 'node:child_process';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const CHROME = process.env.CHROME_BIN || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const HERE = path.dirname(fileURLToPath(import.meta.url));

function parseArgs(argv) {
  const out = { html: null, frames: 0, prefix: 'frame', out: null, expr: 'window.setFrame(%d)', transparent: false, only: null, width: 1920, height: 1080 };
  for (let i = 2; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--html') out.html = argv[++i];
    else if (a === '--frames') out.frames = Number(argv[++i]);
    else if (a === '--prefix') out.prefix = argv[++i];
    else if (a === '--out') out.out = argv[++i];
    else if (a === '--expr') out.expr = argv[++i];
    else if (a === '--transparent') out.transparent = true;
    else if (a === '--only') out.only = argv[++i].split(',').map(Number);
    else if (a === '--width') out.width = Number(argv[++i]);
    else if (a === '--height') out.height = Number(argv[++i]);
  }
  if (!out.html || !out.out) throw new Error('usage: render-frames.mjs --html <file> --frames <n> --out <dir> [--prefix p] [--expr fmt] [--transparent] [--only a,b]');
  return out;
}

class CDP {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 0;
    this.pending = new Map();
    this.listeners = new Map();
    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(ev.data);
      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(`${msg.error.message || JSON.stringify(msg.error)}`));
        else resolve(msg.result);
      } else if (msg.method) {
        for (const fn of this.listeners.get(msg.method) || []) fn(msg.params, msg.sessionId);
      }
    });
  }
  send(method, params = {}, sessionId) {
    const id = ++this.nextId;
    const payload = { id, method, params };
    if (sessionId) payload.sessionId = sessionId;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify(payload));
    });
  }
  once(method, sessionId, timeoutMs = 30000) {
    return new Promise((resolve, reject) => {
      const fn = (params, sid) => {
        if (sid !== sessionId) return;
        clearTimeout(timer);
        this.listeners.set(method, (this.listeners.get(method) || []).filter((f) => f !== fn));
        resolve(params);
      };
      const timer = setTimeout(() => {
        this.listeners.set(method, (this.listeners.get(method) || []).filter((f) => f !== fn));
        reject(new Error(`timeout waiting for ${method}`));
      }, timeoutMs);
      this.listeners.set(method, [...(this.listeners.get(method) || []), fn]);
    });
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function main() {
  const args = parseArgs(process.argv);
  const html = path.resolve(HERE, args.html);
  const outDir = path.resolve(HERE, args.out);
  mkdirSync(outDir, { recursive: true });

  const port = 9300 + Math.floor(Math.random() * 500);
  const profile = `/tmp/vidchrome-${process.pid}-${Date.now()}`;
  const chrome = spawn(CHROME, [
    '--headless=new', '--no-sandbox', '--disable-gpu', '--hide-scrollbars',
    '--force-device-scale-factor=1', `--window-size=${args.width},${args.height}`,
    `--remote-debugging-port=${port}`, `--user-data-dir=${profile}`,
    '--no-first-run', '--no-default-browser-check', '--disable-extensions',
    '--disable-background-timer-throttling', '--disable-renderer-backgrounding',
    '--disable-backgrounding-occluded-windows', '--mute-audio', 'about:blank',
  ], { stdio: 'ignore' });

  const cleanup = () => { try { chrome.kill('SIGKILL'); } catch {} try { rmSync(profile, { recursive: true, force: true }); } catch {} };

  try {
    let version = null;
    for (let i = 0; i < 120 && !version; i += 1) {
      try {
        const res = await fetch(`http://127.0.0.1:${port}/json/version`);
        if (res.ok) version = await res.json();
      } catch {}
      if (!version) await sleep(150);
    }
    if (!version) throw new Error('Chrome DevTools endpoint did not come up');

    const ws = new WebSocket(version.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      ws.addEventListener('open', resolve, { once: true });
      ws.addEventListener('error', () => reject(new Error('CDP socket error')), { once: true });
    });
    const cdp = new CDP(ws);
    const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
    const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });

    await cdp.send('Page.enable', {}, sessionId);
    await cdp.send('Runtime.enable', {}, sessionId);
    await cdp.send('Emulation.setDeviceMetricsOverride', {
      width: args.width, height: args.height, deviceScaleFactor: 1, mobile: false,
    }, sessionId);
    if (args.transparent) {
      await cdp.send('Emulation.setDefaultBackgroundColorOverride', { color: { r: 0, g: 0, b: 0, a: 0 } }, sessionId);
    }

    const loaded = cdp.once('Page.loadEventFired', sessionId);
    await cdp.send('Page.navigate', { url: pathToFileURL(html).href }, sessionId);
    await loaded;
    const ready = await cdp.send('Runtime.evaluate', {
      expression: `(async () => {
        await document.fonts.ready;
        for (let i = 0; i < 4; i += 1) await new Promise((r) => requestAnimationFrame(r));
        return window.__ready === true;
      })()`,
      awaitPromise: true, returnByValue: true,
    }, sessionId);
    if (!ready.result || ready.result.value !== true) throw new Error('page did not signal window.__ready');

    const frames = args.only || Array.from({ length: args.frames }, (_, i) => i);
    const started = Date.now();
    for (let n = 0; n < frames.length; n += 1) {
      const f = frames[n];
      const expr = args.expr.replace('%d', String(f));
      const evalRes = await cdp.send('Runtime.evaluate', { expression: expr, returnByValue: true }, sessionId);
      if (evalRes.exceptionDetails) throw new Error(`eval failed at frame ${f}: ${evalRes.exceptionDetails.text}`);
      const shot = await cdp.send('Page.captureScreenshot', {
        format: 'png', fromSurface: true, captureBeyondViewport: false,
      }, sessionId);
      const file = path.join(outDir, `${args.prefix}_${String(f).padStart(4, '0')}.png`);
      writeFileSync(file, Buffer.from(shot.data, 'base64'));
      if ((n + 1) % 30 === 0 || n + 1 === frames.length) {
        const rate = ((Date.now() - started) / (n + 1) / 1000).toFixed(2);
        console.log(`  ${args.prefix}: ${n + 1}/${frames.length} frames (${rate}s/frame)`);
      }
    }
    console.log(`rendered ${frames.length} frame(s) -> ${outDir}`);
    try { await cdp.send('Browser.close'); } catch {}
  } finally {
    cleanup();
  }
}

main().catch((err) => {
  console.error(err.message || err);
  process.exit(1);
});
