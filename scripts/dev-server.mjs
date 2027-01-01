/**
 * Local multi-origin dev server for PolicyGuard.
 * Runs three genuinely distinct origins so CORS + postMessage federation
 * behaves exactly as it will in production.
 *
 *   node scripts/dev-server.mjs
 *   Origin A (Buyer)    http://localhost:3001
 *   Origin B (Supplier) http://localhost:3002
 *   Origin C (Freight)  http://localhost:3003
 */
import http from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const ORIGINS = [
  { port: 3001, dir: path.join(ROOT, 'sites/origin-a-buyer'), name: 'Origin A · PolicyGuard Buyer Desk', tone: '\x1b[36m' },
  { port: 3002, dir: path.join(ROOT, 'sites/origin-b-supplier'), name: 'Origin B · Supplier Node', tone: '\x1b[32m' },
  { port: 3003, dir: path.join(ROOT, 'sites/origin-c-freight'), name: 'Origin C · Freight & Customs', tone: '\x1b[33m' },
];

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, X-Agentic-Request, Authorization',
  'Access-Control-Expose-Headers': 'Content-Type, X-Origin-Id, X-Manifest-Hash',
  'Access-Control-Max-Age': '86400',
  // Do not set COOP/COEP here: require-corp would block the cross-origin
  // iframe bridges. We do not need crossOriginIsolated for this demo.
  'Cross-Origin-Resource-Policy': 'cross-origin',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
};

async function resolveFile(baseDir, urlPath) {
  let decoded;
  try { decoded = decodeURIComponent(urlPath.split('?')[0]); } catch { return null; }
  const clean = decoded.replace(/\/+/g, '/');
  let target = path.resolve(baseDir, `.${clean}`);
  if (!target.startsWith(baseDir + path.sep) && target !== baseDir) return null;
  try {
    const info = await stat(target);
    if (info.isDirectory()) target = path.join(target, 'index.html');
    await accessFile(target);
    return target;
  } catch {
    return null;
  }
}

async function accessFile(file) { await stat(file); }

function createServer(origin) {
  return http.createServer(async (req, res) => {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, CORS);
      return res.end();
    }
    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.writeHead(405, { ...CORS, Allow: 'GET, HEAD, OPTIONS' });
      return res.end('Method Not Allowed');
    }

    const file = await resolveFile(origin.dir, req.url || '/');
    if (!file) {
      res.writeHead(404, { ...CORS, 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('404 Not Found — ' + req.url);
    }
    try {
      const body = await readFile(file);
      const ext = path.extname(file).toLowerCase();
      res.writeHead(200, {
        ...CORS,
        'Content-Type': MIME[ext] || 'application/octet-stream',
        'Cache-Control': 'no-store',
        'X-Origin-Id': origin.name,
      });
      return res.end(req.method === 'HEAD' ? undefined : body);
    } catch (err) {
      res.writeHead(500, CORS);
      res.end(`500 ${err.message}`);
    }
  });
}

const servers = [];
console.log('\n\x1b[1mPolicyGuard\x1b[0m — local federation dev server\n');
for (const origin of ORIGINS) {
  const server = createServer(origin);
  await new Promise((resolve) => server.listen(origin.port, '127.0.0.1', resolve));
  servers.push(server);
  console.log(`  ${origin.tone}●${'\x1b[0m'} http://localhost:${origin.port}  ${origin.name}`);
}
console.log('\n  Networks:   /agent-manifest.json (networks[])  →  /<network>.network.json  →  /bridge/action-bridge.html');
console.log('  Press Ctrl+C to stop.\n');

function shutdown() {
  console.log('\nShutting down all origins…');
  servers.forEach((s) => s.close());
  process.exit(0);
}
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
