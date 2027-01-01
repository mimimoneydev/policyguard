#!/usr/bin/env node
/**
 * Serve the recording copies of the three origins on 3001/3002/3003 with CORS.
 * Used only for recording demo/video2. The real dev server is scripts/dev-server.mjs.
 */
import http from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BASE = path.join(HERE, 'recording-sites');

const ORIGINS = [
  { port: 3001, dir: path.join(BASE, 'origin-a-buyer') },
  { port: 3002, dir: path.join(BASE, 'origin-b-supplier') },
  { port: 3003, dir: path.join(BASE, 'origin-c-freight') },
];

const MIME = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8', '.svg': 'image/svg+xml', '.png': 'image/png',
};
const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, X-Agentic-Request, Authorization',
  'Cross-Origin-Resource-Policy': 'cross-origin',
  'X-Content-Type-Options': 'nosniff',
  'Cache-Control': 'no-store',
};

async function resolveFile(baseDir, urlPath) {
  let decoded;
  try { decoded = decodeURIComponent(urlPath.split('?')[0]); } catch { return null; }
  const target = path.resolve(baseDir, `.${decoded.replace(/\/+/g, '/')}`);
  if (!target.startsWith(baseDir + path.sep) && target !== baseDir) return null;
  try {
    const info = await stat(target);
    const file = info.isDirectory() ? path.join(target, 'index.html') : target;
    await stat(file);
    return file;
  } catch { return null; }
}

for (const origin of ORIGINS) {
  http.createServer(async (req, res) => {
    if (req.method === 'OPTIONS') { res.writeHead(204, CORS); return res.end(); }
    const file = await resolveFile(origin.dir, req.url || '/');
    if (!file) { res.writeHead(404, { ...CORS, 'Content-Type': 'text/plain' }); return res.end('404'); }
    const body = await readFile(file);
    res.writeHead(200, { ...CORS, 'Content-Type': MIME[path.extname(file).toLowerCase()] || 'application/octet-stream' });
    res.end(req.method === 'HEAD' ? undefined : body);
  }).listen(origin.port, '127.0.0.1', () => console.log(`recording origin :${origin.port}`));
}
