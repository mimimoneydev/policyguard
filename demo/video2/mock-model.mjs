#!/usr/bin/env node
/**
 * Scripted OpenAI-compatible model for recording demo/video2.
 *
 * The browser runtime POSTs {model, messages, tools, stream:true} to
 * http://localhost:4010/v1/chat/completions and expects an SSE stream. This server
 * identifies which published agent is talking (from the system instructions the
 * runtime sends), looks at the tool calls already made in that conversation, and
 * returns the next scripted tool call or the final text. It plays the model; all
 * site actions, consent cards, confirmation dialogs and PolicyGuard checks run for
 * real in the browser.
 */
import http from 'node:http';
import { appendFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const LOG = path.join(HERE, 'mock-log.jsonl');
const PORT = Number(process.env.MOCK_PORT || 4010);
const MODEL = 'policyguard-demo-model';
writeFileSync(LOG, '');

const money = (n) => Number(n).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/* ------------------------------------------------------------------ *
 * Message inspection
 * ------------------------------------------------------------------ */

function parseContent(content) {
  if (typeof content !== 'string') return content;
  try { return JSON.parse(content); } catch { return content; }
}

/** Unwrap the runtime's tool receipt: {status:"succeeded", result:...} -> result. */
function unwrap(content) {
  const v = parseContent(content);
  if (v && typeof v === 'object' && v.result !== undefined) return v.result;
  return v;
}

/** Best-effort text of a partner/agent reply: {"cruse":1,"text":...} or a string. */
function replyText(content) {
  const v = parseContent(content);
  if (v && typeof v === 'object') {
    if (typeof v.text === 'string') return v.text;
    if (typeof v.result === 'string') return v.result;
    if (v.result && typeof v.result.text === 'string') return v.result.text;
    return JSON.stringify(v);
  }
  return String(v ?? '');
}

function readConversation(body) {
  const msgs = Array.isArray(body.messages) ? body.messages : [];
  const systemText = msgs.filter((m) => m.role === 'system').map((m) => String(m.content || '')).join('\n');
  const userTexts = msgs.filter((m) => m.role === 'user').map((m) => String(m.content || ''));
  const calls = [];
  for (const m of msgs) {
    if (m.role === 'assistant' && Array.isArray(m.tool_calls)) {
      for (const tc of m.tool_calls) {
        let args = {};
        try { args = JSON.parse(tc.function?.arguments || '{}'); } catch { /* keep {} */ }
        calls.push({ name: tc.function?.name || '', args });
      }
    }
  }
  const results = [];
  for (const m of msgs) {
    if (m.role === 'tool') results.push({ name: m.name || '', content: String(m.content || '') });
  }
  const toolNames = (Array.isArray(body.tools) ? body.tools : []).map((t) => t?.function?.name || '');
  return { systemText, userTexts, calls, results, toolNames };
}

function lastResult(results, name) {
  for (let i = results.length - 1; i >= 0; i -= 1) if (results[i].name === name) return results[i].content;
  return '';
}

function agentKind(systemText) {
  // Check the auditor first: its instructions mention "the procurement orchestrator" in prose.
  if (/You run the PolicyGuard check/i.test(systemText)) return 'auditor';
  if (/You are the procurement orchestrator/i.test(systemText)) return 'buyer';
  if (/You are the supplier desk assistant/i.test(systemText)) return 'supplier';
  if (/You reserve stock on the/i.test(systemText)) return 'stock_controller';
  if (/You are the freight desk assistant/i.test(systemText)) return 'freight';
  if (/You book waybill slots/i.test(systemText)) return 'waybill_officer';
  return 'unknown';
}

/* ------------------------------------------------------------------ *
 * Scripted agents
 * ------------------------------------------------------------------ */

function decideBuyer({ calls, results, toolNames }) {
  const called = (n) => calls.some((c) => c.name === n);
  const supplierTool = toolNames.find((n) => /meridian_supply|supplier/i.test(n) && !n.startsWith('website_'));
  const freightTool = toolNames.find((n) => /riftline_freight|freight/i.test(n) && !n.startsWith('website_'));

  if (!called('website_get_buyer_state')) return { tool: 'website_get_buyer_state', args: {} };
  if (supplierTool && !called(supplierTool)) {
    return {
      tool: supplierTool,
      args: { request: 'Quote 500 × SKU-SCS-500 sensors to Kampala (UG) for Meridian Health Group; confirm stock and lead time.' },
    };
  }
  if (freightTool && !called(freightTool)) {
    return {
      tool: freightTool,
      args: { request: 'Quote freight and duty for 200 kg worth $9,250 from Mombasa to Kampala, and check export compliance for HS 9026.20, KE to UG.' },
    };
  }

  const supText = replyText(lastResult(results, supplierTool));
  const frText = replyText(lastResult(results, freightTool));
  const quoteId = (supText.match(/Q-[0-9A-F]{10}/) || [])[0] || 'Q-UNKNOWN';
  const subtotal = Number(((supText.match(/=\s*\$([\d,]+\.\d{2})/) || [])[1] || '0').replace(/,/g, ''));
  const freightCost = Number(((frText.match(/Freight \$([\d,]+\.\d{2})/) || [])[1] || '0').replace(/,/g, ''));
  const duty = Number(((frText.match(/duty \$([\d,]+\.\d{2})/) || [])[1] || '0').replace(/,/g, ''));
  const days = Number((frText.match(/transit (\d+) days/) || [])[1] || '0');
  const landed = subtotal + freightCost + duty;
  const quoteDigest = (supText.match(/quote digest ([a-f0-9]{64})/) || [])[1] || '';
  const routeId = (frText.match(/route (CRT-[A-Z0-9-]+)/) || [])[1] || '';

  if (!called('website_evaluate_policy_budget')) {
    return { tool: 'website_evaluate_policy_budget', args: { total_landed_cost_usd: landed, transit_days: days } };
  }
  const policy = unwrap(lastResult(results, 'website_evaluate_policy_budget'));
  if (policy && policy.allowed === false) {
    return { text: `PolicyGuard blocked this commitment: ${(policy.reasons || []).join('; ')}. I have not authorized anything.` };
  }
  if (!called('policy_auditor')) {
    return {
      tool: 'policy_auditor',
      args: {
        request: `Authorize the commitment: reference ${quoteId}, total landed cost $${money(landed)}, ${days} days transit, 500 × SKU-SCS-500 to Kampala from Meridian Supply with Riftline Freight. Supplier quote digest ${quoteDigest}, freight route ${routeId}.`,
      },
    };
  }
  const auditText = replyText(lastResult(results, 'policy_auditor'));
  return {
    text: `Done. Meridian Supply quoted 500 × SKU-SCS-500 at $${money(subtotal)} (${quoteId}). Riftline Freight quoted $${money(freightCost)} freight + $${money(duty)} duty over ${days} days. Landed cost $${money(landed)} — PolicyGuard PASS. ${auditText} The signed, chained receipt is in the Approvals tab and can be verified at /verify.html.`,
  };
}

function decideSupplier({ calls, results, userTexts }) {
  const called = (n) => calls.some((c) => c.name === n);
  const wantsReserve = /reserve/i.test(userTexts.join(' '));
  if (!called('website_check_inventory')) {
    return { tool: 'website_check_inventory', args: { sku: 'SKU-SCS-500', quantity: 500, destination_country: 'UG' } };
  }
  if (!called('website_generate_binding_quote')) {
    return { tool: 'website_generate_binding_quote', args: { sku: 'SKU-SCS-500', quantity: 500, buyer_org: 'Meridian Health Group' } };
  }
  const quote = unwrap(lastResult(results, 'website_generate_binding_quote')) || {};
  const inv = unwrap(lastResult(results, 'website_check_inventory')) || {};
  const quoteId = quote.quote_id || 'Q-UNKNOWN';
  if (wantsReserve) {
    if (!called('stock_controller')) {
      return { tool: 'stock_controller', args: { request: `Reserve the stock for quote ${quoteId}: 500 × SKU-SCS-500.` } };
    }
    return { text: replyText(lastResult(results, 'stock_controller')) };
  }
  return {
    text: `Meridian Supply can quote 500 × SKU-SCS-500 at $${money(quote.unit_price_usd)} = $${money(quote.subtotal_usd)}. Quote id ${quoteId}, quote digest ${quote.quote_digest || 'n/a'}, valid for 24 hours; ${inv.stock_count} units in stock, lead time ${inv.lead_time_days} days, ${inv.warehouse_location}.`,
  };
}

function decideStockController({ calls, results, userTexts }) {
  const called = (n) => calls.some((c) => c.name === n);
  const quoteId = (userTexts.join(' ').match(/Q-[0-9A-F]{10}/) || [])[0];
  if (!called('website_lock_stock_allocation')) {
    return { tool: 'website_lock_stock_allocation', args: { quote_id: quoteId, sku: 'SKU-SCS-500', quantity: 500 } };
  }
  const alloc = unwrap(lastResult(results, 'website_lock_stock_allocation')) || {};
  if (!alloc.ok) return { text: `Nothing was reserved: ${alloc.reason || 'the site refused the reservation'}.` };
  return {
    text: `Reserved. Allocation ${alloc.allocation_id} for ${alloc.quantity} × ${alloc.sku}; approval receipt ${alloc.approval_id}; remaining stock ${alloc.remaining_stock}.`,
  };
}

function decideFreight({ calls, results, userTexts }) {
  const called = (n) => calls.some((c) => c.name === n);
  const userText = userTexts.join(' ');
  if (!called('website_calculate_freight_and_duty')) {
    return {
      tool: 'website_calculate_freight_and_duty',
      args: { origin_port: 'Mombasa', destination_city: 'Kampala', weight_kg: 200, cargo_value_usd: 9250 },
    };
  }
  if (!called('website_verify_export_compliance')) {
    return {
      tool: 'website_verify_export_compliance',
      args: { hs_code: '9026.20', origin_country: 'KE', destination_country: 'UG' },
    };
  }
  const q = unwrap(lastResult(results, 'website_calculate_freight_and_duty')) || {};
  const c = unwrap(lastResult(results, 'website_verify_export_compliance')) || {};
  if (/book|waybill/i.test(userText)) {
    const reference = (userText.match(/Q-[0-9A-F]{10}/) || [])[0] || 'Q-UNKNOWN';
    if (!called('waybill_officer')) {
      return {
        tool: 'waybill_officer',
        args: { request: `Book a waybill slot on ${q.route_id} for $${money(q.cargo_value_usd)} against reference ${reference}.` },
      };
    }
    return { text: replyText(lastResult(results, "waybill_officer")) };
  }
  return {
    text: `Riftline Freight route ${q.route_id}: Freight $${money(q.freight_cost_usd)} + duty $${money(q.customs_duty_usd)}; transit ${q.transit_days} days via ${q.carrier_route}. Export compliance ${c.clearance_granted ? 'granted' : 'refused'} for HS ${c.hs_code} (${c.origin_country} → ${c.destination_country}); certificates: ${(c.required_certificates || []).join(', ')}.`,
  };
}

function decideWaybillOfficer({ calls, results, userTexts }) {
  const called = (n) => calls.some((c) => c.name === n);
  const text = userTexts.join(' ');
  const reference = (text.match(/Q-[0-9A-F]{10}/) || [])[0] || 'Q-UNKNOWN';
  const value = Number(((text.match(/\$([\d,]+\.\d{2})/) || [])[1] || '9250').replace(/,/g, ''));
  if (!called('website_book_waybill_slot')) {
    return {
      tool: 'website_book_waybill_slot',
      args: { route_id: 'CRT-MBA-KLA-01', cargo_value_usd: value, reference },
    };
  }
  const wb = unwrap(lastResult(results, 'website_book_waybill_slot')) || {};
  if (!wb.ok) return { text: `Nothing was booked: ${wb.reason || 'the site refused the booking'}.` };
  return {
    text: `Booked. Waybill ${wb.waybill_number} on ${wb.route_id}, ${wb.transit_days} days; approval receipt ${wb.approval_id}; reference ${wb.reference}.`,
  };
}

function decideAuditor({ calls, results, userTexts }) {
  const called = (n) => calls.some((c) => c.name === n);
  const text = userTexts.join(' ');
  const reference = (text.match(/Q-[0-9A-F]{10}/) || [])[0] || 'Q-UNKNOWN';
  const total = Number(((text.match(/\$([\d,]+\.\d{2})/) || [])[1] || '0').replace(/,/g, ''));
  const days = Number((text.match(/(\d+)\s*days? transit/i) || [])[1] || '5');
  const quoteDigest = (text.match(/([a-f0-9]{64})/) || [])[1] || '';
  const routeId = (text.match(/(CRT-[A-Z0-9-]+)/) || [])[1] || '';

  if (!called('website_evaluate_policy_budget')) {
    return { tool: 'website_evaluate_policy_budget', args: { total_landed_cost_usd: total, transit_days: days } };
  }
  const verdict = unwrap(lastResult(results, 'website_evaluate_policy_budget')) || {};
  if (verdict.allowed === false) {
    return { text: `PolicyGuard blocked this commitment: ${(verdict.reasons || []).join('; ')}. Nothing was authorized.` };
  }
  if (!called('website_authorize_commitment')) {
    return {
      tool: 'website_authorize_commitment',
      args: {
        reference,
        total_usd: total,
        transit_days: days,
        summary: `500 × SKU-SCS-500 to Kampala: Meridian Supply quote ${reference}, Riftline Freight Mombasa–Kampala lane, landed $${money(total)}.`,
        ...(quoteDigest ? { supplier_quote_digest: quoteDigest } : {}),
        ...(routeId ? { freight_route_id: routeId } : {}),
      },
    };
  }
  const auth = unwrap(lastResult(results, 'website_authorize_commitment')) || {};
  if (!auth.ok) return { text: `Nothing was authorized: ${auth.reason || 'the site refused'}.` };
  return {
    text: `Authorized. Approval ${auth.authorization_id} for $${money(auth.total_usd)} over ${auth.transit_days} days; seq ${auth.seq}, ECDSA P-256 signature, policy ${String(auth.policy_digest || '').slice(0, 12)}…, digest ${String(auth.digest || '').slice(0, 16)}….`,
  };
}

function decide(kind, convo) {
  switch (kind) {
    case 'buyer': return decideBuyer(convo);
    case 'supplier': return decideSupplier(convo);
    case 'stock_controller': return decideStockController(convo);
    case 'freight': return decideFreight(convo);
    case 'waybill_officer': return decideWaybillOfficer(convo);
    case 'auditor': return decideAuditor(convo);
    default: return { text: 'I do not have a scripted reply for this agent.' };
  }
}

/* ------------------------------------------------------------------ *
 * HTTP + SSE
 * ------------------------------------------------------------------ */

const CORS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
};

function sseHead(res) {
  res.writeHead(200, {
    ...CORS,
    'Content-Type': 'text/event-stream; charset=utf-8',
    'Cache-Control': 'no-cache',
    Connection: 'keep-alive',
  });
}

function chunk(delta, finishReason = null) {
  return {
    id: 'chatcmpl-policyguard-demo',
    object: 'chat.completion.chunk',
    created: Math.floor(Date.now() / 1000),
    model: MODEL,
    choices: [{ index: 0, delta, finish_reason: finishReason }],
  };
}

async function streamToolCall(res, tool, args) {
  const id = `call_${Math.random().toString(36).slice(2, 10)}`;
  res.write(`data: ${JSON.stringify(chunk({
    role: 'assistant',
    tool_calls: [{ index: 0, id, type: 'function', function: { name: tool, arguments: JSON.stringify(args) } }],
  }))}\n\n`);
  res.write(`data: ${JSON.stringify(chunk({}, 'tool_calls'))}\n\n`);
  res.write('data: [DONE]\n\n');
  res.end();
}

async function streamText(res, text) {
  const words = String(text).split(/(\s+)/).filter((w) => w.length);
  let buffer = '';
  for (let i = 0; i < words.length; i += 1) {
    buffer += words[i];
    if (i % 4 === 3 || i === words.length - 1) {
      res.write(`data: ${JSON.stringify(chunk({ content: buffer }))}\n\n`);
      buffer = '';
      await sleep(18);
    }
  }
  res.write(`data: ${JSON.stringify(chunk({}, 'stop'))}\n\n`);
  res.write('data: [DONE]\n\n');
  res.end();
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') { res.writeHead(204, CORS); return res.end(); }
  const url = new URL(req.url, `http://localhost:${PORT}`);
  if (req.method === 'GET' && url.pathname.endsWith('/models')) {
    res.writeHead(200, { ...CORS, 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ object: 'list', data: [{ id: MODEL, object: 'model' }] }));
  }
  if (req.method !== 'POST' || !url.pathname.endsWith('/chat/completions')) {
    res.writeHead(404, CORS);
    return res.end('not found');
  }
  let raw = '';
  for await (const part of req) raw += part;
  let body = {};
  try { body = JSON.parse(raw || '{}'); } catch { /* ignore */ }

  const convo = readConversation(body);
  const kind = agentKind(convo.systemText);
  let decision;
  try {
    decision = decide(kind, convo);
  } catch (err) {
    decision = { text: `Scripted model error: ${err.message}` };
  }
  appendFileSync(LOG, `${JSON.stringify({
    at: new Date().toISOString(), kind,
    calls: convo.calls.map((c) => c.name),
    results: convo.results.map((r) => r.name),
    decision,
  })}\n`);

  sseHead(res);
  await sleep(Number(process.env.MOCK_DELAY_MS || 260));
  if (decision.tool) await streamToolCall(res, decision.tool, decision.args || {});
  else await streamText(res, decision.text || '');
});

server.listen(PORT, '127.0.0.1', () => console.log(`scripted model on http://localhost:${PORT}/v1`));
