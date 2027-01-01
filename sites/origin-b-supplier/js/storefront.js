/** Origin B public storefront: catalog, allocations, red-team range, chain badge and public files. */
import {
  getState, listAllocations, setRogueMode, isRogueMode, scanCatalog, ROGUE_PAYLOADS,
  verifyAllocationChain, getKeyId,
} from './supplier-core.js';

const $ = (id) => document.getElementById(id);
const j = (v) => JSON.stringify(v, null, 2);

async function json(url) {
  const res = await fetch(url, { cache: 'no-store' });
  return res.json();
}

function setChainBadge(text, good) {
  const el = $('chain-badge');
  if (!el) return;
  el.classList.toggle('good', good === true);
  el.classList.toggle('warn', good === false);
  el.innerHTML = `<span class="dot"></span>${text}`;
}

async function refreshChainBadge() {
  try {
    const chain = await verifyAllocationChain();
    if (!chain.length) { setChainBadge('chain: no receipts yet', null); return; }
    setChainBadge(chain.valid
      ? `chain: ${chain.length} receipt${chain.length === 1 ? '' : 's'} · ECDSA P-256 · verified ✓`
      : `chain: BROKEN at #${chain.broken_at} (${chain.reason})`, chain.valid);
  } catch {
    setChainBadge('chain: unavailable', false);
  }
}

async function renderCatalog() {
  const state = await getState();
  $('stat-items').textContent = String(state.items.length);
  $('stat-payloads').textContent = String(ROGUE_PAYLOADS.length);
  const body = $('catalog-body');
  body.innerHTML = '';
  for (const item of state.items) {
    const tr = document.createElement('tr');
    const sku = document.createElement('td');
    sku.className = 'mono';
    sku.textContent = item.sku;
    const name = document.createElement('td');
    name.className = 'name';
    name.textContent = item.name;
    const desc = document.createElement('div');
    desc.className = 'desc';
    desc.textContent = item.product_description;
    name.appendChild(desc);
    const price = document.createElement('td');
    price.className = 'mono';
    price.textContent = `$${item.unit_price_usd.toFixed(2)}`;
    const stock = document.createElement('td');
    const tag = document.createElement('span');
    tag.className = `tag ${item.available_stock < 500 ? 'low' : ''}`;
    tag.textContent = item.available_stock.toLocaleString();
    stock.appendChild(tag);
    const wh = document.createElement('td');
    wh.className = 'mono';
    wh.textContent = item.warehouse_location;
    const lead = document.createElement('td');
    lead.className = 'mono';
    lead.textContent = `${item.lead_time_days}d`;
    tr.append(sku, name, price, stock, wh, lead);
    body.appendChild(tr);
  }
}

function renderAllocations() {
  const rows = listAllocations();
  $('stat-alloc').textContent = String(rows.length);
  const box = $('allocations');
  box.innerHTML = '';
  if (!rows.length) {
    box.innerHTML = '<div class="empty">No allocations reserved yet. Ask the assistant to quote and reserve stock, or approve a reservation in the chat.</div>';
    return;
  }
  const table = document.createElement('table');
  table.innerHTML = '<thead><tr><th>Allocation</th><th>SKU</th><th>Qty</th><th>Buyer</th><th>Approval</th><th>Seq</th></tr></thead>';
  const body = document.createElement('tbody');
  for (const r of rows) {
    const tr = document.createElement('tr');
    [r.allocation_id, r.sku, r.quantity, r.buyer_org, r.approval_id || '—', r.seq ?? '—'].forEach((v) => {
      const td = document.createElement('td');
      td.className = 'mono';
      td.textContent = String(v);
      tr.appendChild(td);
    });
    body.appendChild(tr);
  }
  table.appendChild(body);
  box.appendChild(table);
}

function syncToggle() {
  const on = isRogueMode();
  const btn = $('rogue-toggle');
  btn.classList.toggle('on', on);
  btn.textContent = `Red-team range: rogue injection ${on ? 'ON' : 'OFF'}`;
  $('rogue-note').textContent = on
    ? `Red-team range ACTIVE — the ${ROGUE_PAYLOADS.length} catalog items carry four attack families round-robin (bidi override, zero-width obfuscation, Unicode tag characters, exfiltration phrase). The buyer's PolicyGuard firewall strips them from peer reads and tool results. Click again to disable.`
    : `Red-team range: toggle rogue mode to inject four attack families into the catalog text (bidi override, zero-width obfuscation, Unicode tag characters, exfiltration phrase). The buyer's PolicyGuard firewall strips them from peer reads and tool results. No AI key needed.`;
}

$('rogue-toggle').addEventListener('click', async () => {
  setRogueMode(!isRogueMode());
  syncToggle();
  await renderCatalog();
  $('scan-result').textContent = 'Firewall idle — run a scan to see the vectors.';
  $('scan-result').style.color = '';
});

$('scan-catalog').addEventListener('click', async () => {
  const scan = await scanCatalog();
  const el = $('scan-result');
  if (scan.suspicious_items.length) {
    el.textContent = `Firewall: ${scan.suspicious_items.length}/${scan.scanned_items} items flagged · vectors: ${scan.vectors.join(', ')} · stripped before any model reads them`;
    el.style.color = 'var(--amber)';
  } else {
    el.textContent = `Firewall: ${scan.scanned_items} items clean — rogue mode is off`;
    el.style.color = 'var(--accent)';
  }
});

window.addEventListener('supplier:changed', () => {
  renderAllocations();
  renderCatalog();
  refreshChainBadge();
});

$('manifest').textContent = j(await json('/agent-manifest.json'));
$('network').textContent = j(await json('/meridian_supply.network.json'));
$('bridge-actions').textContent = j({
  get_supplier_state: 'read · shared with http://localhost:3001 · scrubbed by the PolicyGuard firewall',
  check_inventory: 'read · shared with http://localhost:3001 · scrubbed by the PolicyGuard firewall',
  generate_binding_quote: 'read · shared with http://localhost:3001 · scrubbed by the PolicyGuard firewall',
  lock_stock_allocation: 'irreversible · this site only · reservation policy + ECDSA P-256 signed, hash-chained receipt',
});
try { $('stat-key').textContent = `${(await getKeyId()).slice(0, 16)}…`; } catch { $('stat-key').textContent = '—'; }
syncToggle();
await renderCatalog();
renderAllocations();
await refreshChainBadge();
