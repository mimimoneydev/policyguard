/** Origin C public storefront: corridors, booked waybills, reference anchors, chain badge and public files. */
import { getState, listWaybills, verifyWaybillChain, getKeyId } from './freight-core.js';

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
    const chain = await verifyWaybillChain();
    if (!chain.length) { setChainBadge('chain: no receipts yet', null); return; }
    setChainBadge(chain.valid
      ? `chain: ${chain.length} receipt${chain.length === 1 ? '' : 's'} · ECDSA P-256 · verified ✓`
      : `chain: BROKEN at #${chain.broken_at} (${chain.reason})`, chain.valid);
  } catch {
    setChainBadge('chain: unavailable', false);
  }
}

async function renderCorridors() {
  const state = await getState();
  const ref = state.reference;
  $('stat-corridors').textContent = String(state.corridors.length);
  if (ref && ref.fx_snapshot) {
    const parts = Object.entries(ref.fx_snapshot.rates).map(([cur, rate]) => `1 USD = ${Number(rate).toLocaleString('en-US', { maximumFractionDigits: 2 })} ${cur}`);
    $('stat-fx').textContent = parts[0] || '—';
    const lpi = ref.lpi_snapshot && ref.lpi_snapshot.scores
      ? Object.entries(ref.lpi_snapshot.scores).map(([iso, v]) => `${iso} ${v.score} (${v.year})`).join(' · ')
      : '';
    $('fx-note').textContent = `Reference anchors (${ref.nomenclature}): ${parts.join(' · ')} — snapshot ${ref.fx_snapshot.date}, fetched live from ${ref.fx_snapshot.provider} with a 12 h cache. World Bank LPI overall score: ${lpi} (live API, 24 h cache). HS chapter titles from ${ref.nomenclature}. Corridor rates and duty percentages are demo data.`;
  }
  const body = $('corridor-body');
  body.innerHTML = '';
  for (const c of state.corridors) {
    const tr = document.createElement('tr');
    const values = [
      c.route_id,
      `${c.origin_port} → ${c.destination_city}`,
      `${c.origin_locode || '—'} → ${c.destination_locode || '—'}`,
      `${c.transit_days}d`,
      `$${c.base_freight_usd}`,
      `$${c.per_kg_usd}`,
      `${(c.duty_rate * 100).toFixed(0)}%`,
    ];
    values.forEach((v, i) => {
      const td = document.createElement('td');
      td.className = i === 1 ? 'name' : 'mono';
      td.textContent = v;
      tr.appendChild(td);
    });
    body.appendChild(tr);
  }
}

function renderWaybills() {
  const rows = listWaybills();
  $('stat-waybills').textContent = String(rows.length);
  const box = $('waybills');
  box.innerHTML = '';
  if (!rows.length) {
    box.innerHTML = '<div class="empty">No waybills booked yet. Ask the assistant for a quote and book a waybill slot.</div>';
    return;
  }
  const table = document.createElement('table');
  table.innerHTML = '<thead><tr><th>Waybill</th><th>Route</th><th>Value</th><th>Reference</th><th>Approval</th><th>Seq</th></tr></thead>';
  const body = document.createElement('tbody');
  for (const r of rows) {
    const tr = document.createElement('tr');
    [r.waybill_number, r.route_id, `$${r.cargo_value_usd}`, r.reference, r.approval_id || '—', r.seq ?? '—'].forEach((v) => {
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

window.addEventListener('freight:changed', () => {
  renderWaybills();
  refreshChainBadge();
});

$('manifest').textContent = j(await json('/agent-manifest.json'));
$('network').textContent = j(await json('/riftline_freight.network.json'));
$('bridge-actions').textContent = j({
  get_freight_state: 'read · shared with http://localhost:3001 · scrubbed by the PolicyGuard firewall',
  calculate_freight_and_duty: 'read · shared with http://localhost:3001 · scrubbed by the PolicyGuard firewall',
  verify_export_compliance: 'read · shared with http://localhost:3001 · scrubbed by the PolicyGuard firewall',
  book_waybill_slot: 'irreversible · this site only · booking policy + ECDSA P-256 signed, hash-chained receipt',
});
try { $('stat-key').textContent = `${(await getKeyId()).slice(0, 16)}…`; } catch { $('stat-key').textContent = '—'; }
await renderCorridors();
renderWaybills();
await refreshChainBadge();
