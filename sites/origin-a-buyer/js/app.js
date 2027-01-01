/** Origin A dashboard controller. */
import {
  PEERS, PRESETS, getPolicy, setPolicy, evaluatePolicy, validatePeerSpec, scanPeerLive, selfTestFirewall,
  listAuthorizations, listEvents, clearEvents, verifyAuthorizationChain,
} from './buyer-core.js';

const $ = (id) => document.getElementById(id);

let activeKey = 'happy';
let lintResults = {};

/* ---------------- helpers ---------------- */

function toast(message, kind = 'success') {
  const el = document.createElement('div');
  el.className = `toast ${kind}`;
  el.textContent = message;
  $('toasts').appendChild(el);
  setTimeout(() => el.remove(), 5200);
}

function setPill(id, text, state) {
  const pill = $(id);
  pill.className = `pill ${state || ''}`;
  $(`${id}-text`).textContent = text;
}

const EVENT_LABELS = {
  policy_pass: 'PolicyGuard PASS',
  policy_block: 'PolicyGuard BLOCK',
  peer_verified: 'Peer spec verified',
  peer_unverified: 'Peer spec invalid',
  commitment_authorized: 'Commitment authorized',
};

/* ---------------- scenarios + forms ---------------- */

function renderScenarios() {
  const box = $('scenarios');
  box.innerHTML = '';
  for (const preset of PRESETS) {
    const btn = document.createElement('button');
    btn.className = `scenario ${preset.key === activeKey ? 'active' : ''}`;
    btn.dataset.key = preset.key;
    const tag = preset.key === 'happy' ? ['ok', 'Happy path'] : preset.key === 'breach' ? ['warn', 'Guardrail'] : ['bad', 'Attack'];
    const tagEl = document.createElement('span');
    tagEl.className = `tag ${tag[0]}`;
    tagEl.textContent = tag[1];
    const name = document.createElement('div');
    name.className = 'name';
    name.textContent = preset.name;
    const desc = document.createElement('div');
    desc.className = 'desc';
    desc.textContent = preset.description;
    btn.append(tagEl, name, desc);
    btn.addEventListener('click', () => applyPreset(preset.key));
    box.appendChild(btn);
  }
  $('scenario-count').textContent = `${PRESETS.length} presets`;
}

function applyPreset(key) {
  const preset = PRESETS.find((p) => p.key === key);
  if (!preset) return;
  activeKey = key;
  $('rfq-sku').value = preset.sku;
  $('rfq-quantity').value = preset.quantity;
  $('rfq-days').value = preset.max_delivery_days;
  $('rfq-budget').value = preset.max_budget_usd;
  $('rfq-destination').value = preset.destination;
  document.querySelectorAll('.scenario').forEach((b) => b.classList.toggle('active', b.dataset.key === key));
  toast(`Loaded ${preset.name}`, 'success');
}

function saveCeilings() {
  const result = setPolicy({
    max_budget_usd: Number($('rfq-budget').value),
    max_delivery_days: Number($('rfq-days').value),
  });
  if (!result.ok) {
    toast(result.reason, 'error');
    return;
  }
  toast(`Policy ceilings saved: $${result.policy.max_budget_usd.toFixed(2)} · ${result.policy.max_delivery_days} days`, 'success');
}

function runPolicyCheck() {
  const preset = PRESETS.find((p) => p.key === activeKey) || PRESETS[0];
  const e = preset.estimate;
  const landed = e.goods_usd + e.freight_usd + e.duty_usd;
  const verdict = evaluatePolicy({ total_landed_cost_usd: landed, transit_days: e.transit_days });
  if (!verdict.ok) {
    toast(verdict.reason, 'error');
    return verdict;
  }
  $('run-clock').textContent = verdict.allowed ? 'pass' : 'blocked';
  setPill('pill-policy', verdict.allowed ? 'PolicyGuard: PASS' : 'PolicyGuard: BLOCK', verdict.allowed ? 'good' : 'warn');
  toast(
    verdict.allowed
      ? `PASS — $${landed.toFixed(2)} landed within $${verdict.policy.max_budget_usd.toFixed(2)} · ${e.transit_days}d`
      : `BLOCK — ${verdict.reasons.join('; ')}`,
    verdict.allowed ? 'success' : 'warning',
  );
  return verdict;
}

/* ---------------- peer lint ---------------- */

async function lintPeers() {
  $('lint-list').innerHTML = '<div class="empty">Linting partner manifests and scanning live partner state…</div>';
  const results = await Promise.all(PEERS.map(async (peer) => {
    const result = await validatePeerSpec({ peer_url: peer.network_url });
    let live = null;
    let selfTest = null;
    if (result.ok) {
      live = await scanPeerLive({ peer_url: peer.network_url, label: peer.label });
      selfTest = await selfTestFirewall({ peer_url: peer.network_url, label: peer.label });
    }
    return { peer, result, live, selfTest };
  }));
  lintResults = Object.fromEntries(results.map(({ peer, result, live, selfTest }) => [peer.role, { ...result, live_scan: live, self_test: selfTest }]));
  renderLint();
  const ok = results.filter(({ result }) => result.ok && result.valid).length;
  const flagged = results.filter(({ live }) => live?.ok && (live.vectors?.length || live.partner_rogue_mode === true)).length;
  const tests = results.map(({ selfTest }) => selfTest).filter(Boolean);
  const caughtFamilies = tests.reduce((n, t) => n + (t.caught || 0), 0);
  const totalFamilies = tests.reduce((n, t) => n + (t.families || 0), 0);
  const toastText = flagged
    ? `${flagged} partner payload(s) caught and stripped by the firewall`
    : (totalFamilies
      ? `${ok}/${PEERS.length} partner specs verified · firewall self-test: ${caughtFamilies}/${totalFamilies} attack families caught and stripped`
      : `${ok}/${PEERS.length} partner specs verified`);
  toast(toastText, flagged ? 'warning' : (ok === PEERS.length ? 'success' : 'warning'));
}

function checkRow(ok, label, hash) {
  const row = document.createElement('div');
  row.className = 'check-row';
  const mark = document.createElement('span');
  mark.className = `mark ${ok ? '' : 'fail'}`;
  mark.textContent = ok ? '✓' : '✗';
  const text = document.createElement('span');
  text.textContent = label;
  const h = document.createElement('span');
  h.className = 'hash';
  h.textContent = hash || '';
  row.append(mark, text, h);
  return row;
}

function renderLint() {
  const box = $('lint-list');
  if (!Object.keys(lintResults).length) {
    box.innerHTML = '<div class="empty">Lint the partner specs to validate their manifests and scan for hidden instructions.</div>';
    return;
  }
  box.innerHTML = '';
  for (const peer of PEERS) {
    const result = lintResults[peer.role];
    const card = document.createElement('div');
    card.className = 'origin-card';
    const title = document.createElement('div');
    title.className = 'title';
    const name = document.createElement('span');
    name.textContent = peer.label;
    const state = document.createElement('span');
    const ok = result?.ok && result?.valid;
    state.style.color = ok ? 'var(--teal)' : 'var(--red)';
    state.textContent = !result?.ok ? 'UNREACHABLE' : (result.valid ? 'VERIFIED' : 'INVALID');
    title.append(name, state);
    const url = document.createElement('div');
    url.className = 'url';
    url.textContent = peer.network_url;
    card.append(title, url);

    if (!result?.ok) {
      card.appendChild(checkRow(false, 'Public files', result?.reason || 'unreachable'));
    } else {
      const c = result.checks;
      card.appendChild(checkRow(c.networks_listed, 'manifest · networks[]', result.network_name || ''));
      card.appendChild(checkRow(c.network_read, 'network · agents', result.front_man || ''));
      card.appendChild(checkRow(c.front_agent_present, 'front agent present', ''));
      card.appendChild(checkRow(c.agents_have_instructions, 'agent instructions', ''));
      card.appendChild(checkRow(true, 'SHA-256 manifest hash', `${result.manifest_hash.slice(0, 16)}…`));
      const scan = result.injection_scan;
      if (scan) {
        const flagged = scan.suspicious_items.length > 0;
        card.appendChild(checkRow(
          !flagged,
          flagged ? 'Injection payload found & stripped' : 'Catalog injection scan',
          flagged ? scan.vectors.join(', ') : `${scan.scanned_items} items clean`,
        ));
      }
      const live = result.live_scan;
      if (live) {
        if (!live.ok) {
          card.appendChild(checkRow(false, 'Live state scan', live.reason || 'unavailable'));
        } else {
          const flagged = live.vectors.length > 0 || live.partner_rogue_mode === true;
          const detail = live.vectors.length
            ? `${live.vectors.join(', ')} · ${live.suspicious.length} field(s)`
            : (live.partner_rogue_mode
              ? 'rogue catalog ON · stripped at the partner bridge before it reached this page'
              : `${live.action} clean`);
          card.appendChild(checkRow(
            !flagged,
            flagged ? 'Firewall: injection payload stripped' : 'Firewall: live state clean',
            detail,
          ));
        }
      }
      const selfTest = result.self_test;
      if (selfTest) {
        card.appendChild(checkRow(
          selfTest.all_caught === true,
          selfTest.all_caught ? `Firewall self-test: ${selfTest.caught}/${selfTest.families} families caught` : `Firewall self-test: ${selfTest.caught}/${selfTest.families} — payload got through`,
          selfTest.vectors.join(', '),
        ));
      }
    }
    box.appendChild(card);
  }
  $('lint-count').textContent = `${PEERS.length} peers`;
}

/* ---------------- execution stream ---------------- */

function renderEvents() {
  const events = listEvents();
  const box = $('timeline');
  box.innerHTML = '';
  if (!events.length) {
    box.innerHTML = '<div class="empty">Run a scenario or ask the assistant to begin.</div>';
  } else {
    for (const event of events) {
      const row = document.createElement('div');
      const kindClass = event.kind === 'policy_block' || event.kind === 'peer_unverified' ? 'blocked' : 'done';
      row.className = `step ${kindClass}`;
      const icon = document.createElement('span');
      icon.className = 'icon';
      icon.textContent = kindClass === 'blocked' ? '⛔' : '✓';
      const middle = document.createElement('div');
      const label = document.createElement('div');
      label.className = 'label';
      label.textContent = EVENT_LABELS[event.kind] || event.kind;
      const sub = document.createElement('div');
      sub.className = 'detail';
      sub.textContent = [event.detail, event.reasons?.join('; '), event.vectors?.join(', ')].filter(Boolean).join(' · ');
      middle.append(label, sub);
      const when = document.createElement('span');
      when.className = 'latency';
      when.textContent = (event.at || '').slice(11, 19);
      row.append(icon, middle, when);
      box.appendChild(row);
    }
    box.scrollTop = box.scrollHeight;
  }
  $('status-events').textContent = `${events.length} event${events.length === 1 ? '' : 's'}`;
}

/* ---------------- security layer view ---------------- */

const SECURITY_LABELS = {
  policy_pass: ['Policy gate · PASS', 'success'],
  policy_block: ['Policy gate · BLOCK', 'warning'],
  peer_verified: ['Peer lint · verified', 'success'],
  peer_unverified: ['Peer lint · invalid', 'warning'],
  injection_blocked: ['Firewall · injection stripped', 'warning'],
  commitment_authorized: ['Approval receipt issued', 'success'],
};

function renderSecurity() {
  const events = listEvents();
  const feed = $('security-feed');
  feed.innerHTML = '';
  if (!events.length) {
    feed.innerHTML = '<div class="empty">No security events yet. Policy verdicts, injection scans and approvals appear here.</div>';
  }
  const passes = events.filter((e) => e.kind === 'policy_pass').length;
  const blocks = events.filter((e) => e.kind === 'policy_block').length;
  const injectionEvents = events.filter((e) => Array.isArray(e.vectors) && e.vectors.length);
  const vectors = [...new Set(injectionEvents.flatMap((e) => e.vectors))];
  const approvals = events.filter((e) => e.kind === 'commitment_authorized').length;
  $('layer-summary').textContent = `PolicyGuard layer — gate: ${passes} pass / ${blocks} block · firewall: ${injectionEvents.length} payload${injectionEvents.length === 1 ? '' : 's'} stripped${vectors.length ? ` (${vectors.join(', ')})` : ''} · approvals: ${approvals}`;

  for (const event of [...events].reverse()) {
    const [label, tone] = SECURITY_LABELS[event.kind] || [event.kind, 'success'];
    const item = document.createElement('div');
    item.className = `security-item ${tone}`;
    const kind = document.createElement('div');
    kind.className = 'kind';
    kind.textContent = label;
    const when = document.createElement('span');
    when.className = 'when';
    when.textContent = (event.at || '').slice(11, 19);
    const detail = document.createElement('div');
    detail.className = 'vectors';
    detail.textContent = [
      event.detail,
      event.reasons?.join('; '),
      event.vectors?.length ? `vectors: ${event.vectors.join(', ')}` : '',
    ].filter(Boolean).join(' · ');
    item.append(kind, when, detail);
    feed.appendChild(item);
  }
}

/* ---------------- approvals ---------------- */

function renderAuthorizations() {
  const rows = listAuthorizations();
  const box = $('receipt-list');
  box.innerHTML = '';
  $('receipt-empty').style.display = rows.length ? 'none' : 'block';
  for (const record of rows) {
    const item = document.createElement('div');
    item.className = 'origin-card';
    const title = document.createElement('div');
    title.className = 'title';
    const name = document.createElement('span');
    name.textContent = record.authorization_id;
    const state = document.createElement('span');
    state.style.color = 'var(--teal)';
    state.textContent = `$${Number(record.total_usd).toFixed(2)}`;
    title.append(name, state);
    const pre = document.createElement('pre');
    pre.className = 'receipt';
    pre.style.marginTop = '8px';
    pre.textContent = JSON.stringify({
      authorization_id: record.authorization_id,
      action: record.action || 'authorize_commitment',
      reference: record.reference,
      total_usd: record.total_usd,
      transit_days: record.transit_days,
      summary: record.summary,
      signer: record.signer,
      signer_digest: record.signer_digest,
      args_digest: record.args_digest,
      digest: record.digest,
      signature_alg: record.signature_alg,
      signature: record.signature ? `${record.signature.slice(0, 40)}…` : undefined,
      seq: record.seq,
      prev_hash: record.prev_hash,
      chain_hash: record.chain_hash,
      status: record.status,
      created_at: record.created_at,
    }, null, 2);
    item.append(title, pre);
    box.appendChild(item);
  }
  verifyAuthorizationChain().then((chain) => {
    const note = $('chain-note');
    if (!note) return;
    note.textContent = chain.valid
      ? `Signature chain: ${chain.length} receipt${chain.length === 1 ? '' : 's'} · ECDSA P-256 · verified ✓ · head ${String(chain.head).slice(0, 16)}…`
      : `Signature chain BROKEN at receipt ${chain.broken_at} (${chain.reason})`;
  });
}

/* ---------------- wiring ---------------- */

document.querySelectorAll('.tab').forEach((tab) => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t === tab));
    document.querySelectorAll('.tab-page').forEach((p) => p.classList.toggle('active', p.id === `tab-${tab.dataset.tab}`));
  });
});

$('run-policy').addEventListener('click', runPolicyCheck);
$('save-ceilings').addEventListener('click', saveCeilings);
$('lint-peers').addEventListener('click', lintPeers);
$('reset-btn').addEventListener('click', () => {
  clearEvents();
  lintResults = {};
  renderLint();
  $('run-clock').textContent = 'idle';
  setPill('pill-policy', 'PolicyGuard: active', 'good');
  toast('Activity log cleared', 'success');
});

window.addEventListener('buyer:changed', () => {
  renderEvents();
  renderSecurity();
  renderAuthorizations();
});

/* ---------------- zero-key workbench (primary path, no AI key) ---------------- */

if ($('wedge-try')) {
  $('wedge-try').addEventListener('click', () => {
    const band = $('zk-band');
    if (!band) return;
    band.scrollIntoView({ behavior: 'smooth', block: 'start' });
    band.classList.add('flash');
    setTimeout(() => band.classList.remove('flash'), 900);
    if ($('zk-policy')) $('zk-policy').focus();
  });
}

function setZkStatus(html, tone = '') {
  const el = $('zk-status');
  if (!el) return;
  el.className = `zk-status ${tone}`.trim();
  el.innerHTML = html;
}

if ($('zk-policy')) {
  $('zk-policy').addEventListener('click', () => {
    applyPreset('breach');
    const verdict = runPolicyCheck();
    if (verdict && verdict.ok) {
      setZkStatus(`<b>Step 1 ✓</b> Policy engine ${verdict.verdict} — ${verdict.reasons.join('; ')} · findings: ${verdict.findings.map((f) => f.code).join(', ') || 'none'} · policy ${verdict.policy_id}. Next: step 2.`, verdict.allowed ? 'ok' : 'warn');
    } else {
      setZkStatus('<b>Step 1 ✗</b> could not evaluate the check.', 'warn');
    }
  });
  $('zk-lint').addEventListener('click', async () => {
    setZkStatus('<b>Step 2…</b> linting both partners and scanning their live state with the firewall.', '');
    await lintPeers();
    const roles = Object.values(lintResults || {});
    const verified = roles.filter((r) => r.ok && r.valid).length;
    const flagged = roles.filter((r) => r.live_scan?.ok && ((r.live_scan.vectors?.length) || r.live_scan.partner_rogue_mode === true));
    const tests = roles.map((r) => r.self_test).filter(Boolean);
    const caught = tests.reduce((n, t) => n + (t.caught || 0), 0);
    const families = tests.reduce((n, t) => n + (t.families || 0), 0);
    const vectors = [...new Set(tests.flatMap((t) => t.vectors || []))];
    const live = flagged.length
      ? `live scan: ${flagged.length} partner payload(s) caught and stripped`
      : 'live state clean';
    const selfTest = families
      ? `firewall self-test: ${caught}/${families} attack families caught and stripped${vectors.length ? ` (${vectors.join(', ')})` : ''}`
      : 'no partner publishes a red-team corpus';
    setZkStatus(
      `<b>Step 2 ✓</b> ${verified}/${PEERS.length} partner specs verified · ${live} · ${selfTest} · see the Peer Lint and Security tabs. Next: step 3.`,
      flagged.length ? 'warn' : (families && caught < families ? 'warn' : 'ok'),
    );
  });
  $('zk-chain').addEventListener('click', async () => {
    const receiptTab = document.querySelector('.tab[data-tab="receipt"]');
    if (receiptTab) receiptTab.click();
    const chain = await verifyAuthorizationChain();
    if (!chain.length) {
      setZkStatus('<b>Step 3</b> No approvals signed yet in this browser — the chain verifies live as soon as the policy auditor signs one (chat, needs a model key). The signing key and policy digest are ready; try <a href="./verify.html">verify.html</a> with the sample chain.', '');
      return;
    }
    setZkStatus(
      chain.valid
        ? `<b>Step 3 ✓</b> Signature chain: ${chain.length} receipt${chain.length === 1 ? '' : 's'} · ECDSA P-256 · verified ✓ · pinned key ${String(chain.pinned_key || '').slice(0, 16)}… · head ${String(chain.head).slice(0, 16)}… — inspect the Approvals tab or <a href="./verify.html">verify a receipt</a>.`
        : `<b>Step 3 ✗</b> chain broken at receipt #${chain.broken_at} (${chain.reason}).`,
      chain.valid ? 'ok' : 'warn',
    );
  });
  const supplierPeer = PEERS.find((p) => p.role === 'supplier');
  if (supplierPeer && $('zk-supplier-link')) $('zk-supplier-link').href = `${supplierPeer.base}/`;
}

/* ---------------- boot ---------------- */

$('origin-a-url').textContent = location.host || 'localhost:3001';
$('status-policy').textContent = `ceilings: $${getPolicy().max_budget_usd.toFixed(0)} · ${getPolicy().max_delivery_days}d (browser-local)`;
renderScenarios();
renderLint();
renderEvents();
renderSecurity();
renderAuthorizations();
