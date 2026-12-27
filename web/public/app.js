const state = {
  token: sessionStorage.getItem('cs_token') || '',
  operator: sessionStorage.getItem('cs_operator') || '',
  taskId: '',
  capabilities: [],
  sessions: [],
};

const $ = (id) => document.getElementById(id);
const esc = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function toast(message) {
  const el = $('toast');
  el.textContent = message;
  el.classList.remove('hidden');
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => el.classList.add('hidden'), 4000);
}

async function rpc(method, body = {}) {
  const headers = { 'Content-Type': 'application/json' };
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  const resp = await fetch(`/cyberstrike.v1.ControlService/${method}`, {
    method: 'POST', headers, body: JSON.stringify(body),
  });
  let payload = {};
  const text = await resp.text();
  if (text) {
    try { payload = JSON.parse(text); } catch { payload = { message: text }; }
  }
  if (!resp.ok) {
    const err = new Error(payload.message || payload.error || `HTTP ${resp.status}`);
    err.code = payload.code || String(resp.status);
    throw err;
  }
  return payload;
}

function setConn(ok) {
  const pill = $('conn-status');
  pill.textContent = ok ? `online · ${state.operator || 'operator'}` : 'disconnected';
  pill.classList.toggle('online', ok);
  $('logout-btn').classList.toggle('hidden', !ok);
}

function fmtTime(ts) {
  if (!ts) return '-';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  return d.toLocaleString();
}

function badge(text, cls = '') {
  return `<span class="badge ${cls}">${esc(text)}</span>`;
}

function stateClass(value) {
  const v = String(value || '').toUpperCase();
  if (v.includes('REJECT') || v.includes('HARD_DENY') || v.includes('CANCEL') || v.includes('INVALID') || v.includes('UNCERTAIN')) return 'bad';
  if (v.includes('PENDING') || v.includes('HITL') || v.includes('REQUIRE') || v.includes('WARN')) return 'warn';
  if (v.includes('COMMIT') || v.includes('ALLOW') || v.includes('ONLINE') || v.includes('VERIFIED')) return 'ok';
  return '';
}

function table(el, columns, rows, empty = 'No data') {
  if (!rows || rows.length === 0) {
    el.innerHTML = `<tbody><tr><td class="muted">${esc(empty)}</td></tr></tbody>`;
    return;
  }
  const head = `<thead><tr>${columns.map((c) => `<th>${esc(c.label)}</th>`).join('')}</tr></thead>`;
  const body = rows.map((row) => `<tr>${columns.map((c) => `<td>${c.render(row)}</td>`).join('')}</tr>`).join('');
  el.innerHTML = head + `<tbody>${body}</tbody>`;
}

async function login(token, name) {
  const resp = await rpc('Login', { token, client_name: name });
  state.token = resp.accessToken;
  state.operator = name || 'operator';
  try {
    sessionStorage.setItem('cs_token', state.token);
    sessionStorage.setItem('cs_operator', state.operator);
  } catch {}
  $('login-error').textContent = '';
  $('login-view').classList.add('hidden');
  $('app').classList.remove('hidden');
  setConn(true);
  await refreshAll();
}

$('login-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  try {
    await login($('login-token').value.trim(), $('login-name').value.trim());
  } catch (err) {
    $('login-error').textContent = err.message;
  }
});

$('logout-btn').addEventListener('click', () => {
  state.token = '';
  try { sessionStorage.removeItem('cs_token'); sessionStorage.removeItem('cs_operator'); } catch {}
  $('app').classList.add('hidden');
  $('login-view').classList.remove('hidden');
  setConn(false);
});

document.querySelectorAll('#tabs button').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('#tabs button').forEach((b) => b.classList.toggle('active', b === btn));
    document.querySelectorAll('.panel').forEach((p) => p.classList.toggle('active', p.dataset.panel === btn.dataset.tab));
    refreshTab(btn.dataset.tab);
  });
});

async function refreshAll() {
  await Promise.allSettled([loadOverview(), loadConsoleData(), loadApprovals(), loadEnvelopes(), loadLeases(), loadPolicy(), loadEvents(), loadFootprints(), loadPayloads()]);
}

function refreshTab(tab) {
  const loaders = {
    overview: loadOverview, console: loadConsoleData, approvals: loadApprovals,
    envelopes: loadEnvelopes, leases: loadLeases, policy: loadPolicy,
    events: async () => { await Promise.allSettled([loadEvents(), loadFootprints()]); },
    evidence: loadPayloads,
  };
  (loaders[tab] || (() => {}))().catch((err) => toast(err.message));
}

async function loadOverview() {
  try {
    const [sessions, listeners, edges, graph, footprints] = await Promise.all([
      rpc('ListSessions', {}), rpc('ListListeners', {}), rpc('ListEdgeNodes', {}),
      rpc('GetWorldGraph', {}), rpc('ListFootprints', { pending_only: true }),
    ]);
    state.sessions = sessions.sessions || [];
    table($('sessions-table'), [
      { label: 'Session', render: (s) => `<code>${esc(s.sessionId)}</code>` },
      { label: 'State', render: (s) => badge(s.state, stateClass(s.state)) },
      { label: 'Host', render: (s) => `${esc(s.hostname)}<div class="muted">${esc(s.vrfId)}</div>` },
      { label: 'User', render: (s) => esc(s.username) },
      { label: 'IPs', render: (s) => esc((s.ips || []).join(', ')) },
      { label: 'Seen', render: (s) => esc(fmtTime(s.lastSeenAt)) },
    ], state.sessions, 'No sessions online');
    const listenerRows = listeners.listeners || [];
    const edgeRows = edges.nodes || [];
    $('infra-listeners').innerHTML = `<h3>Listeners</h3><table>${listenerRows.map((l) => `<tr><td>${esc(l.name)}</td><td class="muted">${esc(l.url)}</td><td>${badge(l.status, stateClass(l.status))}</td></tr>`).join('') || '<tr><td class="muted">No listeners</td></tr>'}</table>`;
    $('infra-edges').innerHTML = `<h3>Edge nodes</h3><table>${edgeRows.map((n) => `<tr><td>${esc(n.name)}</td><td class="muted">${esc(n.host || n.edgeId)}</td><td>${badge(n.status, stateClass(n.status))}</td></tr>`).join('') || '<tr><td class="muted">No edge nodes</td></tr>'}</table>`;
    renderGraph(graph);
    const fp = footprints.footprints || [];
    $('footprint-count').textContent = `${fp.length} pending`;
    $('overview-footprints').innerHTML = fp.length
      ? `<table>${fp.slice(0, 8).map((f) => `<tr><td>${esc(f.target)}</td><td class="muted">${esc(f.cleanupCapabilityId)}</td><td>${esc(f.sessionId)}</td></tr>`).join('')}</table>`
      : '<span class="muted">No pending footprints</span>';
    fillSessionSelects();
  } catch (err) {
    toast(`overview: ${err.message}`);
  }
}

function renderGraph(graph) {
  const nodes = graph.nodes || [];
  const edges = graph.edges || [];
  $('graph-meta').textContent = `version ${graph.worldVersion || 0} · ${nodes.length} nodes · ${edges.length} edges`;
  const svg = $('graph-canvas');
  svg.innerHTML = '';
  if (nodes.length === 0) {
    svg.innerHTML = '<text x="20" y="30">No graph nodes yet</text>';
    return;
  }
  const width = 640, height = 360, cx = width / 2, cy = height / 2;
  const radius = Math.min(width, height) * 0.36;
  const positions = new Map();
  nodes.slice(0, 40).forEach((n, i) => {
    const angle = (2 * Math.PI * i) / Math.min(nodes.length, 40);
    positions.set(n.entityId, { x: cx + radius * Math.cos(angle), y: cy + radius * Math.sin(angle) });
  });
  const ns = 'http://www.w3.org/2000/svg';
  edges.forEach((e) => {
    const a = positions.get(e.srcEntityId), b = positions.get(e.dstEntityId);
    if (!a || !b) return;
    const line = document.createElementNS(ns, 'line');
    line.setAttribute('x1', a.x); line.setAttribute('y1', a.y);
    line.setAttribute('x2', b.x); line.setAttribute('y2', b.y);
    svg.appendChild(line);
  });
  nodes.slice(0, 40).forEach((n) => {
    const pos = positions.get(n.entityId);
    if (!pos) return;
    const circle = document.createElementNS(ns, 'circle');
    circle.setAttribute('cx', pos.x); circle.setAttribute('cy', pos.y); circle.setAttribute('r', 7);
    const title = document.createElementNS(ns, 'title');
    title.textContent = `${n.entityType} ${n.entityId}\n${n.roeScope} deception=${n.deceptionScore}`;
    circle.appendChild(title);
    svg.appendChild(circle);
    const text = document.createElementNS(ns, 'text');
    text.setAttribute('x', pos.x + 10); text.setAttribute('y', pos.y + 3);
    text.textContent = n.entityType.replace('ENTITY_TYPE_', '').toLowerCase();
    svg.appendChild(text);
  });
}

function fillSessionSelects() {
  const options = state.sessions.map((s) => `<option value="${esc(s.sessionId)}">${esc(s.sessionId.slice(-8))} · ${esc(s.hostname)} · ${esc(s.state)}</option>`).join('');
  ['console-session', 'sim-session'].forEach((id) => {
    const el = $(id), prev = el.value;
    el.innerHTML = options;
    if (prev && [...el.options].some((o) => o.value === prev)) el.value = prev;
  });
}

async function loadConsoleData() {
  try {
    const resp = await rpc('ListCapabilities', {});
    state.capabilities = resp.capabilities || [];
    const opts = state.capabilities.map((c) => `<option value="${esc(c.id)}">${esc(c.id)}@${esc(c.version)} · L${c.noiseTier} · ${esc(c.delivery || '')}</option>`).join('');
    ['console-capability', 'sim-capability'].forEach((id) => {
      const el = $(id), prev = el.value;
      el.innerHTML = opts;
      if (prev && [...el.options].some((o) => o.value === prev)) el.value = prev;
    });
    await loadRecentTasks();
  } catch (err) { toast(err.message); }
}

async function loadRecentTasks() {
  try {
    const resp = await rpc('ListTasks', { limit: 30 });
    const rows = resp.tasks || [];
    table($('tasks-table'), [
      { label: 'Task', render: (t) => `<code>${esc(t.taskId)}</code>` },
      { label: 'Capability', render: (t) => esc(t.capabilityId) },
      { label: 'State', render: (t) => badge(t.state, stateClass(t.state)) },
      { label: 'Verdict', render: (t) => badge(t.policyVerdict?.verdict || '-', stateClass(t.policyVerdict?.verdict)) },
      { label: 'Approval', render: (t) => esc(t.approvalId || '-') },
      { label: '', render: (t) => `<button class="small" onclick="showTask('${esc(t.taskId)}')">inspect</button>` },
    ], rows, 'No tasks yet');
  } catch (err) { toast(err.message); }
}

window.showTask = async (taskId) => {
  state.taskId = taskId;
  document.querySelector('#tabs button[data-tab="console"]').click();
  try {
    const resp = await rpc('GetTask', { task_id: taskId });
    renderTask(resp.task);
  } catch (err) { $('console-error').textContent = err.message; }
};

function renderTask(task) {
  if (!task) { $('console-task').textContent = 'No task.'; return; }
  const v = task.policyVerdict || {};
  const alternatives = (v.suggestedAlternatives || []).map((a) => `<li><code>${esc(a.capabilityId)}</code> L${a.noiseTier} ${esc(a.edrRating)} — ${esc(a.why)}</li>`).join('');
  $('console-task').innerHTML = `
    <div><strong>${esc(task.taskId)}</strong> ${badge(task.state, stateClass(task.state))}</div>
    <p>Capability: <code>${esc(task.capabilityId)}</code> · Session: <code>${esc(task.sessionId)}</code></p>
    <p>Policy: ${badge(v.verdict || '-', stateClass(v.verdict))} <span class="muted">${esc(v.matchedRuleId || '')} ${esc(v.reason || '')}</span></p>
    ${task.approvalId ? `<p>Approval: <code>${esc(task.approvalId)}</code></p>` : ''}
    ${task.envelopeId ? `<p>Envelope: <code>${esc(task.envelopeId)}</code></p>` : ''}
    ${alternatives ? `<p>Alternatives:</p><ul>${alternatives}</ul>` : ''}
    ${task.errorDetail ? `<p class="error">${esc(task.errorDetail)}</p>` : ''}
    ${task.resultPayload ? `<pre class="result">${esc(atob(task.resultPayload))}</pre>` : ''}
    ${task.resultArtifactId ? `<p>Artifact: <code>${esc(task.resultArtifactId)}</code></p>` : ''}
  `;
}

$('console-run').addEventListener('click', async () => {
  $('console-error').textContent = '';
  let params;
  try { params = JSON.parse($('console-params').value || '{}'); } catch (err) { $('console-error').textContent = `invalid params JSON: ${err.message}`; return; }
  try {
    const body = {
      session_id: $('console-session').value,
      capability_id: $('console-capability').value,
      params_json: btoa(JSON.stringify(params)),
      idempotency_key: crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random()}`,
      trace_id: crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-trace`,
      force: $('console-force').checked,
      envelope_id: $('console-envelope').value.trim(),
      fencing_token: String($('console-fencing').value || 0),
    };
    const resp = await rpc('CreateTask', body);
    state.taskId = resp.task.taskId;
    renderTask(resp.task);
    toast(`task ${resp.task.taskId} → ${resp.task.state}`);
    await loadRecentTasks();
    if (resp.task.state === 'TASK_STATE_QUEUED' || resp.task.state === 'TASK_STATE_PENDING_APPROVAL') pollTask();
  } catch (err) {
    $('console-error').textContent = `${err.code || 'error'}: ${err.message}`;
  }
});

let pollTimer;
async function pollTask() {
  clearTimeout(pollTimer);
  if (!state.taskId) return;
  try {
    const resp = await rpc('GetTask', { task_id: state.taskId });
    renderTask(resp.task);
    const terminal = /COMMITTED|REJECTED|CANCELLED|INVALIDATED|EXPIRED|FAILED|UNCERTAIN|COMPLETED_AFTER_CANCEL/.test(resp.task.state);
    if (!terminal) pollTimer = setTimeout(pollTask, 700);
    else await loadRecentTasks();
  } catch (err) { $('console-error').textContent = err.message; }
}
$('console-poll').addEventListener('click', pollTask);

async function loadApprovals() {
  try {
    const resp = await rpc('ListApprovals', { include_decided: $('approvals-all').checked });
    table($('approvals-table'), [
      { label: 'Task', render: (a) => `<code>${esc(a.taskId)}</code><div class="muted">${esc(a.sessionId)}</div>` },
      { label: 'Capability', render: (a) => esc(a.capabilityId) },
      { label: 'State', render: (a) => badge(a.state, stateClass(a.state)) },
      { label: 'Requested', render: (a) => `${esc(fmtTime(a.requestedAt))}<div class="muted">${esc(a.requestedBy)}</div>` },
      { label: 'Reason', render: (a) => esc(a.reason || '-') },
      { label: 'Action', render: (a) => a.state === 'PENDING'
          ? `<button class="small" onclick="decideApproval('${esc(a.taskId)}', true)">Approve</button> <button class="small" onclick="decideApproval('${esc(a.taskId)}', false)">Reject</button>`
          : esc(a.decidedBy || '-') },
    ], resp.approvals || [], 'No pending approvals');
  } catch (err) { toast(err.message); }
}

window.decideApproval = async (taskId, approve) => {
  const reason = window.prompt(approve ? 'Approval reason' : 'Rejection reason', approve ? 'approved via web' : 'rejected via web');
  if (reason === null) return;
  try {
    const resp = await rpc('DecideApproval', { task_id: taskId, approve, reason });
    toast(`task ${taskId} → ${resp.task.state}`);
    await Promise.all([loadApprovals(), loadRecentTasks()]);
    if (resp.task.state === 'TASK_STATE_QUEUED') showTask(taskId);
  } catch (err) { toast(err.message); }
};

async function loadEnvelopes() {
  try {
    const resp = await rpc('ListEnvelopes', {});
    table($('envelopes-table'), [
      { label: 'Envelope', render: (e) => `<code>${esc(e.envelopeId)}</code><div class="muted">${esc(e.vrfId)}</div>` },
      { label: 'Status', render: (e) => badge(e.status, stateClass(e.status)) },
      { label: 'Scope', render: (e) => `${esc((e.capabilityIds || []).join(', ') || 'any capability')}<div class="muted">${esc((e.intentTags || []).join(', '))}</div>` },
      { label: 'Noise', render: (e) => `≤ L${e.maxNoiseTier}` },
      { label: 'Risk', render: (e) => `${e.riskSpent}/${e.riskBudget}` },
      { label: 'Expires', render: (e) => esc(fmtTime(e.expiresAt)) },
      { label: 'Action', render: (e) => e.status === 'ACTIVE' ? `<button class="small" onclick="revokeEnvelope('${esc(e.envelopeId)}')">Revoke</button>` : '' },
    ], resp.envelopes || [], 'No envelopes');
  } catch (err) { toast(err.message); }
}

$('env-create').addEventListener('click', async () => {
  $('env-error').textContent = '';
  const split = (id) => $(id).value.split(',').map((s) => s.trim()).filter(Boolean);
  try {
    const resp = await rpc('CreateEnvelope', {
      vrf_id: $('env-vrf').value.trim(), capability_ids: split('env-caps'), intent_tags: split('env-tags'),
      max_noise_tier: Number($('env-noise').value), risk_budget: Number($('env-budget').value),
      ttl_seconds: Number($('env-ttl').value), reason: $('env-reason').value.trim(),
    });
    toast(`envelope ${resp.envelope.envelopeId} created`);
    await loadEnvelopes();
  } catch (err) { $('env-error').textContent = err.message; }
});

window.revokeEnvelope = async (id) => {
  const reason = window.prompt('Revocation reason', 'revoked via web');
  if (reason === null) return;
  try { await rpc('RevokeEnvelope', { envelope_id: id, reason }); await loadEnvelopes(); toast('envelope revoked'); }
  catch (err) { toast(err.message); }
};

async function loadLeases() {
  try {
    const resp = await rpc('ListLeases', {});
    table($('leases-table'), [
      { label: 'Session', render: (l) => `<code>${esc(l.sessionId)}</code><div class="muted">updated ${esc(fmtTime(l.updatedAt))}</div>` },
      { label: 'Mode', render: (l) => badge(l.lockMode || '-', stateClass(l.lockMode)) },
      { label: 'Holder', render: (l) => `${esc(l.holderId || '-')}<div class="muted">${esc(l.holderKind || '')} priority ${l.holderPriority ?? '-'}</div>` },
      { label: 'Fencing', render: (l) => `<code>${esc(l.fencingToken)}</code>` },
      { label: 'Phase', render: (l) => esc(l.leasePhase || '-') },
      { label: 'Expires', render: (l) => esc(fmtTime(l.expiresAt)) },
      { label: 'Action', render: (l) => l.lockMode === 'LEASE_MODE_FREE' ? '' : `<button class="small" onclick="releaseLease('${esc(l.sessionId)}', ${Number(l.fencingToken)})">Release</button>` },
    ], resp.leases || [], 'No leases');
  } catch (err) { toast(err.message); }
}

window.releaseLease = async (sessionId, token) => {
  try { await rpc('ReleaseLease', { session_id: sessionId, fencing_token: token }); await loadLeases(); toast('lease released'); }
  catch (err) { toast(err.message); }
};

async function loadPolicy() {
  try {
    const resp = await rpc('ListPolicyRules', {});
    $('policy-meta').textContent = `${resp.policyVersion} · ${resp.roeVersion}`;
    table($('policy-table'), [
      { label: 'P', render: (r) => esc(r.priority) },
      { label: 'Track', render: (r) => esc(r.track) },
      { label: 'Action', render: (r) => badge(r.action, stateClass(r.action)) },
      { label: 'Rule', render: (r) => `<code>${esc(r.id)}</code><div class="muted">${esc(r.reason)}</div>` },
    ], resp.rules || [], 'No policy rules');
  } catch (err) { toast(err.message); }
}

$('sim-run').addEventListener('click', async () => {
  $('sim-error').textContent = '';
  $('sim-result').textContent = '';
  try {
    const resp = await rpc('SimulatePolicy', {
      session_id: $('sim-session').value, capability_id: $('sim-capability').value,
      force: $('sim-force').checked, envelope_id: $('sim-envelope').value.trim(),
    });
    $('sim-result').textContent = JSON.stringify(resp.verdict, null, 2);
  } catch (err) { $('sim-error').textContent = err.message; }
});

async function loadEvents() {
  try {
    const resp = await rpc('ListEvents', { limit: 80 });
    const events = (resp.events || []).slice().reverse();
    $('events-list').innerHTML = events.map((ev) => `
      <div class="event">
        <span class="topic">${esc(ev.topic)}</span> ${badge(ev.aggregateType + ':' + ev.aggregateId, '')}
        <div class="meta">#${esc(ev.seq)} · ${esc(fmtTime(ev.occurredAt))} · trace ${esc(ev.traceId || '-')}</div>
        <div>${esc(ev.payloadJson || '')}</div>
      </div>`).join('') || '<span class="muted">No events</span>';
  } catch (err) { toast(err.message); }
}

async function loadFootprints() {
  try {
    const resp = await rpc('ListFootprints', { pending_only: true });
    const fp = resp.footprints || [];
    table($('footprints-table'), [
      { label: 'Target', render: (f) => esc(f.target) + `<div class="muted">${esc(f.kind)}</div>` },
      { label: 'Session', render: (f) => `<code>${esc(f.sessionId)}</code>` },
      { label: 'Cleanup', render: (f) => `${esc(f.cleanupCapabilityId)}<div class="muted">${esc(f.cleanupParamsJson)}</div>` },
      { label: 'Action', render: (f) => `<button class="small" onclick="runCleanup('${esc(f.sessionId)}', '${esc(f.cleanupCapabilityId)}', '${esc(f.cleanupParamsJson)}')">Queue cleanup</button>` },
    ], fp, 'No pending footprints');
  } catch (err) { toast(err.message); }
}

window.runCleanup = async (sessionId, capabilityId, paramsJson) => {
  try {
    const params = JSON.parse(paramsJson || '{}');
    const resp = await rpc('CreateTask', {
      session_id: sessionId, capability_id: capabilityId,
      params_json: btoa(JSON.stringify(params)),
      idempotency_key: `cleanup-${Date.now()}-${Math.random()}`,
      trace_id: `cleanup-${Date.now()}`, force: true,
    });
    toast(`cleanup task ${resp.task.taskId} → ${resp.task.state}`);
    await loadFootprints();
  } catch (err) { toast(err.message); }
};

$('artifact-fetch').addEventListener('click', async () => {
  $('artifact-error').textContent = '';
  $('artifact-view').textContent = '';
  try {
    const resp = await rpc('GetArtifact', { artifact_id: $('artifact-id').value.trim() });
    const bytes = Uint8Array.from(atob(resp.data || ''), (c) => c.charCodeAt(0));
    const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    $('artifact-view').textContent = `mime=${resp.mimeType} size=${resp.sizeBytes}\n\n${text.slice(0, 20000)}`;
  } catch (err) { $('artifact-error').textContent = err.message; }
});

async function loadPayloads() {
  try {
    const resp = await rpc('ListPayloads', {});
    table($('payloads-table'), [
      { label: 'Payload', render: (p) => `<code>${esc(p.payloadId)}</code><div class="muted">${esc(p.name)}</div>` },
      { label: 'Implant', render: (p) => `<code>${esc(p.implantUuid)}</code>` },
      { label: 'SHA256', render: (p) => `<code>${esc((p.sha256 || '').slice(0, 16))}…</code>` },
      { label: 'Kill date', render: (p) => esc(fmtTime(p.killDate)) },
    ], resp.payloads || [], 'No payload lineage');
  } catch (err) { toast(err.message); }
}

(async function init() {
  if (state.token) {
    setConn(true);
    $('login-view').classList.add('hidden');
    $('app').classList.remove('hidden');
    try { await refreshAll(); } catch (err) { toast(err.message); }
  } else {
    setConn(false);
  }
})();
