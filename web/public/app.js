const state = {
  token: sessionStorage.getItem('cs_token') || '',
  operator: sessionStorage.getItem('cs_operator') || '',
  sessions: [], listeners: [], leases: [], capabilities: [], approvals: [], envelopes: [],
  payloads: [], builds: [], edges: [], footprints: [], events: [], tasks: [],
  graph: { nodes: [], edges: [] }, policy: { rules: [] },
  buildInfo: { enabled: false, reason: '' }, buildBusy: false,
  selectedSessionId: '', vrfFilter: '', stage: 'matrix', dock: 'console', activeView: 'operations',
  paletteActions: [], paletteIndex: 0, liveTimer: null, pollBusy: false, welcomed: false,
  filePath: '.', fileEntries: [], fileSessionId: '', fileBusy: false,
};

const THEME_KEY = 'cs_theme';
const $ = (id) => document.getElementById(id);
const esc = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const TERMINAL_TASK_RE = /TASK_STATE_(COMMITTED|REJECTED|CANCELLED|INVALIDATED|EXPIRED|FAILED|UNCERTAIN|COMPLETED_AFTER_CANCEL)/;

const ZH_LABELS = Object.freeze({
  ONLINE: '在线', SUSPENDED_OFFLINE: '离线挂起', CLOSED: '已关闭',
  CREATED: '已创建', POLICY_EVAL: '策略评估', PENDING_APPROVAL: '待审批', QUEUED: '排队中',
  DISPATCHED: '已派发', RUNNING: '执行中', RESULT_RECEIVED: '已收到结果', NORMALIZED: '已归一化',
  COMMITTED: '已完成', REJECTED_POLICY: '策略拒绝', REJECTED_HUMAN: '人工驳回',
  INVALIDATED_STALE: '已失效', CANCELLED_LOCAL: '本地取消', EXPIRED_TTL: '已过期',
  PROBING_TARGET: '探测目标状态', UNCERTAIN_MANUAL_CHECK: '待人工确认', CANCEL_REQUESTED: '取消请求中',
  CANCELLED_ON_TARGET: '目标已取消', COMPLETED_AFTER_CANCEL: '取消后完成', FAILED: '失败',
  CANCELLED_PREEMPTED: '被抢占取消', UNCERTAIN_SESSION_LOST: '会话失联（结果未知）',
  UNSPECIFIED: '未指定', ALLOW: '允许', DENY: '拒绝', ALLOW_WITH_WARNING: '允许（警告）',
  REQUIRE_HITL: '需人工审批', HARD_DENY: '硬拒绝', DENY_WITH_ALTERNATIVE: '拒绝并提供替代',
  CONTRACT: '契约检查', ROE: 'RoE 硬约束', OPSEC: 'OPSEC 风险', VELOCITY: '速率限制',
  AT_MOST_ONCE: '至多一次', AT_LEAST_ONCE: '至少一次',
  HUMAN: '人类', AI_AGENT: 'AI 代理', SERVICE: '服务',
  IN_SCOPE: '范围内', OUT_OF_SCOPE: '范围外', DO_NOT_TOUCH: '禁止触碰',
  FREE: '空闲', SHARED_READ: '共享读', EXCLUSIVE_MUTATE: '独占写',
  IDLE: '空闲', THINKING: '思考中', AWAITING_TASK: '等待任务', HUMAN_CLAIM: '人工接管',
  ACTIVE: '生效中', PENDING: '待处理', APPROVED: '已批准', REJECTED: '已驳回',
  INVALIDATED: '已失效', CANCELLED: '已取消', REVOKED: '已撤销', EXPIRED: '已过期',
  PENDING_CLEANUP: '待清理', CLEANED: '已清理',
  HOST: '主机', SESSION: '会话', IDENTITY: '身份', ENDPOINT: '端点', PROCESS: '进程',
  SECRET: '凭据', ARTIFACT: '产物', FOOTPRINT: '足迹', GROUP: '分组',
  NETWORK_NAMESPACE: '网络命名空间', BUSINESS_ASSET: '业务资产', SECURITY_CONTROL: '安全控制',
});

function labelFor(value) {
  const raw = String(value ?? '').trim();
  if (!raw) return '-';
  if (ZH_LABELS[raw]) return ZH_LABELS[raw];
  const short = raw
    .replace(/^TASK_STATE_/, '')
    .replace(/^SESSION_STATE_/, '')
    .replace(/^LEASE_MODE_/, '')
    .replace(/^LEASE_PHASE_/, '')
    .replace(/^POLICY_VERDICT_KIND_/, '')
    .replace(/^POLICY_TRACK_/, '')
    .replace(/^DELIVERY_SEMANTICS_/, '')
    .replace(/^ACTOR_KIND_/, '')
    .replace(/^ENTITY_TYPE_/, '');
  return ZH_LABELS[short] || raw;
}

function applyTheme(theme, persist = false) {
  const next = theme === 'light' ? 'light' : 'dark';
  document.documentElement.dataset.theme = next;
  document.documentElement.style.colorScheme = next;
  document.querySelectorAll('[data-theme-choice]').forEach((button) => {
    button.setAttribute('aria-pressed', String(button.dataset.themeChoice === next));
  });
  if (persist) {
    try { localStorage.setItem(THEME_KEY, next); } catch {}
  }
}

function randId() {
  return crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random()}`;
}

function toBase64Utf8(value) {
  const bytes = new TextEncoder().encode(String(value));
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

function fromBase64Bytes(value) {
  const binary = atob(value || '');
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function fromBase64Utf8(value) {
  if (!value) return '';
  try {
    return new TextDecoder('utf-8', { fatal: false }).decode(fromBase64Bytes(value));
  } catch {
    return String(value);
  }
}

function bytesToBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

function fmtTime(ts) {
  if (!ts) return '-';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  return d.toLocaleString('zh-CN', { hour12: false });
}

function fmtBytes(n) {
  const value = Number(n || 0);
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
  return `${(value / 1024 / 1024).toFixed(1)} MiB`;
}

function toast(message) {
  const el = $('toast');
  el.textContent = message;
  el.classList.remove('hidden');
  clearTimeout(toast._timer);
  toast._timer = setTimeout(() => el.classList.add('hidden'), 4500);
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
    err.status = resp.status;
    throw err;
  }
  return payload;
}

async function webApi(path, { method = 'GET', body } = {}) {
  const headers = {};
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const resp = await fetch(path, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined });
  let payload = {};
  const text = await resp.text();
  if (text) {
    try { payload = JSON.parse(text); } catch { payload = { error: text }; }
  }
  if (!resp.ok) {
    const err = new Error(payload.error || payload.message || `HTTP ${resp.status}`);
    err.status = resp.status;
    err.code = payload.code || String(resp.status);
    throw err;
  }
  return payload;
}

function setConn(ok) {
  const pill = $('conn-status');
  pill.textContent = ok ? `已连接 · ${state.operator || '操作员'}` : '未连接';
  pill.classList.toggle('online', ok);
  $('logout-btn').classList.toggle('hidden', !ok);
}

function badge(text, cls = '') {
  return `<span class="badge ${cls}">${esc(text)}</span>`;
}

function badgeFor(value, cls = '') {
  const raw = String(value ?? '').trim() || '-';
  return `<span class="badge ${cls}" title="${esc(raw)}">${esc(labelFor(raw))}</span>`;
}

function stateClass(value) {
  const v = String(value || '').toUpperCase();
  if (v.includes('REJECT') || v.includes('HARD_DENY') || v.includes('CANCEL') || v.includes('INVALID') || v.includes('UNCERTAIN') || v.includes('FAILED')) return 'bad';
  if (v.includes('PENDING') || v.includes('HITL') || v.includes('REQUIRE') || v.includes('WARN')) return 'warn';
  if (v.includes('COMMIT') || v.includes('ALLOW') || v.includes('ONLINE') || v.includes('VERIFIED') || v.includes('ACTIVE') || v === 'APPROVED') return 'ok';
  return '';
}

function table(el, columns, rows, empty = '暂无数据') {
  if (!el) return;
  if (!rows || rows.length === 0) {
    el.innerHTML = `<tbody><tr><td class="muted">${esc(empty)}</td></tr></tbody>`;
    return;
  }
  const head = `<thead><tr>${columns.map((c) => `<th>${esc(c.label)}</th>`).join('')}</tr></thead>`;
  const body = rows.map((row) => `<tr>${columns.map((c) => `<td>${c.render(row)}</td>`).join('')}</tr>`).join('');
  el.innerHTML = head + `<tbody>${body}</tbody>`;
}

function appendConsole(text, cls = '') {
  const out = $('console-output');
  if (!out) return;
  const line = document.createElement('div');
  line.className = `console-line ${cls}`;
  line.textContent = text;
  out.appendChild(line);
  while (out.childNodes.length > 320) out.removeChild(out.firstChild);
  out.scrollTop = out.scrollHeight;
}

function clearSessionAndReload() {
  state.token = '';
  try { sessionStorage.removeItem('cs_token'); sessionStorage.removeItem('cs_operator'); } catch {}
  location.reload();
}

async function login(token, name) {
  const resp = await rpc('Login', { token, client_name: name });
  state.token = resp.accessToken;
  state.operator = name || '操作员';
  try {
    sessionStorage.setItem('cs_token', state.token);
    sessionStorage.setItem('cs_operator', state.operator);
  } catch {}
  $('login-error').textContent = '';
  await enterApp();
}

async function enterApp() {
  $('login-view').classList.add('hidden');
  $('app').classList.remove('hidden');
  $('vrf-wrap').classList.remove('hidden');
  setConn(true);
  if (!state.welcomed) {
    state.welcomed = true;
    appendConsole('CyberStrike 控制台已就绪。输入 help 查看命令；先创建/选择会话，再用 whoami、ls、run 等命令操作。', 'muted');
  }
  await refreshAll();
  startLivePolling();
}

function startLivePolling() {
  if (state.liveTimer) return;
  state.liveTimer = setInterval(() => {
    if (state.token && document.visibilityState === 'visible') refreshLive();
  }, 5000);
}

function ensureSelectedSession() {
  if (state.selectedSessionId && state.sessions.some((s) => s.sessionId === state.selectedSessionId)) return;
  const preferred = state.sessions.find((s) => s.state === 'ONLINE') || state.sessions[0];
  state.selectedSessionId = preferred ? preferred.sessionId : '';
}

function selectedSession() {
  return state.sessions.find((s) => s.sessionId === state.selectedSessionId) || null;
}

function findSessionByRef(ref) {
  const value = String(ref || '').trim().toLowerCase();
  if (!value) return null;
  const exact = state.sessions.find((s) => s.sessionId.toLowerCase() === value);
  if (exact) return exact;
  const host = state.sessions.find((s) => String(s.hostname || '').toLowerCase() === value);
  if (host) return host;
  const matches = state.sessions.filter((s) => s.sessionId.toLowerCase().startsWith(value) ||
    String(s.hostname || '').toLowerCase().includes(value));
  if (matches.length === 1) return matches[0];
  if (matches.length > 1) throw new Error(`匹配到 ${matches.length} 个会话，请输入更完整的会话 ID 或主机名`);
  return null;
}

function findLease(sessionId) {
  return state.leases.find((l) => l.sessionId === sessionId && l.lockMode && l.lockMode !== 'LEASE_MODE_FREE') || null;
}

function leaseTokenForActor(lease) {
  if (!lease) return '';
  if (lease.lockMode === 'LEASE_MODE_EXCLUSIVE_MUTATE' && lease.holderId === state.operator) return lease.fencingToken || '';
  if (lease.lockMode === 'LEASE_MODE_SHARED_READ') {
    const holder = (lease.holders || []).find((h) => h.holderId === state.operator);
    if (holder) return holder.fencingToken || '';
  }
  return '';
}

// ---------------------------------------------------------------------------
// Data loaders; each loader updates state and its current view.
// ---------------------------------------------------------------------------

async function loadListeners() {
  const resp = await rpc('ListListeners', {});
  state.listeners = resp.listeners || [];
  renderListeners();
  renderRoeSummary();
  renderVrfOptions();
  renderBuildInfo();
}

async function loadSessions() {
  const resp = await rpc('ListSessions', {});
  state.sessions = resp.sessions || [];
  ensureSelectedSession();
  renderVrfOptions();
  renderRoeSummary();
  renderSessionViews();
}

async function loadLeases() {
  const resp = await rpc('ListLeases', {});
  state.leases = resp.leases || [];
  renderLeases();
  renderSessionViews();
  renderDrawerGovernance();
}

async function loadCapabilities() {
  const resp = await rpc('ListCapabilities', {});
  state.capabilities = resp.capabilities || [];
  renderCapabilities();
  fillCapabilitySelect();
}

async function loadApprovals() {
  const includeDecided = $('approvals-all') ? $('approvals-all').checked : false;
  const resp = await rpc('ListApprovals', { include_decided: includeDecided });
  state.approvals = resp.approvals || [];
  renderApprovals();
  renderDrawerGovernance();
}

async function loadEnvelopes() {
  const resp = await rpc('ListEnvelopes', {});
  state.envelopes = resp.envelopes || [];
  renderEnvelopes();
  renderDrawerGovernance();
}

async function loadPayloads() {
  const resp = await rpc('ListPayloads', {});
  state.payloads = resp.payloads || [];
  renderPayloads();
}

async function loadBuilds() {
  const resp = await webApi('/api/web/builds');
  state.builds = resp.builds || [];
  renderBuilds();
}

async function loadBuildInfo() {
  const resp = await webApi('/api/web/build/info');
  state.buildInfo = resp || { enabled: false, reason: '' };
  renderBuildInfo();
}

async function loadEdges() {
  const resp = await rpc('ListEdgeNodes', {});
  state.edges = resp.nodes || [];
  renderEdges();
}

async function loadFootprints() {
  const resp = await rpc('ListFootprints', { pending_only: true });
  state.footprints = resp.footprints || [];
  renderFootprints();
}

async function loadEvents() {
  const resp = await rpc('ListEvents', { limit: 80 });
  state.events = resp.events || [];
  renderEvents();
}

async function loadTasks() {
  const resp = await rpc('ListTasks', { limit: 50 });
  state.tasks = resp.tasks || [];
  renderTasks();
}

async function loadPolicy() {
  state.policy = await rpc('ListPolicyRules', {});
  renderPolicy();
}

async function loadWorldGraph() {
  const body = state.vrfFilter ? { vrf_id: state.vrfFilter } : {};
  state.graph = await rpc('GetWorldGraph', body);
  renderGraph();
}

async function loadRecentTasks() {
  try { await loadTasks(); } catch (err) { toast(err.message); }
}

async function refreshEvents() { try { await loadEvents(); } catch (err) { toast(err.message); } }
async function refreshLeases() { try { await loadLeases(); } catch (err) { toast(err.message); } }
async function refreshEnvelopes() { try { await loadEnvelopes(); } catch (err) { toast(err.message); } }
async function refreshPayloads() { try { await loadPayloads(); } catch (err) { toast(err.message); } }
async function refreshFootprints() { try { await loadFootprints(); } catch (err) { toast(err.message); } }

async function refreshView(view) {
  try {
    if (view === 'payloads' || view === 'infrastructure') {
      await Promise.all([loadListeners(), loadBuilds(), loadBuildInfo(), loadEdges(), loadPayloads()]);
    } else if (view === 'governance') {
      await Promise.all([loadApprovals(), loadEnvelopes(), loadLeases(), loadPolicy(), loadSessions(), loadCapabilities()]);
    } else if (view === 'vault') {
      await Promise.all([loadPayloads(), loadCapabilities()]);
    } else if (view === 'audit') {
      await Promise.all([loadEvents(), loadFootprints()]);
    } else {
      await Promise.all([loadListeners(), loadSessions(), loadLeases(), loadCapabilities(), loadTasks(), loadEvents(), loadWorldGraph()]);
    }
    renderAll();
  } catch (err) {
    toast(`刷新失败：${err.message}`);
  }
}

async function refreshAll() {
  const loaders = [loadListeners, loadSessions, loadLeases, loadCapabilities, loadApprovals, loadEnvelopes,
    loadPayloads, loadBuilds, loadBuildInfo, loadEdges, loadFootprints, loadEvents, loadTasks, loadWorldGraph, loadPolicy];
  const results = await Promise.allSettled(loaders.map((fn) => fn()));
  renderAll();
  const errors = results.filter((r) => r.status === 'rejected').map((r) => r.reason);
  const unauth = errors.find((e) => e && (e.code === 'unauthenticated' || e.status === 401));
  if (unauth) {
    clearSessionAndReload();
    return;
  }
  if (errors.length > 0) toast(`部分数据加载失败：${errors[0].message}`);
}

async function refreshLive() {
  if (state.pollBusy || !state.token) return;
  state.pollBusy = true;
  try {
    const results = await Promise.allSettled([loadSessions(), loadLeases(), loadListeners(), loadTasks(),
      loadEvents(), loadApprovals(), loadEnvelopes()]);
    const unauth = results.find((r) => r.status === 'rejected' && r.reason && (r.reason.code === 'unauthenticated' || r.reason.status === 401));
    if (unauth) { clearSessionAndReload(); return; }
    renderVrfOptions();
    renderRoeSummary();
    renderDrawerGovernance();
    if (!$('palette').classList.contains('hidden')) renderPalette();
  } finally {
    state.pollBusy = false;
  }
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------

function renderAll() {
  renderVrfOptions();
  renderRoeSummary();
  renderSessionViews();
  renderDockTarget();
  renderListeners();
  renderBuildInfo();
  renderBuilds();
  renderPayloads();
  renderEdges();
  renderCapabilities();
  fillCapabilitySelect();
  renderApprovals();
  renderEnvelopes();
  renderLeases();
  renderPolicy();
  renderTasks();
  renderEvents();
  renderFootprints();
  renderDrawerGovernance();
  if (!$('palette').classList.contains('hidden')) renderPalette();
}

function renderRoeSummary() {
  const cidrs = [...new Set(state.listeners.flatMap((l) => l.allowedCidrs || []))];
  const el = $('roe-summary');
  if (!cidrs.length) {
    el.textContent = 'RoE：未配置';
    el.title = '尚未创建带 RoE 范围的监听器';
    return;
  }
  el.textContent = `RoE：${cidrs.length} 个允许范围`;
  el.title = cidrs.join(', ');
}

function renderVrfOptions() {
  const select = $('vrf-filter');
  if (!select) return;
  const vrfs = [...new Set([...state.sessions.map((s) => s.vrfId), ...state.listeners.map((l) => l.vrfId)].filter(Boolean))].sort();
  const prev = state.vrfFilter;
  select.innerHTML = '<option value="">全部 VRF</option>' + vrfs.map((v) => `<option value="${esc(v)}">${esc(v)}</option>`).join('');
  if (prev && vrfs.includes(prev)) select.value = prev;
  else if (prev) { state.vrfFilter = ''; select.value = ''; }
}

function sessionFilterTerm() {
  return ($('session-filter') ? $('session-filter').value : '').trim().toLowerCase();
}

function baseSessionsForVrf() {
  return state.sessions.filter((s) => !state.vrfFilter || s.vrfId === state.vrfFilter);
}

function sessionMatchesTerm(s, term) {
  if (!term) return true;
  return [s.sessionId, s.hostname, s.username, s.vrfId, s.osBuild, s.arch, s.implantUuid]
    .some((v) => String(v || '').toLowerCase().includes(term));
}

function visibleSessions() {
  const term = sessionFilterTerm();
  return baseSessionsForVrf().filter((s) => sessionMatchesTerm(s, term))
    .slice().sort((a, b) => {
      const ao = a.state === 'ONLINE' ? 0 : 1;
      const bo = b.state === 'ONLINE' ? 0 : 1;
      if (ao !== bo) return ao - bo;
      return String(a.hostname || a.sessionId).localeCompare(String(b.hostname || b.sessionId));
    });
}

function leaseSummary(lease) {
  if (!lease) return '';
  return `${labelFor(lease.lockMode)} · 持有者 ${lease.holderId || '未知'} · 令牌 ${lease.fencingToken || '-'}`;
}

function renderSessionTree() {
  const tree = $('session-tree');
  if (!tree) return;
  const base = baseSessionsForVrf();
  const byId = new Map(base.map((s) => [s.sessionId, s]));
  const children = new Map();
  const roots = [];
  for (const s of base) {
    if (s.parentSessionId && byId.has(s.parentSessionId)) {
      if (!children.has(s.parentSessionId)) children.set(s.parentSessionId, []);
      children.get(s.parentSessionId).push(s);
    } else {
      roots.push(s);
    }
  }
  const bySort = (a, b) => {
    const ao = a.state === 'ONLINE' ? 0 : 1, bo = b.state === 'ONLINE' ? 0 : 1;
    if (ao !== bo) return ao - bo;
    return String(a.hostname || a.sessionId).localeCompare(String(b.hostname || b.sessionId));
  };
  roots.sort(bySort);
  for (const list of children.values()) list.sort(bySort);
  const term = sessionFilterTerm();
  let allowed = null;
  if (term) {
    allowed = new Set();
    for (const s of base) {
      if (!sessionMatchesTerm(s, term)) continue;
      let cur = s;
      while (cur) {
        allowed.add(cur.sessionId);
        cur = cur.parentSessionId ? byId.get(cur.parentSessionId) : null;
      }
    }
  }
  const parts = [];
  const walk = (s, depth) => {
    if (allowed && !allowed.has(s.sessionId)) return;
    const lease = findLease(s.sessionId);
    const selected = s.sessionId === state.selectedSessionId;
    const title = lease ? esc(leaseSummary(lease)) : '';
    parts.push(`<button class="tree-row ${selected ? 'selected' : ''}" style="--depth:${depth}" data-session="${esc(s.sessionId)}" onclick="selectSession('${esc(s.sessionId)}')" title="${title}">
      <span class="state-dot ${stateClass(s.state)}"></span>
      <span class="tree-main"><span class="tree-title">${esc(s.hostname || s.sessionId.slice(-8))}</span><span class="tree-sub">${esc(s.username || '-')} · ${esc(s.vrfId || '-')}</span></span>
      <span class="tree-right">${lease ? '<span class="lock-badge">锁</span>' : ''}<span class="tree-sub">${esc(s.sleepSec ?? '-')}s</span></span>
    </button>`);
    for (const c of (children.get(s.sessionId) || [])) walk(c, depth + 1);
  };
  roots.forEach((r) => walk(r, 0));
  tree.innerHTML = parts.join('') || '<div class="empty-state">没有匹配的会话</div>';
  $('session-count').textContent = `${base.length} 个 · ${base.filter((s) => s.state === 'ONLINE').length} 在线`;
}

function renderSessionsTable() {
  const rows = visibleSessions();
  table($('sessions-table'), [
    { label: '会话 / 主机', render: (s) => `<strong>${esc(s.hostname || '-')}</strong><div class="muted"><code>${esc(s.sessionId)}</code></div>` },
    { label: '用户', render: (s) => esc(s.username || '-') },
    { label: '状态', render: (s) => badgeFor(s.state, stateClass(s.state)) },
    { label: 'VRF', render: (s) => esc(s.vrfId || '-') },
    { label: 'IP 地址', render: (s) => esc((s.ips || []).join(', ') || '-') },
    { label: '休眠', render: (s) => `${esc(s.sleepSec ?? '-')}s / ${esc(s.jitterPct ?? '-')}%` },
    { label: '最近在线', render: (s) => esc(fmtTime(s.lastSeenAt)) },
    { label: '操作', render: (s) => `<button class="small" onclick="selectSession('${esc(s.sessionId)}')">选中</button> <button class="small" onclick="focusConsole('${esc(s.sessionId)}')">控制台</button>` },
  ], rows, '暂无在线会话');
  const meta = $('stage-meta');
  if (meta) meta.textContent = `${rows.length} 个会话 · ${rows.filter((s) => s.state === 'ONLINE').length} 在线`;
}

function renderGraph() {
  const graph = state.graph || {};
  const nodes = graph.nodes || [];
  const edges = graph.edges || [];
  $('graph-meta').textContent = `版本 ${graph.worldVersion || 0} · ${nodes.length} 个节点 · ${edges.length} 条边`;
  const svg = $('graph-canvas');
  svg.innerHTML = '';
  if (nodes.length === 0) {
    const text = document.createElementNS('http://www.w3.org/2000/svg', 'text');
    text.setAttribute('x', '20'); text.setAttribute('y', '30');
    text.textContent = '暂无可视化图谱节点';
    svg.appendChild(text);
    return;
  }
  const width = 640, height = 360, cx = width / 2, cy = height / 2;
  const radius = Math.min(width, height) * 0.36;
  const shown = nodes.slice(0, 40);
  const positions = new Map();
  shown.forEach((n, i) => {
    const angle = (2 * Math.PI * i) / shown.length;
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
  shown.forEach((n) => {
    const pos = positions.get(n.entityId);
    if (!pos) return;
    const circle = document.createElementNS(ns, 'circle');
    circle.setAttribute('cx', pos.x); circle.setAttribute('cy', pos.y); circle.setAttribute('r', 7);
    const title = document.createElementNS(ns, 'title');
    title.textContent = `${labelFor(n.entityType)} ${n.entityId}\nRoE：${labelFor(n.roeScope)} · 诱骗评分：${n.deceptionScore}`;
    circle.appendChild(title);
    svg.appendChild(circle);
    const text = document.createElementNS(ns, 'text');
    text.setAttribute('x', pos.x + 10); text.setAttribute('y', pos.y + 3);
    text.textContent = labelFor(n.entityType);
    svg.appendChild(text);
  });
}

function renderInspector() {
  const s = selectedSession();
  const empty = $('entity-empty'), detail = $('entity-detail');
  if (!empty || !detail) return;
  if (!s) {
    empty.classList.remove('hidden');
    detail.classList.add('hidden');
    detail.innerHTML = '';
    return;
  }
  empty.classList.add('hidden');
  detail.classList.remove('hidden');
  const lease = findLease(s.sessionId);
  const parent = s.parentSessionId ? state.sessions.find((x) => x.sessionId === s.parentSessionId) : null;
  const ipList = (s.ips || []).join(', ') || '-';
  detail.innerHTML = `
    <div class="entity-head">
      <div><h3>${esc(s.hostname || '未知主机')}</h3><div class="muted"><code>${esc(s.sessionId)}</code></div></div>
      ${badgeFor(s.state, stateClass(s.state))}
    </div>
    <dl class="kv-grid">
      <dt>用户</dt><dd>${esc(s.username || '-')}</dd>
      <dt>VRF</dt><dd>${esc(s.vrfId || '-')}</dd>
      <dt>IP 地址</dt><dd>${esc(ipList)}</dd>
      <dt>系统</dt><dd>${esc(s.osBuild || '-')} · ${esc(s.arch || '-')}</dd>
      <dt>休眠</dt><dd>${esc(s.sleepSec ?? '-')}s · 抖动 ${esc(s.jitterPct ?? '-')}%</dd>
      <dt>最近在线</dt><dd>${esc(fmtTime(s.lastSeenAt))}</dd>
      <dt>父会话</dt><dd>${parent ? esc(parent.hostname || parent.sessionId.slice(-8)) : '-'}</dd>
      <dt>植入体</dt><dd><code>${esc(s.implantUuid || '-')}</code></dd>
      <dt>租约</dt><dd>${lease ? esc(leaseSummary(lease)) : '无活跃租约'}</dd>
    </dl>
    <div class="action-grid">
      <button class="primary" type="button" onclick="focusConsole()">在控制台操作</button>
      <button type="button" onclick="claimSelectedSession()">独占接管 10 分钟</button>
      <button type="button" onclick="releaseSelectedLease()">释放我的租约</button>
      <button type="button" onclick="cancelSelectedTasks(false)">取消活动任务</button>
      <button type="button" onclick="cancelSelectedTasks(true)">级联取消任务</button>
      <button type="button" onclick="copySessionId()">复制会话 ID</button>
      <button class="danger" type="button" onclick="closeSelectedSession()">关闭会话</button>
      <button class="danger" type="button" onclick="revokeSelectedImplant()">吊销植入体</button>
    </div>
    <p class="hint">独占接管后，本浏览器创建的任务会自动携带栅栏令牌；其他操作员的提交会被服务端拒绝。</p>
  `;
}

function renderDockTarget() {
  const s = selectedSession();
  const el = $('console-target');
  if (el) el.textContent = s ? `目标会话：${s.hostname || s.sessionId.slice(-8)}` : '未选择会话';
}

function renderDrawerGovernance() {
  const body = $('drawer-governance-body');
  if (!body) return;
  const pending = state.approvals.filter((a) => a.state === 'PENDING');
  const activeEnvelopes = state.envelopes.filter((e) => e.status === 'ACTIVE');
  const activeLeases = state.leases.filter((l) => l.lockMode && l.lockMode !== 'LEASE_MODE_FREE');
  const cards = [];
  cards.push(`<div class="governance-card"><strong>待审批：${pending.length}</strong>${pending.slice(0, 2).map((a) => `<div>${esc(a.capabilityId)} · <code>${esc(a.taskId)}</code></div>`).join('') || '<span class="muted">当前没有待审批任务</span>'}</div>`);
  cards.push(`<div class="governance-card"><strong>生效中的战术包络：${activeEnvelopes.length}</strong>${activeEnvelopes.slice(0, 2).map((e) => `<div>${esc(e.vrfId)} · 剩余风险预算 ${esc(e.riskBudget)}</div>`).join('') || '<span class="muted">当前没有生效包络</span>'}</div>`);
  cards.push(`<div class="governance-card"><strong>活动租约：${activeLeases.length}</strong>${activeLeases.slice(0, 3).map((l) => `<div>${esc(l.sessionId.slice(-8))} · ${esc(labelFor(l.lockMode))} · ${esc(l.holderId || '-')}</div>`).join('') || '<span class="muted">当前没有活动租约</span>'}</div>`);
  cards.push('<button class="small" type="button" onclick="switchView(\'governance\')">进入治理与审批</button>');
  body.innerHTML = cards.join('');
  body.classList.remove('empty-state');
}

function renderListeners() {
  const columns = [
    { label: '名称', render: (l) => `<strong>${esc(l.name)}</strong><div class="muted"><code>${esc(l.listenerId)}</code></div>` },
    { label: '上线地址', render: (l) => `<code>${esc(l.url)}</code>` },
    { label: 'VRF', render: (l) => esc(l.vrfId) },
    { label: 'RoE 范围', render: (l) => esc((l.allowedCidrs || []).join(', ') || '-') },
    { label: '状态', render: (l) => badgeFor(l.status, stateClass(l.status)) },
  ];
  table($('listeners-table'), [...columns, { label: '操作', render: (l) => `<button class="small" onclick="prefillBuild('${esc(l.listenerId)}')">用于载荷</button>` }], state.listeners, '暂无监听器，请先在左侧创建');
  table($('infra-listeners-table'), columns, state.listeners, '暂无监听器');
  const select = $('build-listener');
  if (!select) return;
  const prev = select.value;
  const active = state.listeners.filter((l) => l.status === 'ACTIVE');
  select.innerHTML = active.length
    ? active.map((l) => `<option value="${esc(l.listenerId)}">${esc(l.name)} · ${esc(l.url)}</option>`).join('')
    : '<option value="">请先创建监听器</option>';
  if (prev && active.some((l) => l.listenerId === prev)) select.value = prev;
}

function renderBuildInfo() {
  const info = $('build-info'), btn = $('build-submit');
  if (!info || !btn) return;
  const hasListener = state.listeners.some((l) => l.status === 'ACTIVE');
  if (!state.buildInfo.enabled) {
    info.className = 'hint error';
    info.textContent = state.buildInfo.reason || 'Web 载荷构建未启用。';
  } else if (!hasListener) {
    info.className = 'hint';
    info.textContent = 'Web 载荷构建已启用。请先创建一个启用中的监听器。';
  } else {
    info.className = 'hint';
    info.textContent = `Web 载荷构建已启用（Go 工具链可用，单次构建超时 ${state.buildInfo.timeoutSeconds || 180} 秒）。`;
  }
  btn.disabled = state.buildBusy || !state.buildInfo.enabled || !hasListener;
}

function renderBuilds() {
  table($('builds-table'), [
    { label: '载荷名称', render: (b) => `<strong>${esc(b.name)}</strong><div class="muted"><code>${esc(b.buildId)}</code></div>` },
    { label: '目标', render: (b) => `${esc(b.goos)}/${esc(b.goarch)}${b.ghost ? ' · Ghost' : ''}` },
    { label: '监听器', render: (b) => `<code>${esc(b.listenerId)}</code>` },
    { label: '大小', render: (b) => esc(fmtBytes(b.sizeBytes)) },
    { label: 'SHA-256', render: (b) => `<code title="${esc(b.sha256)}">${esc(String(b.sha256 || '').slice(0, 16))}…</code>` },
    { label: '创建时间', render: (b) => esc(fmtTime(b.createdAt)) },
    { label: '操作', render: (b) => `<button class="small primary" onclick="downloadBuild('${esc(b.buildId)}')">下载</button>` },
  ], state.builds, '暂无浏览器构建记录');
}

function showBuildMessage(message, isError) {
  const el = $('build-result');
  if (!el) return;
  el.classList.remove('hidden');
  el.className = `build-result${isError ? ' error' : ''}`;
  el.textContent = message;
}

function showBuildResult(build) {
  const el = $('build-result');
  if (!el) return;
  el.classList.remove('hidden');
  el.className = 'build-result';
  el.innerHTML = `<strong>载荷已生成：${esc(build.name)}</strong>
    <div>目标：${esc(build.goos)}/${esc(build.goarch)}${build.ghost ? ' · Ghost' : ''} · 大小：${esc(fmtBytes(build.sizeBytes))}</div>
    <div>植入体：<code>${esc(build.implantUuid)}</code></div>
    <div>SHA-256：<code>${esc(build.sha256)}</code></div>
    <div class="build-actions"><button class="primary" type="button" onclick="downloadBuild('${esc(build.buildId)}')">下载载荷</button><span class="muted">已自动触发一次下载；如被浏览器拦截，请点击按钮。</span></div>`;
}

async function downloadBuild(buildId) {
  const build = state.builds.find((b) => b.buildId === buildId);
  let resp;
  try {
    const headers = {};
    if (state.token) headers.Authorization = `Bearer ${state.token}`;
    resp = await fetch(`/api/web/builds/${encodeURIComponent(buildId)}/download`, { headers });
  } catch (err) {
    toast(`下载失败：${err.message}`);
    return;
  }
  if (!resp.ok) {
    let message = `HTTP ${resp.status}`;
    try { const data = await resp.json(); message = data.error || message; } catch {}
    toast(`下载失败：${message}`);
    return;
  }
  const blob = await resp.blob();
  let filename = build ? build.name : 'payload.bin';
  const disposition = resp.headers.get('Content-Disposition') || '';
  const match = /filename="([^"]+)"/.exec(disposition);
  if (match) filename = match[1];
  else if (build && build.goos === 'windows' && !filename.toLowerCase().endsWith('.exe')) filename += '.exe';
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

function renderPayloads() {
  table($('payloads-table'), [
    { label: '载荷', render: (p) => `<code>${esc(p.payloadId)}</code><div class="muted">${esc(p.name || '')}</div>` },
    { label: '植入体', render: (p) => `<code>${esc(p.implantUuid)}</code>` },
    { label: 'SHA-256', render: (p) => `<code title="${esc(p.sha256)}">${esc(String(p.sha256 || '').slice(0, 16))}…</code>` },
    { label: '失效时间', render: (p) => esc(fmtTime(p.killDate)) },
    { label: '创建时间', render: (p) => esc(fmtTime(p.createdAt)) },
  ], state.payloads, '暂无载荷血缘');
}

function renderEdges() {
  table($('infra-edges-table'), [
    { label: '名称', render: (n) => `<strong>${esc(n.name)}</strong><div class="muted"><code>${esc(n.edgeId)}</code></div>` },
    { label: '主机', render: (n) => esc(n.host || '-') },
    { label: '状态', render: (n) => badgeFor(n.status, stateClass(n.status)) },
    { label: '最近在线', render: (n) => esc(fmtTime(n.lastSeenAt)) },
  ], state.edges, '暂无边缘节点');
}

function renderCapabilities() {
  table($('capabilities-table'), [
    { label: '能力 ID', render: (c) => `<code>${esc(c.id)}</code>` },
    { label: '版本', render: (c) => esc(c.version || '-') },
    { label: '噪声等级', render: (c) => `L${esc(c.noiseTier ?? 0)}` },
    { label: '投递语义', render: (c) => esc(labelFor(c.delivery || 'UNSPECIFIED')) },
    { label: '说明', render: (c) => esc(c.summary || '-') },
    { label: '操作', render: (c) => `<button class="small" onclick="runCapabilityByIndex(${state.capabilities.indexOf(c)})">在控制台运行</button>` },
  ], state.capabilities, '暂无能力');
}

function renderApprovals() {
  table($('approvals-table'), [
    { label: '任务', render: (a) => `<code>${esc(a.taskId)}</code><div class="muted">${esc(a.sessionId)}</div>` },
    { label: '能力', render: (a) => esc(a.capabilityId) },
    { label: '状态', render: (a) => badgeFor(a.state, stateClass(a.state)) },
    { label: '申请时间', render: (a) => `${esc(fmtTime(a.requestedAt))}<div class="muted">${esc(a.requestedBy)}</div>` },
    { label: '原因', render: (a) => esc(a.reason || '-') },
    { label: '操作', render: (a) => a.state === 'PENDING'
        ? `<button class="small primary" onclick="decideApproval('${esc(a.taskId)}', true)">批准</button> <button class="small" onclick="decideApproval('${esc(a.taskId)}', false)">驳回</button>`
        : esc(a.decidedBy || '-') },
  ], state.approvals, '暂无待审批项');
}

function renderEnvelopes() {
  table($('envelopes-table'), [
    { label: '包络', render: (e) => `<code>${esc(e.envelopeId)}</code><div class="muted">${esc(e.vrfId)}</div>` },
    { label: '状态', render: (e) => badgeFor(e.status, stateClass(e.status)) },
    { label: '范围', render: (e) => `${esc((e.capabilityIds || []).join(', ') || '任意能力')}<div class="muted">${esc((e.intentTags || []).join(', '))}</div>` },
    { label: '最大噪声', render: (e) => `L${esc(e.maxNoiseTier ?? 0)}` },
    { label: '风险预算', render: (e) => `${esc(e.riskSpent ?? 0)}/${esc(e.riskBudget ?? 0)}` },
    { label: '过期时间', render: (e) => esc(fmtTime(e.expiresAt)) },
    { label: '操作', render: (e) => e.status === 'ACTIVE' ? `<button class="small" onclick="revokeEnvelope('${esc(e.envelopeId)}')">撤销</button>` : '' },
  ], state.envelopes, '暂无包络');
}

function renderLeases() {
  table($('leases-table'), [
    { label: '会话', render: (l) => `<code>${esc(l.sessionId)}</code><div class="muted">更新于 ${esc(fmtTime(l.updatedAt))}</div>` },
    { label: '模式', render: (l) => badgeFor(l.lockMode || '-', stateClass(l.lockMode)) },
    { label: '持有者', render: (l) => `${esc(l.holderId || '-')}<div class="muted">${esc(l.holderKind ? labelFor(l.holderKind) : '未知')} · 优先级 ${esc(l.holderPriority ?? '-')}</div>` },
    { label: '栅栏令牌', render: (l) => `<code>${esc(l.fencingToken ?? '-')}</code>` },
    { label: '阶段', render: (l) => esc(labelFor(l.leasePhase || '-')) },
    { label: '过期时间', render: (l) => esc(fmtTime(l.expiresAt)) },
    { label: '操作', render: (l) => {
        if (!l.lockMode || l.lockMode === 'LEASE_MODE_FREE') return '';
        const token = leaseTokenForActor(l);
        return token ? `<button class="small" onclick="releaseLease('${esc(l.sessionId)}', ${Number(token)})">释放</button>` : '<span class="muted">非本人持有</span>';
      } },
  ], state.leases, '暂无租约');
}

function renderPolicy() {
  const policy = state.policy || {};
  $('policy-meta').textContent = `${policy.policyVersion || '-'} · ${policy.roeVersion || '-'}`;
  table($('policy-table'), [
    { label: '优先级', render: (r) => esc(r.priority) },
    { label: '轨道', render: (r) => esc(labelFor(r.track)) },
    { label: '动作', render: (r) => badgeFor(r.action, stateClass(r.action)) },
    { label: '规则', render: (r) => `<code>${esc(r.id)}</code><div class="muted">${esc(r.reason)}</div>` },
  ], policy.rules || [], '暂无策略规则');
}

function renderTasks() {
  table($('tasks-table'), [
    { label: '任务', render: (t) => `<code>${esc(t.taskId)}</code><div class="muted">${esc(t.sessionId || '')}</div>` },
    { label: '能力', render: (t) => esc(t.capabilityId) },
    { label: '状态', render: (t) => badgeFor(t.state, stateClass(t.state)) },
    { label: '操作', render: (t) => `<button class="small" onclick="consoleShowTask('${esc(t.taskId)}')">查看</button>${TERMINAL_TASK_RE.test(t.state) ? '' : ` <button class="small" onclick="cancelTask('${esc(t.taskId)}')">取消</button>`}` },
  ], state.tasks, '暂无任务');
}

function renderEvents() {
  const events = (state.events || []).slice().reverse();
  const html = events.map((ev) => {
    let payload = fromBase64Utf8(ev.payloadJson);
    try { payload = JSON.stringify(JSON.parse(payload)); } catch {}
    return `<div class="event">
      <span class="topic">${esc(ev.topic)}</span> ${badge(`${ev.aggregateType || '-'}:${ev.aggregateId || '-'}`, '')}
      <div class="meta">#${esc(ev.seq)} · ${esc(fmtTime(ev.occurredAt))} · 追踪 ${esc(ev.traceId || '-')}</div>
      <div>${esc(payload.slice(0, 600))}</div>
    </div>`;
  }).join('') || '<span class="muted">暂无事件</span>';
  if ($('events-list')) $('events-list').innerHTML = html;
  if ($('audit-events-list')) $('audit-events-list').innerHTML = html;
}

function renderFootprints() {
  table($('footprints-table'), [
    { label: '目标', render: (f) => esc(f.target) + `<div class="muted">${esc(f.kind || '')}</div>` },
    { label: '会话', render: (f) => `<code>${esc(f.sessionId)}</code>` },
    { label: '清理能力', render: (f) => `${esc(f.cleanupCapabilityId)}<div class="muted">${esc(f.cleanupParamsJson || '')}</div>` },
    { label: '操作', render: (f) => {
        const index = state.footprints.indexOf(f);
        return `<button class="small" onclick="runCleanupByIndex(${index})">加入清理队列</button>`;
      } },
  ], state.footprints, '暂无待清理足迹');
}

function fillCapabilitySelect() {
  const select = $('sim-capability');
  if (!select) return;
  const prev = select.value;
  select.innerHTML = state.capabilities.map((c) => `<option value="${esc(c.id)}">${esc(c.id)}@${esc(c.version)} · L${esc(c.noiseTier ?? 0)}</option>`).join('') || '<option value="">暂无能力</option>';
  if (prev && state.capabilities.some((c) => c.id === prev)) select.value = prev;
}

function fillSessionSelects() {
  const select = $('sim-session');
  if (!select) return;
  const prev = select.value || state.selectedSessionId;
  select.innerHTML = state.sessions.map((s) => `<option value="${esc(s.sessionId)}">${esc((s.hostname || s.sessionId.slice(-8)) + ' · ' + (s.vrfId || '') + ' · ' + labelFor(s.state))}</option>`).join('') || '<option value="">暂无会话</option>';
  if (prev && state.sessions.some((s) => s.sessionId === prev)) select.value = prev;
}

function renderSessionViews() {
  renderVrfOptions();
  renderSessionTree();
  renderSessionsTable();
  renderInspector();
  renderDockTarget();
  fillSessionSelects();
}

// ---------------------------------------------------------------------------
// Navigation and interactions
// ---------------------------------------------------------------------------

function switchView(view) {
  state.activeView = view;
  document.querySelectorAll('.rail-btn').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
  document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${view}`));
}

function switchStage(stage) {
  state.stage = stage;
  document.querySelectorAll('.stage-tabs button[data-stage]').forEach((b) => b.classList.toggle('active', b.dataset.stage === stage));
  document.querySelectorAll('.stage-panel').forEach((p) => p.classList.toggle('active', p.id === `stage-${stage}`));
  if (stage === 'graph') renderGraph();
}

function switchDock(dock) {
  state.dock = dock;
  const grid = $('operations-grid');
  if (grid) grid.classList.remove('dock-collapsed');
  const collapse = $('dock-collapse');
  if (collapse) collapse.textContent = '收起';
  document.querySelectorAll('.dock-tabs button[data-dock]').forEach((b) => b.classList.toggle('active', b.dataset.dock === dock));
  document.querySelectorAll('.dock-panel').forEach((p) => p.classList.toggle('active', p.id === `dock-${dock}`));
}

function switchDrawer(drawer) {
  document.querySelectorAll('.drawer-tabs button[data-drawer]').forEach((b) => b.classList.toggle('active', b.dataset.drawer === drawer));
  document.querySelectorAll('.drawer-panel').forEach((p) => p.classList.toggle('active', p.id === `drawer-${drawer}`));
  if (drawer === 'files') {
    const s = selectedSession();
    if (!s) { setFileStatus('请先从会话树选择目标会话'); return; }
    if (state.fileSessionId !== s.sessionId) {
      state.fileSessionId = s.sessionId;
      state.filePath = '.';
      state.fileEntries = [];
      if ($('file-path')) $('file-path').value = '.';
    }
    if (!state.fileEntries.length) browseFiles(state.filePath || '.').catch(() => {});
    else renderFiles();
  }
}

function toggleDock() {
  const grid = $('operations-grid');
  if (!grid) return;
  const collapsed = grid.classList.toggle('dock-collapsed');
  const btn = $('dock-collapse');
  if (btn) btn.textContent = collapsed ? '展开' : '收起';
}

function toggleSidebar() {
  const grid = $('operations-grid');
  if (grid) grid.classList.toggle('sidebar-collapsed');
}

function selectSession(sessionId) {
  if (!state.sessions.some((s) => s.sessionId === sessionId)) return;
  const fileSessionChanged = state.fileSessionId !== sessionId;
  state.selectedSessionId = sessionId;
  if (fileSessionChanged) {
    state.fileSessionId = sessionId;
    state.filePath = '.';
    state.fileEntries = [];
    if ($('file-path')) $('file-path').value = '.';
    setFileStatus('');
    renderFiles();
  }
  renderSessionViews();
  renderDrawerGovernance();
}

function focusConsole(sessionId) {
  if (sessionId) selectSession(sessionId);
  switchView('operations');
  switchDock('console');
  const grid = $('operations-grid');
  if (grid) grid.classList.remove('dock-collapsed');
  const collapse = $('dock-collapse');
  if (collapse) collapse.textContent = '收起';
  const s = selectedSession();
  if (!s) { appendConsole('未选择会话。请先从左侧会话树选择目标。', 'err'); return; }
  appendConsole(`已切换到会话 ${s.hostname || s.sessionId.slice(-8)}（${s.sessionId}）。`, 'muted');
  $('console-input').focus();
}

function copySessionId() {
  const s = selectedSession();
  if (!s) return;
  if (navigator.clipboard) navigator.clipboard.writeText(s.sessionId).then(() => toast('会话 ID 已复制')).catch(() => toast('复制失败'));
}

async function claimSelectedSession() {
  const s = selectedSession();
  if (!s) { toast('请先选择会话'); return; }
  try {
    await rpc('AcquireLease', { session_id: s.sessionId, lock_mode: 'LEASE_MODE_EXCLUSIVE_MUTATE', ttl_seconds: 600, phase: 'LEASE_PHASE_HUMAN_CLAIM' });
    await loadLeases();
    toast('已独占接管会话 10 分钟');
  } catch (err) { toast(`接管失败：${err.message}`); }
}

async function releaseSelectedLease() {
  const s = selectedSession();
  if (!s) { toast('请先选择会话'); return; }
  const lease = findLease(s.sessionId);
  if (!lease) { toast('该会话没有活动租约'); return; }
  const token = leaseTokenForActor(lease) || lease.fencingToken;
  try {
    await rpc('ReleaseLease', { session_id: s.sessionId, fencing_token: String(token) });
    await loadLeases();
    toast('租约已释放');
  } catch (err) { toast(`释放失败：${err.message}`); }
}

async function releaseLease(sessionId, token) {
  try {
    await rpc('ReleaseLease', { session_id: sessionId, fencing_token: String(token) });
    await loadLeases();
    toast('租约已释放');
  } catch (err) { toast(`释放失败：${err.message}`); }
}

async function cancelSelectedTasks(cascade) {
  const s = selectedSession();
  if (!s) { toast('请先选择会话'); return; }
  const label = cascade ? '级联取消该会话及全部 P2P 后代的活动任务' : '取消该会话的活动任务';
  if (!confirm(`确认${label}？`)) return;
  try {
    const resp = await rpc('CancelSessionTasks', { session_id: s.sessionId, reason: 'operator cancelled from web workbench', cascade: !!cascade });
    toast(`已请求取消 ${resp.tasks ? resp.tasks.length : 0} 个任务`);
    await loadTasks();
    await loadSessions();
  } catch (err) { toast(`取消失败：${err.message}`); }
}

async function closeSelectedSession() {
  const s = selectedSession();
  if (!s) return;
  if (!confirm(`确认关闭会话 ${s.hostname || s.sessionId}？`)) return;
  try {
    await rpc('CloseSession', { session_id: s.sessionId });
    toast('会话已关闭');
    await loadSessions();
    await loadLeases();
  } catch (err) { toast(`关闭失败：${err.message}`); }
}

async function revokeSelectedImplant() {
  const s = selectedSession();
  if (!s) return;
  if (!confirm(`确认吊销植入体 ${s.implantUuid}？这会立即断开该植入体的全部会话。`)) return;
  try {
    await rpc('RevokeImplant', { implant_uuid: s.implantUuid });
    toast('植入体已吊销');
    await loadSessions();
    await loadLeases();
  } catch (err) { toast(`吊销失败：${err.message}`); }
}

async function decideApproval(taskId, approve) {
  const reason = prompt(approve ? '批准原因' : '驳回原因', approve ? '通过 Web 批准' : '通过 Web 驳回');
  if (reason === null) return;
  try {
    const resp = await rpc('DecideApproval', { task_id: taskId, approve, reason });
    toast(`任务 ${taskId} → ${labelFor(resp.task.state)}`);
    await Promise.all([loadApprovals(), loadTasks()]);
  } catch (err) { toast(err.message); }
}

async function revokeEnvelope(id) {
  const reason = prompt('撤销原因', '通过 Web 撤销');
  if (reason === null) return;
  try {
    await rpc('RevokeEnvelope', { envelope_id: id, reason });
    await loadEnvelopes();
    toast('包络已撤销');
  } catch (err) { toast(err.message); }
}

async function cancelTask(taskId) {
  if (!confirm(`确认取消任务 ${taskId}？`)) return;
  try {
    const resp = await rpc('CancelTask', { task_id: taskId, reason: 'operator cancelled from web workbench' });
    toast(`任务状态：${labelFor(resp.task.state)}`);
    await loadTasks();
  } catch (err) { toast(err.message); }
}

function runCleanupByIndex(index) {
  const fp = state.footprints[index];
  if (!fp) return;
  let params;
  try { params = JSON.parse(fp.cleanupParamsJson || '{}'); } catch { params = {}; }
  submitTask({ sessionId: fp.sessionId, capabilityId: fp.cleanupCapabilityId, params, force: true })
    .then((task) => { handleCreatedTask(task); return loadTasks(); })
    .catch((err) => toast(`清理任务创建失败：${err.message}`));
}

// ---------------------------------------------------------------------------
// Target file browser (structured task results over the Web API)
// ---------------------------------------------------------------------------

function setFileStatus(message, isError = false) {
  const el = $('file-status');
  if (!el) return;
  el.textContent = message || '';
  el.className = isError ? 'hint error' : 'hint';
}

function joinRemotePath(base, name) {
  const b = String(base || '.').trim() || '.';
  if (b === '.') return name;
  const windows = b.includes('\\') || /^[A-Za-z]:/.test(b);
  const sep = windows ? '\\' : '/';
  if (/^[A-Za-z]:$/.test(b)) return b + sep + name;
  if (b.endsWith('\\') || b.endsWith('/')) return b + name;
  return b + sep + name;
}

function parentRemotePath(value) {
  const p = String(value || '.').trim() || '.';
  if (p === '.' || p === '/' || /^[A-Za-z]:[\\/]?$/.test(p)) return p === '.' ? '.' : p;
  const trimmed = p.replace(/[\\/]+$/, '');
  const idx = Math.max(trimmed.lastIndexOf('\\'), trimmed.lastIndexOf('/'));
  if (idx < 0) return '.';
  if (idx === 0) return '/';
  const parent = trimmed.slice(0, idx);
  if (/^[A-Za-z]:$/.test(parent)) return parent + (p.includes('\\') ? '\\' : '/');
  return parent || '.';
}

async function createTaskAndWait({ sessionId, capabilityId, params, force = false, timeoutMs = 60000 }) {
  let current = await submitTask({ sessionId, capabilityId, params, force });
  const deadline = Date.now() + timeoutMs;
  while (true) {
    if (current.state === 'TASK_STATE_COMMITTED') return current;
    if (current.state === 'TASK_STATE_PENDING_APPROVAL') {
      throw new Error(`任务 ${current.taskId} 需要人工审批，请到“治理”视图处理`);
    }
    if (TERMINAL_TASK_RE.test(current.state)) {
      throw new Error(`任务未完成：${labelFor(current.state)}${current.errorDetail ? ' · ' + current.errorDetail : ''}`);
    }
    if (Date.now() > deadline) throw new Error(`任务等待超时（${current.taskId}）`);
    await sleep(500);
    current = (await rpc('GetTask', { task_id: current.taskId })).task;
  }
}

async function fetchTaskStructuredResult(taskId) {
  return webApi(`/api/web/tasks/${encodeURIComponent(taskId)}/result`);
}

function renderFiles() {
  const el = $('file-table');
  if (!el) return;
  if (!state.fileSessionId) {
    el.innerHTML = '<tbody><tr><td class="muted">选择一个会话后浏览目标文件</td></tr></tbody>';
    return;
  }
  table(el, [
    { label: '名称', render: (e) => `${e.isDir ? '📁 ' : ''}${esc(e.name)}` },
    { label: '类型', render: (e) => e.isDir ? '目录' : '文件' },
    { label: '大小', render: (e) => e.isDir ? '-' : esc(fmtBytes(e.size)) },
    { label: '修改时间', render: (e) => esc(fmtTime(e.modifiedAt)) },
    { label: '操作', render: (e) => {
        const index = state.fileEntries.indexOf(e);
        return e.isDir
          ? `<button class="small" onclick="fileOpenIndex(${index})">打开</button>`
          : `<button class="small" onclick="downloadRemoteFileByIndex(${index})">下载</button> <button class="small danger" onclick="deleteRemoteFileByIndex(${index})">删除</button>`;
      } },
  ], state.fileEntries, '目录为空');
}

async function browseFiles(path) {
  const s = selectedSession();
  if (!s) { setFileStatus('请先选择会话', true); return; }
  if (state.fileBusy) { toast('文件任务正在进行中'); return; }
  state.fileBusy = true;
  const target = String(path || '.').trim() || '.';
  setFileStatus(`正在读取 ${target} …`);
  try {
    const task = await createTaskAndWait({
      sessionId: s.sessionId, capabilityId: 'linux.ls', params: { path: target }, timeoutMs: 30000,
    });
    const resp = await fetchTaskStructuredResult(task.taskId);
    const result = resp.result || {};
    state.filePath = result.path || target;
    state.fileSessionId = s.sessionId;
    state.fileEntries = (result.entries || []).slice().sort((a, b) => {
      if (!!a.isDir !== !!b.isDir) return a.isDir ? -1 : 1;
      return String(a.name).localeCompare(String(b.name));
    });
    const input = $('file-path');
    if (input) input.value = state.filePath;
    renderFiles();
    setFileStatus(`${state.filePath} · ${state.fileEntries.length} 项${result.truncated ? '（结果已截断）' : ''}`);
  } catch (err) {
    setFileStatus(`读取目录失败：${err.message}`, true);
  } finally {
    state.fileBusy = false;
  }
}

function fileOpenIndex(index) {
  const entry = state.fileEntries[index];
  if (!entry || !entry.isDir) return;
  browseFiles(joinRemotePath(state.filePath, entry.name));
}

async function downloadRemoteFileByIndex(index) {
  const entry = state.fileEntries[index];
  const s = selectedSession();
  if (!entry || !s) return;
  if (state.fileBusy) { toast('文件任务正在进行中'); return; }
  const remotePath = joinRemotePath(state.filePath, entry.name);
  const chunkSize = 256 * 1024;
  const maxBytes = 64 * 1024 * 1024;
  const declaredSize = Number(entry.size) || 0;
  if (declaredSize > maxBytes) {
    setFileStatus(`文件过大（${fmtBytes(declaredSize)}），当前 Web 下载上限 ${fmtBytes(maxBytes)}`, true);
    return;
  }
  state.fileBusy = true;
  try {
    let total = declaredSize;
    let offset = 0;
    let chunks = Math.max(1, Math.ceil(total / chunkSize));
    const parts = [];
    for (let i = 0; i < chunks; i += 1) {
      setFileStatus(`下载 ${entry.name}：${fmtBytes(offset)} / ${fmtBytes(total)}`);
      const task = await createTaskAndWait({
        sessionId: s.sessionId, capabilityId: 'linux.cat',
        params: { path: remotePath, offset, max_bytes: chunkSize }, timeoutMs: 120000,
      });
      const resp = await fetchTaskStructuredResult(task.taskId);
      const result = resp.result || {};
      const data = fromBase64Bytes(result.data || '');
      total = Number(result.size) || total;
      chunks = Math.max(1, Math.ceil(total / chunkSize));
      if (data.length) parts.push(data);
      offset += data.length;
      if (!data.length && offset < total) throw new Error('目标返回空分片，文件可能已发生变化');
    }
    const blob = new Blob(parts, { type: 'application/octet-stream' });
    saveBlob(blob, entry.name);
    setFileStatus(`下载完成：${entry.name}（${fmtBytes(blob.size)}）`);
  } catch (err) {
    setFileStatus(`下载失败：${err.message}`, true);
  } finally {
    state.fileBusy = false;
  }
}

async function deleteRemoteFileByIndex(index) {
  const entry = state.fileEntries[index];
  const s = selectedSession();
  if (!entry || !s) return;
  if (state.fileBusy) { toast('文件任务正在进行中'); return; }
  const remotePath = joinRemotePath(state.filePath, entry.name);
  if (!confirm(`删除 ${remotePath}？\n\n该操作会使用人工 --force 并登记清理足迹。`)) return;
  state.fileBusy = true;
  let deleted = false;
  try {
    await createTaskAndWait({
      sessionId: s.sessionId, capabilityId: 'linux.rm', params: { path: remotePath },
      force: true, timeoutMs: 60000,
    });
    deleted = true;
    setFileStatus(`已删除：${remotePath}`);
  } catch (err) {
    setFileStatus(`删除失败：${err.message}`, true);
  } finally {
    state.fileBusy = false;
  }
  if (deleted) {
    await browseFiles(state.filePath);
    loadFootprints().catch(() => {});
  }
}

async function uploadFileToCurrentDir() {
  const s = selectedSession();
  const input = $('file-upload');
  const file = input && input.files && input.files[0];
  if (!s) { setFileStatus('请先选择会话', true); return; }
  if (!file) { setFileStatus('请选择要上传的本地文件', true); return; }
  if (state.fileBusy) { toast('文件任务正在进行中'); return; }
  const maxBytes = 32 * 1024 * 1024;
  if (file.size > maxBytes) {
    setFileStatus(`文件过大（${fmtBytes(file.size)}），当前 Web 上传上限 ${fmtBytes(maxBytes)}`, true);
    return;
  }
  const remotePath = joinRemotePath(state.filePath, file.name);
  if (!confirm(`上传 ${file.name} 到 ${remotePath}？\n\n上传属于高噪写操作，将使用人工 --force 直接写入并生成清理足迹。`)) return;
  state.fileBusy = true;
  const chunkSize = 128 * 1024;
  const totalChunks = Math.max(1, Math.ceil(file.size / chunkSize));
  let uploaded = false;
  try {
    for (let i = 0; i < totalChunks; i += 1) {
      const offset = i * chunkSize;
      const buffer = await file.slice(offset, Math.min(file.size, offset + chunkSize)).arrayBuffer();
      setFileStatus(`上传 ${file.name}：${fmtBytes(Math.min(file.size, offset + chunkSize))} / ${fmtBytes(file.size)}`);
      await createTaskAndWait({
        sessionId: s.sessionId, capabilityId: 'linux.upload_chunk',
        params: { path: remotePath, offset, data_base64: bytesToBase64(new Uint8Array(buffer)), truncate: offset === 0 },
        force: true, timeoutMs: 120000,
      });
    }
    input.value = '';
    uploaded = true;
    setFileStatus(`上传完成：${remotePath}`);
  } catch (err) {
    setFileStatus(`上传失败：${err.message}`, true);
  } finally {
    state.fileBusy = false;
  }
  if (uploaded) {
    await browseFiles(state.filePath);
    loadFootprints().catch(() => {});
  }
}

// ---------------------------------------------------------------------------
// C2 console
// ---------------------------------------------------------------------------

const CONSOLE_HELP = [
  '可用命令：',
  '  help                              显示帮助',
  '  sessions                          列出会话',
  '  use <会话ID/主机名>              选择目标会话',
  '  whoami | hostname | ps            执行常用能力',
  '  ls [路径] | cat <路径> | stat <路径> | rm <路径> | bof <路径>',
  '  run [--force] <能力ID> [JSON]     执行任意已注册能力',
  '  task <任务ID> | tasks             查看任务',
  '  cancel <任务ID>                   取消任务',
  '  claim | release                   独占接管 / 释放当前会话租约',
  '  clear                             清空控制台',
  '说明：Workhorse 使用结构化能力而非 shell；上传/下载等请使用 run <能力ID> {JSON}。',
].join('\n');

function requireSelectedSession() {
  const s = selectedSession();
  if (!s) appendConsole('未选择会话。请先在会话树中选择，或用 use <会话ID/主机名> 指定。', 'err');
  return s;
}

async function handleConsoleSubmit(event) {
  event.preventDefault();
  const input = $('console-input');
  const line = input.value.trim();
  if (!line) return;
  input.value = '';
  await executeConsoleCommand(line);
}

async function executeConsoleCommand(line) {
  appendConsole(`› ${line}`, 'cmd');
  const firstSpace = line.search(/\s/);
  const cmd = (firstSpace < 0 ? line : line.slice(0, firstSpace)).toLowerCase();
  const rest = (firstSpace < 0 ? '' : line.slice(firstSpace + 1)).trim();

  if (cmd === 'help') { appendConsole(CONSOLE_HELP, 'muted'); return; }
  if (cmd === 'clear') { $('console-output').innerHTML = ''; return; }
  if (cmd === 'sessions') {
    if (!state.sessions.length) { appendConsole('当前没有会话。', 'muted'); return; }
    for (const s of state.sessions) {
      appendConsole(`${s.sessionId}  ${s.hostname || '-'}  ${labelFor(s.state)}  ${s.vrfId || '-'}  ${s.username || '-'}`, stateClass(s.state) === 'bad' ? 'err' : '');
    }
    return;
  }
  if (cmd === 'use') {
    if (!rest) { appendConsole('用法：use <会话ID或主机名>', 'err'); return; }
    try {
      const s = findSessionByRef(rest);
      if (!s) { appendConsole(`找不到会话：${rest}`, 'err'); return; }
      selectSession(s.sessionId);
      appendConsole(`当前目标：${s.hostname || s.sessionId}（${s.sessionId}）`, 'ok');
    } catch (err) { appendConsole(err.message, 'err'); }
    return;
  }
  if (cmd === 'task') {
    if (!rest) { appendConsole('用法：task <任务ID>', 'err'); return; }
    try {
      const resp = await rpc('GetTask', { task_id: rest });
      await printTaskToConsole(resp.task, true);
    } catch (err) { appendConsole(`查询失败：${err.message}`, 'err'); }
    return;
  }
  if (cmd === 'tasks') {
    await loadTasks();
    if (!state.tasks.length) { appendConsole('暂无任务。', 'muted'); return; }
    for (const t of state.tasks.slice(0, 12)) appendConsole(`${t.taskId}  ${labelFor(t.state)}  ${t.capabilityId}`, '');
    return;
  }
  if (cmd === 'cancel') {
    if (!rest) { appendConsole('用法：cancel <任务ID>', 'err'); return; }
    try {
      const resp = await rpc('CancelTask', { task_id: rest, reason: 'operator cancelled from web console' });
      appendConsole(`任务 ${rest} → ${labelFor(resp.task.state)}`, 'ok');
      loadTasks().catch(() => {});
    } catch (err) { appendConsole(`取消失败：${err.message}`, 'err'); }
    return;
  }
  if (cmd === 'claim') { await claimSelectedSession(); return; }
  if (cmd === 'release') { await releaseSelectedLease(); return; }
  if (cmd === 'events') {
    await loadEvents();
    for (const ev of state.events.slice(-8)) appendConsole(`#${ev.seq} ${ev.topic} ${ev.aggregateId || ''}`, 'muted');
    return;
  }
  if (cmd === 'shell') {
    appendConsole('Workhorse 是结构化能力植入体，不提供任意 shell。请使用 run <能力ID> {JSON}，例如 run linux.ps {}。', 'muted');
    return;
  }

  let session, capabilityId, params = {}, force = false;
  if (cmd === 'run') {
    let remainder = rest;
    if (remainder.startsWith('--force')) { force = true; remainder = remainder.slice('--force'.length).trim(); }
    if (!remainder) { appendConsole('用法：run [--force] <能力ID> [JSON]', 'err'); return; }
    const split = remainder.search(/\s/);
    capabilityId = split < 0 ? remainder : remainder.slice(0, split);
    const jsonText = (split < 0 ? '' : remainder.slice(split + 1)).trim() || '{}';
    try {
      params = JSON.parse(jsonText);
      if (!params || Array.isArray(params) || typeof params !== 'object') throw new Error('参数必须是 JSON 对象');
    } catch (err) { appendConsole(`参数 JSON 无效：${err.message}`, 'err'); return; }
    session = requireSelectedSession();
  } else if (cmd === 'whoami') { session = requireSelectedSession(); capabilityId = 'linux.whoami'; }
  else if (cmd === 'hostname') { session = requireSelectedSession(); capabilityId = 'linux.hostname'; }
  else if (cmd === 'ps') { session = requireSelectedSession(); capabilityId = 'linux.ps'; }
  else if (cmd === 'ls') { session = requireSelectedSession(); capabilityId = 'linux.ls'; params = { path: rest || '.' }; }
  else if (cmd === 'cat') { session = requireSelectedSession(); capabilityId = 'linux.cat'; if (!rest) { appendConsole('用法：cat <路径>', 'err'); return; } params = { path: rest }; }
  else if (cmd === 'stat') { session = requireSelectedSession(); capabilityId = 'linux.stat'; if (!rest) { appendConsole('用法：stat <路径>', 'err'); return; } params = { path: rest }; }
  else if (cmd === 'rm') { session = requireSelectedSession(); capabilityId = 'linux.rm'; if (!rest) { appendConsole('用法：rm <路径>', 'err'); return; } params = { path: rest }; }
  else if (cmd === 'bof') { session = requireSelectedSession(); capabilityId = 'linux.bof'; if (!rest) { appendConsole('用法：bof <路径>', 'err'); return; } params = { path: rest }; }
  else {
    appendConsole(`未知命令：${cmd}。输入 help 查看帮助。`, 'err');
    return;
  }
  if (!session) return;
  try {
    const task = await submitTask({ sessionId: session.sessionId, capabilityId, params, force });
    handleCreatedTask(task);
    loadTasks().catch(() => {});
  } catch (err) {
    appendConsole(`提交失败：${err.message}`, 'err');
  }
}

async function submitTask({ sessionId, capabilityId, params, force = false, envelopeId = '' }) {
  if (!sessionId) throw new Error('未选择会话');
  const lease = findLease(sessionId);
  let fencing = 0;
  if (lease && lease.lockMode && lease.lockMode !== 'LEASE_MODE_FREE') {
    const token = leaseTokenForActor(lease);
    if (!token) throw new Error(`会话被 ${labelFor(lease.lockMode)} 租约占用（持有者 ${lease.holderId || '未知'}）；请先独占接管或释放租约`);
    fencing = Number(token) || 0;
  }
  const resp = await rpc('CreateTask', {
    session_id: sessionId, capability_id: capabilityId,
    params_json: toBase64Utf8(JSON.stringify(params || {})),
    idempotency_key: randId(), trace_id: randId(), force: !!force,
    envelope_id: envelopeId || '', fencing_token: String(fencing),
  });
  return resp.task;
}

function handleCreatedTask(task) {
  appendConsole(`任务 ${task.taskId} 已创建 → ${labelFor(task.state)}（${task.capabilityId}）`, stateClass(task.state) === 'bad' ? 'err' : 'ok');
  if (task.state === 'TASK_STATE_PENDING_APPROVAL') {
    appendConsole('任务等待人工审批，请前往「治理与审批」视图处理。', 'muted');
    return;
  }
  if (TERMINAL_TASK_RE.test(task.state)) { printTaskResult(task).catch(() => {}); return; }
  watchConsoleTask(task.taskId, task.state).catch(() => {});
}

async function watchConsoleTask(taskId, lastState) {
  let seen = lastState;
  const short = String(taskId).slice(-8);
  for (let i = 0; i < 60; i += 1) {
    await sleep(700);
    let task;
    try { task = (await rpc('GetTask', { task_id: taskId })).task; }
    catch (err) { appendConsole(`任务 ${short} 查询失败：${err.message}`, 'err'); return; }
    if (task.state !== seen) {
      seen = task.state;
      appendConsole(`任务 ${short} → ${labelFor(task.state)}`, stateClass(task.state) === 'bad' ? 'err' : 'muted');
    }
    if (TERMINAL_TASK_RE.test(task.state)) {
      await printTaskResult(task);
      loadTasks().catch(() => {});
      return;
    }
  }
  appendConsole(`任务 ${short} 仍在执行，可用 task ${taskId} 查看最新状态。`, 'muted');
}

async function printTaskToConsole(task, includeSummary = false) {
  if (!task) return;
  appendConsole(`任务 ${task.taskId} · ${labelFor(task.state)} · ${task.capabilityId} · 会话 ${task.sessionId}`, '');
  await printTaskResult(task, includeSummary);
}

async function printTaskResult(task, includeDetails = false) {
  if (!task) return;
  if (includeDetails) {
    appendConsole(`追踪 ID：${task.traceId || '-'}`, 'muted');
    if (task.errorDetail) appendConsole(`详情：${task.errorDetail}`, stateClass(task.state) === 'bad' ? 'err' : 'muted');
  }
  if (task.resultPayload || task.resultArtifactId) {
    try {
      const resp = await webApi(`/api/web/tasks/${encodeURIComponent(task.taskId)}/result`);
      const result = resp.result || {};
      if (String(resp.type || '').endsWith('FileContentResult')) {
        const bytes = fromBase64Bytes(result.data || '');
        const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
        appendConsole(`${result.path || ''} · ${fmtBytes(Number(result.size || bytes.length))}${result.truncated ? ' · 已截断' : ''}`, 'ok');
        appendConsole(text.slice(0, 12000), '');
      } else {
        appendConsole(JSON.stringify(result, null, 2).slice(0, 16000), 'ok');
      }
    } catch (err) {
      if (task.resultPayload) {
        let text = fromBase64Utf8(task.resultPayload);
        try { text = JSON.stringify(JSON.parse(text), null, 2); } catch {}
        appendConsole(text.slice(0, 8000), 'ok');
      } else {
        appendConsole(`结构化结果读取失败：${err.message}`, 'err');
      }
    }
  } else if (task.errorDetail && !includeDetails) {
    appendConsole(`详情：${task.errorDetail}`, stateClass(task.state) === 'bad' ? 'err' : 'muted');
  }
  if (task.resultArtifactId) appendConsole(`产物：${task.resultArtifactId}（可在「证据与载荷」查看）`, 'muted');
}

async function consoleShowTask(taskId) {
  switchDock('console');
  try {
    const resp = await rpc('GetTask', { task_id: taskId });
    await printTaskToConsole(resp.task, true);
  } catch (err) { appendConsole(`查询任务失败：${err.message}`, 'err'); }
}

function runCapabilityById(capabilityId) {
  if (!selectedSession()) { switchView('operations'); toast('请先选择一个会话'); return; }
  switchView('operations');
  switchDock('console');
  const input = $('console-input');
  input.value = `run ${capabilityId} `;
  input.focus();
}

function runCapabilityByIndex(index) {
  const capability = state.capabilities[index];
  if (capability) runCapabilityById(capability.id);
}

// ---------------------------------------------------------------------------
// Payload forge and listeners
// ---------------------------------------------------------------------------

function localDateTimeValue(date) {
  const pad = (n) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function initBuildDefaults() {
  const kill = $('build-kill');
  if (kill && !kill.value) kill.value = localDateTimeValue(new Date(Date.now() + 7 * 24 * 3600 * 1000));
  syncBuildGhost();
}

function syncBuildGhost() {
  const os = $('build-os'), ghost = $('build-ghost');
  if (!os || !ghost) return;
  const isWindows = os.value === 'windows';
  ghost.disabled = !isWindows;
  if (!isWindows) ghost.checked = false;
}

function prefillBuild(listenerId) {
  switchView('payloads');
  const select = $('build-listener');
  if (select) select.value = listenerId;
  const input = $('build-name');
  if (input) input.focus();
}

async function handleListenerSubmit(event) {
  event.preventDefault();
  const scopes = $('listener-scopes').value.split(/[\s,，]+/).map((s) => s.trim()).filter(Boolean);
  const name = $('listener-name').value.trim();
  const url = $('listener-url').value.trim();
  const vrf = $('listener-vrf').value.trim();
  if (!name || !url || !vrf || scopes.length === 0) { toast('请填写监听器名称、URL、VRF 与至少一个 RoE CIDR'); return; }
  try {
    const resp = await rpc('CreateListener', { name, url, vrf_id: vrf, allowed_cidrs: scopes });
    const listenerId = resp.listener.listenerId;
    toast(`监听器已创建并开始监听：${listenerId}`);
    await loadListeners();
    const select = $('build-listener');
    if (select) select.value = listenerId;
    $('listener-name').value = '';
    renderBuildInfo();
  } catch (err) { toast(`创建监听器失败：${err.message}`); }
}

async function handleBuildSubmit(event) {
  event.preventDefault();
  if (state.buildBusy) return;
  const listenerId = $('build-listener').value;
  if (!listenerId) { toast('请先创建并选择监听器'); return; }
  if (!state.buildInfo.enabled) { toast(state.buildInfo.reason || 'Web 载荷构建未启用'); return; }
  const killValue = $('build-kill').value;
  const killDate = killValue ? new Date(killValue).toISOString() : '';
  const body = {
    listener_id: listenerId, name: $('build-name').value.trim(),
    goos: $('build-os').value, goarch: $('build-arch').value, ghost: $('build-ghost').checked,
    sleep_sec: Number($('build-sleep').value || 5), jitter_pct: Number($('build-jitter').value || 0),
    kill_date: killDate, server_url: $('build-serverurl').value.trim(),
  };
  state.buildBusy = true;
  const btn = $('build-submit'), oldText = btn.textContent;
  btn.disabled = true; btn.textContent = '构建中…';
  showBuildMessage('正在构建载荷，请保持页面打开（通常需要几十秒）…', false);
  try {
    const resp = await webApi('/api/web/build', { method: 'POST', body });
    const build = resp.build;
    state.builds.unshift(build);
    renderBuilds();
    showBuildResult(build);
    toast('载荷已生成，可在构建记录中再次下载');
    loadPayloads().catch(() => {});
    downloadBuild(build.buildId);
  } catch (err) {
    showBuildMessage(`构建失败：${err.message}`, true);
    toast('载荷构建失败');
  } finally {
    state.buildBusy = false;
    btn.textContent = oldText;
    renderBuildInfo();
  }
}

// ---------------------------------------------------------------------------
// Governance, vault, audit
// ---------------------------------------------------------------------------

async function handleEnvelopeSubmit(event) {
  event.preventDefault();
  $('env-error').textContent = '';
  const split = (id) => $(id).value.split(',').map((s) => s.trim()).filter(Boolean);
  try {
    const resp = await rpc('CreateEnvelope', {
      vrf_id: $('env-vrf').value.trim(), capability_ids: split('env-caps'), intent_tags: split('env-tags'),
      max_noise_tier: Number($('env-noise').value), risk_budget: Number($('env-budget').value),
      ttl_seconds: Number($('env-ttl').value), reason: $('env-reason').value.trim(),
    });
    toast(`包络 ${resp.envelope.envelopeId} 已创建`);
    await loadEnvelopes();
  } catch (err) { $('env-error').textContent = err.message; }
}

async function handlePolicySimulate() {
  $('sim-error').textContent = '';
  $('sim-result').textContent = '';
  try {
    const resp = await rpc('SimulatePolicy', {
      session_id: $('sim-session').value, capability_id: $('sim-capability').value,
      force: $('sim-force').checked, envelope_id: $('sim-envelope').value.trim(),
    });
    $('sim-result').textContent = JSON.stringify(resp.verdict, null, 2);
  } catch (err) { $('sim-error').textContent = err.message; }
}

async function handleArtifactFetch() {
  $('artifact-error').textContent = '';
  $('artifact-view').textContent = '';
  try {
    const resp = await rpc('GetArtifact', { artifact_id: $('artifact-id').value.trim() });
    const bytes = fromBase64Bytes(resp.data || '');
    const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    $('artifact-view').textContent = `MIME：${resp.mimeType} · 大小：${resp.sizeBytes} 字节\n\n${text.slice(0, 20000)}`;
  } catch (err) { $('artifact-error').textContent = err.message; }
}

// ---------------------------------------------------------------------------
// Command palette
// ---------------------------------------------------------------------------

function paletteItems() {
  const items = [
    { label: '工作台', sub: '视图 · 会话树、资产矩阵、图谱与 C2 控制台', run: () => switchView('operations') },
    { label: '载荷锻造工厂', sub: '视图 · 创建监听器并生成下载载荷', run: () => switchView('payloads') },
    { label: '基础设施', sub: '视图 · 监听器与边缘节点', run: () => switchView('infrastructure') },
    { label: '治理与审批', sub: '视图 · 审批、战术包络、租约、策略', run: () => switchView('governance') },
    { label: '证据与载荷', sub: '视图 · 产物检查、载荷血缘、能力契约', run: () => switchView('vault') },
    { label: '审计与清理', sub: '视图 · 事件时间线、清理计划', run: () => switchView('audit') },
    { label: '切换明亮/黑暗主题', sub: '界面偏好', run: () => applyTheme(document.documentElement.dataset.theme === 'light' ? 'dark' : 'light', true) },
  ];
  for (const s of state.sessions) {
    items.push({
      label: `会话 · ${s.hostname || s.sessionId.slice(-8)}`, sub: `${labelFor(s.state)} · ${s.username || '-'} · ${s.vrfId || '-'}`,
      run: () => { switchView('operations'); selectSession(s.sessionId); },
    });
  }
  for (const c of state.capabilities) {
    items.push({ label: `能力 · ${c.id}`, sub: `L${c.noiseTier ?? 0} · ${c.summary || ''}`, run: () => runCapabilityById(c.id) });
  }
  for (const l of state.listeners) {
    items.push({ label: `监听器 · ${l.name}`, sub: `${l.url} · ${l.vrfId}`, run: () => prefillBuild(l.listenerId) });
  }
  return items;
}

function renderPalette() {
  const input = $('palette-input');
  const term = (input ? input.value : '').trim().toLowerCase();
  const all = paletteItems();
  const filtered = (term ? all.filter((item) => `${item.label} ${item.sub || ''}`.toLowerCase().includes(term)) : all).slice(0, 40);
  state.paletteActions = filtered;
  if (state.paletteIndex >= filtered.length) state.paletteIndex = 0;
  const results = $('palette-results');
  if (!filtered.length) {
    results.innerHTML = '<div class="empty-state">没有匹配的命令或对象</div>';
    return;
  }
  results.innerHTML = filtered.map((item, i) => `<button class="palette-item ${i === state.paletteIndex ? 'selected' : ''}" type="button" onclick="runPaletteAction(${i})"><span>${esc(item.label)}</span><span class="palette-sub">${esc(item.sub || '')}</span></button>`).join('');
}

function openPalette() {
  const el = $('palette');
  el.classList.remove('hidden');
  const input = $('palette-input');
  input.value = '';
  state.paletteIndex = 0;
  renderPalette();
  input.focus();
}

function closePalette() {
  $('palette').classList.add('hidden');
}

function runPaletteAction(index) {
  const item = state.paletteActions[index];
  closePalette();
  if (item && typeof item.run === 'function') item.run();
}

function handlePaletteKey(event) {
  if (event.key === 'Escape') { closePalette(); return; }
  if (!state.paletteActions.length) return;
  if (event.key === 'ArrowDown') {
    event.preventDefault();
    state.paletteIndex = (state.paletteIndex + 1) % state.paletteActions.length;
    renderPalette();
  } else if (event.key === 'ArrowUp') {
    event.preventDefault();
    state.paletteIndex = (state.paletteIndex - 1 + state.paletteActions.length) % state.paletteActions.length;
    renderPalette();
  } else if (event.key === 'Enter') {
    event.preventDefault();
    runPaletteAction(state.paletteIndex);
  }
}

// ---------------------------------------------------------------------------
// Wiring and boot
// ---------------------------------------------------------------------------

document.querySelectorAll('[data-theme-choice]').forEach((button) => {
  button.addEventListener('click', () => applyTheme(button.dataset.themeChoice, true));
});
applyTheme(document.documentElement.dataset.theme || 'dark');

document.querySelectorAll('.rail-btn').forEach((button) => {
  button.addEventListener('click', () => switchView(button.dataset.view));
});
document.querySelectorAll('.stage-tabs button[data-stage]').forEach((button) => {
  button.addEventListener('click', () => switchStage(button.dataset.stage));
});
document.querySelectorAll('.dock-tabs button[data-dock]').forEach((button) => {
  button.addEventListener('click', () => switchDock(button.dataset.dock));
});
document.querySelectorAll('.drawer-tabs button[data-drawer]').forEach((button) => {
  button.addEventListener('click', () => switchDrawer(button.dataset.drawer));
});

$('login-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  try {
    await login($('login-token').value.trim(), $('login-name').value.trim());
  } catch (err) {
    $('login-error').textContent = err.message;
  }
});
$('logout-btn').addEventListener('click', clearSessionAndReload);
$('session-filter').addEventListener('input', () => { renderSessionTree(); renderSessionsTable(); });
$('vrf-filter').addEventListener('change', async (event) => {
  state.vrfFilter = event.target.value;
  renderSessionViews();
  try { await loadWorldGraph(); } catch (err) { toast(`图谱刷新失败：${err.message}`); }
});
$('toggle-sidebar-btn').addEventListener('click', toggleSidebar);
$('dock-collapse').addEventListener('click', toggleDock);
$('console-form').addEventListener('submit', handleConsoleSubmit);
$('listener-form').addEventListener('submit', handleListenerSubmit);
$('payload-build-form').addEventListener('submit', handleBuildSubmit);
$('build-os').addEventListener('change', syncBuildGhost);
$('approvals-all').addEventListener('change', () => loadApprovals().catch((err) => toast(err.message)));
$('envelope-form').addEventListener('submit', handleEnvelopeSubmit);
$('sim-run').addEventListener('click', handlePolicySimulate);
$('artifact-fetch').addEventListener('click', handleArtifactFetch);
$('file-list-btn').addEventListener('click', () => browseFiles($('file-path').value || '.'));
$('file-path').addEventListener('keydown', (event) => {
  if (event.key === 'Enter') {
    event.preventDefault();
    browseFiles($('file-path').value || '.');
  }
});
$('file-up-btn').addEventListener('click', () => browseFiles(parentRemotePath(state.filePath || '.')));
$('file-upload-btn').addEventListener('click', () => uploadFileToCurrentDir());
$('palette-btn').addEventListener('click', openPalette);
$('palette-input').addEventListener('input', () => { state.paletteIndex = 0; renderPalette(); });
$('palette-input').addEventListener('keydown', handlePaletteKey);
$('palette').addEventListener('click', (event) => { if (event.target === $('palette')) closePalette(); });

document.addEventListener('keydown', (event) => {
  const mod = event.ctrlKey || event.metaKey;
  if (mod && event.key.toLowerCase() === 'k') {
    event.preventDefault();
    if ($('palette').classList.contains('hidden')) openPalette(); else closePalette();
  } else if (mod && event.key === '`' && state.token) {
    event.preventDefault();
    if (state.activeView === 'operations') toggleDock();
  } else if (mod && event.key.toLowerCase() === 'b' && state.token) {
    event.preventDefault();
    if (state.activeView === 'operations') toggleSidebar();
  } else if (event.key === 'Escape' && !$('palette').classList.contains('hidden')) {
    closePalette();
  }
});

initBuildDefaults();

(async function init() {
  if (state.token) {
    try { await enterApp(); } catch (err) { clearSessionAndReload(); }
  } else {
    setConn(false);
    renderRoeSummary();
  }
})();
