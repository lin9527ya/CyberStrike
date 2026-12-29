import { useEffect, useMemo, useRef, useState } from 'react';
import { webApi } from '../api/client';
import type { SessionSummary } from '../api/types';
import { ContextMenu, type ContextMenuItem } from '../components/ContextMenu';
import { EventStream } from '../components/EventStream';
import { HeartbeatPolicyDialog } from '../components/HeartbeatPolicyDialog';
import {
  IconActivity,
  IconChevronDown,
  IconChevronUp,
  IconColumns,
  IconFolder,
  IconList,
  IconLock,
  IconMonitor,
  IconMore,
  IconRefresh,
  IconSearch,
  IconTerminal,
  IconX,
} from '../components/Icon';
import { Splitter } from '../components/Splitter';
import { TaskLedger } from '../components/TaskLedger';
import { WorldGraphCanvas } from '../components/WorldGraphCanvas';
import { EmptyState, cx } from '../components/ui';
import { findActiveLease, fmtTime, leaseTokenForActor } from '../lib/format';
import { isTerminalTask, labelFor, stateTone } from '../lib/labels';
import { LAYOUT_LIMITS, useAppStore, type SessionViewMode } from '../store';
import { SessionWorkspace } from './session/SessionWorkspace';

interface ListedSession {
  session: SessionSummary;
  depth: number;
}

function isPrivilegedUser(username: string | undefined): boolean {
  const u = String(username || '').trim().toLowerCase();
  return (
    u === 'root' ||
    u === 'system' ||
    u === 'nt authority\\system' ||
    u === 'administrator' ||
    u.endsWith('\\administrator') ||
    u.endsWith('\\system')
  );
}

function formatTicker(iso: string | undefined, nowMs: number): { text: string; elapsedSec: number } {
  if (!iso) return { text: '-', elapsedSec: 0 };
  const ts = new Date(iso).getTime();
  if (!Number.isFinite(ts)) return { text: '-', elapsedSec: 0 };
  const diff = Math.max(0, Math.floor((nowMs - ts) / 1000));
  if (diff < 60) return { text: `${diff}s`, elapsedSec: diff };
  if (diff < 3600) return { text: `${Math.floor(diff / 60)}m ${diff % 60}s`, elapsedSec: diff };
  if (diff < 86400) return { text: `${Math.floor(diff / 3600)}h ${Math.floor((diff % 3600) / 60)}m`, elapsedSec: diff };
  return { text: `${Math.floor(diff / 86400)}d`, elapsedSec: diff };
}

function sessionMenuItems(session: SessionSummary, onHeartbeat: (s: SessionSummary) => void): ContextMenuItem[] {
  const store = useAppStore.getState();
  const lease = findActiveLease(store.leases, session.sessionId);
  const mine = lease ? leaseTokenForActor(lease, store.operator) : '';
  const items: ContextMenuItem[] = [
    { title: session.hostname || session.sessionId },
    { label: '主机管理（控制台）', run: () => store.openSessionTab(session.sessionId, 'console') },
    { label: '文件管理', run: () => store.openSessionTab(session.sessionId, 'files') },
    { label: '并排对照', run: () => store.openSessionSplit(session.sessionId) },
    { label: '运行能力…', run: () => store.openRunCapability('', null, session.sessionId) },
    { label: '会话诊断 (TraceID)', run: () => store.openDiagnostics({ session_id: session.sessionId }) },
    { separator: true },
    { label: '快速侦察：whoami', run: () => void store.runQuickCapability(session.sessionId, 'linux.whoami') },
    { label: '快速侦察：ps', run: () => void store.runQuickCapability(session.sessionId, 'linux.ps') },
    { label: '快速侦察：netstat', run: () => void store.runQuickCapability(session.sessionId, 'linux.netstat') },
    { label: '快速侦察：sysinfo', run: () => void store.runQuickCapability(session.sessionId, 'linux.sysinfo') },
    { separator: true },
    { label: '心跳与工作窗口策略…', run: () => onHeartbeat(session) },
    {
      label: '申请独占写租约…',
      run: () => store.openLeaseDialog('acquire', session.sessionId, 'LEASE_MODE_EXCLUSIVE_MUTATE'),
    },
    {
      label: '申请共享读租约…',
      run: () => store.openLeaseDialog('acquire', session.sessionId, 'LEASE_MODE_SHARED_READ'),
    },
  ];
  if (lease && mine) {
    items.push(
      {
        label: `续期我的租约（${labelFor(lease.lockMode)}）`,
        run: () => store.openLeaseDialog('renew', session.sessionId),
      },
      { label: '释放我的租约', run: () => void store.releaseLease(session.sessionId) },
    );
  }
  items.push(
    { separator: true },
    { label: '取消活动任务', run: () => void store.cancelSessionTasks(session.sessionId, false) },
    { label: '级联取消任务', run: () => void store.cancelSessionTasks(session.sessionId, true) },
    { label: '复制会话 ID', run: () => void store.copy(session.sessionId, '会话 ID 已复制') },
    { label: '复制主机名', run: () => void store.copy(session.hostname || '', '主机名已复制') },
    { separator: true },
    { label: '关闭会话', danger: true, run: () => void store.closeSession(session.sessionId) },
    { label: 'L1 吊销植入体', danger: true, run: () => void store.revokeImplantForSession(session) },
  );
  return items;
}

function workspaceMoreItems(session: SessionSummary, onHeartbeat: (s: SessionSummary) => void): ContextMenuItem[] {
  const store = useAppStore.getState();
  const lease = findActiveLease(store.leases, session.sessionId);
  const mine = lease ? leaseTokenForActor(lease, store.operator) : '';
  const items: ContextMenuItem[] = [
    {
      label: '并排对照',
      run: () => {
        if (store.sessionTabs.find((id) => id !== session.sessionId)) store.toggleSplit();
        else store.toast('打开至少两个会话标签后可并排显示', 'info');
      },
    },
    { label: '心跳与工作窗口策略…', run: () => onHeartbeat(session) },
    { label: '会话诊断', run: () => store.openDiagnostics({ session_id: session.sessionId }) },
    { separator: true },
    {
      label: '申请独占写租约…',
      run: () => store.openLeaseDialog('acquire', session.sessionId, 'LEASE_MODE_EXCLUSIVE_MUTATE'),
    },
    {
      label: '申请共享读租约…',
      run: () => store.openLeaseDialog('acquire', session.sessionId, 'LEASE_MODE_SHARED_READ'),
    },
  ];
  if (lease && mine) {
    items.push(
      { label: '续期我的租约', run: () => store.openLeaseDialog('renew', session.sessionId) },
      { label: '释放我的租约', run: () => void store.releaseLease(session.sessionId) },
    );
  }
  items.push(
    { separator: true },
    { label: '取消活动任务', run: () => void store.cancelSessionTasks(session.sessionId, false) },
    { label: '级联取消任务', run: () => void store.cancelSessionTasks(session.sessionId, true) },
    { separator: true },
    { label: '复制会话 ID', run: () => void store.copy(session.sessionId, '会话 ID 已复制') },
    { label: '复制主机名', run: () => void store.copy(session.hostname || '', '主机名已复制') },
    { separator: true },
    { label: '关闭会话', danger: true, run: () => void store.closeSession(session.sessionId) },
    { label: 'L1 吊销植入体', danger: true, run: () => void store.revokeImplantForSession(session) },
  );
  return items;
}

/** Side-by-side session panes inside the bottom workbench with a draggable split ratio. */
function SplitPanes({
  primary,
  secondary,
  onMore,
}: {
  primary: SessionSummary;
  secondary: SessionSummary;
  onMore: (x: number, y: number) => void;
}) {
  const splitRatio = useAppStore((s) => s.layout.splitRatio);
  const setLayout = useAppStore((s) => s.setLayout);
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const [width, setWidth] = useState(0);

  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const update = () => setWidth(Math.round(el.getBoundingClientRect().width));
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const effW = width > 0 ? width : 960;
  const minPane = 320;
  const minLeft = Math.max(minPane, Math.round(effW * LAYOUT_LIMITS.splitRatio.min));
  const minAllowed = Math.min(minLeft, Math.round(effW * 0.45));
  const maxLeft = Math.max(
    minAllowed + 40,
    Math.min(effW - minPane, Math.round(effW * LAYOUT_LIMITS.splitRatio.max)),
  );
  const leftPx = Math.min(maxLeft, Math.max(minAllowed, Math.round(effW * splitRatio)));

  return (
    <div ref={wrapRef} className="flex h-full min-h-0 min-w-0 flex-1" data-split="on">
      <div className="flex min-h-0 min-w-0 flex-none flex-col" style={{ width: leftPx }}>
        <SessionWorkspace key={primary.sessionId} session={primary} active onMore={onMore} />
      </div>
      <Splitter
        orientation="vertical"
        value={leftPx}
        min={minAllowed}
        max={maxLeft}
        defaultValue={Math.round(effW / 2)}
        onChange={(v) => setLayout({ splitRatio: v / effW })}
        label="并排分屏宽度"
      />
      <div className="flex min-h-0 min-w-0 flex-1 flex-col">
        <SessionWorkspace
          key={secondary.sessionId}
          session={secondary}
          active={false}
          onFocus={() => useAppStore.getState().selectSession(secondary.sessionId)}
          onCloseSplit={() => useAppStore.getState().setSplitSession('')}
        />
      </div>
    </div>
  );
}

/**
 * VShell-clean full-screen session table by default.
 * Clicking a specific session opens the Cobalt Strike-style bottom multi-tab
 * workbench (with the session's console/files/tasks/overview plus Events &
 * Task Queue tabs). Closing all session tabs returns to the clean full table.
 */
export function SessionsView() {
  const sessions = useAppStore((s) => s.sessions);
  const listeners = useAppStore((s) => s.listeners);
  const leases = useAppStore((s) => s.leases);
  const operator = useAppStore((s) => s.operator);
  const graph = useAppStore((s) => s.graph);
  const inspector = useAppStore((s) => s.inspector);
  const vrfFilter = useAppStore((s) => s.vrfFilter);
  const selectedSessionId = useAppStore((s) => s.selectedSessionId);
  const splitSessionId = useAppStore((s) => s.splitSessionId);
  const sessionTabs = useAppStore((s) => s.sessionTabs);
  const workbenchOpen = useAppStore((s) => s.workbenchOpen);
  const workbenchTab = useAppStore((s) => s.workbenchTab);
  const sessionSearch = useAppStore((s) => s.sessionSearch);
  const sessionOnlineOnly = useAppStore((s) => s.sessionOnlineOnly);
  const streamOpen = useAppStore((s) => s.streamOpen);
  const streamFailures = useAppStore((s) => s.streamFailures);
  const attentionTasks = useAppStore(
    (s) => s.tasks.filter((t) => !isTerminalTask(t.state) || String(t.state || '').includes('UNCERTAIN')).length,
  );
  const layout = useAppStore((s) => s.layout);

  const openSessionTab = useAppStore((s) => s.openSessionTab);
  const closeSessionTab = useAppStore((s) => s.closeSessionTab);
  const closeWorkbench = useAppStore((s) => s.closeWorkbench);
  const setWorkbenchTab = useAppStore((s) => s.setWorkbenchTab);
  const toggleSplit = useAppStore((s) => s.toggleSplit);
  const setSessionSearch = useAppStore((s) => s.setSessionSearch);
  const setSessionOnlineOnly = useAppStore((s) => s.setSessionOnlineOnly);
  const setView = useAppStore((s) => s.setView);
  const setLayout = useAppStore((s) => s.setLayout);
  const toggleWorkbenchMaximized = useAppStore((s) => s.toggleWorkbenchMaximized);

  const [nowMs, setNowMs] = useState(() => Date.now());
  const [checkedIds, setCheckedIds] = useState<Set<string>>(() => new Set());
  const [menu, setMenu] = useState<{ x: number; y: number; sessionId: string } | null>(null);
  const [tabMenu, setTabMenu] = useState<{ x: number; y: number; sessionId: string } | null>(null);
  const [moreMenu, setMoreMenu] = useState<{ x: number; y: number } | null>(null);
  const [heartbeatTarget, setHeartbeatTarget] = useState<SessionSummary | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const rootRef = useRef<HTMLDivElement | null>(null);
  const [containerH, setContainerH] = useState(0);

  useEffect(() => {
    const id = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  useEffect(() => {
    const el = rootRef.current;
    if (!el) return;
    const update = () => setContainerH(Math.round(el.getBoundingClientRect().height));
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    const live = new Set(sessions.map((s) => s.sessionId));
    setCheckedIds((prev) => {
      if (prev.size === 0) return prev;
      let changed = false;
      const next = new Set<string>();
      for (const id of prev) {
        if (live.has(id)) next.add(id);
        else changed = true;
      }
      return changed ? next : prev;
    });
  }, [sessions]);

  const listenerMap = useMemo(() => new Map(listeners.map((l) => [l.listenerId, l.name])), [listeners]);

  const listed = useMemo<ListedSession[]>(() => {
    const term = sessionSearch.trim().toLowerCase();
    const filtered = sessions.filter((s) => {
      if (vrfFilter && s.vrfId !== vrfFilter) return false;
      if (sessionOnlineOnly && s.state !== 'ONLINE') return false;
      if (!term) return true;
      return [s.sessionId, s.hostname, s.username, s.vrfId, s.osBuild, s.arch, s.implantUuid, ...(s.ips || [])].some(
        (v) => String(v || '').toLowerCase().includes(term),
      );
    });
    const bySort = (a: SessionSummary, b: SessionSummary) => {
      const ao = a.state === 'ONLINE' ? 0 : 1;
      const bo = b.state === 'ONLINE' ? 0 : 1;
      if (ao !== bo) return ao - bo;
      return String(a.hostname || a.sessionId).localeCompare(String(b.hostname || b.sessionId));
    };
    if (term || layout.sessionViewMode === 'table') {
      return filtered.slice().sort(bySort).map((session) => ({ session, depth: 0 }));
    }
    const byId = new Map(filtered.map((s) => [s.sessionId, s]));
    const children = new Map<string, SessionSummary[]>();
    const roots: SessionSummary[] = [];
    for (const s of filtered) {
      if (s.parentSessionId && byId.has(s.parentSessionId)) {
        const list = children.get(s.parentSessionId) || [];
        list.push(s);
        children.set(s.parentSessionId, list);
      } else {
        roots.push(s);
      }
    }
    roots.sort(bySort);
    for (const list of children.values()) list.sort(bySort);
    const out: ListedSession[] = [];
    const walk = (s: SessionSummary, depth: number) => {
      out.push({ session: s, depth });
      for (const c of children.get(s.sessionId) || []) walk(c, depth + 1);
    };
    roots.forEach((r) => walk(r, 0));
    return out;
  }, [sessions, vrfFilter, sessionOnlineOnly, sessionSearch, layout.sessionViewMode]);

  const showBottomWorkbench = workbenchOpen && sessionTabs.length > 0;
  const onlineCount = sessions.filter((s) => s.state === 'ONLINE').length;
  const activeSession =
    workbenchTab !== 'events' && workbenchTab !== 'tasks'
      ? sessions.find((s) => s.sessionId === workbenchTab) || null
      : null;
  const splitSession =
    activeSession && splitSessionId && splitSessionId !== activeSession.sessionId
      ? sessions.find((s) => s.sessionId === splitSessionId) || null
      : null;
  const menuSession = menu ? sessions.find((s) => s.sessionId === menu.sessionId) || null : null;

  const sessionOf = (id: string) => sessions.find((s) => s.sessionId === id) || null;
  const rawLabel = (id: string) => {
    const s = sessionOf(id);
    return s ? s.hostname || id.slice(-8) : id.slice(-8);
  };
  const labelCounts = new Map<string, number>();
  for (const id of sessionTabs) labelCounts.set(rawLabel(id), (labelCounts.get(rawLabel(id)) || 0) + 1);
  const labelOf = (id: string) => {
    const base = rawLabel(id);
    return (labelCounts.get(base) || 0) > 1 ? `${base} · ${id.slice(-4)}` : base;
  };
  const canSplit = sessionTabs.filter((id) => !!sessionOf(id)).length >= 2;
  const splitting = !!splitSession;

  const refreshSessions = async () => {
    setRefreshing(true);
    try {
      await Promise.all([useAppStore.getState().loadSessions(), useAppStore.getState().loadLeases()]);
    } catch (err) {
      useAppStore.getState().toast(`刷新会话失败：${(err as Error).message}`, 'error');
    } finally {
      setRefreshing(false);
    }
  };

  const toggleAllVisible = () => {
    const visibleIds = listed.map((x) => x.session.sessionId);
    const allChecked = visibleIds.length > 0 && visibleIds.every((id) => checkedIds.has(id));
    if (allChecked) setCheckedIds(new Set());
    else setCheckedIds(new Set(visibleIds));
  };

  const toggleRowCheck = (id: string) => {
    setCheckedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const batchRunCap = async (capabilityId: string, label: string) => {
    const ids = Array.from(checkedIds);
    if (!ids.length) return;
    const store = useAppStore.getState();
    const ok = await store.confirm({
      title: `批量执行：${label}`,
      message: `将向已选中的 ${ids.length} 个会话提交能力 ${capabilityId}。`,
      confirmLabel: '批量提交',
    });
    if (!ok) return;
    const results = await Promise.allSettled(ids.map((id) => store.runQuickCapability(id, capabilityId)));
    const okCount = results.filter((r) => r.status === 'fulfilled').length;
    store.toast(`已向 ${okCount}/${ids.length} 个会话提交 ${capabilityId}`, okCount === ids.length ? 'ok' : 'info');
  };

  const batchRecon = async () => {
    const ids = Array.from(checkedIds);
    if (!ids.length) return;
    const store = useAppStore.getState();
    const ok = await store.confirm({
      title: '批量执行：侦察 5 件套 (Playbook DAG)',
      message: `将通过确定性 Playbook recon-5 依次向已选中的 ${ids.length} 个会话提交 whoami → hostname → ps → netstat → sysinfo（仍经策略与审批门禁）。`,
      confirmLabel: '批量侦察',
    });
    if (!ok) return;
    let submitted = 0;
    let failed = 0;
    for (const id of ids) {
      try {
        const resp = await webApi<{ run?: { submitted?: number; failed?: number } }>('/api/web/playbook', {
          method: 'POST',
          body: { playbookId: 'recon-5', sessionId: id },
        });
        submitted += resp.run?.submitted ?? 0;
        failed += resp.run?.failed ?? 0;
      } catch {
        failed += 5;
      }
    }
    void store.loadTasks().catch(() => {});
    const total = ids.length * 5;
    store.toast(`Playbook recon-5 已提交 ${submitted}/${total} 步${failed ? `（${failed} 步失败）` : ''}`, failed === 0 ? 'ok' : 'info');
  };

  const batchCancel = async () => {
    const ids = Array.from(checkedIds);
    if (!ids.length) return;
    const store = useAppStore.getState();
    const ok = await store.confirm({
      title: '批量取消活动任务',
      message: `确认取消已选 ${ids.length} 个会话的所有活动任务？`,
      confirmLabel: '批量取消',
      danger: true,
    });
    if (!ok) return;
    await Promise.allSettled(ids.map((id) => store.cancelSessionTasks(id, false)));
    setCheckedIds(new Set());
  };

  const effH = containerH > 0 ? containerH : 760;
  const minTop = Math.max(150, Math.round(effH * LAYOUT_LIMITS.sessionSplitRatio.min));
  const maxTop = Math.max(minTop + 60, Math.min(effH - 200, Math.round(effH * LAYOUT_LIMITS.sessionSplitRatio.max)));
  const topPx = Math.min(maxTop, Math.max(minTop, Math.round(effH * layout.sessionSplitRatio)));
  const visibleAllChecked = listed.length > 0 && listed.every((x) => checkedIds.has(x.session.sessionId));

  const sessionTableCard = (
    <section
      aria-label="会话列表"
      className={cx(
        'card flex min-h-0 flex-col overflow-hidden',
        showBottomWorkbench ? 'flex-none' : 'flex-1',
      )}
      style={showBottomWorkbench ? { height: topPx } : undefined}
    >
      {/* Crisp VShell-style toolbar */}
      <div className="flex h-10 flex-none items-center gap-2 border-b border-line bg-panel px-3.5">
        <div className="relative w-56 flex-none">
          <IconSearch
            size={13}
            className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-muted"
          />
          <input
            id="session-search"
            data-testid="session-search"
            className="input !h-7 !pl-7.5 !text-[12px]"
            placeholder="搜索主机 / 用户 / IP / VRF"
            value={sessionSearch}
            onChange={(e) => setSessionSearch(e.target.value)}
          />
        </div>

        <label className="flex flex-none items-center gap-1.5 text-[12px] text-muted">
          <input
            type="checkbox"
            checked={sessionOnlineOnly}
            onChange={(e) => setSessionOnlineOnly(e.target.checked)}
          />
          仅在线
        </label>

        <span className="flex-none text-[12px] tabular-nums text-muted">
          共 {sessions.length} 台 · <span className="font-medium text-good">{onlineCount} 在线</span>
        </span>

        {checkedIds.size > 0 ? (
          <div className="flex min-w-0 items-center gap-1 rounded border border-accent/30 bg-accent-soft px-2 py-0.5 text-[11.5px]">
            <span className="font-medium text-accent">已选 {checkedIds.size}</span>
            <button
              type="button"
              className="btn btn-xs !border-transparent !bg-transparent hover:!bg-hover"
              onClick={() => void batchRunCap('linux.whoami', 'whoami')}
            >
              whoami
            </button>
            <button
              type="button"
              className="btn btn-xs !border-transparent !bg-transparent hover:!bg-hover"
              onClick={() => void batchRunCap('linux.ps', 'ps')}
            >
              ps
            </button>
            <button
              type="button"
              className="btn btn-xs !border-transparent !bg-transparent hover:!bg-hover"
              onClick={() => void batchRecon()}
            >
              侦察 5 件套
            </button>
            <button
              type="button"
              className="btn btn-xs !border-transparent !bg-transparent text-bad hover:!bg-bad-soft"
              onClick={() => void batchCancel()}
            >
              取消任务
            </button>
            <button
              type="button"
              className="icon-btn !h-5 !w-5"
              title="清空勾选"
              aria-label="清空勾选"
              onClick={() => setCheckedIds(new Set())}
            >
              <IconX size={11} />
            </button>
          </div>
        ) : null}

        <div className="flex-1" />

        {!showBottomWorkbench && sessionTabs.length > 0 ? (
          <button
            type="button"
            className="btn btn-xs"
            onClick={() => openSessionTab(selectedSessionId || sessionTabs[0])}
            title="恢复已打开的会话工作区"
          >
            <IconTerminal size={12} />
            已打开会话 ({sessionTabs.length})
          </button>
        ) : null}

        <div className="seg flex-none" role="group" aria-label="会话展示视图">
          {(
            [
              { key: 'table', label: '表格' },
              { key: 'tree', label: 'P2P树' },
              { key: 'graph', label: '拓扑' },
            ] as { key: SessionViewMode; label: string }[]
          ).map((m) => (
            <button
              key={m.key}
              type="button"
              className={layout.sessionViewMode === m.key ? 'active' : ''}
              onClick={() => setLayout({ sessionViewMode: m.key })}
            >
              {m.label}
            </button>
          ))}
        </div>

        <button
          type="button"
          className="icon-btn !h-7 !w-7 flex-none"
          title="刷新会话"
          aria-label="刷新会话"
          onClick={() => void refreshSessions()}
        >
          <IconRefresh size={14} className={refreshing ? 'animate-spin' : ''} />
        </button>
      </div>

      {/* Table / P2P Tree Table / Inline Mini Topology */}
      {layout.sessionViewMode === 'graph' ? (
        <div className="min-h-0 flex-1 overflow-hidden bg-bg">
          {(graph.nodes || []).length === 0 ? (
            <EmptyState
              className="!py-8"
              title="世界模型图谱暂无节点"
              hint="会话注册与主机观测会自动投影为图谱节点。"
            />
          ) : (
            <WorldGraphCanvas
              nodes={(graph.nodes || []).slice(0, 200)}
              edges={graph.edges || []}
              selectedId={inspector?.kind === 'entity' ? inspector.entityId : ''}
              onSelect={(id) => useAppStore.getState().selectEntity(id)}
              fitTick={0}
              resetTick={0}
            />
          )}
        </div>
      ) : (
        <div id="session-tree" className="min-h-0 flex-1 overflow-auto">
          {listed.length === 0 ? (
            <EmptyState
              className="h-full"
              icon={<IconMonitor size={36} />}
              title={sessions.length === 0 ? '暂无在线主机' : '没有匹配的会话'}
              hint={
                sessions.length === 0
                  ? '请先在「监听」中创建监听器并在「载荷」页生成植入体；主机上线后点击任意行即可展开控制台、文件管理、任务队列与事件流。'
                  : '调整搜索关键词、仅在线筛选或顶栏 VRF 过滤。'
              }
              action={
                sessions.length === 0 ? (
                  <div className="flex items-center gap-2">
                    <button type="button" className="btn btn-sm" onClick={() => setView('listeners')}>
                      前往监听器
                    </button>
                    <button type="button" className="btn btn-primary btn-sm" onClick={() => setView('payloads')}>
                      前往载荷
                    </button>
                  </div>
                ) : undefined
              }
            />
          ) : (
            <table className="data-table data-table-compact">
              <thead>
                <tr>
                  <th className="w-8 text-center">
                    <input
                      type="checkbox"
                      aria-label="全选可见会话"
                      checked={visibleAllChecked}
                      onChange={toggleAllVisible}
                    />
                  </th>
                  <th className="w-16">状态</th>
                  <th>主机名 / VRF</th>
                  <th>内网 IP</th>
                  <th>用户</th>
                  <th>系统类型</th>
                  <th>监听器</th>
                  <th>心跳 / 密钥</th>
                  <th className="w-20">活跃</th>
                  <th>租约</th>
                  <th className="w-32 text-right">操作</th>
                </tr>
              </thead>
              <tbody>
                {listed.map(({ session, depth }) => {
                  const lease = findActiveLease(leases, session.sessionId);
                  const mine = lease ? leaseTokenForActor(lease, operator) : '';
                  const isSelected =
                    showBottomWorkbench && session.sessionId === selectedSessionId && workbenchTab === session.sessionId;
                  const isChecked = checkedIds.has(session.sessionId);
                  const ticker = formatTicker(session.lastSeenAt, nowMs);
                  const sleepThreshold = Math.max((session.sleepSec ?? 10) * 2.5, 60);
                  const overdue = session.state === 'ONLINE' && ticker.elapsedSec >= sleepThreshold;
                  const priv = isPrivilegedUser(session.username);
                  const listenerName = session.listenerId
                    ? listenerMap.get(session.listenerId) || session.listenerId.slice(-8)
                    : '-';
                  const ips = session.ips || [];
                  const online = session.state === 'ONLINE';
                  return (
                    <tr
                      key={session.sessionId}
                      data-session={session.sessionId}
                      className={cx('group clickable', isSelected && 'row-selected')}
                      onClick={() => openSessionTab(session.sessionId)}
                      onDoubleClick={() => openSessionTab(session.sessionId, 'console')}
                      onContextMenu={(e) => {
                        e.preventDefault();
                        openSessionTab(session.sessionId);
                        setMenu({ x: e.clientX, y: e.clientY, sessionId: session.sessionId });
                      }}
                    >
                      <td className="text-center" onClick={(e) => e.stopPropagation()}>
                        <input
                          type="checkbox"
                          aria-label={`选择会话 ${session.hostname || session.sessionId}`}
                          checked={isChecked}
                          onChange={() => toggleRowCheck(session.sessionId)}
                        />
                      </td>
                      <td>
                        <span className={online ? 'tag-online' : 'tag-offline'} title={labelFor(session.state)}>
                          {online ? (session.parentSessionId ? 'P2P' : '在线') : labelFor(session.state)}
                        </span>
                      </td>
                      <td>
                        <div className="flex min-w-0 items-center gap-1.5" style={{ paddingLeft: depth * 14 }}>
                          {depth > 0 ? <span className="text-muted">↳</span> : null}
                          <span className="maskable truncate font-medium text-text">
                            {session.hostname || session.sessionId.slice(-8)}
                          </span>
                          {session.vrfId ? (
                            <span className="rounded bg-panel-2 px-1.5 py-px text-[10.5px] text-muted">
                              {session.vrfId}
                            </span>
                          ) : null}
                        </div>
                      </td>
                      <td className="font-mono tabular-nums" title={ips.join(', ')}>
                        <span className="maskable">{ips[0] || '-'}</span>
                        {ips.length > 1 ? <span className="ml-1 text-[10.5px] text-muted">+{ips.length - 1}</span> : null}
                      </td>
                      <td className="font-mono">
                        <span className="maskable">{session.username || '-'}</span>
                        {priv ? (
                          <span className="ml-1 text-warn" title="高权限账户">
                            ★
                          </span>
                        ) : null}
                      </td>
                      <td
                        className="max-w-[170px] truncate text-muted"
                        title={`${session.osBuild || ''} ${session.arch || ''}`}
                      >
                        {session.osBuild || '-'}
                        {session.arch ? ` · ${session.arch}` : ''}
                      </td>
                      <td className="max-w-[120px] truncate text-muted">{listenerName}</td>
                      <td onClick={(e) => e.stopPropagation()}>
                        <button
                          type="button"
                          className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[11.5px] tabular-nums text-muted hover:bg-hover hover:text-text"
                          title={`点击调整心跳与工作窗口策略${
                            session.heartbeatPolicy?.longTailPct ? ` · 长尾 +${session.heartbeatPolicy.longTailPct}%` : ''
                          }`}
                          onClick={() => setHeartbeatTarget(session)}
                        >
                          <span>
                            {session.sleepSec ?? '-'}s{session.jitterPct ? ` ±${session.jitterPct}%` : ''}
                          </span>
                          <span className="text-[10.5px] opacity-75">#{session.keyEpoch ?? 1}</span>
                          {session.heartbeatPolicy?.workWindow ? (
                            <span className="text-accent" title={`工作窗口：${session.heartbeatPolicy.workWindow}`}>
                              ⏱
                            </span>
                          ) : null}
                          {session.heartbeatPolicy?.longTailPct ? (
                            <span className="text-amber" title={`长尾心跳 +${session.heartbeatPolicy.longTailPct}%`}>
                              ↯
                            </span>
                          ) : null}
                        </button>
                      </td>
                      <td title={fmtTime(session.lastSeenAt)}>
                        {online ? (
                          <span className={overdue ? 'tag-ping-warn' : 'tag-ping-ok'}>{ticker.text}</span>
                        ) : (
                          <span className="font-mono text-[11.5px] tabular-nums text-muted">{ticker.text}</span>
                        )}
                      </td>
                      <td onClick={(e) => e.stopPropagation()}>
                        {lease ? (
                          <button
                            type="button"
                            className={cx('badge cursor-pointer', mine ? 'badge-accent' : 'badge-warn')}
                            title={`${labelFor(lease.lockMode)} · 持有者 ${lease.holderId || '-'}`}
                            onClick={() =>
                              useAppStore.getState().openLeaseDialog(mine ? 'renew' : 'acquire', session.sessionId)
                            }
                          >
                            <IconLock size={10} />
                            {mine ? '本人' : lease.holderId || '锁定'}
                          </button>
                        ) : (
                          <span className="text-muted">—</span>
                        )}
                      </td>
                      <td className="text-right" onClick={(e) => e.stopPropagation()}>
                        <div className="inline-flex items-center justify-end gap-1">
                          <button
                            type="button"
                            className="btn btn-xs !border-transparent !bg-transparent !text-accent hover:!bg-accent-soft"
                            onClick={() => openSessionTab(session.sessionId, 'console')}
                          >
                            管理
                          </button>
                          <button
                            type="button"
                            className="icon-btn !h-6 !w-6"
                            title="文件管理"
                            aria-label="文件管理"
                            onClick={() => openSessionTab(session.sessionId, 'files')}
                          >
                            <IconFolder size={13} />
                          </button>
                          <button
                            type="button"
                            className="icon-btn !h-6 !w-6"
                            title="更多操作"
                            aria-label="更多操作"
                            onClick={(e) => {
                              const rect = (e.currentTarget as HTMLElement).getBoundingClientRect();
                              openSessionTab(session.sessionId);
                              setMenu({ x: rect.right - 4, y: rect.bottom + 4, sessionId: session.sessionId });
                            }}
                          >
                            <IconMore size={13} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      )}
    </section>
  );

  return (
    <div ref={rootRef} className="flex h-full min-h-0 flex-col bg-bg p-3">
      {/* Default: clean full-screen VShell session table. Once a concrete session is clicked, splits cleanly. */}
      {!showBottomWorkbench ? (
        sessionTableCard
      ) : (
        <>
          {layout.workbenchMaximized ? (
            <div className="card mb-2 flex h-9 flex-none items-center justify-between gap-2 px-3 text-[12px]">
              <div className="flex items-center gap-2 text-muted">
                <IconMonitor size={14} />
                <span className="font-medium text-text">会话列表已折叠</span>
                <span className="tabular-nums">
                  {onlineCount}/{sessions.length} 在线
                </span>
              </div>
              <button
                type="button"
                className="btn btn-xs"
                onClick={toggleWorkbenchMaximized}
                title="展开会话列表 (Ctrl+`)"
              >
                <IconChevronDown size={12} />
                展开会话表
              </button>
            </div>
          ) : (
            <>
              {sessionTableCard}
              <Splitter
                orientation="horizontal"
                value={topPx}
                min={minTop}
                max={maxTop}
                defaultValue={Math.round(effH * 0.45)}
                onChange={(v) => setLayout({ sessionSplitRatio: v / effH })}
                label="上下分栏高度"
              />
            </>
          )}

          {/* BOTTOM PANE: Opens ONLY after clicking a specific session (Cobalt Strike style) */}
          <section
            aria-label="会话交互工作区"
            className="card flex min-h-0 flex-1 flex-col overflow-hidden"
          >
            {/* 36px clean white tab strip: Session tabs first | Events & Task Queue tabs | Split / Max / Close */}
            <div
              className="flex h-9 flex-none items-center gap-1 border-b border-line bg-panel px-2.5"
              role="tablist"
              aria-label="工作区标签"
            >
              {/* Dynamic opened session tabs (primary focus) */}
              <div className="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto">
                {sessionTabs.map((id) => {
                  const s = sessionOf(id);
                  const label = labelOf(id);
                  const active = workbenchTab === id;
                  const isPartner = !!activeSession && id === splitSessionId;
                  return (
                    <div
                      key={id}
                      className={cx(
                        'flex h-7 flex-none items-center rounded-[4px] border transition-colors',
                        active
                          ? 'border-accent/40 bg-accent-soft text-accent'
                          : isPartner
                            ? 'border-line bg-panel-2 text-text'
                            : 'border-transparent text-muted hover:bg-hover hover:text-text',
                      )}
                      onContextMenu={(e) => {
                        e.preventDefault();
                        setTabMenu({ x: e.clientX, y: e.clientY, sessionId: id });
                      }}
                    >
                      <button
                        type="button"
                        role="tab"
                        aria-selected={active}
                        className="flex items-center gap-1.5 py-0.5 pl-2 pr-1 text-[12px] font-medium"
                        title={isPartner ? `${id}（并排中，点击互换为主视图）` : id}
                        onClick={() => openSessionTab(id)}
                        onMouseDown={(e) => {
                          if (e.button === 1) {
                            e.preventDefault();
                            closeSessionTab(id);
                          }
                        }}
                      >
                        <span
                          className={cx(
                            'dot !h-1.5 !w-1.5',
                            !s ? 'dot-bad' : s.state === 'ONLINE' ? 'dot-ok' : stateTone(s.state) === 'bad' ? 'dot-bad' : '',
                          )}
                        />
                        <span className="maskable max-w-[140px] truncate">{label}</span>
                        {isPartner ? (
                          <span className="text-accent" title="并排显示">
                            <IconColumns size={11} />
                          </span>
                        ) : null}
                      </button>
                      <button
                        type="button"
                        className="mr-1 flex h-4 w-4 items-center justify-center rounded hover:bg-hover"
                        aria-label={`关闭 ${label} 标签`}
                        title="关闭标签"
                        onClick={() => closeSessionTab(id)}
                      >
                        <IconX size={10} />
                      </button>
                    </div>
                  );
                })}

                <span className="mx-1 h-4 w-px flex-none bg-line" />

                {/* Retained Events & Task Queue tabs (available once a session is open) */}
                <button
                  type="button"
                  role="tab"
                  aria-selected={workbenchTab === 'events'}
                  className={cx(
                    'flex h-7 flex-none items-center gap-1.5 rounded-[4px] px-2 text-[12px] transition-colors',
                    workbenchTab === 'events'
                      ? 'bg-accent-soft font-medium text-accent'
                      : 'text-muted hover:bg-hover hover:text-text',
                  )}
                  onClick={() => setWorkbenchTab('events')}
                >
                  <IconActivity size={13} />
                  <span>事件流</span>
                  <span
                    className={cx('dot !h-1.5 !w-1.5', streamOpen ? 'dot-ok' : streamFailures > 0 ? 'dot-warn' : '')}
                  />
                </button>

                <button
                  type="button"
                  role="tab"
                  aria-selected={workbenchTab === 'tasks'}
                  className={cx(
                    'flex h-7 flex-none items-center gap-1.5 rounded-[4px] px-2 text-[12px] transition-colors',
                    workbenchTab === 'tasks'
                      ? 'bg-accent-soft font-medium text-accent'
                      : 'text-muted hover:bg-hover hover:text-text',
                  )}
                  onClick={() => setWorkbenchTab('tasks')}
                >
                  <IconList size={13} />
                  <span>任务队列</span>
                  {attentionTasks > 0 ? (
                    <span className="rounded bg-panel-2 px-1 text-[10.5px] tabular-nums text-text">
                      {attentionTasks}
                    </span>
                  ) : null}
                </button>
              </div>

              <button
                type="button"
                className={cx(
                  'btn btn-xs flex-none',
                  splitting && '!border-accent !bg-accent-soft !text-accent',
                )}
                aria-pressed={splitting}
                disabled={!splitting && !canSplit}
                title={
                  splitting
                    ? '关闭并排视图'
                    : canSplit
                      ? '左右并排显示两个会话'
                      : '打开至少两个会话标签后可并排显示'
                }
                onClick={toggleSplit}
              >
                <IconColumns size={12} />
                并排
              </button>

              <button
                type="button"
                className="icon-btn !h-6.5 !w-6.5 flex-none"
                title={layout.workbenchMaximized ? '还原上下分栏 (Ctrl+`)' : '最大化工作区 (Ctrl+`)'}
                aria-label={layout.workbenchMaximized ? '还原上下分栏' : '最大化工作区'}
                onClick={toggleWorkbenchMaximized}
              >
                {layout.workbenchMaximized ? <IconChevronDown size={14} /> : <IconChevronUp size={14} />}
              </button>

              <button
                type="button"
                className="icon-btn !h-6.5 !w-6.5 flex-none"
                title="收起下方工作区，返回全屏会话表"
                aria-label="收起下方工作区"
                onClick={closeWorkbench}
              >
                <IconX size={14} />
              </button>
            </div>

            {/* Bottom workbench body */}
            <div className="min-h-0 flex-1 overflow-hidden">
              <div hidden={workbenchTab !== 'events'} className="h-full min-h-0 bg-bg p-2.5">
                <EventStream compact />
              </div>
              <div hidden={workbenchTab !== 'tasks'} className="h-full min-h-0 bg-bg p-2.5">
                <TaskLedger compact />
              </div>
              {workbenchTab !== 'events' && workbenchTab !== 'tasks' ? (
                activeSession ? (
                  splitSession ? (
                    <SplitPanes
                      primary={activeSession}
                      secondary={splitSession}
                      onMore={(x, y) => setMoreMenu({ x, y })}
                    />
                  ) : (
                    <SessionWorkspace
                      key={activeSession.sessionId}
                      session={activeSession}
                      active
                      onMore={(x, y) => setMoreMenu({ x, y })}
                    />
                  )
                ) : (
                  <EmptyState
                    className="h-full"
                    title="会话已不在当前列表"
                    hint={`会话 ${workbenchTab} 可能已关闭或被吊销。`}
                  />
                )
              ) : null}
            </div>
          </section>
        </>
      )}

      {menu && menuSession ? (
        <ContextMenu
          x={menu.x}
          y={menu.y}
          items={sessionMenuItems(menuSession, (s) => setHeartbeatTarget(s))}
          onClose={() => setMenu(null)}
        />
      ) : null}
      {moreMenu && activeSession ? (
        <ContextMenu
          x={moreMenu.x}
          y={moreMenu.y}
          items={workspaceMoreItems(activeSession, (s) => setHeartbeatTarget(s))}
          onClose={() => setMoreMenu(null)}
        />
      ) : null}
      {tabMenu ? (
        <ContextMenu
          x={tabMenu.x}
          y={tabMenu.y}
          items={[
            { label: '并排对照', run: () => useAppStore.getState().openSessionSplit(tabMenu.sessionId) },
            { label: '关闭标签', run: () => closeSessionTab(tabMenu.sessionId) },
            {
              label: '关闭其他会话标签',
              run: () => useAppStore.getState().closeOtherSessionTabs(tabMenu.sessionId),
            },
          ]}
          onClose={() => setTabMenu(null)}
        />
      ) : null}
      {heartbeatTarget ? (
        <HeartbeatPolicyDialog session={heartbeatTarget} onClose={() => setHeartbeatTarget(null)} />
      ) : null}
    </div>
  );
}
