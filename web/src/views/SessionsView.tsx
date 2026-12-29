import { useEffect, useMemo, useRef, useState } from 'react';
import type { SessionSummary } from '../api/types';
import { ContextMenu, type ContextMenuItem } from '../components/ContextMenu';
import { IconChevronLeft, IconLock, IconMore, IconMonitor, IconRefresh, IconSearch } from '../components/Icon';
import { SessionTabStrip } from '../components/SessionTabStrip';
import { Splitter } from '../components/Splitter';
import { EmptyState, cx } from '../components/ui';
import { findActiveLease, leaseTokenForActor } from '../lib/format';
import { labelFor, stateTone } from '../lib/labels';
import { LAYOUT_LIMITS, useAppStore } from '../store';
import { SessionWorkspace } from './session/SessionWorkspace';

interface ListedSession {
  session: SessionSummary;
  depth: number;
}

function sessionMenuItems(session: SessionSummary): ContextMenuItem[] {
  const store = useAppStore.getState();
  const lease = findActiveLease(store.leases, session.sessionId);
  const mine = lease ? leaseTokenForActor(lease, store.operator) : '';
  const items: ContextMenuItem[] = [
    { title: session.hostname || session.sessionId },
    { label: '控制台', run: () => store.openSessionTab(session.sessionId, 'console') },
    { label: '并排对照', run: () => store.openSessionSplit(session.sessionId) },
    { label: '在底部控制台打开', run: () => store.openConsoleDock(session.sessionId) },
    { label: '文件', run: () => store.openSessionTab(session.sessionId, 'files') },
    { label: '运行能力…', run: () => store.openRunCapability('', null, session.sessionId) },
    { label: '会话诊断', run: () => store.openDiagnostics({ session_id: session.sessionId }) },
    { separator: true },
    { label: '快速侦察：whoami', run: () => void store.runQuickCapability(session.sessionId, 'linux.whoami') },
    { label: '快速侦察：ps', run: () => void store.runQuickCapability(session.sessionId, 'linux.ps') },
    { label: '快速侦察：netstat', run: () => void store.runQuickCapability(session.sessionId, 'linux.netstat') },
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
    { label: '吊销植入体', danger: true, run: () => void store.revokeImplantForSession(session) },
  );
  return items;
}

function workspaceMoreItems(session: SessionSummary): ContextMenuItem[] {
  const store = useAppStore.getState();
  const lease = findActiveLease(store.leases, session.sessionId);
  const mine = lease ? leaseTokenForActor(lease, store.operator) : '';
  const items: ContextMenuItem[] = [
    { label: '在底部控制台打开', run: () => store.openConsoleDock(session.sessionId) },
    {
      label: '并排对照',
      run: () => {
        if (store.sessionTabs.find((id) => id !== session.sessionId)) store.toggleSplit();
        else store.toast('打开至少两个会话标签后可并排显示', 'info');
      },
    },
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
    { label: '会话诊断', run: () => store.openDiagnostics({ session_id: session.sessionId }) },
    { label: '取消活动任务', run: () => void store.cancelSessionTasks(session.sessionId, false) },
    { label: '级联取消任务', run: () => void store.cancelSessionTasks(session.sessionId, true) },
    { separator: true },
    { label: '复制会话 ID', run: () => void store.copy(session.sessionId, '会话 ID 已复制') },
    { label: '复制主机名', run: () => void store.copy(session.hostname || '', '主机名已复制') },
    { separator: true },
    { label: '关闭会话', danger: true, run: () => void store.closeSession(session.sessionId) },
    { label: '吊销植入体', danger: true, run: () => void store.revokeImplantForSession(session) },
  );
  return items;
}

/** Side-by-side session panes with a draggable (persisted) split ratio. */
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
  const minPane = 340;
  const minLeft = Math.max(minPane, Math.round(effW * LAYOUT_LIMITS.splitRatio.min));
  const minAllowed = Math.min(minLeft, Math.round(effW * 0.45));
  const maxLeft = Math.max(
    minAllowed + 40,
    Math.min(effW - minPane, Math.round(effW * LAYOUT_LIMITS.splitRatio.max)),
  );
  const leftPx = Math.min(maxLeft, Math.max(minAllowed, Math.round(effW * splitRatio)));

  return (
    <div ref={wrapRef} className="flex min-h-0 min-w-0 flex-1" data-split="on">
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

export function SessionsView() {
  const sessions = useAppStore((s) => s.sessions);
  const leases = useAppStore((s) => s.leases);
  const vrfFilter = useAppStore((s) => s.vrfFilter);
  const selectedSessionId = useAppStore((s) => s.selectedSessionId);
  const splitSessionId = useAppStore((s) => s.splitSessionId);
  const sessionSearch = useAppStore((s) => s.sessionSearch);
  const sessionOnlineOnly = useAppStore((s) => s.sessionOnlineOnly);
  const selectSession = useAppStore((s) => s.selectSession);
  const setSessionSearch = useAppStore((s) => s.setSessionSearch);
  const setSessionOnlineOnly = useAppStore((s) => s.setSessionOnlineOnly);
  const setView = useAppStore((s) => s.setView);
  const layout = useAppStore((s) => s.layout);
  const setLayout = useAppStore((s) => s.setLayout);
  const toggleSidebar = useAppStore((s) => s.toggleSidebar);

  const [menu, setMenu] = useState<{ x: number; y: number; sessionId: string } | null>(null);
  const [moreMenu, setMoreMenu] = useState<{ x: number; y: number } | null>(null);

  const listed = useMemo<ListedSession[]>(() => {
    const term = sessionSearch.trim().toLowerCase();
    const filtered = sessions.filter((s) => {
      if (vrfFilter && s.vrfId !== vrfFilter) return false;
      if (sessionOnlineOnly && s.state !== 'ONLINE') return false;
      if (!term) return true;
      return [s.sessionId, s.hostname, s.username, s.vrfId, s.osBuild, s.arch, s.implantUuid, ...(s.ips || [])]
        .some((v) => String(v || '').toLowerCase().includes(term));
    });
    const bySort = (a: SessionSummary, b: SessionSummary) => {
      const ao = a.state === 'ONLINE' ? 0 : 1;
      const bo = b.state === 'ONLINE' ? 0 : 1;
      if (ao !== bo) return ao - bo;
      return String(a.hostname || a.sessionId).localeCompare(String(b.hostname || b.sessionId));
    };
    if (term) return filtered.slice().sort(bySort).map((session) => ({ session, depth: 0 }));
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
  }, [sessions, vrfFilter, sessionOnlineOnly, sessionSearch]);

  const selected = sessions.find((s) => s.sessionId === selectedSessionId) || null;
  const splitSession =
    splitSessionId && splitSessionId !== selectedSessionId
      ? sessions.find((s) => s.sessionId === splitSessionId) || null
      : null;
  const onlineCount = sessions.filter((s) => s.state === 'ONLINE').length;
  const menuSession = menu ? sessions.find((s) => s.sessionId === menu.sessionId) || null : null;

  const refreshSessions = async () => {
    try {
      await useAppStore.getState().loadSessions();
      await useAppStore.getState().loadLeases();
    } catch (err) {
      useAppStore.getState().toast(`刷新会话失败：${(err as Error).message}`, 'error');
    }
  };

  return (
    <div className="flex h-full min-h-0">
      {!layout.sidebarCollapsed ? (
        <>
      <aside
        style={{ width: layout.sidebarWidth }}
        className="flex min-w-0 flex-none flex-col border-r border-line bg-panel"
      >
        <div className="flex flex-none items-center justify-between gap-2 border-b border-line px-3 py-2.5">
          <div className="flex items-center gap-2">
            <span className="text-[13px] font-semibold">会话</span>
            <span className="text-[11.5px] text-muted">
              {onlineCount}/{sessions.length} 在线
            </span>
          </div>
          <div className="flex items-center gap-0.5">
            <button type="button" className="icon-btn !h-6 !w-6" title="刷新会话" aria-label="刷新会话" onClick={() => void refreshSessions()}>
              <IconRefresh size={13} />
            </button>
            <button
              type="button"
              className="icon-btn !h-6 !w-6"
              title="折叠会话列表 (Ctrl+B)"
              aria-label="折叠会话列表"
              onClick={toggleSidebar}
            >
              <IconChevronLeft size={13} />
            </button>
          </div>
        </div>
        <div className="flex-none space-y-2 px-3 py-2.5">
          <div className="relative">
            <IconSearch size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-muted" />
            <input
              id="session-search"
              data-testid="session-search"
              className="input !h-8 !pl-7 !text-[12.5px]"
              placeholder="搜索主机 / 用户 / IP"
              value={sessionSearch}
              onChange={(e) => setSessionSearch(e.target.value)}
            />
          </div>
          <label className="flex w-fit items-center gap-1.5 text-[12px] text-muted">
            <input
              type="checkbox"
              checked={sessionOnlineOnly}
              onChange={(e) => setSessionOnlineOnly(e.target.checked)}
            />
            仅在线
          </label>
        </div>
        <div id="session-tree" className="min-h-0 flex-1 overflow-auto px-2 pb-3">
          {listed.length === 0 ? (
            <EmptyState
              className="!px-2 !py-8"
              title={sessions.length === 0 ? '暂无会话' : '没有匹配的会话'}
              hint={
                sessions.length === 0
                  ? '创建监听器并生成载荷，在目标上运行 Workhorse 后会话会出现在这里。'
                  : '调整搜索词、仅在线筛选或顶部 VRF 过滤。'
              }
            />
          ) : (
            listed.map(({ session, depth }) => {
              const lease = findActiveLease(leases, session.sessionId);
              const isSelected = session.sessionId === selectedSessionId;
              return (
                <div
                  key={session.sessionId}
                  role="button"
                  tabIndex={0}
                  data-session={session.sessionId}
                  className={cx(
                    'group relative mb-0.5 flex cursor-pointer items-center gap-2 rounded-md py-1.5 pr-1.5 transition-colors',
                    isSelected ? 'bg-accent-soft' : 'hover:bg-hover',
                  )}
                  style={{ paddingLeft: 8 + depth * 14 }}
                  onClick={() => selectSession(session.sessionId)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      selectSession(session.sessionId);
                    }
                  }}
                  onContextMenu={(e) => {
                    e.preventDefault();
                    selectSession(session.sessionId);
                    setMenu({ x: e.clientX, y: e.clientY, sessionId: session.sessionId });
                  }}
                >
                  <span
                    className={cx(
                      'dot flex-none',
                      session.state === 'ONLINE' ? 'dot-ok' : stateTone(session.state) === 'bad' ? 'dot-bad' : '',
                    )}
                    title={labelFor(session.state)}
                  />
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-[13px] font-medium leading-5">
                      {depth > 0 ? <span className="text-muted">↳ </span> : null}
                      {session.hostname || session.sessionId.slice(-8)}
                    </div>
                    <div className="truncate text-[11px] leading-4 text-muted">
                      {session.username || '-'} · {session.vrfId || '-'} · {(session.ips || [])[0] || '-'}
                    </div>
                  </div>
                  <div className="flex flex-none flex-col items-end gap-0.5">
                    {lease ? (
                      <span className="text-warn" title={`${labelFor(lease.lockMode)}租约 · 持有者 ${lease.holderId || '-'}`}>
                        <IconLock size={11} />
                      </span>
                    ) : null}
                    <span className="text-[10.5px] text-muted">{session.sleepSec ?? '-'}s</span>
                  </div>
                  <button
                    type="button"
                    className="icon-btn absolute right-1 top-1/2 !h-6 !w-6 -translate-y-1/2 opacity-0 group-hover:opacity-100 focus:opacity-100"
                    title="更多操作"
                    aria-label="会话操作"
                    onClick={(e) => {
                      e.stopPropagation();
                      const rect = (e.currentTarget as HTMLElement).getBoundingClientRect();
                      selectSession(session.sessionId);
                      setMenu({ x: rect.right - 4, y: rect.bottom + 4, sessionId: session.sessionId });
                    }}
                  >
                    <IconMore size={14} />
                  </button>
                </div>
              );
            })
          )}
        </div>
      </aside>
      <Splitter
        orientation="vertical"
        value={layout.sidebarWidth}
        min={200}
        max={420}
        defaultValue={272}
        onChange={(v) => setLayout({ sidebarWidth: v })}
        label="会话列表宽度"
      />
        </>
      ) : null}

      <div className="flex min-w-0 flex-1 flex-col">
        <SessionTabStrip />
        {selected ? (
          splitSession ? (
            <SplitPanes primary={selected} secondary={splitSession} onMore={(x, y) => setMoreMenu({ x, y })} />
          ) : (
            <SessionWorkspace
              key={selected.sessionId}
              session={selected}
              active
              showSidebarExpand={layout.sidebarCollapsed}
              onExpandSidebar={toggleSidebar}
              onMore={(x, y) => setMoreMenu({ x, y })}
            />
          )
        ) : (
          <section className="flex min-w-0 flex-1 items-center justify-center p-6">
            <EmptyState
              icon={<IconMonitor size={38} />}
              title="选择一个会话开始操作"
              hint="从左侧列表选择会话后，可在此使用控制台、文件浏览、任务队列与概览；已打开的会话会保留在顶部标签中，可随时并排查看两个会话。还没有会话时，先创建监听器并生成载荷，在目标上运行 Workhorse 后会话会自动出现。"
              action={
                <div className="flex flex-wrap items-center justify-center gap-2">
                  {layout.sidebarCollapsed ? (
                    <button type="button" className="btn" onClick={toggleSidebar}>
                      展开会话列表
                    </button>
                  ) : null}
                  <button type="button" className="btn" onClick={() => setView('listeners')}>
                    前往监听器
                  </button>
                  <button type="button" className="btn btn-primary" onClick={() => setView('payloads')}>
                    前往载荷
                  </button>
                </div>
              }
            />
          </section>
        )}
      </div>

      {menu && menuSession ? (
        <ContextMenu
          x={menu.x}
          y={menu.y}
          items={sessionMenuItems(menuSession)}
          onClose={() => setMenu(null)}
        />
      ) : null}
      {moreMenu && selected ? (
        <ContextMenu
          x={moreMenu.x}
          y={moreMenu.y}
          items={workspaceMoreItems(selected)}
          onClose={() => setMoreMenu(null)}
        />
      ) : null}
    </div>
  );
}
