import { useMemo, useState } from 'react';
import type { SessionSummary } from '../api/types';
import { ContextMenu, type ContextMenuItem } from '../components/ContextMenu';
import {
  IconLock,
  IconMonitor,
  IconMore,
  IconPlay,
  IconRefresh,
  IconSearch,
} from '../components/Icon';
import { Badge, CopyButton, EmptyState, StateBadge, Tabs, cx } from '../components/ui';
import { findActiveLease, leaseTokenForActor } from '../lib/format';
import { labelFor, stateTone } from '../lib/labels';
import { useAppStore, type WorkspaceTab } from '../store';
import { ConsoleTab } from './session/ConsoleTab';
import { FilesTab } from './session/FilesTab';
import { OverviewTab } from './session/OverviewTab';
import { TasksTab } from './session/TasksTab';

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
    {
      label: '控制台',
      run: () => {
        store.selectSession(session.sessionId);
        store.setWorkspaceTab('console');
      },
    },
    {
      label: '文件',
      run: () => {
        store.selectSession(session.sessionId);
        store.setWorkspaceTab('files');
      },
    },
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

export function SessionsView() {
  const sessions = useAppStore((s) => s.sessions);
  const leases = useAppStore((s) => s.leases);
  const vrfFilter = useAppStore((s) => s.vrfFilter);
  const selectedSessionId = useAppStore((s) => s.selectedSessionId);
  const sessionSearch = useAppStore((s) => s.sessionSearch);
  const sessionOnlineOnly = useAppStore((s) => s.sessionOnlineOnly);
  const workspaceTab = useAppStore((s) => s.workspaceTab);
  const selectSession = useAppStore((s) => s.selectSession);
  const setSessionSearch = useAppStore((s) => s.setSessionSearch);
  const setSessionOnlineOnly = useAppStore((s) => s.setSessionOnlineOnly);
  const setWorkspaceTab = useAppStore((s) => s.setWorkspaceTab);
  const setView = useAppStore((s) => s.setView);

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
  const onlineCount = sessions.filter((s) => s.state === 'ONLINE').length;
  const menuSession = menu ? sessions.find((s) => s.sessionId === menu.sessionId) || null : null;
  const selectedLease = selected ? findActiveLease(leases, selected.sessionId) : null;
  const selectedMine = selectedLease && selected ? leaseTokenForActor(selectedLease, useAppStore.getState().operator) : '';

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
      <aside className="flex w-[272px] flex-none flex-col border-r border-line bg-panel">
        <div className="flex flex-none items-center justify-between gap-2 border-b border-line px-3 py-2.5">
          <div className="flex items-center gap-2">
            <span className="text-[13px] font-semibold">会话</span>
            <span className="text-[11.5px] text-muted">
              {onlineCount}/{sessions.length} 在线
            </span>
          </div>
          <button type="button" className="icon-btn !h-6 !w-6" title="刷新会话" aria-label="刷新会话" onClick={() => void refreshSessions()}>
            <IconRefresh size={13} />
          </button>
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

      {selected ? (
        <section className="flex min-w-0 flex-1 flex-col">
          <header className="flex flex-none flex-wrap items-center justify-between gap-2 border-b border-line px-4 py-3">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="truncate text-[16px] font-semibold tracking-tight">
                  {selected.hostname || selected.sessionId.slice(-8)}
                </h2>
                <StateBadge value={selected.state} />
                {selectedLease ? (
                  <Badge tone={selectedMine ? 'accent' : 'warn'}>
                    <IconLock size={11} />
                    {labelFor(selectedLease.lockMode)}
                    {selectedMine ? ' · 本人' : selectedLease.holderId ? ` · ${selectedLease.holderId}` : ''}
                  </Badge>
                ) : null}
                {selected.parentSessionId ? <Badge>P2P 子会话</Badge> : null}
              </div>
              <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12px] text-muted">
                <span>{selected.username || '-'}</span>
                <span>·</span>
                <span>{selected.osBuild || '-'} {selected.arch || ''}</span>
                <span>·</span>
                <span className="font-mono">{(selected.ips || []).join(', ') || '-'}</span>
                <span>·</span>
                <span className="font-mono text-[11.5px]">{selected.sessionId}</span>
                <CopyButton text={selected.sessionId} title="复制会话 ID" />
              </div>
            </div>
            <div className="flex flex-none items-center gap-1.5">
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => useAppStore.getState().openRunCapability('', null, selected.sessionId)}
              >
                <IconPlay size={13} />
                运行能力
              </button>
              {selectedLease && selectedMine ? (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => useAppStore.getState().openLeaseDialog('renew', selected.sessionId)}
                >
                  <IconLock size={13} />
                  续期租约
                </button>
              ) : (
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    useAppStore.getState().openLeaseDialog('acquire', selected.sessionId, 'LEASE_MODE_EXCLUSIVE_MUTATE')
                  }
                >
                  <IconLock size={13} />
                  {selectedLease ? '接管租约' : '独占接管'}
                </button>
              )}
              <button
                type="button"
                className="icon-btn"
                title="更多操作"
                aria-label="更多操作"
                onClick={(e) => {
                  const rect = (e.currentTarget as HTMLElement).getBoundingClientRect();
                  setMoreMenu({ x: rect.right - 4, y: rect.bottom + 4 });
                }}
              >
                <IconMore size={16} />
              </button>
            </div>
          </header>

          <div className="flex-none px-4">
            <Tabs<WorkspaceTab>
              tabs={[
                { key: 'console', label: '控制台' },
                { key: 'files', label: '文件' },
                { key: 'tasks', label: '任务' },
                { key: 'overview', label: '概览' },
              ]}
              value={workspaceTab}
              onChange={setWorkspaceTab}
              className="!px-0"
            />
          </div>

          <div className="min-h-0 flex-1 overflow-hidden">
            {workspaceTab === 'console' ? <ConsoleTab key={selected.sessionId} session={selected} /> : null}
            {workspaceTab === 'files' ? <FilesTab key={selected.sessionId} session={selected} /> : null}
            {workspaceTab === 'tasks' ? <TasksTab key={selected.sessionId} session={selected} /> : null}
            {workspaceTab === 'overview' ? <OverviewTab key={selected.sessionId} session={selected} /> : null}
          </div>
        </section>
      ) : (
        <section className="flex min-w-0 flex-1 items-center justify-center p-6">
          <EmptyState
            icon={<IconMonitor size={38} />}
            title="选择一个会话开始操作"
            hint="从左侧列表选择会话后，可在此使用控制台、文件浏览、任务队列与概览。还没有会话时，先创建监听器并生成载荷，在目标上运行 Workhorse 后会话会自动出现。"
            action={
              <div className="flex flex-wrap items-center justify-center gap-2">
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
