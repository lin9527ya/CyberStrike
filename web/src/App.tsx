import { useEffect, useState } from 'react';
import type { SessionSummary } from './api/types';
import { CommandPalette } from './components/CommandPalette';
import { ConsoleDock } from './components/ConsoleDock';
import { DiagnosticsDialog } from './components/DiagnosticsDialog';
import { FilePreviewDialog } from './components/FilePreviewDialog';
import { HashDialog } from './components/HashDialog';
import {
  IconActivity,
  IconCommand,
  IconDatabase,
  IconGraph,
  IconList,
  IconLogout,
  IconMonitor,
  IconMoon,
  IconPackage,
  IconServer,
  IconShield,
  IconSignal,
  IconSun,
  IconTerminal,
} from './components/Icon';
import { InspectorPanel } from './components/InspectorPanel';
import { LeaseDialog } from './components/LeaseDialog';
import { RunCapabilityDialog } from './components/RunCapabilityDialog';
import { ServerInfoDialog } from './components/ServerInfoDialog';
import { ShortcutHelp } from './components/ShortcutHelp';
import { ConfirmHost, PromptHost, ToastHost, cx } from './components/ui';
import { isTerminalTask } from './lib/labels';
import { startRouter } from './router';
import { useAppStore, type ViewKey } from './store';
import { EventsView } from './views/EventsView';
import { GovernanceView } from './views/GovernanceView';
import { InfraView } from './views/InfraView';
import { ListenersView } from './views/ListenersView';
import { LoginView } from './views/LoginView';
import { PayloadsView } from './views/PayloadsView';
import { SessionsView } from './views/SessionsView';
import { TasksView } from './views/TasksView';
import { VaultView } from './views/VaultView';
import { WorldView } from './views/WorldView';

export const NAV: { key: ViewKey; label: string; icon: (p: { size?: number }) => React.ReactElement }[] = [
  { key: 'sessions', label: '会话', icon: IconMonitor },
  { key: 'world', label: '态势', icon: IconGraph },
  { key: 'tasks', label: '任务', icon: IconList },
  { key: 'listeners', label: '监听器', icon: IconSignal },
  { key: 'payloads', label: '载荷', icon: IconPackage },
  { key: 'infra', label: '基础设施', icon: IconServer },
  { key: 'governance', label: '治理', icon: IconShield },
  { key: 'events', label: '事件', icon: IconActivity },
  { key: 'vault', label: '证据', icon: IconDatabase },
];

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName.toLowerCase();
  return tag === 'input' || tag === 'textarea' || tag === 'select' || target.isContentEditable;
}

function orderedSessions(sessions: SessionSummary[]): SessionSummary[] {
  const bySort = (a: SessionSummary, b: SessionSummary) => {
    const ao = a.state === 'ONLINE' ? 0 : 1;
    const bo = b.state === 'ONLINE' ? 0 : 1;
    if (ao !== bo) return ao - bo;
    return String(a.hostname || a.sessionId).localeCompare(String(b.hostname || b.sessionId));
  };
  const byId = new Map(sessions.map((s) => [s.sessionId, s]));
  const children = new Map<string, SessionSummary[]>();
  const roots: SessionSummary[] = [];
  for (const s of sessions) {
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
  const out: SessionSummary[] = [];
  const walk = (s: SessionSummary) => {
    out.push(s);
    for (const c of children.get(s.sessionId) || []) walk(c);
  };
  roots.forEach(walk);
  return out;
}

function TopBar() {
  const operator = useAppStore((s) => s.operator);
  const authMode = useAppStore((s) => s.authMode);
  const theme = useAppStore((s) => s.theme);
  const toggleTheme = useAppStore((s) => s.toggleTheme);
  const vrfFilter = useAppStore((s) => s.vrfFilter);
  const setVrfFilter = useAppStore((s) => s.setVrfFilter);
  const sessions = useAppStore((s) => s.sessions);
  const listeners = useAppStore((s) => s.listeners);
  const serverInfo = useAppStore((s) => s.serverInfo);
  const streamOpen = useAppStore((s) => s.streamOpen);
  const streamFailures = useAppStore((s) => s.streamFailures);
  const logout = useAppStore((s) => s.logout);
  const setPaletteOpen = useAppStore((s) => s.setPaletteOpen);
  const setServerInfoOpen = useAppStore((s) => s.setServerInfoOpen);
  const setView = useAppStore((s) => s.setView);
  const setGovernanceTab = useAppStore((s) => s.setGovernanceTab);
  const dockOpen = useAppStore((s) => s.layout.dockOpen);
  const toggleDock = useAppStore((s) => s.toggleDock);
  const pendingApprovals = useAppStore((s) => s.approvals.filter((a) => a.state === 'PENDING').length);
  const activeTasks = useAppStore((s) => s.tasks.filter((t) => !isTerminalTask(t.state)).length);

  const vrfs = Array.from(
    new Set([...sessions.map((s) => s.vrfId), ...listeners.map((l) => l.vrfId)].filter(Boolean) as string[]),
  ).sort();
  const streamLabel = streamOpen ? '事件流实时' : streamFailures > 0 ? '事件流重连中' : '事件流轮询';

  return (
    <header className="flex h-12 flex-none items-center gap-2 border-b border-line bg-panel px-3">
      <div className="flex min-w-0 items-center gap-2.5">
        <span className="flex h-7 w-7 flex-none items-center justify-center rounded-lg bg-accent text-white">
          <IconShield size={16} />
        </span>
        <span className="flex-none text-[15px] font-semibold tracking-tight">CyberStrike</span>
        <span className="hidden text-xs text-muted lg:inline">操作工作台</span>
      </div>

      <div className="ml-1 flex min-w-0 items-center gap-2">
        <span
          className="flex items-center gap-1.5 text-xs text-muted"
          title={
            (serverInfo?.version ? `CyberStrike ${serverInfo.version} · ` : '') +
            `${streamLabel} · ${authMode === 'mtls' ? 'mTLS 角色证书' : '令牌会话'}`
          }
        >
          <span className={cx('dot', streamOpen ? 'dot-ok' : streamFailures > 0 ? 'dot-warn' : 'dot-ok')} />
          <span className="truncate">
            已连接 · {operator || '操作员'}
            <span className="hidden md:inline"> · {streamLabel}</span>
          </span>
        </span>
      </div>

      <div className="flex-1" />

      {pendingApprovals > 0 ? (
        <button
          type="button"
          className="btn btn-sm !border-warn/40 !bg-warn-soft !text-warn"
          title="有待审批任务，点击前往治理 / 审批"
          onClick={() => {
            setView('governance');
            setGovernanceTab('approvals');
          }}
        >
          待审批 {pendingApprovals}
        </button>
      ) : null}
      {activeTasks > 0 ? (
        <button
          type="button"
          className="btn btn-ghost btn-sm hidden !text-muted hover:!text-text sm:inline-flex"
          title="活动任务，点击打开全局任务台账"
          onClick={() => setView('tasks')}
        >
          活动任务 {activeTasks}
        </button>
      ) : null}

      {vrfs.length > 0 ? (
        <label className="hidden items-center gap-1.5 text-xs text-muted sm:flex">
          <span>VRF</span>
          <select
            className="input !h-7 !w-auto !py-0.5 !text-xs"
            value={vrfFilter}
            onChange={(e) => void setVrfFilter(e.target.value)}
            aria-label="VRF 过滤"
          >
            <option value="">全部</option>
            {vrfs.map((v) => (
              <option key={v} value={v}>
                {v}
              </option>
            ))}
          </select>
        </label>
      ) : null}

      <button
        type="button"
        className="btn btn-ghost btn-sm hidden !text-muted lg:inline-flex"
        onClick={() => setPaletteOpen(true)}
        title="全局命令面板 (Ctrl+K)"
      >
        <IconCommand size={14} />
        <span>命令面板</span>
        <span className="kbd">Ctrl K</span>
      </button>

      <button
        type="button"
        className={cx('icon-btn', dockOpen && '!bg-accent-soft !text-accent')}
        title="底部停靠区：控制台 / 任务台账 / 事件流 (Ctrl+`)"
        aria-label="底部停靠区"
        aria-pressed={dockOpen}
        onClick={toggleDock}
      >
        <IconTerminal size={16} />
      </button>

      <button
        type="button"
        className="icon-btn"
        title="服务器信息"
        aria-label="服务器信息"
        onClick={() => setServerInfoOpen(true)}
      >
        <IconServer size={16} />
      </button>

      <button
        type="button"
        id="theme-toggle"
        className="icon-btn"
        aria-label="界面主题"
        title={theme === 'dark' ? '切换到明亮主题' : '切换到黑暗主题'}
        onClick={toggleTheme}
      >
        {theme === 'dark' ? <IconSun size={16} /> : <IconMoon size={16} />}
      </button>

      {authMode !== 'mtls' ? (
        <button type="button" className="icon-btn" title="退出登录" aria-label="退出登录" onClick={logout}>
          <IconLogout size={16} />
        </button>
      ) : null}
    </header>
  );
}

function Rail() {
  const view = useAppStore((s) => s.view);
  const setView = useAppStore((s) => s.setView);
  const onlineSessions = useAppStore((s) => s.sessions.filter((s) => s.state === 'ONLINE').length);
  const pendingApprovals = useAppStore((s) => s.approvals.filter((a) => a.state === 'PENDING').length);
  const attentionTasks = useAppStore(
    (s) => s.tasks.filter((t) => !isTerminalTask(t.state) || String(t.state || '').includes('UNCERTAIN')).length,
  );

  return (
    <nav
      className="flex w-16 flex-none flex-col items-center gap-1 border-r border-line bg-panel py-2.5"
      aria-label="主导航"
    >
      {NAV.map((item) => {
        const Icon = item.icon;
        const active = view === item.key;
        const badge =
          item.key === 'sessions' && onlineSessions > 0
            ? { text: String(onlineSessions), cls: 'bg-accent-soft text-accent' }
            : item.key === 'tasks' && attentionTasks > 0
              ? { text: String(attentionTasks), cls: 'bg-accent-soft text-accent' }
              : item.key === 'governance' && pendingApprovals > 0
                ? { text: String(pendingApprovals), cls: 'bg-warn-soft text-warn' }
                : null;
        return (
          <button
            key={item.key}
            type="button"
            className={cx(
              'rail-item relative flex w-[56px] flex-none flex-col items-center gap-0.5 rounded-lg py-1.5 text-[10.5px] transition-colors',
              active ? 'bg-accent-soft text-accent' : 'text-muted hover:bg-hover hover:text-text',
            )}
            data-testid={`nav-${item.key}`}
            title={item.label}
            aria-current={active ? 'page' : undefined}
            onClick={() => setView(item.key)}
          >
            <Icon size={18} />
            <span>{item.label}</span>
            {badge ? (
              <span
                className={cx(
                  'absolute right-0.5 top-0.5 min-w-[16px] rounded-full px-1 text-center text-[10px] leading-4 font-semibold',
                  badge.cls,
                )}
              >
                {badge.text}
              </span>
            ) : null}
          </button>
        );
      })}
    </nav>
  );
}

export function App() {
  const booting = useAppStore((s) => s.booting);
  const sessionActive = useAppStore((s) => s.sessionActive);
  const view = useAppStore((s) => s.view);
  const [helpOpen, setHelpOpen] = useState(false);

  useEffect(() => {
    void useAppStore.getState().init();
  }, []);

  useEffect(() => {
    startRouter();
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const state = useAppStore.getState();
      if (!state.sessionActive) return;
      const key = e.key;
      const lower = key.toLowerCase();
      const mod = e.ctrlKey || e.metaKey;
      if (mod && !e.altKey && lower === 'k') {
        e.preventDefault();
        state.setPaletteOpen(!state.paletteOpen);
        return;
      }
      if (mod && !e.altKey && (e.code === 'Backquote' || key === '`')) {
        e.preventDefault();
        state.toggleDock();
        return;
      }
      if (key === 'Escape') {
        if (helpOpen) setHelpOpen(false);
        return;
      }
      if (isEditableTarget(e.target)) return;
      if (mod && !e.altKey && lower === 'b') {
        e.preventDefault();
        state.toggleSidebar();
        return;
      }
      if (mod && !e.altKey && lower === 'j') {
        e.preventDefault();
        state.toggleInspector();
        return;
      }
      if (e.altKey && !mod) {
        if (/^[1-9]$/.test(key)) {
          const item = NAV[Number(key) - 1];
          if (item) {
            e.preventDefault();
            state.setView(item.key);
          }
          return;
        }
        if (key === 'ArrowUp' || key === 'ArrowDown') {
          e.preventDefault();
          const list = orderedSessions(state.sessions);
          if (!list.length) return;
          const cur = list.findIndex((s) => s.sessionId === state.selectedSessionId);
          const nextIdx = cur < 0 ? 0 : (cur + (key === 'ArrowDown' ? 1 : -1) + list.length) % list.length;
          state.setView('sessions');
          state.selectSession(list[nextIdx].sessionId);
          return;
        }
      }
      if (key === '?' && !mod && !e.altKey) {
        e.preventDefault();
        setHelpOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [helpOpen]);

  if (booting) {
    return (
      <div className="flex h-full items-center justify-center text-[13px] text-muted">正在连接 Teamserver…</div>
    );
  }
  if (!sessionActive) {
    return (
      <>
        <LoginView />
        <ToastHost />
      </>
    );
  }

  return (
    <div className="flex h-full flex-col">
      <TopBar />
      <div className="flex min-h-0 flex-1">
        <Rail />
        <div className="flex min-w-0 flex-1 flex-col">
          <div className="flex min-h-0 flex-1">
            <main className="min-w-0 flex-1 overflow-hidden">
              {view === 'sessions' ? <SessionsView /> : null}
              {view === 'world' ? <WorldView /> : null}
              {view === 'tasks' ? <TasksView /> : null}
              {view === 'listeners' ? <ListenersView /> : null}
              {view === 'payloads' ? <PayloadsView /> : null}
              {view === 'infra' ? <InfraView /> : null}
              {view === 'governance' ? <GovernanceView /> : null}
              {view === 'events' ? <EventsView /> : null}
              {view === 'vault' ? <VaultView /> : null}
            </main>
            <InspectorPanel />
          </div>
          <ConsoleDock />
        </div>
      </div>
      <CommandPalette />
      <RunCapabilityDialog />
      <DiagnosticsDialog />
      <LeaseDialog />
      <ServerInfoDialog />
      <FilePreviewDialog />
      <HashDialog />
      <ShortcutHelp open={helpOpen} onClose={() => setHelpOpen(false)} />
      <ConfirmHost />
      <PromptHost />
      <ToastHost />
    </div>
  );
}
