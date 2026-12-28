import { useEffect } from 'react';
import { CommandPalette } from './components/CommandPalette';
import { DiagnosticsDialog } from './components/DiagnosticsDialog';
import { FilePreviewDialog } from './components/FilePreviewDialog';
import { HashDialog } from './components/HashDialog';
import {
  IconActivity,
  IconCommand,
  IconDatabase,
  IconLogout,
  IconMonitor,
  IconMoon,
  IconPackage,
  IconServer,
  IconShield,
  IconSignal,
  IconSun,
} from './components/Icon';
import { LeaseDialog } from './components/LeaseDialog';
import { RunCapabilityDialog } from './components/RunCapabilityDialog';
import { ServerInfoDialog } from './components/ServerInfoDialog';
import { TaskDetailDrawer } from './components/TaskDetailDrawer';
import { ConfirmHost, PromptHost, ToastHost, cx } from './components/ui';
import { useAppStore, type ViewKey } from './store';
import { EventsView } from './views/EventsView';
import { GovernanceView } from './views/GovernanceView';
import { InfraView } from './views/InfraView';
import { ListenersView } from './views/ListenersView';
import { LoginView } from './views/LoginView';
import { PayloadsView } from './views/PayloadsView';
import { SessionsView } from './views/SessionsView';
import { VaultView } from './views/VaultView';

const NAV: { key: ViewKey; label: string; icon: (p: { size?: number }) => React.ReactElement }[] = [
  { key: 'sessions', label: '会话', icon: IconMonitor },
  { key: 'listeners', label: '监听器', icon: IconSignal },
  { key: 'payloads', label: '载荷', icon: IconPackage },
  { key: 'infra', label: '基础设施', icon: IconServer },
  { key: 'governance', label: '治理', icon: IconShield },
  { key: 'events', label: '事件', icon: IconActivity },
  { key: 'vault', label: '证据', icon: IconDatabase },
];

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

  const vrfs = Array.from(
    new Set([...sessions.map((s) => s.vrfId), ...listeners.map((l) => l.vrfId)].filter(Boolean) as string[]),
  ).sort();
  const streamLabel = streamOpen ? '事件流实时' : streamFailures > 0 ? '事件流重连中' : '事件流轮询';

  return (
    <header className="flex h-12 flex-none items-center gap-3 border-b border-line bg-panel px-3.5">
      <div className="flex min-w-0 items-center gap-2.5">
        <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-accent text-white">
          <IconShield size={16} />
        </span>
        <span className="text-[15px] font-semibold tracking-tight">CyberStrike</span>
        <span className="hidden text-xs text-muted sm:inline">操作工作台</span>
        <span
          className="badge hidden md:inline-flex"
          title="覆盖式 AI 不参与当前人工操作；纯人工流程不依赖 LLM 或 agentd"
        >
          纯人工模式
        </span>
      </div>

      <div className="ml-1 flex min-w-0 items-center gap-2">
        <span
          className="flex items-center gap-1.5 text-xs text-muted"
          title={
            (serverInfo?.version ? `CyberStrike ${serverInfo.version} · ` : '') +
            `${streamLabel} · ${authMode === 'mtls' ? 'mTLS 角色证书' : '令牌会话'}`
          }
        >
          <span
            className={cx('dot', streamOpen ? 'dot-ok' : streamFailures > 0 ? 'dot-warn' : 'dot-ok')}
          />
          <span className="truncate">已连接 · {operator || '操作员'}</span>
        </span>
        <button
          type="button"
          className="hidden rounded px-1.5 py-0.5 text-[11.5px] text-muted hover:bg-hover hover:text-text lg:inline-block"
          title="查看服务器信息"
          onClick={() => setServerInfoOpen(true)}
        >
          服务器
        </button>
      </div>

      <div className="flex-1" />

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
        className="btn btn-ghost btn-sm hidden !text-muted sm:inline-flex"
        onClick={() => setPaletteOpen(true)}
        title="全局命令面板 (Ctrl+K)"
      >
        <IconCommand size={14} />
        <span>命令面板</span>
        <span className="kbd">Ctrl K</span>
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

  return (
    <nav
      className="flex w-[72px] flex-none flex-col items-center gap-1 border-r border-line bg-panel py-2.5"
      aria-label="主导航"
    >
      {NAV.map((item) => {
        const Icon = item.icon;
        const active = view === item.key;
        const badge =
          item.key === 'sessions' && onlineSessions > 0
            ? { text: String(onlineSessions), cls: 'bg-accent-soft text-accent' }
            : item.key === 'governance' && pendingApprovals > 0
              ? { text: String(pendingApprovals), cls: 'bg-warn-soft text-warn' }
              : null;
        return (
          <button
            key={item.key}
            type="button"
            className={cx(
              'rail-item relative flex w-[58px] flex-col items-center gap-1 rounded-lg py-2 text-[11px] transition-colors',
              active ? 'bg-accent-soft text-accent' : 'text-muted hover:bg-hover hover:text-text',
            )}
            data-testid={`nav-${item.key}`}
            title={item.label}
            onClick={() => setView(item.key)}
          >
            <Icon size={19} />
            <span>{item.label}</span>
            {badge ? (
              <span
                className={cx(
                  'absolute right-1 top-1 min-w-[16px] rounded-full px-1 text-center text-[10px] leading-4 font-semibold',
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

  useEffect(() => {
    void useAppStore.getState().init();
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        const state = useAppStore.getState();
        if (!state.sessionActive) return;
        e.preventDefault();
        state.setPaletteOpen(!state.paletteOpen);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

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
        <main className="min-w-0 flex-1 overflow-hidden">
          {view === 'sessions' ? <SessionsView /> : null}
          {view === 'listeners' ? <ListenersView /> : null}
          {view === 'payloads' ? <PayloadsView /> : null}
          {view === 'infra' ? <InfraView /> : null}
          {view === 'governance' ? <GovernanceView /> : null}
          {view === 'events' ? <EventsView /> : null}
          {view === 'vault' ? <VaultView /> : null}
        </main>
      </div>
      <CommandPalette />
      <TaskDetailDrawer />
      <RunCapabilityDialog />
      <DiagnosticsDialog />
      <LeaseDialog />
      <ServerInfoDialog />
      <FilePreviewDialog />
      <HashDialog />
      <ConfirmHost />
      <PromptHost />
      <ToastHost />
    </div>
  );
}
