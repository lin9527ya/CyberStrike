import { useEffect, useMemo, useRef, useState } from 'react';
import { downloadAuthenticated } from './api/client';
import type { SessionSummary } from './api/types';
import { CommandPalette } from './components/CommandPalette';
import { DiagnosticsDialog } from './components/DiagnosticsDialog';
import { FilePreviewDialog } from './components/FilePreviewDialog';
import { HashDialog } from './components/HashDialog';
import {
  IconActivity,
  IconAlert,
  IconDatabase,
  IconEye,
  IconEyeOff,
  IconGraph,
  IconLock,
  IconLogout,
  IconMonitor,
  IconMoon,
  IconMore,
  IconPackage,
  IconSearch,
  IconServer,
  IconShield,
  IconSignal,
  IconSun,
} from './components/Icon';
import { InspectorPanel } from './components/InspectorPanel';
import { LeaseDialog } from './components/LeaseDialog';
import { RunCapabilityDialog } from './components/RunCapabilityDialog';
import { ServerInfoDialog } from './components/ServerInfoDialog';
import { ShortcutHelp } from './components/ShortcutHelp';
import { TimelineDialog } from './components/TimelineDialog';
import { ConfirmHost, PromptHost, ToastHost, cx } from './components/ui';
import { leaseTokenForActor } from './lib/format';
import { labelFor } from './lib/labels';
import { startRouter } from './router';
import { sessionHostOf, useAppStore, type ViewKey } from './store';
import { GovernanceView } from './views/GovernanceView';
import { InfraView } from './views/InfraView';
import { ListenersView } from './views/ListenersView';
import { LoginView } from './views/LoginView';
import { PayloadsView } from './views/PayloadsView';
import { SessionsView } from './views/SessionsView';
import { VaultView } from './views/VaultView';
import { WorldView } from './views/WorldView';

export const NAV: { key: ViewKey; label: string; title: string; icon: (p: { size?: number }) => React.ReactElement }[] = [
  { key: 'sessions', label: '会话', title: '会话工作台 (Alt+1)', icon: IconMonitor },
  { key: 'world', label: '拓扑', title: '世界模型拓扑 (Alt+2)', icon: IconGraph },
  { key: 'listeners', label: '监听', title: '监听器与流量塑形 (Alt+3)', icon: IconSignal },
  { key: 'payloads', label: '载荷', title: '载荷锻造与记录 (Alt+4)', icon: IconPackage },
  { key: 'governance', label: '治理', title: '审批、包络、租约与策略 (Alt+5)', icon: IconShield },
  { key: 'vault', label: '资产', title: '资产、武器库与清理 (Alt+6)', icon: IconDatabase },
  { key: 'infra', label: '基建', title: '基础设施、PKI、诊断与应急 (Alt+7)', icon: IconServer },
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

/**
 * VShell 4.9.3 (Vben Admin) style 48px horizontal top navigation header:
 * Brand (left) | Centered 7-item top menu (center) | VRF, RoE, alerts & tools (right).
 */
function TopBar({ onOpenHelp }: { onOpenHelp: () => void }) {
  const view = useAppStore((s) => s.view);
  const setView = useAppStore((s) => s.setView);
  const operator = useAppStore((s) => s.operator);
  const authMode = useAppStore((s) => s.authMode);
  const theme = useAppStore((s) => s.theme);
  const maskMode = useAppStore((s) => s.maskMode);
  const toggleTheme = useAppStore((s) => s.toggleTheme);
  const toggleMaskMode = useAppStore((s) => s.toggleMaskMode);
  const vrfFilter = useAppStore((s) => s.vrfFilter);
  const setVrfFilter = useAppStore((s) => s.setVrfFilter);
  const sessions = useAppStore((s) => s.sessions);
  const listeners = useAppStore((s) => s.listeners);
  const leases = useAppStore((s) => s.leases);
  const serverInfo = useAppStore((s) => s.serverInfo);
  const streamOpen = useAppStore((s) => s.streamOpen);
  const streamFailures = useAppStore((s) => s.streamFailures);
  const toast = useAppStore((s) => s.toast);
  const logout = useAppStore((s) => s.logout);
  const setPaletteOpen = useAppStore((s) => s.setPaletteOpen);
  const setServerInfoOpen = useAppStore((s) => s.setServerInfoOpen);
  const setGovernanceTab = useAppStore((s) => s.setGovernanceTab);
  const setInfraTab = useAppStore((s) => s.setInfraTab);
  const openWorkbenchPage = useAppStore((s) => s.openWorkbenchPage);
  const releaseLease = useAppStore((s) => s.releaseLease);

  const onlineSessions = useAppStore((s) => s.sessions.filter((x) => x.state === 'ONLINE').length);
  const pendingApprovals = useAppStore((s) => s.approvals.filter((a) => a.state === 'PENDING').length);
  const uncertainTasks = useAppStore(
    (s) => s.tasks.filter((t) => String(t.state || '').includes('UNCERTAIN')).length,
  );
  const pendingFootprints = useAppStore(
    (s) => s.footprints.filter((f) => f.status !== 'CLEANED' && f.status !== 'VERIFIED_CLEANED').length,
  );
  const expiringCerts = useAppStore((s) => {
    const soon = Date.now() + 24 * 3600 * 1000;
    return s.certs.filter((c) => !c.revokedAt && c.expiresAt && new Date(c.expiresAt).getTime() < soon).length;
  });

  const [openMenu, setOpenMenu] = useState<'roe' | 'leases' | 'sys' | null>(null);
  const [timelineOpen, setTimelineOpen] = useState(false);
  const barRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!openMenu) return;
    const onDown = (e: MouseEvent) => {
      if (barRef.current && !barRef.current.contains(e.target as Node)) setOpenMenu(null);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpenMenu(null);
    };
    window.addEventListener('mousedown', onDown);
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('mousedown', onDown);
      window.removeEventListener('keydown', onKey);
    };
  }, [openMenu]);

  const projects = useAppStore((s) => s.projects);
  const projectOptions = useMemo(() => {
    const map = new Map<string, { projectId: string; name: string; color: string; status: string; implicit?: boolean }>();
    for (const s of sessions) {
      if (s.vrfId && !map.has(s.vrfId)) {
        map.set(s.vrfId, { projectId: s.vrfId, name: s.vrfId, color: '#4f8cff', status: 'ACTIVE', implicit: true });
      }
    }
    for (const l of listeners) {
      if (l.vrfId && !map.has(l.vrfId)) {
        map.set(l.vrfId, { projectId: l.vrfId, name: l.vrfId, color: '#4f8cff', status: 'ACTIVE', implicit: true });
      }
    }
    for (const p of projects) {
      if (p.projectId) {
        map.set(p.projectId, {
          projectId: p.projectId,
          name: p.name || p.projectId,
          color: p.color || '#4f8cff',
          status: p.status || 'ACTIVE',
          implicit: p.implicit,
        });
      }
    }
    return Array.from(map.values()).sort((a, b) => a.projectId.localeCompare(b.projectId));
  }, [projects, sessions, listeners]);
  const activeProject = vrfFilter ? projectOptions.find((p) => p.projectId === vrfFilter) : undefined;

  const roeCidrs = useMemo(
    () => Array.from(new Set(listeners.flatMap((l) => l.allowedCidrs || []).filter(Boolean))),
    [listeners],
  );

  const myLeases = useMemo(
    () =>
      leases.filter((l) => l.lockMode && l.lockMode !== 'LEASE_MODE_FREE' && !!leaseTokenForActor(l, operator)),
    [leases, operator],
  );

  const streamLabel = streamOpen ? '实时' : streamFailures > 0 ? '重连中' : '轮询';

  return (
    <>
    <header
      ref={barRef}
      className="relative z-20 flex h-12 flex-none items-center justify-between gap-2 border-b border-line bg-panel px-4"
      style={{ boxShadow: '0 1px 2px rgba(0, 0, 0, 0.03)' }}
    >
      {/* Left: Brand + live connection status */}
      <div className="flex flex-none items-center gap-2.5">
        <button
          type="button"
          className="flex items-center gap-2 text-left"
          onClick={() => setView('sessions')}
          title="返回会话列表"
        >
          <span className="flex h-7 w-7 flex-none items-center justify-center rounded-[6px] bg-accent text-white">
            <IconShield size={15} />
          </span>
          <span className="text-[15px] font-semibold tracking-tight text-text">CyberStrike</span>
        </button>

        <span
          className="hidden items-center gap-1.5 border-l border-line pl-2.5 text-[11.5px] text-muted xl:flex"
          title={
            (serverInfo?.version ? `CyberStrike ${serverInfo.version} · ` : '') +
            `事件流${streamLabel} · ${authMode === 'mtls' ? 'mTLS 角色证书' : '令牌会话'}`
          }
        >
          <span className={cx('dot', streamOpen ? 'dot-ok' : streamFailures > 0 ? 'dot-warn' : 'dot-ok')} />
          <span className="maskable max-w-[110px] truncate">{operator || '操作员'}</span>
        </span>
      </div>

      {/* Center: VShell-style Horizontal Centered Top Menu (7 flat items) */}
      <nav
        aria-label="主导航"
        className="flex h-full min-w-0 items-center justify-center gap-0.5 overflow-x-auto px-2"
      >
        {NAV.map((item) => {
          const Icon = item.icon;
          const active = view === item.key;
          const badge =
            item.key === 'sessions' && onlineSessions > 0
              ? { text: String(onlineSessions), cls: 'bg-good-soft text-good' }
              : item.key === 'governance' && pendingApprovals > 0
                ? { text: String(pendingApprovals), cls: 'bg-warn-soft text-warn' }
                : item.key === 'vault' && pendingFootprints > 0
                  ? { text: String(pendingFootprints), cls: 'bg-panel-2 text-muted' }
                  : item.key === 'infra' && expiringCerts > 0
                    ? { text: String(expiringCerts), cls: 'bg-bad-soft text-bad' }
                    : null;
          return (
            <button
              key={item.key}
              type="button"
              data-testid={`nav-${item.key}`}
              title={item.title}
              aria-current={active ? 'page' : undefined}
              onClick={() => setView(item.key)}
              className={cx(
                'top-nav-item relative flex h-full flex-none items-center gap-1.5 border-b-2 px-3 text-[13px] transition-colors',
                active
                  ? 'border-accent font-medium text-accent'
                  : 'border-transparent text-muted hover:text-text',
              )}
            >
              <Icon size={15} />
              <span>{item.label}</span>
              {badge ? (
                <span
                  className={cx(
                    'rounded-full px-1.5 py-px text-[10.5px] font-semibold leading-3.5 tabular-nums',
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

      {/* Right: VRF, RoE, Alerts, Command Palette, Mask Mode, Theme, Operator menu */}
      <div className="flex flex-none items-center gap-1.5">
        {projectOptions.length > 0 ? (
          <div className="flex items-center gap-1.5" title="项目工作区（VRF 隔离范围）">
            <span
              aria-hidden="true"
              className="h-5 w-[3px] flex-none rounded-full"
              style={{ background: activeProject?.color || 'var(--line-strong, #94a3b8)' }}
            />
            <select
              className="input !h-7 !w-auto !py-0 !pl-2 !pr-5 !text-[11.5px]"
              value={vrfFilter}
              onChange={(e) => void setVrfFilter(e.target.value)}
              aria-label="项目工作区"
              title="切换项目工作区（按 VRF 隔离视图）"
            >
              <option value="">项目: 全部</option>
              {projectOptions.map((p) => (
                <option key={p.projectId} value={p.projectId}>
                  项目: {p.name}
                  {p.status === 'ARCHIVED' ? '（已归档）' : ''}
                </option>
              ))}
            </select>
          </div>
        ) : null}

        <div className="relative">
          <button
            type="button"
            className={cx(
              'badge cursor-pointer transition-colors hover:border-accent hover:text-text',
              roeCidrs.length === 0 && 'badge-warn',
            )}
            title="查看当前 RoE 授权 CIDR 围栏"
            onClick={() => setOpenMenu((m) => (m === 'roe' ? null : 'roe'))}
          >
            RoE · {roeCidrs.length > 0 ? `${roeCidrs.length}` : '未设'}
          </button>
          {openMenu === 'roe' ? (
            <div
              className="card animate-fade-in absolute right-0 top-8 z-40 w-80 p-3 text-[12px]"
              style={{ boxShadow: 'var(--shadow)' }}
            >
              <div className="flex items-center justify-between">
                <span className="font-semibold text-text">RoE 授权范围（只读）</span>
                <button
                  type="button"
                  className="text-[11.5px] text-accent hover:underline"
                  onClick={() => {
                    setOpenMenu(null);
                    setView('governance');
                    setGovernanceTab('policy');
                  }}
                >
                  查看策略
                </button>
              </div>
              <p className="mt-1 text-[11px] text-muted">RoE 硬围栏默认拒绝，不可被 AI 或人工 --force 越过。</p>
              {listeners.length === 0 ? (
                <div className="mt-2 text-[11.5px] text-muted">尚未创建监听器。</div>
              ) : (
                <div className="mt-2 max-h-48 space-y-1.5 overflow-auto">
                  {listeners.map((l) => (
                    <div key={l.listenerId} className="rounded border border-line-soft bg-panel-2 px-2 py-1.5">
                      <div className="flex items-center justify-between gap-2 text-[11.5px]">
                        <span className="font-medium text-text">{l.name}</span>
                        <span className="font-mono text-[10.5px] text-muted">{l.vrfId}</span>
                      </div>
                      <div className="maskable mt-1 flex flex-wrap gap-1">
                        {(l.allowedCidrs || []).map((c) => (
                          <code key={c} className="rounded bg-bg px-1 py-px font-mono text-[10.5px] text-muted">
                            {c}
                          </code>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          ) : null}
        </div>

        {pendingApprovals > 0 ? (
          <button
            type="button"
            className="btn btn-xs !border-warn/50 !bg-warn-soft !text-warn"
            title="有待审批任务，点击前往治理 / 审批"
            onClick={() => {
              setView('governance');
              setGovernanceTab('approvals');
            }}
          >
            待审批 {pendingApprovals}
          </button>
        ) : null}

        {uncertainTasks > 0 ? (
          <button
            type="button"
            className="btn btn-xs !border-bad/45 !bg-bad-soft !text-bad"
            title="有需人工核查的 UNCERTAIN 任务"
            onClick={() => openWorkbenchPage('tasks')}
          >
            <IconAlert size={11} />
            需核查 {uncertainTasks}
          </button>
        ) : null}

        {myLeases.length > 0 ? (
          <div className="relative">
            <button
              type="button"
              className="btn btn-xs !border-accent/45 !bg-accent-soft !text-accent"
              title="当前由本人持有的会话租约，点击查看或释放"
              onClick={() => setOpenMenu((m) => (m === 'leases' ? null : 'leases'))}
            >
              <IconLock size={11} />
              锁 {myLeases.length}
            </button>
            {openMenu === 'leases' ? (
              <div
                className="card animate-fade-in absolute right-0 top-8 z-40 w-72 p-2.5 text-[12px]"
                style={{ boxShadow: 'var(--shadow)' }}
              >
                <div className="mb-1.5 flex items-center justify-between">
                  <span className="font-semibold text-text">我持有的会话锁</span>
                  <button
                    type="button"
                    className="text-[11px] text-accent hover:underline"
                    onClick={() => {
                      setOpenMenu(null);
                      setView('governance');
                      setGovernanceTab('leases');
                    }}
                  >
                    全部租约
                  </button>
                </div>
                <div className="space-y-1.5">
                  {myLeases.map((l) => (
                    <div
                      key={l.sessionId}
                      className="flex items-center justify-between gap-2 rounded border border-line-soft bg-panel-2 px-2 py-1.5"
                    >
                      <div className="min-w-0">
                        <div className="maskable truncate font-medium">{sessionHostOf(sessions, l.sessionId)}</div>
                        <div className="text-[10.5px] text-muted">{labelFor(l.lockMode)}</div>
                      </div>
                      <button
                        type="button"
                        className="btn btn-xs btn-danger flex-none"
                        onClick={() => void releaseLease(l.sessionId)}
                      >
                        释放
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            ) : null}
          </div>
        ) : null}

        <button
          type="button"
          className="icon-btn !h-7.5 !w-7.5"
          title="全局事件时间线（Outbox）"
          aria-label="事件时间线"
          onClick={() => setTimelineOpen(true)}
        >
          <IconActivity size={15} />
        </button>

        <button
          type="button"
          className="icon-btn !h-7.5 !w-7.5"
          title="导出 HTML 报告（含 ATT&CK 映射与审计时间线）"
          aria-label="导出报告"
          onClick={() => {
            const vrfQuery = vrfFilter ? `&vrf=${encodeURIComponent(vrfFilter)}` : '';
            void downloadAuthenticated(`/api/web/report?format=html${vrfQuery}`, 'cyberstrike-report.html').catch((e) =>
              toast(`导出报告失败：${(e as Error).message}`, 'error'),
            );
          }}
        >
          <IconDatabase size={15} />
        </button>

        <button
          type="button"
          className="icon-btn !h-7.5 !w-7.5"
          onClick={() => setPaletteOpen(true)}
          title="全局命令面板 (Ctrl+K)"
          aria-label="全局命令面板"
        >
          <IconSearch size={15} />
        </button>

        <button
          type="button"
          className={cx('icon-btn !h-7.5 !w-7.5', maskMode && '!border-warn/50 !bg-warn-soft !text-warn')}
          title={maskMode ? '关闭屏幕脱敏 (Ctrl+Shift+M)' : '开启屏幕脱敏 Mask Mode (Ctrl+Shift+M)'}
          aria-label="屏幕脱敏"
          aria-pressed={maskMode}
          onClick={toggleMaskMode}
        >
          {maskMode ? <IconEyeOff size={15} /> : <IconEye size={15} />}
        </button>

        <button
          type="button"
          id="theme-toggle"
          className="icon-btn !h-7.5 !w-7.5"
          aria-label="界面主题"
          title={theme === 'dark' ? '切换到亮色主题（VShell 默认）' : '切换到暗色主题'}
          onClick={toggleTheme}
        >
          {theme === 'dark' ? <IconSun size={15} /> : <IconMoon size={15} />}
        </button>

        <div className="relative">
          <button
            type="button"
            className="icon-btn !h-7.5 !w-7.5"
            title="系统与应急菜单"
            aria-label="系统菜单"
            onClick={() => setOpenMenu((m) => (m === 'sys' ? null : 'sys'))}
          >
            <IconMore size={15} />
          </button>
          {openMenu === 'sys' ? (
            <div
              className="card animate-fade-in absolute right-0 top-8 z-40 w-52 py-1 text-[12px]"
              style={{ boxShadow: 'var(--shadow)' }}
            >
              <div className="border-b border-line-soft px-3 py-1.5 text-[11px] text-muted">
                <div className="truncate font-medium text-text">{operator || '操作员'}</div>
                <div>
                  {authMode === 'mtls' ? 'mTLS 证书' : '令牌会话'} · {streamLabel} ·{' '}
                  {serverInfo?.envelopeEncrypted ? '信封加密' : '未加密'}
                </div>
              </div>
              <button
                type="button"
                className="flex w-full items-center gap-2 px-3 py-1.5 text-left hover:bg-hover"
                onClick={() => {
                  setOpenMenu(null);
                  setServerInfoOpen(true);
                }}
              >
                <IconServer size={13} className="text-muted" />
                服务器信息
              </button>
              <button
                type="button"
                className="flex w-full items-center gap-2 px-3 py-1.5 text-left hover:bg-hover"
                onClick={() => {
                  setOpenMenu(null);
                  setView('infra');
                  setInfraTab('diagnostics');
                }}
              >
                <IconSearch size={13} className="text-muted" />
                诊断中心
              </button>
              <button
                type="button"
                className="flex w-full items-center gap-2 px-3 py-1.5 text-left hover:bg-hover"
                onClick={() => {
                  setOpenMenu(null);
                  setView('infra');
                  setInfraTab('ops');
                }}
              >
                <IconShield size={13} className="text-muted" />
                就绪自检与应急
              </button>
              <button
                type="button"
                className="flex w-full items-center gap-2 px-3 py-1.5 text-left hover:bg-hover"
                onClick={() => {
                  setOpenMenu(null);
                  setView('governance');
                  setGovernanceTab('access');
                }}
              >
                <IconShield size={13} className="text-muted" />
                访问控制与团队
              </button>
              <button
                type="button"
                className="flex w-full items-center gap-2 px-3 py-1.5 text-left hover:bg-hover"
                onClick={() => {
                  setOpenMenu(null);
                  setView('governance');
                  setGovernanceTab('ratelimits');
                }}
              >
                <IconLock size={13} className="text-muted" />
                目标速率锁
              </button>
              <button
                type="button"
                className="flex w-full items-center gap-2 px-3 py-1.5 text-left hover:bg-hover"
                onClick={() => {
                  setOpenMenu(null);
                  onOpenHelp();
                }}
              >
                <span className="inline-flex w-[13px] justify-center font-mono text-[11px] text-muted">?</span>
                快捷键帮助
              </button>
              {authMode !== 'mtls' ? (
                <>
                  <div className="my-1 border-t border-line-soft" />
                  <button
                    type="button"
                    className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-bad hover:bg-bad-soft"
                    onClick={() => {
                      setOpenMenu(null);
                      logout();
                    }}
                  >
                    <IconLogout size={13} />
                    退出登录
                  </button>
                </>
              ) : null}
            </div>
          ) : null}
        </div>
      </div>
    </header>
    <TimelineDialog open={timelineOpen} onClose={() => setTimelineOpen(false)} />
    </>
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
      if (mod && !e.altKey && !e.shiftKey && lower === 'k') {
        e.preventDefault();
        state.setPaletteOpen(!state.paletteOpen);
        return;
      }
      if (mod && e.shiftKey && !e.altKey && lower === 'm') {
        e.preventDefault();
        state.toggleMaskMode();
        return;
      }
      if (mod && !e.altKey && (e.code === 'Backquote' || key === '`')) {
        e.preventDefault();
        state.toggleWorkbenchMaximized();
        return;
      }
      if (key === 'Escape') {
        if (helpOpen) setHelpOpen(false);
        return;
      }
      if (isEditableTarget(e.target)) return;
      if (mod && !e.altKey && lower === 'j') {
        e.preventDefault();
        state.toggleInspector();
        return;
      }
      if (e.altKey && !mod) {
        if (/^[1-7]$/.test(key)) {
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
      <div className="flex h-full items-center justify-center bg-bg text-[13px] text-muted">正在连接 Teamserver…</div>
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
    <div className="flex h-full flex-col bg-bg">
      <TopBar onOpenHelp={() => setHelpOpen(true)} />
      <div className="flex min-h-0 flex-1">
        <main className="min-w-0 flex-1 overflow-hidden">
          {view === 'sessions' ? <SessionsView /> : null}
          {view === 'world' ? <WorldView /> : null}
          {view === 'listeners' ? <ListenersView /> : null}
          {view === 'payloads' ? <PayloadsView /> : null}
          {view === 'governance' ? <GovernanceView /> : null}
          {view === 'vault' ? <VaultView /> : null}
          {view === 'infra' ? <InfraView /> : null}
        </main>
        <InspectorPanel />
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
