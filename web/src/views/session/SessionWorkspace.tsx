import type { SessionSummary } from '../../api/types';
import { IconLock, IconMore, IconPlay, IconSwap, IconX } from '../../components/Icon';
import { Badge, CopyButton, StateBadge, cx } from '../../components/ui';
import { findActiveLease, leaseTokenForActor } from '../../lib/format';
import { labelFor } from '../../lib/labels';
import { useAppStore, type WorkspaceTab } from '../../store';
import { ConsoleTab } from './ConsoleTab';
import { FilesTab } from './FilesTab';
import { JobsTab } from './JobsTab';
import { OverviewTab } from './OverviewTab';
import { TasksTab } from './TasksTab';
import { TerminalTab } from './TerminalTab';

const SUB_TABS: { key: WorkspaceTab; label: string }[] = [
  { key: 'console', label: '控制台' },
  { key: 'terminal', label: '终端' },
  { key: 'files', label: '文件' },
  { key: 'tasks', label: '任务' },
  { key: 'overview', label: '概览' },
  { key: 'jobs', label: '作业' },
];

/**
 * Single-line micro-toolbar (36px) + session sub-view (控制台/文件/任务/概览).
 * Used as the primary bottom workbench tab or side-by-side in split mode.
 */
export function SessionWorkspace({
  session,
  active,
  onMore,
  onFocus,
  onCloseSplit,
}: {
  session: SessionSummary;
  active: boolean;
  onMore?: (x: number, y: number) => void;
  onFocus?: () => void;
  onCloseSplit?: () => void;
}) {
  const leases = useAppStore((s) => s.leases);
  const operator = useAppStore((s) => s.operator);
  const workspaceTab = useAppStore((s) => s.workspaceTabBySession[session.sessionId] || 'console');
  const lease = findActiveLease(leases, session.sessionId);
  const mine = lease ? leaseTokenForActor(lease, operator) : '';
  const host = session.hostname || session.sessionId.slice(-8);

  return (
    <section
      className="flex h-full min-h-0 min-w-0 flex-1 flex-col bg-bg"
      data-session-pane={active ? 'primary' : 'secondary'}
      data-session-id={session.sessionId}
      aria-label={`会话工作区 ${host}`}
    >
      {/* Ultra-compact single-line 36px micro-toolbar */}
      <header
        className={cx(
          'flex h-9 flex-none items-center justify-between gap-2 border-b border-line px-3',
          active ? 'bg-panel-2/60' : 'bg-panel-2/35',
        )}
      >
        {/* Left: inline sub-tabs */}
        <div className="flex flex-none items-center gap-1" role="tablist" aria-label="会话子视图">
          {SUB_TABS.map((t) => {
            const isTab = workspaceTab === t.key;
            return (
              <button
                key={t.key}
                type="button"
                role="tab"
                aria-selected={isTab}
                className={cx(
                  'rounded-[4px] px-2 py-1 text-[12px] font-medium transition-colors',
                  isTab ? 'bg-accent-soft text-accent' : 'text-muted hover:bg-hover hover:text-text',
                )}
                onClick={() => useAppStore.getState().setWorkspaceTab(t.key, session.sessionId)}
              >
                {t.label}
              </button>
            );
          })}
        </div>

        {/* Middle: single-line compact telemetry strip */}
        <div className="hidden min-w-0 flex-1 items-center gap-1.5 overflow-hidden text-[11.5px] text-muted md:flex">
          <StateBadge value={session.state} />
          <span className="maskable truncate font-medium text-text">
            {session.username ? `${session.username}@${host}` : host}
          </span>
          <span className="opacity-50">·</span>
          <span className="truncate">
            {session.osBuild || '-'} {session.arch || ''}
          </span>
          <span className="opacity-50">·</span>
          <span className="maskable truncate font-mono tabular-nums">{(session.ips || [])[0] || '-'}</span>
          <span className="opacity-50">·</span>
          <span className="flex-none font-mono tabular-nums">
            {session.sleepSec ?? '-'}s · #{session.keyEpoch ?? 1}
          </span>
          {lease ? (
            <Badge tone={mine ? 'accent' : 'warn'}>
              <IconLock size={10} />
              {mine ? '本人' : lease.holderId || labelFor(lease.lockMode)}
            </Badge>
          ) : null}
          <CopyButton text={session.sessionId} title={`复制会话 ID (${session.sessionId})`} />
        </div>

        {/* Right: 3 compact actions */}
        {active ? (
          <div className="flex flex-none items-center gap-1">
            <button
              type="button"
              className="btn btn-primary btn-xs"
              onClick={() => useAppStore.getState().openRunCapability('', null, session.sessionId)}
            >
              <IconPlay size={11} />
              运行能力
            </button>
            {lease && mine ? (
              <button
                type="button"
                className="btn btn-xs"
                onClick={() => useAppStore.getState().openLeaseDialog('renew', session.sessionId)}
              >
                <IconLock size={11} />
                续期
              </button>
            ) : (
              <button
                type="button"
                className="btn btn-xs"
                onClick={() =>
                  useAppStore.getState().openLeaseDialog('acquire', session.sessionId, 'LEASE_MODE_EXCLUSIVE_MUTATE')
                }
              >
                <IconLock size={11} />
                {lease ? '接管' : '独占'}
              </button>
            )}
            <button
              type="button"
              className="icon-btn !h-6 !w-6"
              title="更多操作"
              aria-label="更多操作"
              onClick={(e) => {
                const rect = (e.currentTarget as HTMLElement).getBoundingClientRect();
                onMore?.(rect.right - 4, rect.bottom + 4);
              }}
            >
              <IconMore size={14} />
            </button>
          </div>
        ) : (
          <div className="flex flex-none items-center gap-1">
            <button
              type="button"
              className="btn btn-xs"
              title="与左侧互换并作为当前会话"
              onClick={onFocus}
            >
              <IconSwap size={11} />
              主视图
            </button>
            <button
              type="button"
              className="icon-btn !h-6 !w-6"
              title="关闭并排"
              aria-label="关闭并排"
              onClick={onCloseSplit}
            >
              <IconX size={13} />
            </button>
          </div>
        )}
      </header>

      <div className="min-h-0 flex-1 overflow-hidden">
        {workspaceTab === 'console' ? <ConsoleTab key={session.sessionId} session={session} /> : null}
        {workspaceTab === 'terminal' ? <TerminalTab key={session.sessionId} session={session} /> : null}
        {workspaceTab === 'files' ? <FilesTab key={session.sessionId} session={session} /> : null}
        {workspaceTab === 'tasks' ? <TasksTab key={session.sessionId} session={session} /> : null}
        {workspaceTab === 'overview' ? <OverviewTab key={session.sessionId} session={session} /> : null}
        {workspaceTab === 'jobs' ? <JobsTab key={session.sessionId} session={session} /> : null}
      </div>
    </section>
  );
}
