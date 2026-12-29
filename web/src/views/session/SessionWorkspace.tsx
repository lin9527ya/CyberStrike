import type { SessionSummary } from '../../api/types';
import { IconChevronRight, IconLock, IconMore, IconPlay, IconSwap, IconX } from '../../components/Icon';
import { Badge, CopyButton, StateBadge, Tabs } from '../../components/ui';
import { findActiveLease, leaseTokenForActor } from '../../lib/format';
import { labelFor } from '../../lib/labels';
import { useAppStore, type WorkspaceTab } from '../../store';
import { ConsoleTab } from './ConsoleTab';
import { FilesTab } from './FilesTab';
import { OverviewTab } from './OverviewTab';
import { TasksTab } from './TasksTab';

/**
 * One session workspace pane (header + 控制台/文件/任务/概览 sub-tabs). Used as
 * the single pane, or twice side by side in the split ("并排") view; the
 * `active` pane is the selected session, the other one is the split partner.
 */
export function SessionWorkspace({
  session,
  active,
  showSidebarExpand = false,
  onExpandSidebar,
  onMore,
  onFocus,
  onCloseSplit,
}: {
  session: SessionSummary;
  active: boolean;
  showSidebarExpand?: boolean;
  onExpandSidebar?: () => void;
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

  const leaseBadge = lease ? (
    <Badge tone={mine ? 'accent' : 'warn'}>
      <IconLock size={11} />
      {labelFor(lease.lockMode)}
      {mine ? ' · 本人' : lease.holderId ? ` · ${lease.holderId}` : ''}
    </Badge>
  ) : null;

  return (
    <section
      className="flex h-full min-h-0 min-w-0 flex-1 flex-col"
      data-session-pane={active ? 'primary' : 'secondary'}
      data-session-id={session.sessionId}
      aria-label={`会话工作区 ${host}`}
    >
      {active ? (
        <header className="flex flex-none flex-wrap items-center justify-between gap-2 border-b border-line px-4 py-3">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="truncate text-[16px] font-semibold tracking-tight">{host}</h2>
              <StateBadge value={session.state} />
              {leaseBadge}
              {session.parentSessionId ? <Badge>P2P 子会话</Badge> : null}
            </div>
            <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12px] text-muted">
              <span>{session.username || '-'}</span>
              <span>·</span>
              <span>
                {session.osBuild || '-'} {session.arch || ''}
              </span>
              <span>·</span>
              <span className="font-mono">{(session.ips || []).join(', ') || '-'}</span>
              <span>·</span>
              <span className="font-mono text-[11.5px]">{session.sessionId}</span>
              <CopyButton text={session.sessionId} title="复制会话 ID" />
            </div>
          </div>
          <div className="flex flex-none items-center gap-1.5">
            {showSidebarExpand ? (
              <button
                type="button"
                className="icon-btn"
                title="展开会话列表 (Ctrl+B)"
                aria-label="展开会话列表"
                onClick={onExpandSidebar}
              >
                <IconChevronRight size={15} />
              </button>
            ) : null}
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => useAppStore.getState().openRunCapability('', null, session.sessionId)}
            >
              <IconPlay size={13} />
              运行能力
            </button>
            {lease && mine ? (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => useAppStore.getState().openLeaseDialog('renew', session.sessionId)}
              >
                <IconLock size={13} />
                续期租约
              </button>
            ) : (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() =>
                  useAppStore.getState().openLeaseDialog('acquire', session.sessionId, 'LEASE_MODE_EXCLUSIVE_MUTATE')
                }
              >
                <IconLock size={13} />
                {lease ? '接管租约' : '独占接管'}
              </button>
            )}
            <button
              type="button"
              className="icon-btn"
              title="更多操作"
              aria-label="更多操作"
              onClick={(e) => {
                const rect = (e.currentTarget as HTMLElement).getBoundingClientRect();
                onMore?.(rect.right - 4, rect.bottom + 4);
              }}
            >
              <IconMore size={16} />
            </button>
          </div>
        </header>
      ) : (
        <header className="flex flex-none flex-wrap items-center justify-between gap-2 border-b border-line bg-panel-2/50 px-4 py-2.5">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="truncate text-[14.5px] font-semibold tracking-tight">{host}</h2>
              <StateBadge value={session.state} />
              {leaseBadge}
              {session.parentSessionId ? <Badge>P2P 子会话</Badge> : null}
            </div>
            <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11.5px] text-muted">
              <span>{session.username || '-'}</span>
              <span>·</span>
              <span>
                {session.osBuild || '-'} {session.arch || ''}
              </span>
              <span>·</span>
              <span className="font-mono">{(session.ips || []).join(', ') || '-'}</span>
              <span>·</span>
              <span className="font-mono">{session.sessionId}</span>
            </div>
          </div>
          <div className="flex flex-none items-center gap-1.5">
            <button
              type="button"
              className="btn btn-sm"
              title="与左侧互换并作为当前会话"
              onClick={onFocus}
            >
              <IconSwap size={13} />
              切为主视图
            </button>
            <button
              type="button"
              className="icon-btn"
              title="关闭并排"
              aria-label="关闭并排"
              onClick={onCloseSplit}
            >
              <IconX size={15} />
            </button>
          </div>
        </header>
      )}

      <div className="flex-none px-4">
        <Tabs<WorkspaceTab>
          tabs={[
            { key: 'console', label: '控制台' },
            { key: 'files', label: '文件' },
            { key: 'tasks', label: '任务' },
            { key: 'overview', label: '概览' },
          ]}
          value={workspaceTab}
          onChange={(tab) => useAppStore.getState().setWorkspaceTab(tab, session.sessionId)}
          className="!px-0"
        />
      </div>

      <div className="min-h-0 flex-1 overflow-hidden">
        {workspaceTab === 'console' ? <ConsoleTab key={session.sessionId} session={session} /> : null}
        {workspaceTab === 'files' ? <FilesTab key={session.sessionId} session={session} /> : null}
        {workspaceTab === 'tasks' ? <TasksTab key={session.sessionId} session={session} /> : null}
        {workspaceTab === 'overview' ? <OverviewTab key={session.sessionId} session={session} /> : null}
      </div>
    </section>
  );
}
