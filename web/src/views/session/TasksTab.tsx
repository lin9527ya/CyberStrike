import { useEffect, useMemo, useState } from 'react';
import type { SessionSummary, Task } from '../../api/types';
import { IconRefresh, IconSearch } from '../../components/Icon';
import { DataTable, EmptyState, StateBadge } from '../../components/ui';
import { fmtAgo, fmtTime, shortId } from '../../lib/format';
import { isTerminalTask, taskStateGroup, type TaskStateGroup } from '../../lib/labels';
import { sessionHostOf, useAppStore } from '../../store';

type StateFilter = 'all' | TaskStateGroup;

export function TasksTab({ session }: { session: SessionSummary }) {
  const tasks = useAppStore((s) => s.tasks);
  const capabilities = useAppStore((s) => s.capabilities);
  const sessions = useAppStore((s) => s.sessions);
  const [scope, setScope] = useState<'session' | 'all'>('session');
  const [stateFilter, setStateFilter] = useState<StateFilter>('all');
  const [capabilityFilter, setCapabilityFilter] = useState('');
  const [query, setQuery] = useState('');
  const [refreshing, setRefreshing] = useState(false);

  useEffect(() => {
    void useAppStore.getState().loadTasks().catch(() => {});
  }, []);

  const capOptions = useMemo(() => {
    const set = new Set<string>();
    for (const c of capabilities) if (c.id) set.add(c.id);
    for (const t of tasks) if (t.capabilityId) set.add(t.capabilityId);
    return Array.from(set).sort();
  }, [capabilities, tasks]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return tasks.filter((t) => {
      if (scope === 'session' && t.sessionId !== session.sessionId) return false;
      if (stateFilter !== 'all' && taskStateGroup(t.state) !== stateFilter) return false;
      if (capabilityFilter && t.capabilityId !== capabilityFilter) return false;
      if (q) {
        const hay = `${t.taskId} ${t.capabilityId} ${t.sessionId} ${t.state} ${t.errorDetail || ''} ${t.traceId || ''}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [tasks, scope, session.sessionId, stateFilter, capabilityFilter, query]);

  const refresh = async () => {
    setRefreshing(true);
    try {
      await useAppStore.getState().loadTasks();
    } catch (err) {
      useAppStore.getState().toast(`刷新任务失败：${(err as Error).message}`, 'error');
    } finally {
      setRefreshing(false);
    }
  };

  const stateFilters: { key: StateFilter; label: string }[] = [
    { key: 'all', label: '全部' },
    { key: 'active', label: '活动' },
    { key: 'pending', label: '待审批' },
    { key: 'done', label: '已完成' },
    { key: 'failed', label: '失败' },
  ];

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex flex-none flex-wrap items-center gap-2 border-b border-line px-4 py-2.5">
        <div className="seg">
          <button type="button" className={scope === 'session' ? 'active' : ''} onClick={() => setScope('session')}>
            当前会话
          </button>
          <button type="button" className={scope === 'all' ? 'active' : ''} onClick={() => setScope('all')}>
            全部会话
          </button>
        </div>
        <div className="seg">
          {stateFilters.map((f) => (
            <button key={f.key} type="button" className={stateFilter === f.key ? 'active' : ''} onClick={() => setStateFilter(f.key)}>
              {f.label}
            </button>
          ))}
        </div>
        <select
          className="select !h-8 !w-auto !py-1 !text-[12px]"
          value={capabilityFilter}
          onChange={(e) => setCapabilityFilter(e.target.value)}
        >
          <option value="">全部能力</option>
          {capOptions.map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
        <div className="relative">
          <IconSearch size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-muted" />
          <input
            className="input !h-8 !w-44 !pl-7 !text-[12px]"
            placeholder="搜索任务 / 能力 / 追踪"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        <div className="flex-1" />
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          title="打开跨会话的全局任务台账"
          onClick={() => useAppStore.getState().setView('tasks')}
        >
          全局台账
        </button>
        <span className="text-[11.5px] text-muted">
          {filtered.length} / {tasks.length} 个任务
        </span>
        <button type="button" className="icon-btn !h-7 !w-7" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
          <IconRefresh size={14} className={refreshing ? 'animate-spin' : ''} />
        </button>
      </div>

      <div className="min-h-0 flex-1 overflow-auto px-4 py-3">
        <div className="card overflow-hidden">
          <DataTable<Task>
            columns={[
              {
                label: '时间',
                render: (t) => (
                  <span className="whitespace-nowrap text-[12px] text-muted" title={fmtTime(t.updatedAt || t.createdAt)}>
                    {fmtAgo(t.updatedAt || t.createdAt)}
                  </span>
                ),
              },
              {
                label: '任务',
                render: (t) => (
                  <button
                    type="button"
                    className="font-mono text-[12px] text-accent hover:underline"
                    onClick={(e) => {
                      e.stopPropagation();
                      useAppStore.getState().openTaskDetail(t.taskId, !isTerminalTask(t.state));
                    }}
                  >
                    {shortId(t.taskId, 12)}
                  </button>
                ),
              },
              { label: '会话', render: (t) => sessionHostOf(sessions, t.sessionId) },
              { label: '能力', render: (t) => <code className="font-mono text-[12px]">{t.capabilityId}</code> },
              {
                label: '状态',
                render: (t) => (
                  <div className="max-w-[220px]">
                    <StateBadge value={t.state} />
                    {t.errorDetail ? (
                      <div className="mt-0.5 truncate text-[11.5px] text-muted" title={t.errorDetail}>
                        {t.errorDetail}
                      </div>
                    ) : null}
                  </div>
                ),
              },
              {
                label: '操作',
                headerClassName: 'text-right',
                className: 'text-right',
                render: (t) => (
                  <div className="flex justify-end gap-1">
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={(e) => {
                        e.stopPropagation();
                        useAppStore.getState().openTaskDetail(t.taskId, !isTerminalTask(t.state));
                      }}
                    >
                      详情
                    </button>
                    {!isTerminalTask(t.state) ? (
                      <button
                        type="button"
                        className="btn btn-sm btn-danger"
                        onClick={(e) => {
                          e.stopPropagation();
                          void useAppStore.getState().cancelTask(t.taskId);
                        }}
                      >
                        取消
                      </button>
                    ) : null}
                  </div>
                ),
              },
            ]}
            rows={filtered}
            rowKey={(t) => t.taskId}
            onRowClick={(t) => useAppStore.getState().openTaskDetail(t.taskId, !isTerminalTask(t.state))}
            empty={
              tasks.length === 0 ? (
                <EmptyState
                  title="暂无任务"
                  hint="在控制台或「运行能力」中提交任务后，任务状态与结构化结果会出现在这里。"
                />
              ) : (
                '当前过滤条件下没有任务'
              )
            }
          />
        </div>
      </div>
    </div>
  );
}
