import { useEffect, useMemo, useState } from 'react';
import type { Task } from '../api/types';
import { IconRefresh } from './Icon';
import { SearchInput, Toolbar } from './page';
import { EmptyState, StateBadge, cx } from './ui';
import { VirtualList } from './VirtualList';
import { fmtAgo, fmtTime } from '../lib/format';
import { isTerminalTask, labelFor, taskStateGroup } from '../lib/labels';
import { sessionHostOf, useAppStore } from '../store';

type Category = 'all' | 'active' | 'pending' | 'attention' | 'failed' | 'done';

const CATEGORIES: { key: Category; label: string }[] = [
  { key: 'all', label: '全部' },
  { key: 'active', label: '活动' },
  { key: 'pending', label: '待审批' },
  { key: 'attention', label: '需核查' },
  { key: 'failed', label: '失败' },
  { key: 'done', label: '完成' },
];

const ROW_HEIGHT = 44;
const GRID =
  'grid grid-cols-[128px_minmax(150px,1.3fr)_minmax(110px,.9fr)_minmax(110px,.8fr)_92px_136px] items-center gap-3 px-3';

function needsAttention(task: Task): boolean {
  return String(task.state || '').includes('UNCERTAIN');
}

function categoryOf(task: Task): Exclude<Category, 'all'> {
  if (needsAttention(task)) return 'attention';
  const group = taskStateGroup(task.state);
  if (group === 'active') return 'active';
  if (group === 'pending') return 'pending';
  if (group === 'done') return 'done';
  return 'failed';
}

function taskTime(task: Task): number {
  const d = new Date(task.updatedAt || task.createdAt || 0).getTime();
  return Number.isFinite(d) ? d : 0;
}

/**
 * Cross-session task ledger shared by the Tasks page and the dock's
 * "任务台账" tab. Compact mode narrows the filter inputs, shortens the count
 * label and lets the surrounding pane own the padding.
 */
export function TaskLedger({ compact = false }: { compact?: boolean }) {
  const tasks = useAppStore((s) => s.tasks);
  const sessions = useAppStore((s) => s.sessions);
  const capabilities = useAppStore((s) => s.capabilities);
  const [category, setCategory] = useState<Category>('all');
  const [sessionId, setSessionId] = useState('');
  const [capabilityId, setCapabilityId] = useState('');
  const [query, setQuery] = useState('');
  const [refreshing, setRefreshing] = useState(false);

  useEffect(() => {
    void useAppStore.getState().loadTasks().catch(() => {});
  }, []);

  const counts = useMemo(() => {
    const c: Record<Category, number> = { all: tasks.length, active: 0, pending: 0, attention: 0, failed: 0, done: 0 };
    for (const t of tasks) c[categoryOf(t)] += 1;
    return c;
  }, [tasks]);

  const sessionOptions = useMemo(() => {
    const ids = new Set<string>();
    for (const t of tasks) if (t.sessionId) ids.add(t.sessionId);
    for (const s of sessions) ids.add(s.sessionId);
    return Array.from(ids);
  }, [tasks, sessions]);

  const capabilityOptions = useMemo(() => {
    const set = new Set<string>();
    for (const c of capabilities) if (c.id) set.add(c.id);
    for (const t of tasks) if (t.capabilityId) set.add(t.capabilityId);
    return Array.from(set).sort();
  }, [capabilities, tasks]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return tasks
      .filter((t) => {
        if (category !== 'all' && categoryOf(t) !== category) return false;
        if (sessionId && t.sessionId !== sessionId) return false;
        if (capabilityId && t.capabilityId !== capabilityId) return false;
        if (q) {
          const hay = `${t.taskId} ${t.capabilityId} ${t.sessionId} ${t.state} ${t.errorDetail || ''} ${t.traceId || ''}`.toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      })
      .slice()
      .sort((a, b) => taskTime(b) - taskTime(a));
  }, [tasks, category, sessionId, capabilityId, query]);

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

  const renderRow = (t: Task) => {
    const open = () => useAppStore.getState().openTaskDetail(t.taskId, !isTerminalTask(t.state));
    return (
      <div
        className={cx(GRID, 'h-11 cursor-pointer border-b border-line-soft text-[12.5px] hover:bg-hover')}
        onClick={open}
      >
        <div className="min-w-0">
          <StateBadge value={t.state} />
        </div>
        <div className="min-w-0 truncate font-mono text-[12px]" title={`${t.capabilityId} · ${t.taskId}`}>
          {t.capabilityId || '-'}
        </div>
        <div className="min-w-0 truncate" title={t.sessionId || ''}>
          {sessionHostOf(sessions, t.sessionId)}
        </div>
        <div className="min-w-0 truncate text-[12px] text-muted" title={t.actor?.actorId || ''}>
          {t.actor ? `${labelFor(t.actor.kind || '')} · ${t.actor.actorId || '-'}` : '-'}
        </div>
        <div className="whitespace-nowrap text-[11.5px] text-muted" title={fmtTime(t.updatedAt || t.createdAt)}>
          {fmtAgo(t.updatedAt || t.createdAt)}
        </div>
        <div className="flex justify-end gap-1" onClick={(e) => e.stopPropagation()}>
          <button type="button" className="btn btn-sm" onClick={open}>
            详情
          </button>
          {!isTerminalTask(t.state) ? (
            <button
              type="button"
              className="btn btn-sm btn-danger"
              onClick={() => void useAppStore.getState().cancelTask(t.taskId)}
            >
              取消
            </button>
          ) : null}
        </div>
      </div>
    );
  };

  return (
    <div className="flex h-full min-h-0 flex-1 flex-col">
      <div className="flex flex-none flex-wrap items-center gap-1.5">
        {CATEGORIES.map((c) => (
          <button
            key={c.key}
            type="button"
            onClick={() => setCategory(c.key)}
            className={cx(
              'rounded-full border px-2.5 py-0.5 text-[12px] transition-colors',
              category === c.key
                ? 'border-accent bg-accent-soft text-accent'
                : 'border-line text-muted hover:bg-hover hover:text-text',
            )}
          >
            {c.label}
            <span className="ml-1 tabular-nums opacity-80">{counts[c.key]}</span>
          </button>
        ))}
      </div>
      <Toolbar className={cx('!flex-none', compact ? '!mt-2' : '!mt-2.5')}>
        <select
          className="select !h-8 !w-auto !py-1 !text-[12px]"
          value={sessionId}
          onChange={(e) => setSessionId(e.target.value)}
          aria-label="按会话筛选"
        >
          <option value="">全部会话</option>
          {sessionOptions.map((id) => (
            <option key={id} value={id}>
              {sessionHostOf(sessions, id)}
            </option>
          ))}
        </select>
        <select
          className="select !h-8 !w-auto !py-1 !text-[12px]"
          value={capabilityId}
          onChange={(e) => setCapabilityId(e.target.value)}
          aria-label="按能力筛选"
        >
          <option value="">全部能力</option>
          {capabilityOptions.map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
        <SearchInput
          className={compact ? 'w-48' : 'w-64'}
          value={query}
          onChange={setQuery}
          placeholder={compact ? '搜索任务 / 能力 / 会话 / 追踪' : '搜索任务 / 能力 / 会话 / 追踪 / 错误'}
        />
        <div className="flex-1" />
        <span className="whitespace-nowrap text-[11.5px] text-muted">
          {compact
            ? `${filtered.length} / ${tasks.length} 条`
            : `${filtered.length} / ${tasks.length} 个任务（最多加载 200 条）`}
        </span>
        <button
          type="button"
          className={cx('icon-btn flex-none', compact && '!h-7 !w-7')}
          title="刷新任务"
          aria-label="刷新任务"
          onClick={() => void refresh()}
        >
          <IconRefresh size={compact ? 14 : 16} className={refreshing ? 'animate-spin' : ''} />
        </button>
      </Toolbar>
      <div className={cx('card flex min-h-0 flex-1 flex-col overflow-hidden', compact ? 'mt-2' : 'mt-3')}>
        <div className="min-h-0 flex-1 overflow-x-auto">
          <div className="flex h-full min-w-[860px] flex-col">
            <div className={cx(GRID, 'h-9 flex-none border-b border-line bg-panel-2 text-[11.5px] font-semibold text-muted')}>
              <div>状态</div>
              <div>能力</div>
              <div>会话</div>
              <div>操作者</div>
              <div>更新</div>
              <div className="text-right">操作</div>
            </div>
            {tasks.length === 0 ? (
              <EmptyState
                className={compact ? '!py-5' : undefined}
                title="暂无任务"
                hint="在控制台或「运行能力」中提交任务后，跨会话任务会出现在这里，并由事件流实时刷新。"
              />
            ) : filtered.length === 0 ? (
              <EmptyState
                className={compact ? '!py-5' : undefined}
                title="当前过滤条件下没有任务"
                hint="调整状态分类、会话、能力或搜索词。"
              />
            ) : (
              <VirtualList
                className="min-h-0 flex-1"
                items={filtered}
                rowHeight={ROW_HEIGHT}
                rowKey={(t) => t.taskId}
                renderRow={renderRow}
              />
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
