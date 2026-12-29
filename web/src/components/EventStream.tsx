import { useMemo, useState } from 'react';
import type { EventRecord } from '../api/types';
import { IconChevronDown, IconChevronRight, IconRefresh, IconSearch } from './Icon';
import { Badge, CopyButton, EmptyState } from './ui';
import { fmtTime, fromBase64Utf8, prettyMaybeJson, shortId } from '../lib/format';
import { useAppStore } from '../store';

/**
 * Live outbox event stream shared by the Events page and the dock's "事件流"
 * tab. Compact mode pins the filter toolbar and scrolls the event cards
 * inside the dock pane.
 */
export function EventStream({ compact = false }: { compact?: boolean }) {
  const events = useAppStore((s) => s.events);
  const streamOpen = useAppStore((s) => s.streamOpen);
  const streamFailures = useAppStore((s) => s.streamFailures);
  const [topic, setTopic] = useState('');
  const [query, setQuery] = useState('');
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [refreshing, setRefreshing] = useState(false);

  const refresh = async () => {
    setRefreshing(true);
    try {
      await useAppStore.getState().loadEvents();
    } catch (err) {
      useAppStore.getState().toast(`刷新事件失败：${(err as Error).message}`, 'error');
    } finally {
      setRefreshing(false);
    }
  };

  const filtered = useMemo(() => {
    const topicPrefix = topic.trim().toLowerCase();
    const q = query.trim().toLowerCase();
    return (events || [])
      .slice()
      .filter((ev) => {
        if (topicPrefix && !String(ev.topic || '').toLowerCase().startsWith(topicPrefix)) return false;
        if (!q) return true;
        const payload = fromBase64Utf8(ev.payloadJson || '');
        return `${ev.topic} ${ev.aggregateType} ${ev.aggregateId} ${ev.traceId} ${payload}`.toLowerCase().includes(q);
      });
  }, [events, topic, query]);

  const statusBadge = streamOpen ? (
    <Badge tone="ok">事件流实时</Badge>
  ) : streamFailures > 0 ? (
    <Badge tone="warn">事件流重连中</Badge>
  ) : (
    <Badge>事件流轮询</Badge>
  );

  const toolbar = (
    <div className="flex flex-wrap items-center justify-between gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative">
          <IconSearch size={14} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-muted" />
          <input
            className={compact ? 'input !h-8 !w-36 !pl-8 !text-[12px]' : 'input !w-48 !pl-8'}
            placeholder="topic 前缀，如 task."
            value={topic}
            onChange={(e) => setTopic(e.target.value)}
            aria-label="按 topic 前缀过滤"
          />
        </div>
        <input
          className={compact ? 'input !h-8 !w-52 !text-[12px]' : 'input !w-64'}
          placeholder={compact ? '搜索 topic / 聚合 / trace' : '搜索 topic / 聚合 / trace / 载荷'}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          aria-label="搜索事件"
        />
      </div>
      <div className="flex items-center gap-2">
        {statusBadge}
        <button
          type="button"
          className={compact ? 'icon-btn !h-7 !w-7' : 'icon-btn'}
          title="刷新"
          aria-label="刷新"
          onClick={() => void refresh()}
        >
          <IconRefresh size={compact ? 14 : 16} className={refreshing ? 'animate-spin' : ''} />
        </button>
      </div>
    </div>
  );

  const list =
    filtered.length === 0 ? (
      <div className="card">
        <EmptyState
          className={compact ? '!py-5' : undefined}
          title={events.length === 0 ? '暂无事件' : '当前过滤条件下没有事件'}
          hint="会话注册、任务状态迁移、审批与策略判定等变化都会写入事件流。"
        />
      </div>
    ) : (
      <div className="space-y-2">
        {filtered.map((ev: EventRecord) => {
          const key = String(ev.seq);
          const isOpen = !!expanded[key];
          const payloadText = prettyMaybeJson(fromBase64Utf8(ev.payloadJson || ''));
          const snippet = payloadText.replace(/\s+/g, ' ');
          return (
            <div key={key} className="card px-3.5 py-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex min-w-0 flex-wrap items-center gap-2">
                  <span className="font-mono text-[12.5px] font-medium text-accent">{ev.topic}</span>
                  {ev.aggregateType || ev.aggregateId ? (
                    <Badge>
                      {ev.aggregateType || '-'}:{shortId(ev.aggregateId || '', 14)}
                    </Badge>
                  ) : null}
                </div>
                <span className="text-[11.5px] text-muted">
                  #{ev.seq} · {fmtTime(ev.occurredAt)}
                </span>
              </div>
              <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[11.5px] text-muted">
                <span>追踪 {ev.traceId || '-'}</span>
                {ev.aggregateType === 'task' && ev.aggregateId ? (
                  <button
                    type="button"
                    className="btn btn-sm !h-6 !px-2"
                    onClick={() => useAppStore.getState().openTaskDetail(ev.aggregateId || '', true)}
                  >
                    任务详情
                  </button>
                ) : null}
                {ev.traceId ? (
                  <>
                    <button
                      type="button"
                      className="btn btn-sm !h-6 !px-2"
                      onClick={() => useAppStore.getState().openDiagnostics({ trace_id: ev.traceId })}
                    >
                      诊断
                    </button>
                    <CopyButton text={ev.traceId} label="复制追踪" title="复制追踪 ID" />
                  </>
                ) : null}
              </div>
              <button
                type="button"
                className="mt-1.5 flex w-full items-start gap-1 text-left font-mono text-[11.5px] text-muted hover:text-text"
                onClick={() => setExpanded((prev) => ({ ...prev, [key]: !prev[key] }))}
              >
                {isOpen ? (
                  <IconChevronDown size={13} className="mt-0.5 flex-none" />
                ) : (
                  <IconChevronRight size={13} className="mt-0.5 flex-none" />
                )}
                <span className="min-w-0 flex-1 truncate">{snippet.slice(0, isOpen ? 80 : 180) || '（空载荷）'}</span>
              </button>
              {isOpen ? <pre className="code-pre mt-2 max-h-60">{payloadText.slice(0, 12000)}</pre> : null}
            </div>
          );
        })}
      </div>
    );

  if (!compact) {
    return (
      <div className="space-y-3">
        {toolbar}
        {list}
      </div>
    );
  }
  return (
    <div className="flex h-full min-h-0 flex-col gap-2">
      <div className="flex-none">{toolbar}</div>
      <div className="min-h-0 flex-1 overflow-y-auto pr-1">{list}</div>
    </div>
  );
}
