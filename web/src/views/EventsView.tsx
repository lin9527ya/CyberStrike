import { useEffect, useMemo, useState } from 'react';
import type { EventRecord, FootprintRecord } from '../api/types';
import { IconChevronDown, IconChevronRight, IconRefresh, IconSearch } from '../components/Icon';
import { Badge, CopyButton, DataTable, EmptyState, StateBadge, Tabs } from '../components/ui';
import { fmtTime, fromBase64Utf8, prettyMaybeJson, shortId } from '../lib/format';
import { labelFor } from '../lib/labels';
import { sessionHostOf, useAppStore } from '../store';

function StreamTab() {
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
      .reverse()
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

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <IconSearch size={14} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-muted" />
            <input
              className="input !w-48 !pl-8"
              placeholder="topic 前缀，如 task."
              value={topic}
              onChange={(e) => setTopic(e.target.value)}
            />
          </div>
          <input
            className="input !w-64"
            placeholder="搜索 topic / 聚合 / trace / 载荷"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        <div className="flex items-center gap-2">
          {statusBadge}
          <button type="button" className="icon-btn" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
            <IconRefresh size={16} className={refreshing ? 'animate-spin' : ''} />
          </button>
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="card">
          <EmptyState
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
                  {isOpen ? <IconChevronDown size={13} className="mt-0.5 flex-none" /> : <IconChevronRight size={13} className="mt-0.5 flex-none" />}
                  <span className="min-w-0 flex-1 truncate">{snippet.slice(0, isOpen ? 80 : 180) || '（空载荷）'}</span>
                </button>
                {isOpen ? <pre className="code-pre mt-2 max-h-60">{payloadText.slice(0, 12000)}</pre> : null}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

function FootprintsTab() {
  const footprints = useAppStore((s) => s.footprints);
  const sessions = useAppStore((s) => s.sessions);
  const runCleanup = useAppStore((s) => s.runFootprintCleanup);
  const [refreshing, setRefreshing] = useState(false);

  useEffect(() => {
    void useAppStore.getState().loadFootprints().catch(() => {});
  }, []);

  const refresh = async () => {
    setRefreshing(true);
    try {
      await useAppStore.getState().loadFootprints();
    } catch (err) {
      useAppStore.getState().toast(`刷新足迹失败：${(err as Error).message}`, 'error');
    } finally {
      setRefreshing(false);
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-[12.5px] text-muted">
          待清理足迹来自落盘、上传等有痕操作；「加入清理队列」会以人工 --force 提交清理能力并登记执行结果。
        </p>
        <button type="button" className="icon-btn" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
          <IconRefresh size={16} className={refreshing ? 'animate-spin' : ''} />
        </button>
      </div>
      <div className="card overflow-hidden">
        <DataTable<FootprintRecord>
          columns={[
            {
              label: '目标',
              render: (f) => (
                <div>
                  <div className="break-all font-mono text-[12px]">{f.target || '-'}</div>
                  <div className="text-[11.5px] text-muted">{labelFor(f.kind || '')}</div>
                </div>
              ),
            },
            {
              label: '会话',
              render: (f) => (
                <div>
                  <div className="text-[12.5px]">{sessionHostOf(sessions, f.sessionId)}</div>
                  <div className="font-mono text-[11.5px] text-muted">{shortId(f.sessionId, 14)}</div>
                </div>
              ),
            },
            {
              label: '清理能力',
              render: (f) => (
                <div className="max-w-[300px]">
                  <code className="font-mono text-[12px]">{f.cleanupCapabilityId}</code>
                  <div className="truncate font-mono text-[11px] text-muted" title={f.cleanupParamsJson || ''}>
                    {f.cleanupParamsJson || ''}
                  </div>
                </div>
              ),
            },
            { label: '状态', render: (f) => <StateBadge value={f.status || 'PENDING_CLEANUP'} /> },
            { label: '创建时间', render: (f) => <span className="text-[12px] text-muted">{fmtTime(f.createdAt)}</span> },
            {
              label: '操作',
              headerClassName: 'text-right',
              className: 'text-right',
              render: (f) => (
                <div className="flex justify-end">
                  <button type="button" className="btn btn-sm" onClick={() => void runCleanup(f)}>
                    加入清理队列
                  </button>
                </div>
              ),
            },
          ]}
          rows={footprints}
          rowKey={(f) => f.footprintId}
          empty={<EmptyState title="暂无待清理足迹" hint="当任务产生落盘文件或上传等有痕操作时，清理计划会登记在这里。" />}
        />
      </div>
    </div>
  );
}

export function EventsView() {
  const tab = useAppStore((s) => s.eventsTab);
  const setTab = useAppStore((s) => s.setEventsTab);
  const pendingFootprints = useAppStore((s) => s.footprints.length);

  return (
    <div className="flex h-full flex-col overflow-hidden">
      <div className="px-6 pb-0 pt-5">
        <h1 className="text-[17px] font-semibold tracking-tight">事件</h1>
        <p className="mb-3 mt-0.5 text-[12.5px] text-muted">实时事件流与清理足迹</p>
        <Tabs
          tabs={[
            { key: 'stream' as const, label: '事件流' },
            { key: 'footprints' as const, label: '清理足迹', badge: pendingFootprints || undefined },
          ]}
          value={tab}
          onChange={setTab}
        />
      </div>
      <div className="min-h-0 flex-1 overflow-auto px-6 pb-6 pt-4">
        {tab === 'stream' ? <StreamTab /> : null}
        {tab === 'footprints' ? <FootprintsTab /> : null}
      </div>
    </div>
  );
}
