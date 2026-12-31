import { useEffect, useMemo, useState } from 'react';
import { IconDownload, IconX } from './Icon';
import { saveBlob } from '../lib/format';
import { useAppStore } from '../store';

function shortPayload(raw?: string): string {
  if (!raw) return '';
  const compact = raw.replace(/\s+/g, ' ');
  return compact.length > 140 ? `${compact.slice(0, 140)}…` : compact;
}

export function TimelineDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const events = useAppStore((s) => s.events);
  const loadEvents = useAppStore((s) => s.loadEvents);
  const toast = useAppStore((s) => s.toast);
  const vrfFilter = useAppStore((s) => s.vrfFilter);
  const [query, setQuery] = useState('');
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!open) return;
    setLoading(true);
    void loadEvents()
      .catch((err) => toast(`加载事件时间线失败：${(err as Error).message}`, 'error'))
      .finally(() => setLoading(false));
  }, [open, loadEvents, toast]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  const rows = useMemo(() => {
    const sorted = [...events].sort((a, b) => Number(a.seq) - Number(b.seq));
    const q = query.trim().toLowerCase();
    if (!q) return sorted;
    return sorted.filter((ev) =>
      [ev.topic, ev.aggregateType, ev.aggregateId, ev.traceId, ev.payloadJson]
        .filter(Boolean)
        .join(' ')
        .toLowerCase()
        .includes(q),
    );
  }, [events, query]);

  if (!open) return null;

  const exportJson = () => {
    const blob = new Blob([JSON.stringify({ generated_at: new Date().toISOString(), vrf: vrfFilter || '', events: rows }, null, 2)], {
      type: 'application/json',
    });
    saveBlob(blob, `cyberstrike-timeline-${Date.now()}.json`);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/45 p-4" onMouseDown={onClose}>
      <div
        className="card flex max-h-[86vh] w-full max-w-[1120px] flex-col overflow-hidden"
        style={{ boxShadow: 'var(--shadow)' }}
        onMouseDown={(e) => e.stopPropagation()}
      >
        <div className="flex flex-none items-center justify-between gap-2 border-b border-line px-4 py-2.5">
          <div>
            <div className="text-[14px] font-semibold text-text">全局事件时间线（Outbox）</div>
            <div className="text-[11.5px] text-muted">
              按序号升序展示事件流缓冲区（最多 500 条）；支持按 topic / aggregate / trace / payload 过滤
              {vrfFilter ? ` · VRF ${vrfFilter}` : ''}
            </div>
          </div>
          <div className="flex items-center gap-1.5">
            <button type="button" className="btn btn-xs" onClick={exportJson} title="导出当前过滤结果为 JSON（只读快照）">
              <IconDownload size={11} />
              导出 JSON
            </button>
            <button type="button" className="icon-btn !h-7 !w-7" onClick={onClose} aria-label="关闭时间线">
              <IconX size={14} />
            </button>
          </div>
        </div>
        <div className="flex flex-none items-center gap-2 border-b border-line px-4 py-2">
          <input
            className="input !h-8 text-[12px]"
            placeholder="过滤 topic / aggregate / trace / payload…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <span className="flex-none text-[11.5px] text-muted">{loading ? '加载中…' : `${rows.length} 条`}</span>
        </div>
        <div className="min-h-0 flex-1 overflow-auto">
          {rows.length === 0 ? (
            <div className="p-8 text-center text-[12px] text-muted">暂无匹配事件。</div>
          ) : (
            <table className="w-full text-left text-[12px]">
              <thead className="sticky top-0 z-10 bg-panel-2 text-[11px] text-muted">
                <tr>
                  <th className="px-3 py-1.5 font-medium">SEQ</th>
                  <th className="px-3 py-1.5 font-medium">时间</th>
                  <th className="px-3 py-1.5 font-medium">TOPIC</th>
                  <th className="px-3 py-1.5 font-medium">AGGREGATE</th>
                  <th className="px-3 py-1.5 font-medium">TRACE</th>
                  <th className="px-3 py-1.5 font-medium">PAYLOAD</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((ev) => (
                  <tr key={ev.seq} className="border-b border-line-soft align-top last:border-0">
                    <td className="px-3 py-1.5 font-mono text-[11px] text-muted">{ev.seq}</td>
                    <td className="whitespace-nowrap px-3 py-1.5 font-mono text-[11px] text-muted">
                      {ev.occurredAt ? new Date(ev.occurredAt).toLocaleTimeString([], { hour12: false }) : '-'}
                    </td>
                    <td className="px-3 py-1.5 font-mono text-[11.5px] text-accent">{ev.topic || '-'}</td>
                    <td className="maskable px-3 py-1.5 font-mono text-[11px]">
                      {ev.aggregateType ? `${ev.aggregateType}:${ev.aggregateId || ''}` : ev.aggregateId || '-'}
                    </td>
                    <td className="maskable px-3 py-1.5 font-mono text-[11px] text-muted">{ev.traceId || '-'}</td>
                    <td className="max-w-[360px] px-3 py-1.5 font-mono text-[11px] text-muted" title={ev.payloadJson || ''}>
                      {shortPayload(ev.payloadJson)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  );
}
