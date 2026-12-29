import { useEffect, useState } from 'react';
import type { FootprintRecord } from '../api/types';
import { EventStream } from '../components/EventStream';
import { IconRefresh } from '../components/Icon';
import { Page, PageBody, PageHeader } from '../components/page';
import { DataTable, EmptyState, StateBadge, Tabs } from '../components/ui';
import { fmtTime, shortId } from '../lib/format';
import { labelFor } from '../lib/labels';
import { sessionHostOf, useAppStore } from '../store';

function FootprintsTab() {
  const footprints = useAppStore((s) => s.footprints);
  const sessions = useAppStore((s) => s.sessions);
  const runCleanup = useAppStore((s) => s.runFootprintCleanup);

  useEffect(() => {
    void useAppStore.getState().loadFootprints().catch(() => {});
  }, []);

  const refresh = async () => {
    try {
      await useAppStore.getState().loadFootprints();
    } catch (err) {
      useAppStore.getState().toast(`刷新足迹失败：${(err as Error).message}`, 'error');
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-[12.5px] text-muted">
          待清理足迹来自落盘、上传等有痕操作；「加入清理队列」会以人工 --force 提交清理能力并登记执行结果。
        </p>
        <button type="button" className="icon-btn" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
          <IconRefresh size={16} />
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
    <Page>
      <PageHeader
        title="事件"
        subtitle="实时事件流与清理足迹"
        tabs={
          <Tabs
            tabs={[
              { key: 'stream' as const, label: '事件流' },
              { key: 'footprints' as const, label: '清理足迹', badge: pendingFootprints || undefined },
            ]}
            value={tab}
            onChange={setTab}
          />
        }
      />
      <PageBody>
        {tab === 'stream' ? <EventStream /> : null}
        {tab === 'footprints' ? <FootprintsTab /> : null}
      </PageBody>
    </Page>
  );
}
