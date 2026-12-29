import { EventStream } from './EventStream';
import { IconActivity, IconList, IconPlus, IconTerminal, IconX } from './Icon';
import { ConsolePane } from './ConsolePane';
import { Splitter } from './Splitter';
import { TaskLedger } from './TaskLedger';
import { EmptyState, cx } from './ui';
import { isTerminalTask } from '../lib/labels';
import { LAYOUT_LIMITS, dockMaxHeight, dockTabKey, useAppStore } from '../store';

/**
 * Bottom dock hosting tabs: per-session C2 consoles plus the global task
 * ledger ("任务台账") and the live event stream ("事件流"). Page tabs stay
 * mounted while open so their filters/scroll position survive tab switches.
 */
export function ConsoleDock() {
  const layout = useAppStore((s) => s.layout);
  const dockTabs = useAppStore((s) => s.dockTabs);
  const dockActive = useAppStore((s) => s.dockActive);
  const sessions = useAppStore((s) => s.sessions);
  const selectedSessionId = useAppStore((s) => s.selectedSessionId);
  const attentionTasks = useAppStore(
    (s) => s.tasks.filter((t) => !isTerminalTask(t.state) || String(t.state || '').includes('UNCERTAIN')).length,
  );
  const streamOpen = useAppStore((s) => s.streamOpen);
  const streamFailures = useAppStore((s) => s.streamFailures);
  const setLayout = useAppStore((s) => s.setLayout);
  const openConsoleDock = useAppStore((s) => s.openConsoleDock);
  const openDockPage = useAppStore((s) => s.openDockPage);
  const closeDockTab = useAppStore((s) => s.closeDockTab);
  const setDockActive = useAppStore((s) => s.setDockActive);

  if (!layout.dockOpen) return null;

  const maxHeight = dockMaxHeight();
  const height = Math.min(maxHeight, Math.max(LAYOUT_LIMITS.dockHeight.min, layout.dockHeight));
  const keys = dockTabs.map(dockTabKey);
  const activeKey = keys.includes(dockActive) ? dockActive : keys[keys.length - 1] || '';
  const activeTab = dockTabs.find((t) => dockTabKey(t) === activeKey) || null;
  const activeSession =
    activeTab && activeTab.kind === 'console' ? sessions.find((s) => s.sessionId === activeTab.sessionId) || null : null;
  const sessionOf = (id: string) => sessions.find((s) => s.sessionId === id) || null;
  const hasConsole = (id: string) => keys.includes(`console:${id}`);
  const hasPage = (kind: 'tasks' | 'events') => keys.includes(kind);

  return (
    <section aria-label="底部停靠区" className="flex flex-none flex-col border-t border-line bg-panel">
      <Splitter
        orientation="horizontal"
        invert
        value={height}
        min={LAYOUT_LIMITS.dockHeight.min}
        max={maxHeight}
        defaultValue={240}
        onChange={(v) => setLayout({ dockHeight: v })}
        label="停靠区高度"
      />
      <div className="flex h-9 flex-none items-center gap-1 border-b border-line px-2">
        <span className="mr-1 flex flex-none items-center gap-1.5 pl-1 text-[11.5px] font-medium text-muted">
          <IconTerminal size={14} />
          停靠区
        </span>
        <div className="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto" role="tablist" aria-label="停靠区标签">
          {dockTabs.map((tab) => {
            const key = dockTabKey(tab);
            const active = key === activeKey;
            const base = cx(
              'flex flex-none items-center rounded-md',
              active ? 'bg-accent-soft text-accent' : 'text-muted hover:bg-hover hover:text-text',
            );
            if (tab.kind === 'console') {
              const s = sessionOf(tab.sessionId);
              const label = s ? s.hostname || s.sessionId.slice(-8) : tab.sessionId.slice(-8);
              return (
                <div key={key} className={base}>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={active}
                    className="flex items-center gap-1.5 py-1 pl-2 pr-1 text-[12px]"
                    title={tab.sessionId}
                    onClick={() => setDockActive(key)}
                  >
                    <span
                      className={cx('dot !h-1.5 !w-1.5', s?.state === 'ONLINE' ? 'dot-ok' : s ? '' : 'dot-bad')}
                    />
                    <span className="max-w-[160px] truncate">{label}</span>
                  </button>
                  <button
                    type="button"
                    className="mr-1 flex h-4 w-4 items-center justify-center rounded hover:bg-hover"
                    aria-label={`关闭 ${label} 标签`}
                    title="关闭标签"
                    onClick={() => closeDockTab(key)}
                  >
                    <IconX size={11} />
                  </button>
                </div>
              );
            }
            const isTasks = tab.kind === 'tasks';
            const label = isTasks ? '任务台账' : '事件流';
            return (
              <div key={key} className={base}>
                <button
                  type="button"
                  role="tab"
                  aria-selected={active}
                  className="flex items-center gap-1.5 py-1 pl-2 pr-1 text-[12px]"
                  title={isTasks ? '全局任务台账' : '实时事件流'}
                  onClick={() => setDockActive(key)}
                >
                  {isTasks ? <IconList size={13} /> : <IconActivity size={13} />}
                  <span className="whitespace-nowrap">{label}</span>
                  {isTasks && attentionTasks > 0 ? (
                    <span className="rounded-full bg-hover px-1.5 text-[10.5px] tabular-nums">{attentionTasks}</span>
                  ) : null}
                  {!isTasks ? (
                    <span
                      className={cx(
                        'dot !h-1.5 !w-1.5',
                        streamOpen ? 'dot-ok' : streamFailures > 0 ? 'dot-warn' : '',
                      )}
                    />
                  ) : null}
                </button>
                <button
                  type="button"
                  className="mr-1 flex h-4 w-4 items-center justify-center rounded hover:bg-hover"
                  aria-label={`关闭 ${label} 标签`}
                  title="关闭标签"
                  onClick={() => closeDockTab(key)}
                >
                  <IconX size={11} />
                </button>
              </div>
            );
          })}
          {selectedSessionId && !hasConsole(selectedSessionId) ? (
            <button
              type="button"
              className="btn btn-ghost btn-sm flex-none"
              title="把当前选中会话加入停靠区"
              onClick={() => openConsoleDock(selectedSessionId)}
            >
              <IconPlus size={12} />
              当前会话
            </button>
          ) : null}
          {!hasPage('tasks') ? (
            <button
              type="button"
              className="btn btn-ghost btn-sm flex-none"
              title="在停靠区打开任务台账"
              onClick={() => openDockPage('tasks')}
            >
              <IconPlus size={12} />
              任务台账
            </button>
          ) : null}
          {!hasPage('events') ? (
            <button
              type="button"
              className="btn btn-ghost btn-sm flex-none"
              title="在停靠区打开事件流"
              onClick={() => openDockPage('events')}
            >
              <IconPlus size={12} />
              事件流
            </button>
          ) : null}
        </div>
        <button
          type="button"
          className="icon-btn !h-6 !w-6 flex-none"
          title="收起停靠区 (Ctrl+`)"
          aria-label="收起停靠区"
          onClick={() => setLayout({ dockOpen: false })}
        >
          <IconX size={14} />
        </button>
      </div>
      <div className="min-h-0 flex-none overflow-hidden" style={{ height }}>
        {!activeTab ? (
          <EmptyState
            className="!py-5"
            title="停靠区还没有标签"
            hint="在会话列表中右键选择「在底部控制台打开」，或点上方「当前会话 / 任务台账 / 事件流」添加标签。"
            action={
              <div className="flex flex-wrap items-center justify-center gap-2">
                {selectedSessionId ? (
                  <button type="button" className="btn btn-sm" onClick={() => openConsoleDock(selectedSessionId)}>
                    打开当前会话控制台
                  </button>
                ) : null}
                <button type="button" className="btn btn-sm" onClick={() => openDockPage('tasks')}>
                  打开任务台账
                </button>
                <button type="button" className="btn btn-sm" onClick={() => openDockPage('events')}>
                  打开事件流
                </button>
              </div>
            }
          />
        ) : activeTab.kind === 'console' ? (
          activeSession ? (
            <ConsolePane key={activeTab.sessionId} session={activeSession} />
          ) : (
            <EmptyState
              className="!py-6"
              title="会话已不在当前列表"
              hint={`会话 ${activeTab.sessionId} 可能已关闭或被吊销；输出记录仍保留在本机内存中。`}
            />
          )
        ) : null}
        {dockTabs.map((tab) => {
          if (tab.kind === 'console') return null;
          const key = dockTabKey(tab);
          return (
            <div key={key} hidden={key !== activeKey} className="h-full min-h-0 p-2.5">
              {tab.kind === 'tasks' ? <TaskLedger compact /> : <EventStream compact />}
            </div>
          );
        })}
      </div>
    </section>
  );
}
