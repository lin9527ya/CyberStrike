import { useEffect, useState } from 'react';
import { EntityInspector } from './EntityInspector';
import { IconX } from './Icon';
import { Splitter } from './Splitter';
import { TaskDetailContent } from './TaskDetailDrawer';
import { LAYOUT_LIMITS, useAppStore } from '../store';

function useWideViewport(): boolean {
  const [wide, setWide] = useState(() =>
    typeof window === 'undefined' ? true : window.matchMedia('(min-width: 1280px)').matches,
  );
  useEffect(() => {
    const mq = window.matchMedia('(min-width: 1280px)');
    const onChange = () => setWide(mq.matches);
    onChange();
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);
  return wide;
}

/**
 * App-level right-hand inspector. Docked beside the main stage on wide
 * viewports and an overlay sheet below 1280px. Renders the task detail body
 * or the world-model entity inspector depending on `store.inspector`.
 */
export function InspectorPanel() {
  const inspector = useAppStore((s) => s.inspector);
  const inspectorWidth = useAppStore((s) => s.layout.inspectorWidth);
  const setLayout = useAppStore((s) => s.setLayout);
  const closeInspector = useAppStore((s) => s.closeInspector);
  const wide = useWideViewport();

  if (!inspector) return null;

  const title = inspector.kind === 'task' ? '任务详情' : '实体检视';
  const subtitle = inspector.kind === 'task' ? inspector.taskId : inspector.entityId;

  const panel = (
    <aside
      role="complementary"
      aria-label={title}
      className={
        wide
          ? 'flex min-h-0 flex-none flex-col border-l border-line bg-panel'
          : 'fixed bottom-0 right-0 top-12 z-40 flex w-[min(420px,100vw)] flex-col border-l border-line bg-panel'
      }
      style={wide ? { width: inspectorWidth } : { boxShadow: 'var(--shadow)' }}
    >
      <header className="flex h-10 flex-none items-center gap-2 border-b border-line px-3">
        <span className="flex-none text-[12.5px] font-semibold">{title}</span>
        <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-muted" title={subtitle}>
          {subtitle}
        </span>
        <button
          type="button"
          className="icon-btn !h-7 !w-7 flex-none"
          title="关闭检视抽屉 (Ctrl+J)"
          aria-label="关闭检视抽屉"
          onClick={closeInspector}
        >
          <IconX size={15} />
        </button>
      </header>
      <div className="min-h-0 flex-1 overflow-auto">
        {inspector.kind === 'task' ? (
          <TaskDetailContent taskId={inspector.taskId} watch={inspector.watch} onClose={closeInspector} />
        ) : (
          <EntityInspector entityId={inspector.entityId} />
        )}
      </div>
    </aside>
  );

  if (!wide) {
    return (
      <>
        <div className="fixed inset-0 z-30" style={{ background: 'var(--backdrop)' }} onMouseDown={closeInspector} />
        {panel}
      </>
    );
  }
  return (
    <>
      <Splitter
        orientation="vertical"
        invert
        value={inspectorWidth}
        min={LAYOUT_LIMITS.inspectorWidth.min}
        max={LAYOUT_LIMITS.inspectorWidth.max}
        defaultValue={380}
        onChange={(v) => setLayout({ inspectorWidth: v })}
        label="检视抽屉宽度"
      />
      {panel}
    </>
  );
}
