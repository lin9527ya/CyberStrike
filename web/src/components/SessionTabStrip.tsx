import { IconColumns, IconX } from './Icon';
import { cx } from './ui';
import { stateTone } from '../lib/labels';
import { useAppStore } from '../store';

/**
 * Session tab strip above the workspace: every opened session is a tab
 * (active = selected session, the split partner is flagged) and the right-hand
 * toggle switches between single-pane and side-by-side ("并排") view.
 */
export function SessionTabStrip() {
  const sessionTabs = useAppStore((s) => s.sessionTabs);
  const selectedSessionId = useAppStore((s) => s.selectedSessionId);
  const splitSessionId = useAppStore((s) => s.splitSessionId);
  const sessions = useAppStore((s) => s.sessions);
  const selectSession = useAppStore((s) => s.selectSession);
  const closeSessionTab = useAppStore((s) => s.closeSessionTab);
  const toggleSplit = useAppStore((s) => s.toggleSplit);

  if (sessionTabs.length === 0) return null;
  const sessionOf = (id: string) => sessions.find((s) => s.sessionId === id) || null;
  const rawLabel = (id: string) => {
    const s = sessionOf(id);
    return s ? s.hostname || id.slice(-8) : id.slice(-8);
  };
  // Identical hostnames (e.g. two implants on cloned hosts) get a short id suffix.
  const labelCounts = new Map<string, number>();
  for (const id of sessionTabs) labelCounts.set(rawLabel(id), (labelCounts.get(rawLabel(id)) || 0) + 1);
  const labelOf = (id: string) => {
    const base = rawLabel(id);
    return (labelCounts.get(base) || 0) > 1 ? `${base} · ${id.slice(-4)}` : base;
  };
  const canSplit = sessionTabs.filter((id) => !!sessionOf(id)).length >= 2;
  const splitting = !!splitSessionId;

  return (
    <div
      className="flex h-9 flex-none items-center gap-1 border-b border-line bg-panel px-2"
      role="tablist"
      aria-label="会话标签"
    >
      <div className="flex min-h-0 min-w-0 flex-1 items-end gap-1 self-stretch overflow-x-auto pt-1.5">
        {sessionTabs.map((id) => {
          const s = sessionOf(id);
          const label = labelOf(id);
          const active = id === selectedSessionId;
          const split = id === splitSessionId;
          return (
            <div
              key={id}
              className={cx(
                'flex flex-none items-center rounded-t-md border-b-2',
                active
                  ? 'border-accent bg-panel-2 text-text'
                  : 'border-transparent text-muted hover:bg-hover hover:text-text',
                split && !active ? 'bg-panel-2/60' : '',
              )}
            >
              <button
                type="button"
                role="tab"
                aria-selected={active}
                className="flex items-center gap-1.5 py-1 pl-2.5 pr-1 text-[12px]"
                title={split && !active ? `${id}（并排中，点击切换为主视图）` : id}
                onClick={() => selectSession(id)}
              >
                <span
                  className={cx(
                    'dot !h-1.5 !w-1.5',
                    !s ? 'dot-bad' : s.state === 'ONLINE' ? 'dot-ok' : stateTone(s.state) === 'bad' ? 'dot-bad' : '',
                  )}
                />
                <span className="max-w-[150px] truncate">{label}</span>
                {split && !active ? (
                  <span className="flex items-center text-accent" title="并排显示">
                    <IconColumns size={11} />
                  </span>
                ) : null}
              </button>
              <button
                type="button"
                className="mr-1 flex h-4 w-4 items-center justify-center rounded hover:bg-hover"
                aria-label={`关闭 ${label} 标签`}
                title="关闭标签"
                onClick={() => closeSessionTab(id)}
              >
                <IconX size={11} />
              </button>
            </div>
          );
        })}
      </div>
      <button
        type="button"
        className={cx(
          'btn btn-sm flex-none',
          splitting && '!border-accent !bg-accent-soft !text-accent',
        )}
        aria-pressed={splitting}
        disabled={!splitting && !canSplit}
        title={
          splitting
            ? '关闭并排视图'
            : canSplit
              ? '并排显示当前会话与另一个会话标签'
              : '打开至少两个会话标签后可并排显示'
        }
        onClick={toggleSplit}
      >
        <IconColumns size={13} />
        并排
      </button>
    </div>
  );
}
