import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { cx } from './ui';

export interface ContextMenuItem {
  label?: string;
  title?: string;
  danger?: boolean;
  disabled?: boolean;
  separator?: boolean;
  run?: () => void;
}

export function ContextMenu({
  x,
  y,
  items,
  onClose,
}: {
  x: number;
  y: number;
  items: ContextMenuItem[];
  onClose: () => void;
}) {
  const ref = useRef<HTMLDivElement | null>(null);
  const [pos, setPos] = useState({ left: x, top: y });

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const left = Math.max(6, Math.min(x, window.innerWidth - rect.width - 6));
    const top = Math.max(6, Math.min(y, window.innerHeight - rect.height - 6));
    setPos({ left, top });
  }, [x, y]);

  useEffect(() => {
    const onDown = (e: MouseEvent) => {
      if (ref.current && e.target instanceof Node && ref.current.contains(e.target)) return;
      onClose();
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    const onScroll = () => onClose();
    window.addEventListener('mousedown', onDown, true);
    window.addEventListener('keydown', onKey, true);
    window.addEventListener('resize', onScroll);
    window.addEventListener('scroll', onScroll, true);
    return () => {
      window.removeEventListener('mousedown', onDown, true);
      window.removeEventListener('keydown', onKey, true);
      window.removeEventListener('resize', onScroll);
      window.removeEventListener('scroll', onScroll, true);
    };
  }, [onClose]);

  return createPortal(
    <div
      ref={ref}
      className="animate-fade-in fixed z-[60] min-w-[200px] overflow-hidden rounded-lg border border-line bg-panel py-1 text-[13px]"
      style={{ left: pos.left, top: pos.top, boxShadow: 'var(--shadow)' }}
      role="menu"
      onContextMenu={(e) => e.preventDefault()}
    >
      {items.map((item, idx) => {
        if (item.separator) {
          return <div key={`sep-${idx}`} className="my-1 border-t border-line" />;
        }
        if (item.title) {
          return (
            <div key={`title-${idx}`} className="truncate px-3 pb-1 pt-1.5 text-[11.5px] text-muted">
              {item.title}
            </div>
          );
        }
        return (
          <button
            key={`item-${idx}`}
            type="button"
            role="menuitem"
            disabled={item.disabled}
            className={cx(
              'flex w-full items-center px-3 py-1.5 text-left transition-colors',
              item.disabled
                ? 'cursor-not-allowed text-muted opacity-50'
                : item.danger
                  ? 'text-bad hover:bg-bad-soft'
                  : 'text-text hover:bg-hover',
            )}
            onClick={() => {
              onClose();
              item.run?.();
            }}
          >
            {item.label}
          </button>
        );
      })}
    </div>,
    document.body,
  );
}
