import { useRef, useState, type KeyboardEvent, type PointerEvent as ReactPointerEvent } from 'react';
import { cx } from './ui';

/**
 * Drag handle between resizable panes. `value` is the size of the pane that
 * grows as the handle moves right/down; `invert` flips the direction for panes
 * anchored to the right or bottom edge (inspector, console dock).
 */
export function Splitter({
  orientation,
  value,
  min,
  max,
  defaultValue,
  invert = false,
  onChange,
  label,
  className,
}: {
  orientation: 'vertical' | 'horizontal';
  value: number;
  min: number;
  max: number;
  defaultValue?: number;
  invert?: boolean;
  onChange: (value: number) => void;
  label: string;
  className?: string;
}) {
  const dragRef = useRef<{ start: number; orig: number } | null>(null);
  const pendingRef = useRef<number | null>(null);
  const rafRef = useRef<number | null>(null);
  const [dragging, setDragging] = useState(false);

  const clamp = (n: number) => Math.round(Math.min(max, Math.max(min, n)));

  const emitDrag = (next: number) => {
    pendingRef.current = next;
    if (rafRef.current !== null) return;
    rafRef.current = requestAnimationFrame(() => {
      rafRef.current = null;
      if (pendingRef.current !== null) onChange(pendingRef.current);
    });
  };

  const onPointerDown = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (e.button !== 0) return;
    dragRef.current = { start: orientation === 'vertical' ? e.clientX : e.clientY, orig: value };
    setDragging(true);
    try {
      e.currentTarget.setPointerCapture(e.pointerId);
    } catch {
      // ignore
    }
    e.preventDefault();
  };

  const onPointerMove = (e: ReactPointerEvent<HTMLDivElement>) => {
    const d = dragRef.current;
    if (!d) return;
    const delta = (orientation === 'vertical' ? e.clientX : e.clientY) - d.start;
    emitDrag(clamp(invert ? d.orig - delta : d.orig + delta));
  };

  const finish = (e: ReactPointerEvent<HTMLDivElement>) => {
    if (!dragRef.current) return;
    dragRef.current = null;
    setDragging(false);
    try {
      e.currentTarget.releasePointerCapture(e.pointerId);
    } catch {
      // ignore
    }
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    if (pendingRef.current !== null) {
      onChange(pendingRef.current);
      pendingRef.current = null;
    }
  };

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const step = e.shiftKey ? 48 : 16;
    let phys = 0;
    if (e.key === (orientation === 'vertical' ? 'ArrowRight' : 'ArrowDown')) phys = 1;
    else if (e.key === (orientation === 'vertical' ? 'ArrowLeft' : 'ArrowUp')) phys = -1;
    let next: number | null = null;
    if (phys !== 0) next = value + phys * (invert ? -1 : 1) * step;
    else if (e.key === 'Home') next = min;
    else if (e.key === 'End') next = max;
    if (next === null) return;
    e.preventDefault();
    onChange(clamp(next));
  };

  return (
    <div
      role="separator"
      aria-orientation={orientation === 'vertical' ? 'vertical' : 'horizontal'}
      aria-label={label}
      aria-valuenow={Math.round(value)}
      aria-valuemin={min}
      aria-valuemax={max}
      tabIndex={0}
      title={`${label}（拖拽调整，双击复位${defaultValue !== undefined ? `为 ${defaultValue}px` : ''}）`}
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={finish}
      onPointerCancel={finish}
      onDoubleClick={() => {
        if (defaultValue !== undefined) onChange(clamp(defaultValue));
      }}
      onKeyDown={onKeyDown}
      className={cx(
        'group relative flex-none touch-none outline-none',
        orientation === 'vertical' ? 'w-[5px] cursor-col-resize' : 'h-[5px] cursor-row-resize',
        className,
      )}
    >
      <span
        className={cx(
          'absolute rounded-full transition-colors',
          orientation === 'vertical'
            ? 'inset-y-0 left-1/2 w-[1px] -translate-x-1/2'
            : 'inset-x-0 top-1/2 h-[1px] -translate-y-1/2',
          dragging ? 'bg-accent' : 'bg-transparent group-hover:bg-accent/60 group-focus-visible:bg-accent',
        )}
      />
    </div>
  );
}
