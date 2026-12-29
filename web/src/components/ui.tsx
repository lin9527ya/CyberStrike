import { useEffect, useRef, useState, type ReactNode, type MouseEvent } from 'react';
import { createPortal } from 'react-dom';
import { useAppStore, type PromptField, type PromptValues } from '../store';
import { labelFor, stateTone, type Tone } from '../lib/labels';
import { IconCheck, IconCopy, IconX } from './Icon';

export function cx(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(' ');
}

export function Modal({
  title,
  subtitle,
  onClose,
  children,
  footer,
  size = 'md',
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  size?: 'sm' | 'md' | 'lg' | 'xl';
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  const sizes: Record<string, string> = {
    sm: 'max-w-md',
    md: 'max-w-lg',
    lg: 'max-w-2xl',
    xl: 'max-w-4xl',
  };
  return createPortal(
    <div
      className="animate-fade-in fixed inset-0 z-50 flex items-center justify-center p-4"
      style={{ background: 'var(--backdrop)' }}
      onMouseDown={(e: MouseEvent<HTMLDivElement>) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        className={cx('card flex max-h-[88vh] w-full flex-col overflow-hidden', sizes[size])}
        style={{ boxShadow: 'var(--shadow)' }}
      >
        <header className="flex items-start justify-between gap-3 border-b border-line px-5 py-3.5">
          <div className="min-w-0">
            <h2 className="text-[15px] font-semibold leading-6">{title}</h2>
            {subtitle ? <div className="mt-0.5 break-all text-xs text-muted">{subtitle}</div> : null}
          </div>
          <button type="button" className="icon-btn -mr-1.5 -mt-1" aria-label="关闭" onClick={onClose}>
            <IconX size={16} />
          </button>
        </header>
        <div className="min-h-0 flex-1 overflow-auto px-5 py-4">{children}</div>
        {footer ? (
          <footer className="flex flex-wrap items-center justify-end gap-2 border-t border-line px-5 py-3">{footer}</footer>
        ) : null}
      </div>
    </div>,
    document.body,
  );
}

export function Drawer({
  title,
  subtitle,
  onClose,
  children,
  footer,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  return createPortal(
    <div className="fixed inset-0 z-40">
      <div
        className="animate-fade-in absolute inset-0"
        style={{ background: 'var(--backdrop)' }}
        onMouseDown={onClose}
      />
      <aside
        role="dialog"
        aria-modal="true"
        className="animate-slide-in absolute inset-y-0 right-0 flex w-full max-w-[720px] flex-col border-l border-line bg-panel"
        style={{ boxShadow: 'var(--shadow)' }}
      >
        <header className="flex items-start justify-between gap-3 border-b border-line px-5 py-3.5">
          <div className="min-w-0">
            <h2 className="text-[15px] font-semibold leading-6">{title}</h2>
            {subtitle ? <div className="mt-0.5 break-all text-xs text-muted">{subtitle}</div> : null}
          </div>
          <button type="button" className="icon-btn -mr-1.5 -mt-1" aria-label="关闭" onClick={onClose}>
            <IconX size={16} />
          </button>
        </header>
        <div className="min-h-0 flex-1 overflow-auto px-5 py-4">{children}</div>
        {footer ? (
          <footer className="flex flex-wrap items-center gap-2 border-t border-line px-5 py-3">{footer}</footer>
        ) : null}
      </aside>
    </div>,
    document.body,
  );
}

export function Badge({
  tone = 'neutral',
  children,
  className,
  title,
}: {
  tone?: Tone;
  children: ReactNode;
  className?: string;
  title?: string;
}) {
  const toneClass = tone === 'neutral' ? '' : `badge-${tone}`;
  return (
    <span className={cx('badge', toneClass, className)} title={title}>
      {children}
    </span>
  );
}

export function StateBadge({ value, className, title }: { value: unknown; className?: string; title?: string }) {
  const raw = String(value ?? '').trim();
  return (
    <Badge tone={raw ? stateTone(raw) : 'neutral'} className={className} title={title || raw}>
      {labelFor(raw || '-')}
    </Badge>
  );
}

export function Tabs<K extends string>({
  tabs,
  value,
  onChange,
  className,
}: {
  tabs: { key: K; label: ReactNode; badge?: ReactNode }[];
  value: K;
  onChange: (key: K) => void;
  className?: string;
}) {
  return (
    <div className={cx('flex items-center gap-4 border-b border-line px-0.5', className)} role="tablist">
      {tabs.map((tab) => {
        const active = tab.key === value;
        return (
          <button
            key={tab.key}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onChange(tab.key)}
            className={cx(
              '-mb-px inline-flex items-center gap-1.5 border-b-2 pb-1.5 pt-1 text-[12.5px] font-medium transition-colors',
              active ? 'border-accent text-text' : 'border-transparent text-muted hover:text-text',
            )}
          >
            {tab.label}
            {tab.badge !== undefined && tab.badge !== null ? (
              <span
                className={cx(
                  'rounded-full px-1.5 py-px text-[10px] leading-3.5 tabular-nums',
                  active ? 'bg-accent-soft text-accent' : 'bg-panel-2 text-muted',
                )}
              >
                {tab.badge}
              </span>
            ) : null}
          </button>
        );
      })}
    </div>
  );
}

export interface Column<T> {
  key?: string;
  label: ReactNode;
  render: (row: T, index: number) => ReactNode;
  className?: string;
  headerClassName?: string;
}

export function DataTable<T>({
  columns,
  rows,
  rowKey,
  empty = '暂无数据',
  onRowClick,
  className,
}: {
  columns: Column<T>[];
  rows: T[];
  rowKey: (row: T, index: number) => string;
  empty?: ReactNode;
  onRowClick?: (row: T, index: number) => void;
  className?: string;
}) {
  return (
    <div className={cx('overflow-x-auto', className)}>
      <table className="data-table">
        <thead>
          <tr>
            {columns.map((col, i) => (
              <th key={col.key || i} className={col.headerClassName}>
                {col.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.length === 0 ? (
            <tr>
              <td colSpan={columns.length}>
                <div className="py-9 text-center text-[13px] text-muted">{empty}</div>
              </td>
            </tr>
          ) : (
            rows.map((row, idx) => (
              <tr
                key={rowKey(row, idx)}
                className={onRowClick ? 'clickable' : undefined}
                onClick={onRowClick ? () => onRowClick(row, idx) : undefined}
              >
                {columns.map((col, ci) => (
                  <td key={col.key || ci} className={col.className}>
                    {col.render(row, idx)}
                  </td>
                ))}
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  );
}

export function Field({
  label,
  hint,
  children,
  className,
}: {
  label?: ReactNode;
  hint?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={cx('block', className)}>
      {label ? <span className="label">{label}</span> : null}
      {children}
      {hint ? <div className="mt-1 text-[11.5px] leading-4 text-muted">{hint}</div> : null}
    </div>
  );
}

export function EmptyState({
  icon,
  title,
  hint,
  action,
  className,
}: {
  icon?: ReactNode;
  title: ReactNode;
  hint?: ReactNode;
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cx('flex flex-col items-center justify-center gap-2 px-6 py-10 text-center', className)}>
      {icon ? <div className="text-muted opacity-70">{icon}</div> : null}
      <div className="text-[13.5px] font-medium text-text">{title}</div>
      {hint ? <div className="max-w-md text-[12.5px] leading-5 text-muted">{hint}</div> : null}
      {action ? <div className="mt-2">{action}</div> : null}
    </div>
  );
}

export function SectionCard({
  title,
  actions,
  children,
  className,
  bodyClassName,
}: {
  title?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
}) {
  return (
    <section className={cx('card overflow-hidden', className)}>
      {title || actions ? (
        <header className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-panel-2/60 px-3 py-2">
          <h3 className="text-[12.5px] font-semibold tracking-wide text-text">{title}</h3>
          {actions ? <div className="flex flex-wrap items-center gap-1.5">{actions}</div> : null}
        </header>
      ) : null}
      <div className={bodyClassName}>{children}</div>
    </section>
  );
}

export function KeyValue({ items, className }: { items: [ReactNode, ReactNode][]; className?: string }) {
  const shown = items.filter(([, v]) => v !== undefined && v !== null && v !== '');
  return (
    <dl className={cx('grid grid-cols-[minmax(84px,auto)_1fr] gap-x-4 gap-y-2 text-[13px]', className)}>
      {shown.map(([k, v], i) => (
        <div key={i} className="contents">
          <dt className="text-muted">{k}</dt>
          <dd className="min-w-0 break-words">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function CopyButton({
  text,
  label,
  title = '复制',
  className,
}: {
  text: string;
  label?: string;
  title?: string;
  className?: string;
}) {
  const copy = useAppStore((s) => s.copy);
  const [done, setDone] = useState(false);
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => () => {
    if (timer.current) clearTimeout(timer.current);
  }, []);
  const handle = async () => {
    await copy(text, '已复制');
    setDone(true);
    if (timer.current) clearTimeout(timer.current);
    timer.current = setTimeout(() => setDone(false), 1200);
  };
  if (label) {
    return (
      <button type="button" className={cx('btn btn-sm', className)} title={title} onClick={handle}>
        {done ? <IconCheck size={13} /> : <IconCopy size={13} />}
        {label}
      </button>
    );
  }
  return (
    <button type="button" className={cx('icon-btn !h-6 !w-6', className)} title={title} aria-label={title} onClick={handle}>
      {done ? <IconCheck size={13} /> : <IconCopy size={13} />}
    </button>
  );
}

// --- global hosts -----------------------------------------------------------

export function ToastHost() {
  const toasts = useAppStore((s) => s.toasts);
  const dismiss = useAppStore((s) => s.dismissToast);
  if (!toasts.length) return null;
  const toneClass = (kind: string) => {
    if (kind === 'error') return 'border-bad/50 bg-panel';
    if (kind === 'ok') return 'border-good/50 bg-panel';
    return 'border-line bg-panel';
  };
  const dotClass = (kind: string) => {
    if (kind === 'error') return 'bg-bad';
    if (kind === 'ok') return 'bg-good';
    return 'bg-accent';
  };
  return createPortal(
    <div className="pointer-events-none fixed bottom-4 right-4 z-[70] flex w-[min(360px,calc(100vw-32px))] flex-col gap-2">
      {toasts.map((t) => (
        <div
          key={t.id}
          className={cx(
            'pointer-events-auto animate-fade-in flex items-start gap-2.5 rounded-lg border px-3 py-2.5 text-[13px] shadow-lg',
            toneClass(t.kind),
          )}
          style={{ boxShadow: 'var(--shadow)' }}
        >
          <span className={cx('mt-1.5 h-2 w-2 flex-none rounded-full', dotClass(t.kind))} />
          <div className="min-w-0 flex-1 whitespace-pre-wrap break-words">{t.message}</div>
          <button type="button" className="icon-btn !h-5 !w-5" aria-label="关闭提示" onClick={() => dismiss(t.id)}>
            <IconX size={12} />
          </button>
        </div>
      ))}
    </div>,
    document.body,
  );
}

export function ConfirmHost() {
  const confirmState = useAppStore((s) => s.confirmState);
  const respond = useAppStore((s) => s.respondConfirm);
  if (!confirmState) return null;
  return (
    <Modal
      title={confirmState.title}
      onClose={() => respond(false)}
      size="sm"
      footer={
        <>
          <button type="button" className="btn" onClick={() => respond(false)}>
            取消
          </button>
          <button
            type="button"
            className={confirmState.danger ? 'btn btn-danger' : 'btn btn-primary'}
            onClick={() => respond(true)}
          >
            {confirmState.confirmLabel || '确认'}
          </button>
        </>
      }
    >
      {confirmState.message ? (
        <p className="whitespace-pre-wrap break-words text-[13px] leading-6 text-text">{confirmState.message}</p>
      ) : null}
    </Modal>
  );
}

function initialPromptValues(fields: PromptField[]): PromptValues {
  const values: PromptValues = {};
  for (const f of fields) {
    if (f.type === 'checkbox') values[f.name] = !!f.value;
    else values[f.name] = f.value === undefined || f.value === null ? '' : (f.value as string | number);
  }
  return values;
}

function PromptForm({ onDone }: { onDone: () => void }) {
  const promptState = useAppStore((s) => s.promptState);
  const [values, setValues] = useState<PromptValues>({});
  const [error, setError] = useState('');
  const firstRef = useRef<HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement | null>(null);

  useEffect(() => {
    if (promptState) {
      setValues(initialPromptValues(promptState.fields));
      setError('');
      const timer = setTimeout(() => firstRef.current?.focus(), 30);
      return () => clearTimeout(timer);
    }
  }, [promptState]);

  if (!promptState) return null;
  const setValue = (name: string, value: string | number | boolean) => setValues((v) => ({ ...v, [name]: value }));

  const submit = () => {
    let missing = '';
    for (const f of promptState.fields) {
      if (f.type === 'checkbox') continue;
      const value = values[f.name];
      if (f.required && !String(value ?? '').trim()) {
        missing = f.label || f.name;
        break;
      }
    }
    if (missing) {
      setError(`请填写：${missing}`);
      return;
    }
    onDone();
    useAppStore.getState().respondPrompt(values);
  };

  return (
    <Modal
      title={promptState.title}
      subtitle={promptState.subtitle}
      onClose={() => {
        onDone();
        useAppStore.getState().respondPrompt(null);
      }}
      size={promptState.wide ? 'xl' : 'md'}
      footer={
        <>
          <button
            type="button"
            className="btn"
            onClick={() => {
              onDone();
              useAppStore.getState().respondPrompt(null);
            }}
          >
            取消
          </button>
          <button type="button" className={promptState.danger ? 'btn btn-danger' : 'btn btn-primary'} onClick={submit}>
            {promptState.confirmLabel || '确认'}
          </button>
        </>
      }
    >
      <form
        className="space-y-3.5"
        onSubmit={(e) => {
          e.preventDefault();
          submit();
        }}
      >
        {promptState.message ? (
          <p className="whitespace-pre-wrap break-words text-[13px] leading-6 text-text">{promptState.message}</p>
        ) : null}
        {promptState.fields.map((f, idx) => {
          const id = `prompt-field-${idx}`;
          const value = values[f.name];
          const setRef = (el: HTMLInputElement | HTMLTextAreaElement | HTMLSelectElement | null) => {
            if (idx === 0) firstRef.current = el;
          };
          if (f.type === 'checkbox') {
            return (
              <label key={f.name} className="flex items-center gap-2 text-[13px]">
                <input
                  ref={setRef}
                  type="checkbox"
                  checked={!!value}
                  onChange={(e) => setValue(f.name, e.target.checked)}
                />
                {f.label || f.name}
              </label>
            );
          }
          return (
            <Field key={f.name} label={f.label || f.name} hint={f.hint}>
              {f.type === 'textarea' ? (
                <textarea
                  ref={setRef}
                  id={id}
                  className="textarea"
                  rows={f.rows || 3}
                  placeholder={f.placeholder}
                  value={String(value ?? '')}
                  onChange={(e) => setValue(f.name, e.target.value)}
                />
              ) : f.type === 'select' ? (
                <select
                  ref={setRef}
                  id={id}
                  className="select"
                  value={String(value ?? '')}
                  onChange={(e) => setValue(f.name, e.target.value)}
                >
                  {(f.options || []).map((o) => (
                    <option key={o.value} value={o.value}>
                      {o.label}
                    </option>
                  ))}
                </select>
              ) : (
                <input
                  ref={setRef}
                  id={id}
                  className="input"
                  type={f.type === 'number' ? 'number' : 'text'}
                  min={f.min}
                  max={f.max}
                  placeholder={f.placeholder}
                  value={String(value ?? '')}
                  onChange={(e) => setValue(f.name, f.type === 'number' ? e.target.value : e.target.value)}
                />
              )}
            </Field>
          );
        })}
        {error ? <div className="text-[12.5px] text-bad">{error}</div> : null}
      </form>
    </Modal>
  );
}

export function PromptHost() {
  const promptState = useAppStore((s) => s.promptState);
  const [formKey, setFormKey] = useState(0);
  useEffect(() => {
    if (promptState) setFormKey((k) => k + 1);
  }, [promptState]);
  if (!promptState) return null;
  return <PromptForm key={formKey} onDone={() => undefined} />;
}
