import type { ReactNode } from 'react';
import { IconSearch } from './Icon';
import { cx } from './ui';

/** Clean VShell / Vben page shell: white header + soft light-gray canvas body. */
export function Page({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cx('flex h-full min-h-0 flex-col overflow-hidden bg-bg', className)}>{children}</div>;
}

export function PageHeader({
  title,
  subtitle,
  actions,
  tabs,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  tabs?: ReactNode;
}) {
  return (
    <header className="flex-none border-b border-line bg-panel px-5 pt-3">
      <div className={cx('flex flex-wrap items-center justify-between gap-2', tabs ? 'pb-2' : 'pb-3')}>
        <div className="flex min-w-0 flex-wrap items-baseline gap-2.5">
          <h1 className="text-[15px] font-semibold tracking-tight text-text">{title}</h1>
          {subtitle ? <span className="truncate text-[12px] text-muted">{subtitle}</span> : null}
        </div>
        {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
      </div>
      {tabs ? <div className="-mb-px">{tabs}</div> : null}
    </header>
  );
}

export function PageBody({
  children,
  className,
  padded = true,
}: {
  children: ReactNode;
  className?: string;
  padded?: boolean;
}) {
  return <div className={cx('min-h-0 flex-1 overflow-auto', padded && 'px-4 py-3.5', className)}>{children}</div>;
}

export function Toolbar({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cx('flex flex-wrap items-center gap-2', className)}>{children}</div>;
}

export function SearchInput({
  value,
  onChange,
  placeholder,
  className,
  ariaLabel,
  id,
  testId,
}: {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  className?: string;
  ariaLabel?: string;
  id?: string;
  testId?: string;
}) {
  return (
    <div className={cx('relative', className)}>
      <IconSearch size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-muted" />
      <input
        id={id}
        data-testid={testId}
        className="input !h-7.5 !pl-7.5 !text-[12px]"
        placeholder={placeholder}
        aria-label={ariaLabel || placeholder}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
    </div>
  );
}
