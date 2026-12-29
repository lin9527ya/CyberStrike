import { SHORTCUTS, type ShortcutDef } from '../lib/hotkeys';
import { Modal } from './ui';

export function ShortcutHelp({ open, onClose }: { open: boolean; onClose: () => void }) {
  if (!open) return null;
  const groups: { group: string; items: ShortcutDef[] }[] = [];
  for (const item of SHORTCUTS) {
    const last = groups[groups.length - 1];
    if (last && last.group === item.group) last.items.push(item);
    else groups.push({ group: item.group, items: [item] });
  }
  return (
    <Modal
      title="快捷键"
      subtitle="键盘优先操作；焦点在输入框时仅 Ctrl+K、Ctrl+` 与 Esc 生效"
      onClose={onClose}
      size="lg"
    >
      <div className="grid gap-4 sm:grid-cols-2">
        {groups.map((g) => (
          <section key={g.group}>
            <h3 className="mb-1.5 text-[12px] font-semibold text-muted">{g.group}</h3>
            <ul className="space-y-1.5 text-[13px]">
              {g.items.map((it) => (
                <li key={it.keys} className="flex items-center justify-between gap-3">
                  <span>{it.label}</span>
                  <kbd className="kbd whitespace-nowrap">{it.keys}</kbd>
                </li>
              ))}
            </ul>
          </section>
        ))}
      </div>
    </Modal>
  );
}
