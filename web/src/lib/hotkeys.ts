// Single source of truth for keyboard shortcuts: the App key handler and the
// shortcut help overlay both read this list.
export interface ShortcutDef {
  group: string;
  keys: string;
  label: string;
}

export const SHORTCUTS: ShortcutDef[] = [
  { group: '全局', keys: 'Ctrl+K', label: '打开 / 关闭命令面板' },
  { group: '全局', keys: 'Alt+1 … Alt+7', label: '按导航顺序切换 7 项视图' },
  { group: '全局', keys: 'Ctrl+Shift+M', label: '一键开关屏幕脱敏（Mask Mode）' },
  { group: '全局', keys: '?', label: '显示快捷键帮助' },
  { group: '全局', keys: 'Esc', label: '关闭当前浮层 / 右侧检视抽屉' },
  { group: '布局', keys: 'Ctrl+`', label: '切换下半区工作台最大化 / 标准分栏' },
  { group: '布局', keys: 'Ctrl+J', label: '打开 / 收起右侧检视抽屉' },
  { group: '会话', keys: 'Alt+↑ / Alt+↓', label: '上一个 / 下一个会话' },
  { group: '控制台', keys: '↑ / ↓', label: '浏览命令历史' },
  { group: '控制台', keys: 'Tab', label: '补全命令 / 能力 / 会话 / 任务' },
  { group: '控制台', keys: 'Ctrl+L', label: '清空当前控制台输出' },
];
