// Single source of truth for keyboard shortcuts: the App key handler and the
// shortcut help overlay both read this list.
export interface ShortcutDef {
  group: string;
  keys: string;
  label: string;
}

export const SHORTCUTS: ShortcutDef[] = [
  { group: '全局', keys: 'Ctrl+K', label: '打开 / 关闭命令面板' },
  { group: '全局', keys: 'Alt+1 … Alt+9', label: '按导航顺序切换视图' },
  { group: '全局', keys: '?', label: '显示快捷键帮助' },
  { group: '全局', keys: 'Esc', label: '关闭当前浮层 / 取消选择' },
  { group: '布局', keys: 'Ctrl+B', label: '折叠 / 展开会话列表' },
  { group: '布局', keys: 'Ctrl+J', label: '打开 / 收起右侧检视抽屉' },
  { group: '布局', keys: 'Ctrl+`', label: '唤出 / 收起底部停靠区（控制台 / 任务台账 / 事件流）' },
  { group: '会话', keys: 'Alt+↑ / Alt+↓', label: '上一个 / 下一个会话' },
  { group: '控制台', keys: '↑ / ↓', label: '浏览命令历史' },
  { group: '控制台', keys: 'Tab', label: '补全命令 / 能力 / 会话 / 任务' },
  { group: '控制台', keys: 'Ctrl+L', label: '清空当前控制台输出' },
];
