import { useEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from 'react';
import { createPortal } from 'react-dom';
import { shortId } from '../lib/format';
import { labelFor } from '../lib/labels';
import { useAppStore } from '../store';
import { IconSearch } from './Icon';

interface PaletteItem {
  group: string;
  label: string;
  sub?: string;
  run: () => void;
}

export function CommandPalette() {
  const open = useAppStore((s) => s.paletteOpen);
  const setOpen = useAppStore((s) => s.setPaletteOpen);
  const sessions = useAppStore((s) => s.sessions);
  const capabilities = useAppStore((s) => s.capabilities);
  const listeners = useAppStore((s) => s.listeners);
  const tasks = useAppStore((s) => s.tasks);
  const [query, setQuery] = useState('');
  const [index, setIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (open) {
      setQuery('');
      setIndex(0);
      setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  const items = useMemo<PaletteItem[]>(() => {
    if (!open) return [];
    const store = useAppStore.getState();
    const list: PaletteItem[] = [
      { group: '导航', label: '会话工作台', sub: '上下分栏会话矩阵、多标签控制台/文件/任务/事件', run: () => store.setView('sessions') },
      { group: '导航', label: '拓扑', sub: '世界模型图谱、实体检视与节点定位', run: () => store.setView('world') },
      { group: '导航', label: '监听器与流量塑形', sub: '监听器 CRUD、端点迁移与塑形 Profile', run: () => store.setView('listeners') },
      { group: '导航', label: '载荷', sub: '生成载荷并管理构建记录', run: () => store.setView('payloads') },
      { group: '导航', label: '治理', sub: '审批、战术包络、租约与策略模拟', run: () => store.setView('governance') },
      { group: '导航', label: '资产与清理', sub: '产物检查、载荷血缘、能力武器库与清理足迹', run: () => store.setView('vault') },
      { group: '导航', label: '基础设施', sub: '边缘节点、PKI/密钥轮换、诊断中心与就绪自检', run: () => store.setView('infra') },
      {
        group: '操作',
        label: '运行能力…',
        sub: '为当前会话选择能力并填写参数',
        run: () => store.openRunCapability(''),
      },
      { group: '操作', label: '打开 · 全局任务队列', sub: '需先打开具体会话后在底部工作区展示', run: () => store.openWorkbenchPage('tasks') },
      { group: '操作', label: '打开 · 实时事件流', sub: '需先打开具体会话后在底部工作区展示', run: () => store.openWorkbenchPage('events') },
      { group: '操作', label: '最大化 / 还原下半区工作台', sub: 'Ctrl+`', run: () => store.toggleWorkbenchMaximized() },
      { group: '操作', label: '打开 / 收起右侧检视抽屉', sub: 'Ctrl+J · 任务详情与实体检视', run: () => store.toggleInspector() },
      { group: '操作', label: '开关屏幕脱敏（Mask Mode）', sub: 'Ctrl+Shift+M · 模糊主机/IP/用户', run: () => store.toggleMaskMode() },
      { group: '操作', label: '诊断中心', sub: '按 trace / task / session 聚合诊断', run: () => { store.setView('infra'); store.setInfraTab('diagnostics'); } },
      { group: '操作', label: '就绪自检与 L1–L5 应急', sub: '基础设施 · 应急与就绪自检', run: () => { store.setView('infra'); store.setInfraTab('ops'); } },
      { group: '操作', label: '清理足迹', sub: '资产与清理 · 清理足迹', run: () => { store.setView('vault'); store.setVaultTab('footprints'); } },
      { group: '操作', label: '服务器信息', sub: '版本、Server ID、信封加密、mTLS 地址', run: () => store.setServerInfoOpen(true) },
      {
        group: '操作',
        label: '文件（当前会话）',
        sub: '浏览目标文件、预览、上传与下载',
        run: () => {
          store.setView('sessions');
          store.setWorkspaceTab('files');
        },
      },
      { group: '操作', label: '切换明亮 / 暗色主题', sub: '界面偏好', run: () => store.toggleTheme() },
    ];
    for (const s of sessions) {
      list.push({
        group: '会话',
        label: `交互 · ${s.hostname || s.sessionId.slice(-8)}`,
        sub: `${labelFor(s.state)} · ${s.username || '-'} · ${s.vrfId || '-'}`,
        run: () => {
          store.setView('sessions');
          store.openSessionTab(s.sessionId, 'console');
        },
      });
    }
    for (const s of sessions) {
      list.push({
        group: '会话',
        label: `并排对照 · ${s.hostname || s.sessionId.slice(-8)}`,
        sub: `在下半区并排显示 ${s.hostname || s.sessionId.slice(-8)}`,
        run: () => {
          store.setView('sessions');
          store.openSessionSplit(s.sessionId);
        },
      });
    }
    for (const c of capabilities) {
      list.push({
        group: '能力',
        label: `能力 · ${c.id}`,
        sub: `L${c.noiseTier ?? 0} · ${c.summary || ''}`,
        run: () => store.openRunCapability(c.id),
      });
    }
    for (const l of listeners) {
      list.push({
        group: '监听器',
        label: `监听器 · ${l.name}`,
        sub: `${l.url} · ${l.vrfId}`,
        run: () => {
          store.setView('payloads');
          store.setBuildListenerId(l.listenerId);
        },
      });
    }
    for (const t of tasks.slice(0, 20)) {
      list.push({
        group: '任务',
        label: `任务 · ${shortId(t.taskId, 12)} · ${t.capabilityId}`,
        sub: `${labelFor(t.state)} · ${t.sessionId || ''}`,
        run: () =>
          store.openTaskDetail(
            t.taskId,
            !/TASK_STATE_(COMMITTED|REJECTED|CANCELLED|INVALIDATED|EXPIRED|FAILED|UNCERTAIN|COMPLETED_AFTER_CANCEL)/.test(
              t.state || '',
            ),
          ),
      });
    }
    return list;
  }, [open, sessions, capabilities, listeners, tasks]);

  const filtered = useMemo(() => {
    const term = query.trim().toLowerCase();
    const list = term
      ? items.filter((item) => `${item.group} ${item.label} ${item.sub || ''}`.toLowerCase().includes(term))
      : items;
    return list.slice(0, 40);
  }, [items, query]);

  useEffect(() => {
    setIndex(0);
  }, [query]);

  if (!open) return null;

  const runItem = (item: PaletteItem | undefined) => {
    if (!item) return;
    setOpen(false);
    item.run();
  };

  const onKeyDown = (e: ReactKeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      setOpen(false);
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      if (filtered.length) setIndex((i) => (i + 1) % filtered.length);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      if (filtered.length) setIndex((i) => (i - 1 + filtered.length) % filtered.length);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      runItem(filtered[index]);
    }
  };

  let lastGroup = '';
  return createPortal(
    <div
      className="animate-fade-in fixed inset-0 z-50 flex justify-center px-4 pt-[12vh]"
      style={{ background: 'var(--backdrop)' }}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) setOpen(false);
      }}
    >
      <div
        className="card flex h-fit max-h-[68vh] w-full max-w-[600px] flex-col overflow-hidden"
        style={{ boxShadow: 'var(--shadow)' }}
      >
        <div className="flex items-center gap-2 border-b border-line px-3">
          <IconSearch size={15} className="text-muted" />
          <input
            ref={inputRef}
            className="h-10 flex-1 bg-transparent text-[13px] outline-none placeholder:text-muted"
            placeholder="搜索页面、会话、能力、监听器或任务…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={onKeyDown}
          />
          <span className="kbd">Esc</span>
        </div>
        <div className="min-h-0 flex-1 overflow-auto py-1">
          {filtered.length === 0 ? (
            <div className="px-4 py-8 text-center text-[12.5px] text-muted">没有匹配的命令或对象</div>
          ) : (
            filtered.map((item, i) => {
              const showGroup = item.group !== lastGroup;
              lastGroup = item.group;
              return (
                <div key={`${item.group}-${item.label}-${i}`}>
                  {showGroup ? (
                    <div className="px-3.5 pb-1 pt-2 text-[10px] font-semibold uppercase tracking-wider text-muted">
                      {item.group}
                    </div>
                  ) : null}
                  <button
                    type="button"
                    className={`flex w-full items-center justify-between gap-3 px-3.5 py-1.5 text-left text-[12.5px] ${
                      i === index ? 'bg-accent-soft text-text' : 'text-text hover:bg-hover'
                    }`}
                    onMouseEnter={() => setIndex(i)}
                    onClick={() => runItem(item)}
                  >
                    <span className="truncate">{item.label}</span>
                    <span className="truncate text-[11px] text-muted">{item.sub || ''}</span>
                  </button>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>,
    document.body,
  );
}
