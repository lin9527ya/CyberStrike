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
      { group: '导航', label: '会话工作台', sub: '会话列表、控制台、文件、任务与概览', run: () => store.setView('sessions') },
      { group: '导航', label: '态势', sub: '世界模型图谱、实体检视与节点定位', run: () => store.setView('world') },
      { group: '导航', label: '任务台账', sub: '跨会话任务、审批与需核查项', run: () => store.setView('tasks') },
      { group: '导航', label: '监听器', sub: '新建、编辑、删除与 RoE 范围', run: () => store.setView('listeners') },
      { group: '导航', label: '载荷', sub: '生成载荷并管理构建记录', run: () => store.setView('payloads') },
      { group: '导航', label: '基础设施', sub: '边缘节点、塑形 Profile、证书与诊断', run: () => store.setView('infra') },
      { group: '导航', label: '治理', sub: '审批、战术包络、租约与策略', run: () => store.setView('governance') },
      { group: '导航', label: '事件', sub: '事件流与清理足迹', run: () => store.setView('events') },
      { group: '导航', label: '证据', sub: '产物检查、载荷血缘与能力契约', run: () => store.setView('vault') },
      {
        group: '操作',
        label: '运行能力…',
        sub: '为当前会话选择能力并填写参数',
        run: () => store.openRunCapability(''),
      },
      { group: '操作', label: '打开 / 收起底部停靠区', sub: 'Ctrl+` · 控制台 / 任务台账 / 事件流', run: () => store.toggleDock() },
      { group: '操作', label: '在停靠区打开 · 任务台账', sub: '底部标签页显示全局任务台账', run: () => store.openDockPage('tasks') },
      { group: '操作', label: '在停靠区打开 · 事件流', sub: '底部标签页显示实时事件流', run: () => store.openDockPage('events') },
      { group: '操作', label: '折叠 / 展开会话列表', sub: 'Ctrl+B', run: () => store.toggleSidebar() },
      { group: '操作', label: '打开 / 收起检视抽屉', sub: 'Ctrl+J · 任务详情与实体检视', run: () => store.toggleInspector() },
      { group: '操作', label: '快捷键帮助', sub: '按 ? 打开', run: () => store.toast('按 ? 打开快捷键帮助', 'info') },
      { group: '操作', label: '诊断中心', sub: '按 trace / task / session 聚合诊断', run: () => store.openDiagnostics({}) },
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
      { group: '操作', label: '切换明亮 / 黑暗主题', sub: '界面偏好', run: () => store.toggleTheme() },
    ];
    for (const s of sessions) {
      list.push({
        group: '会话',
        label: `会话 · ${s.hostname || s.sessionId.slice(-8)}`,
        sub: `${labelFor(s.state)} · ${s.username || '-'} · ${s.vrfId || '-'}`,
        run: () => {
          store.setView('sessions');
          store.selectSession(s.sessionId);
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
    for (const s of sessions) {
      list.push({
        group: '控制台',
        label: `在底部控制台打开 · ${s.hostname || s.sessionId.slice(-8)}`,
        sub: `${labelFor(s.state)} · ${s.username || '-'} · ${s.vrfId || '-'}`,
        run: () => store.openConsoleDock(s.sessionId),
      });
    }
    for (const s of sessions) {
      list.push({
        group: '会话',
        label: `并排对照 · ${s.hostname || s.sessionId.slice(-8)}`,
        sub: `在右侧并排显示 ${s.hostname || s.sessionId.slice(-8)}`,
        run: () => {
          store.setView('sessions');
          store.openSessionSplit(s.sessionId);
        },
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
        run: () => store.openTaskDetail(t.taskId, !/TASK_STATE_(COMMITTED|REJECTED|CANCELLED|INVALIDATED|EXPIRED|FAILED|UNCERTAIN|COMPLETED_AFTER_CANCEL)/.test(t.state || '')),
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
        className="card flex h-fit max-h-[68vh] w-full max-w-[640px] flex-col overflow-hidden"
        style={{ boxShadow: 'var(--shadow)' }}
      >
        <div className="flex items-center gap-2 border-b border-line px-3.5">
          <IconSearch size={16} className="text-muted" />
          <input
            ref={inputRef}
            className="h-11 flex-1 bg-transparent text-sm outline-none placeholder:text-muted"
            placeholder="搜索页面、会话、能力、监听器或任务…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={onKeyDown}
          />
          <span className="kbd">Esc</span>
        </div>
        <div className="min-h-0 flex-1 overflow-auto py-1.5">
          {filtered.length === 0 ? (
            <div className="px-4 py-10 text-center text-[13px] text-muted">没有匹配的命令或对象</div>
          ) : (
            filtered.map((item, i) => {
              const showGroup = item.group !== lastGroup;
              lastGroup = item.group;
              return (
                <div key={`${item.group}-${item.label}-${i}`}>
                  {showGroup ? (
                    <div className="px-4 pb-1 pt-2 text-[10.5px] font-semibold uppercase tracking-wider text-muted">
                      {item.group}
                    </div>
                  ) : null}
                  <button
                    type="button"
                    className={`flex w-full items-center justify-between gap-3 px-4 py-2 text-left text-[13px] ${
                      i === index ? 'bg-accent-soft text-text' : 'text-text hover:bg-hover'
                    }`}
                    onMouseEnter={() => setIndex(i)}
                    onClick={() => runItem(item)}
                  >
                    <span className="truncate">{item.label}</span>
                    <span className="truncate text-[11.5px] text-muted">{item.sub || ''}</span>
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
