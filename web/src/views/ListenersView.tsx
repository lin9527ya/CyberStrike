import { useMemo, useState } from 'react';
import { rpc } from '../api/client';
import type { Listener } from '../api/types';
import { IconPencil, IconPlus, IconRefresh, IconSearch, IconTrash } from '../components/Icon';
import { CopyButton, DataTable, EmptyState, Field, Modal, StateBadge } from '../components/ui';
import { fmtTime, shortId } from '../lib/format';
import { useAppStore } from '../store';

function splitScopes(text: string): string[] {
  return text
    .split(/[\s,，]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function ListenerDialog({ listener, onClose }: { listener?: Listener; onClose: () => void }) {
  const editing = !!listener;
  const [name, setName] = useState(listener?.name || '');
  const [url, setUrl] = useState(listener?.url || 'http://127.0.0.1:8080');
  const [vrf, setVrf] = useState(listener?.vrfId || 'vrf-lab');
  const [scopes, setScopes] = useState((listener?.allowedCidrs || ['127.0.0.0/8']).join('\n'));
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    const cleanScopes = splitScopes(scopes);
    if (!name.trim() || !url.trim() || (!editing && !vrf.trim()) || cleanScopes.length === 0) {
      setError('请填写名称、URL、VRF 与至少一个 RoE CIDR');
      return;
    }
    setBusy(true);
    setError('');
    try {
      const store = useAppStore.getState();
      if (editing && listener) {
        await rpc('UpdateListener', {
          listener_id: listener.listenerId,
          name: name.trim(),
          url: url.trim(),
          allowed_cidrs: cleanScopes,
        });
        store.toast('监听器已更新', 'ok');
      } else {
        const resp = await rpc<{ listener?: Listener }>('CreateListener', {
          name: name.trim(),
          url: url.trim(),
          vrf_id: vrf.trim(),
          allowed_cidrs: cleanScopes,
        });
        store.toast(`监听器已创建并开始监听：${resp.listener?.listenerId || ''}`, 'ok');
      }
      await store.loadListeners();
      onClose();
    } catch (err) {
      setError((err as Error).message || String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title={editing ? '编辑监听器' : '新建监听器'}
      subtitle={editing ? `修改名称、上线地址与 RoE 范围；VRF 创建后不可修改` : '监听器 URL 指向 Teamserver 或边缘网关的上线地址'}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            取消
          </button>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void submit()}>
            {busy ? '保存中…' : editing ? '保存修改' : '创建监听器'}
          </button>
        </>
      }
    >
      <form
        className="space-y-3.5"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <Field label="名称">
          <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="例如：lab-http" />
        </Field>
        <Field
          label="上线地址（URL）"
          hint={editing ? '修改为新的 http(s) 地址会先绑定新端口，成功后释放不再被引用的旧端口。' : '仅支持 http(s)。Teamserver 会尝试在本地绑定对应的 HTTP 端口。'}
        >
          <input
            className="input font-mono text-[12.5px]"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="http://127.0.0.1:8080"
          />
        </Field>
        <Field label="VRF" hint={editing ? 'VRF 绑定不可修改' : '网络命名空间 / 隔离域标识'}>
          <input
            className="input"
            value={vrf}
            disabled={editing}
            onChange={(e) => setVrf(e.target.value)}
            placeholder="vrf-lab"
          />
        </Field>
        <Field label="RoE 允许 CIDR" hint="每行或用逗号分隔一个 CIDR；留空或非法 CIDR 会被拒绝（RoE 默认拒绝）。">
          <textarea
            className="textarea"
            rows={3}
            value={scopes}
            onChange={(e) => setScopes(e.target.value)}
            placeholder={'10.0.0.0/8\n192.168.1.0/24'}
          />
        </Field>
        {error ? <div className="whitespace-pre-wrap text-[12.5px] text-bad">{error}</div> : null}
      </form>
    </Modal>
  );
}

export function ListenersView() {
  const listeners = useAppStore((s) => s.listeners);
  const [query, setQuery] = useState('');
  const [dialog, setDialog] = useState<{ listener?: Listener } | null>(null);
  const [loading, setLoading] = useState(false);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return listeners;
    return listeners.filter((l) =>
      [l.name, l.listenerId, l.url, l.vrfId, l.status, ...(l.allowedCidrs || [])]
        .join(' ')
        .toLowerCase()
        .includes(q),
    );
  }, [listeners, query]);

  const roeCidrs = useMemo(
    () => new Set(listeners.flatMap((l) => l.allowedCidrs || [])),
    [listeners],
  );

  const refresh = async () => {
    setLoading(true);
    try {
      await useAppStore.getState().loadListeners();
    } catch (err) {
      useAppStore.getState().toast(`刷新失败：${(err as Error).message}`, 'error');
    } finally {
      setLoading(false);
    }
  };

  const remove = async (listener: Listener) => {
    const store = useAppStore.getState();
    const ok = await store.confirm({
      title: '删除监听器',
      message: `确认删除监听器「${listener.name}」（${listener.url}）？\n\n仅当没有活动会话和未吊销植入体时可删除；该监听器的端点迁移与塑形 Profile 会一并移除，动态绑定端口将被释放。`,
      confirmLabel: '删除',
      danger: true,
    });
    if (!ok) return;
    try {
      await rpc('DeleteListener', { listener_id: listener.listenerId });
      store.toast('监听器已删除', 'ok');
      await store.loadListeners();
    } catch (err) {
      const msg = (err as Error).message || String(err);
      const friendly = /active session|active implant/i.test(msg)
        ? `无法删除：该监听器仍关联活动会话或植入体（${msg}）。请先关闭会话并吊销植入体。`
        : `删除失败：${msg}`;
      store.toast(friendly, 'error');
    }
  };

  return (
    <div className="flex h-full flex-col overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-3 px-6 pb-3 pt-5">
        <div>
          <h1 className="text-[17px] font-semibold tracking-tight">监听器</h1>
          <p className="mt-0.5 text-[12.5px] text-muted">
            RoE 默认拒绝：每个监听器必须显式声明允许的 CIDR 范围 · {listeners.length} 个监听器 · {roeCidrs.size} 个允许范围
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <IconSearch size={14} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-muted" />
            <input
              className="input !w-52 !pl-8"
              placeholder="搜索名称 / URL / VRF"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
          <button type="button" className="icon-btn" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
            <IconRefresh size={16} className={loading ? 'animate-spin' : ''} />
          </button>
          <button type="button" className="btn btn-primary" onClick={() => setDialog({})}>
            <IconPlus size={14} />
            新建监听器
          </button>
        </div>
      </div>

      <div className="min-h-0 flex-1 overflow-auto px-6 pb-6">
        <div className="card overflow-hidden">
          <DataTable<Listener>
            columns={[
              {
                label: '名称',
                render: (l) => (
                  <div className="min-w-0">
                    <div className="font-medium">{l.name}</div>
                    <div className="mt-0.5 flex items-center gap-1 font-mono text-[11.5px] text-muted">
                      {shortId(l.listenerId, 12)}
                      <CopyButton text={l.listenerId} title="复制监听器 ID" />
                    </div>
                  </div>
                ),
              },
              {
                label: '上线地址',
                render: (l) => <code className="font-mono text-[12.5px]">{l.url}</code>,
              },
              { label: 'VRF', render: (l) => l.vrfId || '-' },
              {
                label: 'RoE 范围',
                render: (l) => (
                  <div className="flex max-w-[320px] flex-wrap gap-1">
                    {(l.allowedCidrs || []).map((cidr) => (
                      <code key={cidr} className="rounded bg-panel-2 px-1.5 py-0.5 font-mono text-[11.5px] text-muted">
                        {cidr}
                      </code>
                    ))}
                  </div>
                ),
              },
              { label: '状态', render: (l) => <StateBadge value={l.status || 'ACTIVE'} /> },
              { label: '创建时间', render: (l) => <span className="text-[12px] text-muted">{fmtTime(l.createdAt)}</span> },
              {
                label: '操作',
                headerClassName: 'text-right',
                className: 'text-right',
                render: (l) => (
                  <div className="flex justify-end gap-1">
                    <button type="button" className="btn btn-sm" onClick={() => setDialog({ listener: l })}>
                      <IconPencil size={13} />
                      编辑
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => {
                        const store = useAppStore.getState();
                        store.setView('payloads');
                        store.setBuildListenerId(l.listenerId);
                      }}
                    >
                      用于载荷
                    </button>
                    <button type="button" className="btn btn-sm btn-danger" onClick={() => void remove(l)}>
                      <IconTrash size={13} />
                      删除
                    </button>
                  </div>
                ),
              },
            ]}
            rows={filtered}
            rowKey={(l) => l.listenerId}
            empty={
              listeners.length === 0 ? (
                <EmptyState
                  title="尚未创建监听器"
                  hint="监听器定义植入体的上线地址与 RoE 允许范围；创建后即可在「载荷」页生成植入体。"
                  action={
                    <button type="button" className="btn btn-primary" onClick={() => setDialog({})}>
                      <IconPlus size={14} />
                      新建监听器
                    </button>
                  }
                />
              ) : (
                '当前搜索条件下没有监听器'
              )
            }
          />
        </div>
      </div>

      {dialog ? <ListenerDialog listener={dialog.listener} onClose={() => setDialog(null)} /> : null}
    </div>
  );
}
