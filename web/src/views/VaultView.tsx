import { useEffect, useState } from 'react';
import type { CapabilityInfo, PayloadRecord } from '../api/types';
import { IconDownload, IconPlay, IconRefresh } from '../components/Icon';
import { Badge, CopyButton, DataTable, EmptyState, Tabs } from '../components/ui';
import { bytesToHexDump, fmtTime, shortId } from '../lib/format';
import { labelFor } from '../lib/labels';
import { useAppStore } from '../store';

function ArtifactTab() {
  const vaultArtifactId = useAppStore((s) => s.vaultArtifactId);
  const artifact = useAppStore((s) => s.vaultArtifact);
  const error = useAppStore((s) => s.vaultArtifactError);
  const [input, setInput] = useState(vaultArtifactId);

  useEffect(() => {
    setInput(vaultArtifactId);
  }, [vaultArtifactId]);

  const fetch = async () => {
    const id = input.trim();
    if (!id) {
      useAppStore.setState({ vaultArtifactError: '请输入产物 ID' });
      return;
    }
    await useAppStore.getState().fetchArtifact(id);
  };

  let body = '';
  if (artifact) {
    if (artifact.mode === 'hex') {
      body = bytesToHexDump(artifact.raw, 8192);
    } else {
      const text = new TextDecoder('utf-8', { fatal: false }).decode(artifact.raw);
      const bad = (text.match(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\ufffd]/g) || []).length;
      if (text.length > 0 && bad / text.length > 0.1) {
        body = `（二进制内容，自动切换为十六进制视图）\n\n${bytesToHexDump(artifact.raw, 4096)}`;
      } else {
        body = text.slice(0, 30000);
      }
    }
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <form
          className="flex flex-1 flex-wrap items-center gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            void fetch();
          }}
        >
          <input
            className="input !w-[420px] max-w-full font-mono text-[12.5px]"
            placeholder="输入产物 ID（可从任务详情或事件中复制）"
            value={input}
            onChange={(e) => setInput(e.target.value)}
          />
          <button type="submit" className="btn btn-primary">
            获取产物
          </button>
        </form>
        <div className="flex items-center gap-2">
          <button
            type="button"
            className="btn btn-sm"
            disabled={!artifact}
            onClick={() => useAppStore.getState().toggleArtifactMode()}
          >
            切换文本 / 十六进制
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={!artifact}
            onClick={() => useAppStore.getState().downloadArtifact()}
          >
            <IconDownload size={13} />
            下载
          </button>
        </div>
      </div>

      {error ? <div className="text-[12.5px] text-bad">{error}</div> : null}

      <div className="card overflow-hidden">
        {artifact ? (
          <>
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line px-3.5 py-2.5 text-[12px] text-muted">
              <span className="break-all font-mono">
                产物 {artifact.id} · MIME {artifact.mime || '-'} · 大小 {formatSize(artifact.size || artifact.raw.length)} · 视图：
                {artifact.mode === 'hex' ? '十六进制' : '文本'}
              </span>
              <CopyButton text={artifact.id} label="复制 ID" />
            </div>
            <pre className="code-pre max-h-[62vh] !rounded-none !border-0">{body}</pre>
          </>
        ) : (
          <EmptyState
            title="产物检查器"
            hint="任务的大结果、BOF 输出或内存转储会存入内容寻址 Blob 存储；粘贴产物 ID 即可预览文本/十六进制并下载。"
          />
        )}
      </div>
    </div>
  );
}

function LineageTab() {
  const payloads = useAppStore((s) => s.payloads);
  const listeners = useAppStore((s) => s.listeners);
  const [refreshing, setRefreshing] = useState(false);

  const refresh = async () => {
    setRefreshing(true);
    try {
      await useAppStore.getState().loadPayloads();
    } catch (err) {
      useAppStore.getState().toast(`刷新载荷血缘失败：${(err as Error).message}`, 'error');
    } finally {
      setRefreshing(false);
    }
  };

  const listenerName = (id: string | undefined) => {
    if (!id) return '-';
    const l = listeners.find((x) => x.listenerId === id);
    return l ? l.name : shortId(id, 12);
  };

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-2">
        <p className="text-[12.5px] text-muted">载荷血缘由 c2ctl build 与 Web 构建共同登记，不可编辑，仅用于审计追溯。</p>
        <button type="button" className="icon-btn" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
          <IconRefresh size={16} className={refreshing ? 'animate-spin' : ''} />
        </button>
      </div>
      <div className="card overflow-hidden">
        <DataTable<PayloadRecord>
          columns={[
            {
              label: '载荷',
              render: (p) => (
                <div className="min-w-0">
                  <div className="font-medium">{p.name || '（未命名）'}</div>
                  <div className="flex items-center gap-1 font-mono text-[11.5px] text-muted">
                    {shortId(p.payloadId, 16)}
                    <CopyButton text={p.payloadId} title="复制 payloadId" />
                  </div>
                </div>
              ),
            },
            {
              label: '植入体',
              render: (p) => <code className="font-mono text-[11.5px]">{shortId(p.implantUuid, 16)}</code>,
            },
            { label: '监听器', render: (p) => listenerName(p.listenerId) },
            {
              label: 'SHA-256',
              render: (p) => (
                <span className="inline-flex items-center gap-1 font-mono text-[11.5px] text-muted">
                  {String(p.sha256 || '').slice(0, 12)}…
                  <CopyButton text={p.sha256 || ''} title="复制 SHA-256" />
                </span>
              ),
            },
            { label: '失效时间', render: (p) => <span className="text-[12px] text-muted">{fmtTime(p.killDate)}</span> },
            { label: '创建时间', render: (p) => <span className="text-[12px] text-muted">{fmtTime(p.createdAt)}</span> },
          ]}
          rows={payloads}
          rowKey={(p) => p.payloadId}
          empty={<EmptyState title="暂无载荷血缘" hint="通过 c2ctl build 或「载荷」页生成植入体后会登记在这里。" />}
        />
      </div>
    </div>
  );
}

function CapabilitiesTab() {
  const capabilities = useAppStore((s) => s.capabilities);
  const openRunCapability = useAppStore((s) => s.openRunCapability);
  const [refreshing, setRefreshing] = useState(false);

  const refresh = async () => {
    setRefreshing(true);
    try {
      await useAppStore.getState().loadCapabilities();
    } catch (err) {
      useAppStore.getState().toast(`刷新能力失败：${(err as Error).message}`, 'error');
    } finally {
      setRefreshing(false);
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-2">
        <p className="text-[12.5px] text-muted">能力契约来自 Teamserver 注册表；「运行」会在当前会话上提交任务并预填参数模板。</p>
        <button type="button" className="icon-btn" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
          <IconRefresh size={16} className={refreshing ? 'animate-spin' : ''} />
        </button>
      </div>
      <div className="card overflow-hidden">
        <DataTable<CapabilityInfo>
          columns={[
            { label: '能力 ID', render: (c) => <code className="font-mono text-[12.5px]">{c.id}</code> },
            { label: '版本', render: (c) => <span className="font-mono text-[12px] text-muted">{c.version || '-'}</span> },
            {
              label: '噪声',
              render: (c) => (
                <Badge tone={(c.noiseTier ?? 0) >= 3 ? 'warn' : 'neutral'}>L{c.noiseTier ?? 0}</Badge>
              ),
            },
            { label: '投递语义', render: (c) => labelFor(c.delivery || 'UNSPECIFIED') },
            { label: '说明', render: (c) => <span className="text-[12.5px]">{c.summary || '-'}</span> },
            {
              label: '操作',
              headerClassName: 'text-right',
              className: 'text-right',
              render: (c) => (
                <div className="flex justify-end">
                  <button type="button" className="btn btn-sm" onClick={() => openRunCapability(c.id)}>
                    <IconPlay size={12} />
                    运行
                  </button>
                </div>
              ),
            },
          ]}
          rows={capabilities}
          rowKey={(c) => c.id}
          empty={<EmptyState title="暂无能力" hint="确认 Teamserver 已加载能力清单（内置能力或 --capability-dir）。" />}
        />
      </div>
    </div>
  );
}

function formatSize(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / 1024 / 1024).toFixed(1)} MiB`;
}

export function VaultView() {
  const tab = useAppStore((s) => s.vaultTab);
  const setTab = useAppStore((s) => s.setVaultTab);
  const payloadCount = useAppStore((s) => s.payloads.length);
  const capabilityCount = useAppStore((s) => s.capabilities.length);

  return (
    <div className="flex h-full flex-col overflow-hidden">
      <div className="px-6 pb-0 pt-5">
        <h1 className="text-[17px] font-semibold tracking-tight">证据</h1>
        <p className="mb-3 mt-0.5 text-[12.5px] text-muted">产物检查器、载荷血缘与能力契约</p>
        <Tabs
          tabs={[
            { key: 'artifact' as const, label: '产物检查' },
            { key: 'lineage' as const, label: '载荷血缘', badge: payloadCount || undefined },
            { key: 'capabilities' as const, label: '能力契约', badge: capabilityCount || undefined },
          ]}
          value={tab}
          onChange={setTab}
        />
      </div>
      <div className="min-h-0 flex-1 overflow-auto px-6 pb-6 pt-4">
        {tab === 'artifact' ? <ArtifactTab /> : null}
        {tab === 'lineage' ? <LineageTab /> : null}
        {tab === 'capabilities' ? <CapabilitiesTab /> : null}
      </div>
    </div>
  );
}
