import { useEffect, useState } from 'react';
import type { CapabilityInfo, FootprintRecord, PayloadRecord } from '../api/types';
import { IconDownload, IconPlay, IconRefresh } from '../components/Icon';
import { Page, PageBody, PageHeader } from '../components/page';
import { Badge, CopyButton, DataTable, EmptyState, StateBadge, Tabs } from '../components/ui';
import { bytesToHexDump, fmtTime, shortId } from '../lib/format';
import { labelFor } from '../lib/labels';
import { sessionHostOf, useAppStore } from '../store';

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
            className="input !h-7 !w-[400px] max-w-full font-mono text-[12px]"
            placeholder="输入产物 ID（可从任务详情或事件中复制）"
            value={input}
            onChange={(e) => setInput(e.target.value)}
          />
          <button type="submit" className="btn btn-primary btn-sm">
            获取产物
          </button>
        </form>
        <div className="flex items-center gap-1.5">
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
            <IconDownload size={12} />
            下载
          </button>
        </div>
      </div>

      {error ? <div className="text-[12px] text-bad">{error}</div> : null}

      <div className="card overflow-hidden">
        {artifact ? (
          <>
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-line bg-panel-2/60 px-3 py-2 text-[11.5px] text-muted">
              <span className="break-all font-mono">
                产物 {artifact.id} · MIME {artifact.mime || '-'} · 大小 {formatSize(artifact.size || artifact.raw.length)} · 视图：
                {artifact.mode === 'hex' ? '十六进制' : '文本'}
              </span>
              <CopyButton text={artifact.id} label="复制 ID" />
            </div>
            <pre className="code-pre max-h-[64vh] !rounded-none !border-0">{body}</pre>
          </>
        ) : (
          <EmptyState
            title="产物检查器"
            hint="任务的大结果、BOF 输出或内存转储会存入内容寻址 Blob 存储；粘贴产物 ID 即可安全预览文本/十六进制并下载。"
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
    <div className="space-y-2.5">
      <div className="flex items-center justify-between gap-2">
        <p className="text-[12px] text-muted">载荷血缘由 c2ctl build 与 Web 构建共同登记，只读审计追溯。</p>
        <button type="button" className="icon-btn" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
          <IconRefresh size={15} className={refreshing ? 'animate-spin' : ''} />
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
                  <div className="flex items-center gap-1 font-mono text-[11px] text-muted">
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
                <span className="inline-flex items-center gap-1 font-mono text-[11px] text-muted">
                  {String(p.sha256 || '').slice(0, 12)}…
                  <CopyButton text={p.sha256 || ''} title="复制 SHA-256" />
                </span>
              ),
            },
            { label: '失效时间', render: (p) => <span className="text-[11.5px] text-muted">{fmtTime(p.killDate)}</span> },
            { label: '创建时间', render: (p) => <span className="text-[11.5px] text-muted">{fmtTime(p.createdAt)}</span> },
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
    <div className="space-y-2.5">
      <div className="flex items-center justify-between gap-2">
        <p className="text-[12px] text-muted">能力契约来自 Teamserver 注册表；「运行」会在当前会话提交任务并预填参数模板。</p>
        <button type="button" className="icon-btn" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
          <IconRefresh size={15} className={refreshing ? 'animate-spin' : ''} />
        </button>
      </div>
      <div className="card overflow-hidden">
        <DataTable<CapabilityInfo>
          columns={[
            { label: '能力 ID', render: (c) => <code className="font-mono text-[12px]">{c.id}</code> },
            { label: '版本', render: (c) => <span className="font-mono text-[11.5px] text-muted">{c.version || '-'}</span> },
            {
              label: '噪声',
              render: (c) => (
                <Badge tone={(c.noiseTier ?? 0) >= 3 ? 'warn' : 'neutral'}>L{c.noiseTier ?? 0}</Badge>
              ),
            },
            { label: '投递语义', render: (c) => labelFor(c.delivery || 'UNSPECIFIED') },
            { label: '说明', render: (c) => <span className="text-[12px]">{c.summary || '-'}</span> },
            {
              label: '操作',
              headerClassName: 'text-right',
              className: 'text-right',
              render: (c) => (
                <div className="flex justify-end">
                  <button type="button" className="btn btn-xs" onClick={() => openRunCapability(c.id)}>
                    <IconPlay size={11} />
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

function FootprintsTab() {
  const footprints = useAppStore((s) => s.footprints);
  const sessions = useAppStore((s) => s.sessions);
  const runCleanup = useAppStore((s) => s.runFootprintCleanup);
  const [refreshing, setRefreshing] = useState(false);

  useEffect(() => {
    void useAppStore.getState().loadFootprints().catch(() => {});
  }, []);

  const pending = footprints.filter((f) => f.status !== 'CLEANED' && f.status !== 'VERIFIED_CLEANED');

  const refresh = async () => {
    setRefreshing(true);
    try {
      await useAppStore.getState().loadFootprints();
    } catch (err) {
      useAppStore.getState().toast(`刷新足迹失败：${(err as Error).message}`, 'error');
    } finally {
      setRefreshing(false);
    }
  };

  const cleanupAll = async () => {
    if (!pending.length) return;
    const store = useAppStore.getState();
    const ok = await store.confirm({
      title: '批量提交全部待清理足迹',
      message: `将按登记顺序反向依次提交 ${pending.length} 条待清理足迹对应的逆向清理任务（人工 --force）。`,
      confirmLabel: '全部加入清理队列',
      danger: true,
    });
    if (!ok) return;
    for (const f of pending.slice().reverse()) {
      await runCleanup(f);
    }
  };

  return (
    <div className="space-y-2.5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-[12px] text-muted">
          待清理足迹 {pending.length} / {footprints.length}；按逆序执行可优先清理最深内网节点，减少收尾遗漏。
        </p>
        <div className="flex items-center gap-1.5">
          {pending.length > 1 ? (
            <button type="button" className="btn btn-sm btn-danger" onClick={() => void cleanupAll()}>
              批量倒序清理（{pending.length}）
            </button>
          ) : null}
          <button type="button" className="icon-btn" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
            <IconRefresh size={15} className={refreshing ? 'animate-spin' : ''} />
          </button>
        </div>
      </div>
      <div className="card overflow-hidden">
        <DataTable<FootprintRecord>
          columns={[
            {
              label: '目标',
              render: (f) => (
                <div>
                  <div className="maskable break-all font-mono text-[12px]">{f.target || '-'}</div>
                  <div className="text-[11px] text-muted">{labelFor(f.kind || '')}</div>
                </div>
              ),
            },
            {
              label: '会话',
              render: (f) => (
                <div>
                  <div className="maskable text-[12px]">{sessionHostOf(sessions, f.sessionId)}</div>
                  <div className="font-mono text-[11px] text-muted">{shortId(f.sessionId, 14)}</div>
                </div>
              ),
            },
            {
              label: '清理能力',
              render: (f) => (
                <div className="max-w-[280px]">
                  <code className="font-mono text-[12px]">{f.cleanupCapabilityId}</code>
                  <div className="truncate font-mono text-[11px] text-muted" title={f.cleanupParamsJson || ''}>
                    {f.cleanupParamsJson || ''}
                  </div>
                </div>
              ),
            },
            { label: '状态', render: (f) => <StateBadge value={f.status || 'PENDING_CLEANUP'} /> },
            { label: '创建时间', render: (f) => <span className="text-[11.5px] text-muted">{fmtTime(f.createdAt)}</span> },
            {
              label: '操作',
              headerClassName: 'text-right',
              className: 'text-right',
              render: (f) => (
                <div className="flex justify-end">
                  <button type="button" className="btn btn-xs" onClick={() => void runCleanup(f)}>
                    加入清理队列
                  </button>
                </div>
              ),
            },
          ]}
          rows={footprints}
          rowKey={(f) => f.footprintId}
          empty={<EmptyState title="暂无待清理足迹" hint="当任务产生落盘文件或上传等有痕操作时，清理计划会自动登记在这里。" />}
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
  const pendingFootprints = useAppStore(
    (s) => s.footprints.filter((f) => f.status !== 'CLEANED' && f.status !== 'VERIFIED_CLEANED').length,
  );

  return (
    <Page>
      <PageHeader
        title="资产与清理"
        subtitle="内容寻址产物、载荷血缘、能力武器库与收尾清理足迹"
        tabs={
          <Tabs
            tabs={[
              { key: 'artifact' as const, label: '产物检查' },
              { key: 'lineage' as const, label: '载荷血缘', badge: payloadCount || undefined },
              { key: 'capabilities' as const, label: '能力武器库', badge: capabilityCount || undefined },
              { key: 'footprints' as const, label: '清理足迹', badge: pendingFootprints || undefined },
            ]}
            value={tab}
            onChange={setTab}
          />
        }
      />
      <PageBody>
        {tab === 'artifact' ? <ArtifactTab /> : null}
        {tab === 'lineage' ? <LineageTab /> : null}
        {tab === 'capabilities' ? <CapabilitiesTab /> : null}
        {tab === 'footprints' ? <FootprintsTab /> : null}
      </PageBody>
    </Page>
  );
}
