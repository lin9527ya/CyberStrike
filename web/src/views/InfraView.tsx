import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { rpc, webApi } from '../api/client';
import type {
  CertificateRecord,
  EdgeCreateResponse,
  EdgeNode,
  IssueCertResponse,
  ServerKeySlotInfo,
} from '../api/types';
import { DiagnosticsPanel } from '../components/DiagnosticsPanel';
import { IconAlert, IconCheck, IconDownload, IconKey, IconPencil, IconPlus, IconRefresh, IconShield, IconSwap, IconUpload } from '../components/Icon';
import { Page, PageBody, PageHeader, SearchInput } from '../components/page';
import { Badge, CopyButton, DataTable, EmptyState, Field, Modal, SectionCard, StateBadge, Tabs } from '../components/ui';
import { fmtBytes, fmtTime, fromBase64Utf8, saveBlob, shortId } from '../lib/format';
import { labelFor } from '../lib/labels';
import { sessionHostOf, useAppStore } from '../store';

// --- shared helpers ---------------------------------------------------------

function PemBlocksModal({
  title,
  subtitle,
  blocks,
  extra,
  onClose,
}: {
  title: string;
  subtitle?: string;
  blocks: { name: string; label: string; text: string }[];
  extra?: ReactNode;
  onClose: () => void;
}) {
  return (
    <Modal
      title={title}
      subtitle={subtitle}
      onClose={onClose}
      size="lg"
      footer={
        <button type="button" className="btn" onClick={onClose}>
          关闭
        </button>
      }
    >
      <div className="space-y-3">
        {extra}
        {blocks.map((b) => (
          <div key={b.name}>
            <div className="mb-1 flex items-center justify-between gap-2">
              <span className="text-[11.5px] font-medium text-muted">{b.label}</span>
              <button
                type="button"
                className="btn btn-xs"
                onClick={() => saveBlob(new Blob([b.text || ''], { type: 'text/plain' }), b.name)}
              >
                <IconDownload size={12} />
                下载 {b.name}
              </button>
            </div>
            <pre className="code-pre max-h-48">{b.text || '（空）'}</pre>
          </div>
        ))}
      </div>
    </Modal>
  );
}

// --- edges ------------------------------------------------------------------

function EdgeDialog({
  node,
  onClose,
  onCreated,
}: {
  node?: EdgeNode;
  onClose: () => void;
  onCreated: (resp: EdgeCreateResponse) => void;
}) {
  const editing = !!node;
  const [name, setName] = useState(node?.name || '');
  const [host, setHost] = useState(node?.host || '');
  const [ttl, setTtl] = useState('86400');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    if (!name.trim()) {
      setError('请填写名称');
      return;
    }
    if (!editing && !host.trim()) {
      setError('请填写主机名');
      return;
    }
    setBusy(true);
    setError('');
    try {
      const store = useAppStore.getState();
      if (editing && node) {
        await rpc('UpdateEdgeNode', { edge_id: node.edgeId, name: name.trim(), host: host.trim() });
        store.toast('边缘节点已更新', 'ok');
        await store.loadEdges();
        onClose();
      } else {
        const resp = await rpc<EdgeCreateResponse>('CreateEdgeNode', {
          name: name.trim(),
          host: host.trim(),
          ttl_seconds: Number(ttl) || 86400,
        });
        store.toast('边缘节点已创建', 'ok');
        await store.loadEdges();
        onClose();
        onCreated(resp);
      }
    } catch (err) {
      setError((err as Error).message || String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title={editing ? '编辑边缘节点' : '新建边缘节点'}
      subtitle={editing ? node?.edgeId : '签发给边缘节点的一次性 mTLS 客户端证书'}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            取消
          </button>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void submit()}>
            {busy ? '保存中…' : editing ? '保存修改' : '签发并创建'}
          </button>
        </>
      }
    >
      <form
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <Field label="名称">
          <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="例如：hk-edge-1" />
        </Field>
        <Field label="主机" hint={editing ? '仅修改节点元数据，不会重新签发证书' : '边缘节点对外主机名或地址'}>
          <input className="input" value={host} onChange={(e) => setHost(e.target.value)} placeholder="edge1.example.test" />
        </Field>
        {!editing ? (
          <Field label="证书有效期（秒）" hint="最长 7 天（604800 秒）">
            <input className="input" type="number" min={60} max={604800} value={ttl} onChange={(e) => setTtl(e.target.value)} />
          </Field>
        ) : null}
        {error ? <div className="whitespace-pre-wrap text-[12px] text-bad">{error}</div> : null}
      </form>
    </Modal>
  );
}

function EdgesTab() {
  const edges = useAppStore((s) => s.edges);
  const [query, setQuery] = useState('');
  const [dialog, setDialog] = useState<{ node?: EdgeNode } | null>(null);
  const [credential, setCredential] = useState<EdgeCreateResponse | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  useEffect(() => {
    void useAppStore.getState().loadEdges().catch(() => {});
  }, []);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return edges;
    return edges.filter((n) => [n.name, n.host, n.edgeId, n.status].join(' ').toLowerCase().includes(q));
  }, [edges, query]);

  const refresh = async () => {
    setRefreshing(true);
    try {
      await useAppStore.getState().loadEdges();
    } catch (err) {
      useAppStore.getState().toast(`刷新边缘节点失败：${(err as Error).message}`, 'error');
    } finally {
      setRefreshing(false);
    }
  };

  const revoke = async (node: EdgeNode) => {
    const store = useAppStore.getState();
    const ok = await store.confirm({
      title: '吊销边缘节点',
      message: `确认吊销边缘节点 ${node.name || node.edgeId}？该节点的回源 mTLS 连接将立即断开，后续请求会被拒绝。吊销后建议立即在「监听器 → 端点迁移」切换存量会话。`,
      confirmLabel: '吊销',
      danger: true,
    });
    if (!ok) return;
    try {
      await rpc('RevokeEdgeNode', { edge_id: node.edgeId });
      store.toast('边缘节点已吊销', 'ok');
      await store.loadEdges();
    } catch (err) {
      store.toast(`吊销失败：${(err as Error).message}`, 'error');
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <SearchInput className="w-56" value={query} onChange={setQuery} placeholder="搜索名称 / 主机 / ID" />
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              useAppStore.getState().setView('listeners');
              useAppStore.getState().setListenerTab('listeners');
            }}
          >
            <IconSwap size={12} />
            前往端点迁移
          </button>
          <button type="button" className="icon-btn" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
            <IconRefresh size={15} className={refreshing ? 'animate-spin' : ''} />
          </button>
          <button type="button" className="btn btn-primary btn-sm" onClick={() => setDialog({})}>
            <IconPlus size={13} />
            新建边缘节点
          </button>
        </div>
      </div>

      <div className="card overflow-hidden">
        <DataTable<EdgeNode>
          columns={[
            {
              label: '名称 / ID',
              render: (n) => (
                <div className="min-w-0">
                  <div className="font-medium">{n.name || '-'}</div>
                  <div className="flex items-center gap-1 font-mono text-[11px] text-muted">
                    {shortId(n.edgeId, 14)}
                    <CopyButton text={n.edgeId} title="复制 edgeId" />
                  </div>
                </div>
              ),
            },
            { label: '主机', render: (n) => <span className="maskable font-mono text-[12px]">{n.host || '-'}</span> },
            { label: '状态', render: (n) => <StateBadge value={n.status || 'ACTIVE'} /> },
            { label: '证书到期', render: (n) => <span className="text-[11.5px] text-muted">{fmtTime(n.certNotAfter)}</span> },
            {
              label: '最近在线',
              render: (n) => <span className="text-[11.5px] text-muted">{n.lastSeenAt ? fmtTime(n.lastSeenAt) : '-'}</span>,
            },
            {
              label: '操作',
              headerClassName: 'text-right',
              className: 'text-right',
              render: (n) => {
                const revoked = n.status === 'REVOKED';
                return (
                  <div className="flex justify-end gap-1">
                    <button
                      type="button"
                      className="btn btn-xs"
                      disabled={revoked}
                      title={revoked ? '已吊销节点不可编辑' : '编辑名称 / 主机'}
                      onClick={() => setDialog({ node: n })}
                    >
                      <IconPencil size={12} />
                      编辑
                    </button>
                    {!revoked ? (
                      <button type="button" className="btn btn-xs btn-danger" onClick={() => void revoke(n)}>
                        吊销
                      </button>
                    ) : null}
                  </div>
                );
              },
            },
          ]}
          rows={filtered}
          rowKey={(n) => n.edgeId}
          empty={
            edges.length === 0 ? (
              <EmptyState
                title="暂无边缘节点"
                hint="边缘节点是独立的 L1 反代网关；创建时会签发一次性 mTLS 客户端证书并返回回源地址。"
                action={
                  <button type="button" className="btn btn-primary btn-sm" onClick={() => setDialog({})}>
                    <IconPlus size={13} />
                    新建边缘节点
                  </button>
                }
              />
            ) : (
              '当前搜索条件下没有边缘节点'
            )
          }
        />
      </div>

      {dialog ? (
        <EdgeDialog node={dialog.node} onClose={() => setDialog(null)} onCreated={(resp) => setCredential(resp)} />
      ) : null}
      {credential ? (
        <PemBlocksModal
          title="边缘节点已创建"
          subtitle={`${credential.node?.name || ''} · ${credential.node?.edgeId || ''}`}
          extra={
            <p className="text-[12px] text-muted">
              回源地址（backhaul_addr）：<code className="maskable font-mono text-text">{credential.backhaulAddr || '-'}</code>
            </p>
          }
          blocks={[
            {
              name: `${credential.node?.edgeId || 'edge'}-server.crt`,
              label: '边缘节点证书（certificate_pem）',
              text: fromBase64Utf8(credential.certificatePem || ''),
            },
            {
              name: `${credential.node?.edgeId || 'edge'}-server.key`,
              label: '边缘节点私钥（private_key_pem）',
              text: fromBase64Utf8(credential.privateKeyPem || ''),
            },
            { name: 'edge-ca.crt', label: '边缘 CA 证书（ca_pem）', text: fromBase64Utf8(credential.caPem || '') },
          ]}
          onClose={() => setCredential(null)}
        />
      ) : null}
    </div>
  );
}

// --- PKI & Server Static Key Dual-Slot Rotation -----------------------------

function CertIssueDialog({ onClose, onIssued }: { onClose: () => void; onIssued: (resp: IssueCertResponse) => void }) {
  const [role, setRole] = useState('operator');
  const [cn, setCn] = useState('');
  const [ttl, setTtl] = useState('86400');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    if (!cn.trim()) {
      setError('请填写通用名（CN）');
      return;
    }
    setBusy(true);
    setError('');
    try {
      const store = useAppStore.getState();
      const resp = await rpc<IssueCertResponse>('IssueRoleCertificate', {
        role,
        common_name: cn.trim(),
        ttl_seconds: Number(ttl) || 86400,
      });
      store.toast('角色证书已签发', 'ok');
      await store.loadCerts();
      onClose();
      onIssued(resp);
    } catch (err) {
      setError((err as Error).message || String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title="签发角色证书"
      subtitle="签发给 c2ctl / agentd / builder / analyzer 的 mTLS 角色证书；吊销立即生效"
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            取消
          </button>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void submit()}>
            {busy ? '签发中…' : '签发'}
          </button>
        </>
      }
    >
      <form
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <Field label="角色">
          <select className="select" value={role} onChange={(e) => setRole(e.target.value)}>
            <option value="operator">operator · 运维全权限</option>
            <option value="ai">ai · AI 代理（只读 + 受限任务）</option>
            <option value="builder">builder · 载荷构建</option>
            <option value="analyzer">analyzer · 物品分析</option>
          </select>
        </Field>
        <Field label="通用名（CN）">
          <input className="input" value={cn} onChange={(e) => setCn(e.target.value)} placeholder="例如：ops-laptop" />
        </Field>
        <Field label="有效期（秒）" hint="默认 24 小时；建议短有效期并按需签发">
          <input className="input" type="number" min={60} value={ttl} onChange={(e) => setTtl(e.target.value)} />
        </Field>
        {error ? <div className="whitespace-pre-wrap text-[12px] text-bad">{error}</div> : null}
      </form>
    </Modal>
  );
}

function ServerKeyRotationPanel() {
  const status = useAppStore((s) => s.serverKeyStatus);
  const [busy, setBusy] = useState(false);
  const [activateOpen, setActivateOpen] = useState<ServerKeySlotInfo | null>(null);
  const [signatureB64, setSignatureB64] = useState('');
  const [error, setError] = useState('');

  const slots = status?.slots || [];
  const pendingSlot = slots.find((s) => s.status === 'pending') || null;
  const previousSlot = slots.find((s) => s.status === 'previous') || null;

  const prepare = async () => {
    setBusy(true);
    try {
      const resp = await rpc<{ pendingEpoch?: number; pendingPublicKey?: string }>('PrepareServerKeyRotation', {});
      useAppStore
        .getState()
        .toast(`已生成待激活静态密钥槽 Epoch #${resp.pendingEpoch ?? '?'}，请使用冷端私钥签名后激活`, 'ok');
      await useAppStore.getState().loadServerKeyStatus();
    } catch (err) {
      useAppStore.getState().toast(`准备轮换失败：${(err as Error).message}`, 'error');
    } finally {
      setBusy(false);
    }
  };

  const activate = async () => {
    if (!activateOpen || !signatureB64.trim()) {
      setError('请粘贴冷端 Ed25519 签名（Base64）');
      return;
    }
    setBusy(true);
    setError('');
    try {
      await rpc('ActivateServerKeyRotation', {
        epoch: activateOpen.epoch,
        public_key: activateOpen.publicKey,
        signature: signatureB64.trim(),
      });
      useAppStore.getState().toast(`静态密钥 Epoch #${activateOpen.epoch} 已激活并进入双槽过渡期`, 'ok');
      setActivateOpen(null);
      setSignatureB64('');
      await useAppStore.getState().loadServerKeyStatus();
    } catch (err) {
      setError((err as Error).message || String(err));
    } finally {
      setBusy(false);
    }
  };

  const retire = async (slot: ServerKeySlotInfo, force: boolean) => {
    const store = useAppStore.getState();
    const ok = await store.confirm({
      title: force ? '强制退役旧静态密钥槽' : '退役旧静态密钥槽',
      message: `确认退役 Epoch #${slot.epoch}？${force ? '强制退役会忽略宽限期与旧代次活跃会话检查。' : '仅当宽限期届满且旧代次无活跃会话时允许退役。'}`,
      confirmLabel: force ? '强制退役' : '退役',
      danger: true,
    });
    if (!ok) return;
    setBusy(true);
    try {
      await rpc('RetireServerKey', { epoch: slot.epoch, force });
      store.toast(`旧静态密钥 Epoch #${slot.epoch} 已退役`, 'ok');
      await store.loadServerKeyStatus();
    } catch (err) {
      store.toast(`退役失败：${(err as Error).message}`, 'error');
    } finally {
      setBusy(false);
    }
  };

  return (
    <SectionCard
      title="服务端静态 Noise 密钥双槽轮换（M9）"
      actions={
        <>
          <Badge tone={status?.coldRootConfigured ? 'ok' : 'warn'}>
            冷端根公钥：{status?.coldRootConfigured ? '已配置' : '未配置'}
          </Badge>
          {status ? (
            <span className="text-[11px] tabular-nums text-muted">
              当前槽会话 {status.sessionsCurrent ?? 0} · 旧槽会话 {status.sessionsPrevious ?? 0}
            </span>
          ) : null}
          <button
            type="button"
            className="btn btn-xs"
            disabled={busy || !status?.coldRootConfigured || !!previousSlot}
            title={
              !status?.coldRootConfigured
                ? '需先在 Teamserver 配置冷端 Ed25519 根公钥'
                : previousSlot
                  ? '请先退役 previous 槽后再发起新一轮轮换'
                  : '生成下一代次 pending 静态密钥'
            }
            onClick={() => void prepare()}
          >
            <IconKey size={11} />
            准备轮换 (Prepare)
          </button>
          <button
            type="button"
            className="icon-btn !h-6 !w-6"
            title="刷新密钥槽状态"
            aria-label="刷新密钥槽状态"
            onClick={() => void useAppStore.getState().loadServerKeyStatus()}
          >
            <IconRefresh size={13} />
          </button>
        </>
      }
    >
      <DataTable<ServerKeySlotInfo>
        className="data-table-compact"
        columns={[
          { label: '代次', render: (s) => <code className="font-mono font-semibold">Epoch #{s.epoch}</code> },
          {
            label: '槽位状态',
            render: (s) => (
              <Badge tone={s.status === 'current' ? 'ok' : s.status === 'pending' ? 'accent' : 'warn'}>
                {s.status || '-'}
              </Badge>
            ),
          },
          {
            label: '公钥（Base64）',
            render: (s) => (
              <span className="inline-flex items-center gap-1 font-mono text-[11px] text-muted">
                {String(s.publicKey || '').slice(0, 28)}…
                {s.publicKey ? <CopyButton text={s.publicKey} title="复制公钥" /> : null}
              </span>
            ),
          },
          { label: '通告 / 宽限截止', render: (s) => <span className="text-[11px] text-muted">{fmtTime(s.retireAfter || s.announcedAt)}</span> },
          {
            label: '操作',
            headerClassName: 'text-right',
            className: 'text-right',
            render: (s) => (
              <div className="flex justify-end gap-1">
                {s.status === 'pending' ? (
                  <button
                    type="button"
                    className="btn btn-primary btn-xs"
                    disabled={busy}
                    onClick={() => {
                      setError('');
                      setSignatureB64('');
                      setActivateOpen(s);
                    }}
                  >
                    冷端签名激活
                  </button>
                ) : null}
                {s.status === 'previous' ? (
                  <>
                    <button type="button" className="btn btn-xs" disabled={busy} onClick={() => void retire(s, false)}>
                      退役
                    </button>
                    <button type="button" className="btn btn-xs btn-danger" disabled={busy} onClick={() => void retire(s, true)}>
                      强制退役
                    </button>
                  </>
                ) : null}
              </div>
            ),
          },
        ]}
        rows={slots}
        rowKey={(s) => `${s.status}-${s.epoch}`}
        empty={
          <div className="py-4 text-center text-[12px] text-muted">
            {status ? '暂无静态密钥槽记录' : '当前 Teamserver 未返回静态密钥状态'}
          </div>
        }
      />

      {pendingSlot ? (
        <div className="border-t border-line-soft bg-panel-2/40 px-3 py-2 text-[11.5px] text-muted">
          提示：待激活槽 <code className="font-mono text-text">Epoch #{pendingSlot.epoch}</code> 需在离线冷端使用根私钥签名后，点击「冷端签名激活」提交 Base64 签名。
        </div>
      ) : null}

      {activateOpen ? (
        <Modal
          title={`激活静态密钥 Epoch #${activateOpen.epoch}`}
          subtitle="提交冷端 Ed25519 对 (epoch, public_key) 规范消息的分离签名（Base64）"
          onClose={() => setActivateOpen(null)}
          footer={
            <>
              <button type="button" className="btn" onClick={() => setActivateOpen(null)}>
                取消
              </button>
              <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void activate()}>
                {busy ? '激活中…' : '验证并激活'}
              </button>
            </>
          }
        >
          <div className="space-y-3">
            <Field label="待激活公钥">
              <pre className="code-pre">{activateOpen.publicKey || '-'}</pre>
            </Field>
            <Field label="冷端签名（Base64）">
              <textarea
                className="textarea"
                rows={3}
                spellCheck={false}
                value={signatureB64}
                onChange={(e) => setSignatureB64(e.target.value)}
                placeholder="粘贴 Ed25519 签名 Base64 字符串"
              />
            </Field>
            {error ? <div className="text-[12px] text-bad">{error}</div> : null}
          </div>
        </Modal>
      ) : null}
    </SectionCard>
  );
}

function CertsTab() {
  const certs = useAppStore((s) => s.certs);
  const [roleFilter, setRoleFilter] = useState('');
  const [issueOpen, setIssueOpen] = useState(false);
  const [credential, setCredential] = useState<IssueCertResponse | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  useEffect(() => {
    void useAppStore.getState().loadCerts().catch(() => {});
    void useAppStore.getState().loadServerKeyStatus().catch(() => {});
  }, []);

  const filtered = useMemo(
    () => (roleFilter ? certs.filter((c) => c.role === roleFilter) : certs),
    [certs, roleFilter],
  );

  const refresh = async () => {
    setRefreshing(true);
    try {
      await Promise.all([useAppStore.getState().loadCerts(), useAppStore.getState().loadServerKeyStatus()]);
    } catch (err) {
      useAppStore.getState().toast(`刷新证书失败：${(err as Error).message}`, 'error');
    } finally {
      setRefreshing(false);
    }
  };

  const revoke = async (cert: CertificateRecord) => {
    const store = useAppStore.getState();
    const values = await store.prompt({
      title: '吊销证书',
      message: `确认吊销证书 ${cert.serial}（${labelFor(cert.role || '')} · ${cert.commonName || '-'}）？吊销后该证书的所有 mTLS 请求与活动流立即失效。`,
      confirmLabel: '吊销',
      danger: true,
      fields: [{ name: 'reason', label: '吊销原因', type: 'text', value: 'operator revoked from web workbench', required: true }],
    });
    if (!values) return;
    try {
      await rpc('RevokeCertificate', { serial: cert.serial, reason: String(values.reason || 'operator revoked') });
      store.toast('证书已吊销', 'ok');
      await store.loadCerts();
    } catch (err) {
      store.toast(`吊销失败：${(err as Error).message}`, 'error');
    }
  };

  const now = Date.now();
  const soon = now + 24 * 3600 * 1000;
  const cn = credential ? certs.find((c) => c.serial === credential.serial)?.commonName || 'client' : 'client';
  const base = cn.replace(/[^A-Za-z0-9._-]+/g, '_') || 'client';

  return (
    <div className="space-y-4">
      <ServerKeyRotationPanel />

      <div className="space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <div className="seg">
              {[
                { key: '', label: `全部 (${certs.length})` },
                { key: 'operator', label: 'operator' },
                { key: 'ai', label: 'ai' },
                { key: 'builder', label: 'builder' },
                { key: 'analyzer', label: 'analyzer' },
              ].map((r) => (
                <button
                  key={r.key}
                  type="button"
                  className={roleFilter === r.key ? 'active' : ''}
                  onClick={() => setRoleFilter(r.key)}
                >
                  {r.label}
                </button>
              ))}
            </div>
            <span className="text-[11.5px] text-muted">24 小时内到期证书自动高亮提醒</span>
          </div>
          <div className="flex items-center gap-1.5">
            <button type="button" className="icon-btn" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
              <IconRefresh size={15} className={refreshing ? 'animate-spin' : ''} />
            </button>
            <button type="button" className="btn btn-primary btn-sm" onClick={() => setIssueOpen(true)}>
              <IconPlus size={13} />
              签发角色证书
            </button>
          </div>
        </div>

        <div className="card overflow-hidden">
          <DataTable<CertificateRecord>
            columns={[
              {
                label: '序列号 / 角色',
                render: (c) => (
                  <div className="min-w-0">
                    <div className="flex items-center gap-1 font-mono text-[12px]">
                      <span title={c.serial}>{shortId(c.serial, 16)}</span>
                      <CopyButton text={c.serial} title="复制序列号" />
                    </div>
                    <div className="text-[11px] text-muted">
                      {c.role || '-'} · {c.domain || '-'}
                    </div>
                  </div>
                ),
              },
              { label: '通用名', render: (c) => <span className="maskable">{c.commonName || '-'}</span> },
              {
                label: '状态',
                render: (c) => {
                  if (c.revokedAt) return <Badge tone="bad">已吊销</Badge>;
                  const exp = c.expiresAt ? new Date(c.expiresAt).getTime() : Infinity;
                  if (exp < now) return <Badge tone="bad">已过期</Badge>;
                  if (exp < soon) return <Badge tone="warn">临期 (&lt;24h)</Badge>;
                  return <Badge tone="ok">生效中</Badge>;
                },
              },
              { label: '过期时间', render: (c) => <span className="text-[11.5px] text-muted">{fmtTime(c.expiresAt)}</span> },
              {
                label: '操作',
                headerClassName: 'text-right',
                className: 'text-right',
                render: (c) =>
                  !c.revokedAt ? (
                    <div className="flex justify-end">
                      <button type="button" className="btn btn-xs btn-danger" onClick={() => void revoke(c)}>
                        吊销
                      </button>
                    </div>
                  ) : (
                    <span className="text-[11px] text-muted">已吊销</span>
                  ),
              },
            ]}
            rows={filtered}
            rowKey={(c) => c.serial}
            empty={<EmptyState title="暂无匹配的角色证书" hint="通过 c2ctl 登录或在此页面签发 mTLS 角色证书。" />}
          />
        </div>
      </div>

      {issueOpen ? <CertIssueDialog onClose={() => setIssueOpen(false)} onIssued={(resp) => setCredential(resp)} /> : null}
      {credential ? (
        <PemBlocksModal
          title="角色证书已签发"
          subtitle={`序列号 ${credential.serial || ''} · 过期 ${fmtTime(credential.expiresAt)}`}
          blocks={[
            { name: `${base}.crt`, label: '客户端证书（certificate_pem）', text: fromBase64Utf8(credential.certificatePem || '') },
            { name: `${base}.key`, label: '客户端私钥（private_key_pem）', text: fromBase64Utf8(credential.privateKeyPem || '') },
            { name: 'ca.crt', label: '控制面 CA 证书（ca_pem）', text: fromBase64Utf8(credential.caPem || '') },
          ]}
          onClose={() => setCredential(null)}
        />
      ) : null}
    </div>
  );
}

// --- Data Plane: In-Band Blob Transfers, OOB Offers & L3 Pivot Streams ------

interface BlobTransferRow {
  transferId: string;
  sessionId?: string;
  taskId?: string;
  kind?: string;
  direction?: string;
  state?: string;
  totalBytes?: number;
  receivedBytes?: number;
  chunkSize?: number;
  totalChunks?: number;
  payloadType?: string;
  detail?: string;
  expectedSha256?: string;
  artifactId?: string;
  createdAt?: string;
  updatedAt?: string;
}

interface OOBOfferRow {
  transfer_id: string;
  chunk_count: number;
  uploaded_bytes?: number;
  expires_at: string;
}

interface OOBUsage {
  active_offers?: number;
  max_active_offers?: number;
  used_bytes?: number;
  max_total_bytes?: number;
  persistent?: boolean;
}

interface OOBOfferFull {
  transfer_id: string;
  endpoint: string;
  token: string;
  chunk_size: number;
  chunk_count: number;
  expires_at: string;
}

interface PivotStreamRow {
  sessionId: string;
  streamId: number;
  queuedInbound: number;
  sendCredit: number;
}

interface DataPlaneResponse {
  oobEnabled?: boolean;
  oobOffers?: OOBOfferRow[];
  oobUsage?: OOBUsage;
  blobTransfers?: BlobTransferRow[];
  pivotStreams?: PivotStreamRow[];
}

function DataPlaneTab() {
  const sessions = useAppStore((s) => s.sessions);
  const [data, setData] = useState<DataPlaneResponse>({
    oobEnabled: false,
    oobOffers: [],
    blobTransfers: [],
    pivotStreams: [],
  });
  const [loading, setLoading] = useState(false);
  const [chunkCount, setChunkCount] = useState('8');
  const [ttlSec, setTtlSec] = useState('1800');
  const [offer, setOffer] = useState<OOBOfferFull | null>(null);
  const [busyOffer, setBusyOffer] = useState(false);

  const refresh = async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const resp = await webApi<DataPlaneResponse>('/api/web/data-plane');
      setData(resp);
    } catch (err) {
      if (!silent) useAppStore.getState().toast(`刷新数据面失败：${(err as Error).message}`, 'error');
    } finally {
      if (!silent) setLoading(false);
    }
  };

  useEffect(() => {
    void refresh();
    const timer = setInterval(() => void refresh(true), 8000);
    return () => clearInterval(timer);
  }, []);

  const createOffer = async () => {
    const chunks = Number(chunkCount);
    const ttl = Number(ttlSec);
    if (!Number.isFinite(chunks) || chunks < 1 || chunks > 8192) {
      useAppStore.getState().toast('分片数量必须在 1..8192 之间', 'error');
      return;
    }
    setBusyOffer(true);
    try {
      const resp = await webApi<{ offer?: OOBOfferFull }>('/api/web/oob/offers', {
        method: 'POST',
        body: { chunk_count: chunks, ttl_seconds: Number.isFinite(ttl) ? ttl : 1800 },
      });
      if (resp.offer) {
        setOffer(resp.offer);
        useAppStore.getState().toast(`已生成一次性 OOB Offer ${shortId(resp.offer.transfer_id, 12)}`, 'ok');
      }
      await refresh(true);
    } catch (err) {
      useAppStore.getState().toast(`创建 OOB Offer 失败：${(err as Error).message}`, 'error');
    } finally {
      setBusyOffer(false);
    }
  };

  const burnOffer = async (transferId: string) => {
    const store = useAppStore.getState();
    const ok = await store.confirm({
      title: '远端焚毁 OOB Offer',
      message: `确认立即销毁 OOB Offer ${transferId}？所有未拉取密文分片将不可恢复。`,
      confirmLabel: '远端焚毁',
      danger: true,
    });
    if (!ok) return;
    try {
      await webApi('/api/web/oob/burn', { method: 'POST', body: { transfer_id: transferId } });
      store.toast('OOB Offer 已远端焚毁', 'ok');
      if (offer?.transfer_id === transferId) setOffer(null);
      await refresh(true);
    } catch (err) {
      store.toast(`焚毁失败：${(err as Error).message}`, 'error');
    }
  };

  const openArtifact = (artifactId: string) => {
    void useAppStore.getState().openArtifact(artifactId);
  };

  const transfers = data.blobTransfers || [];
  const offers = data.oobOffers || [];
  const streams = data.pivotStreams || [];
  const activeTransfers = transfers.filter((t) => t.state === 'INIT' || t.state === 'TRANSFERRING').length;

  return (
    <div className="space-y-3.5">
      <div className="grid gap-2.5 sm:grid-cols-3">
        <div className="card flex items-center justify-between p-3">
          <div>
            <div className="text-[11.5px] text-muted">带内 Blob 分片传输</div>
            <div className="mt-0.5 text-[16px] font-semibold tabular-nums text-text">
              {activeTransfers} <span className="text-[12px] font-normal text-muted">活跃 / 共 {transfers.length}</span>
            </div>
          </div>
          <Badge tone={activeTransfers > 0 ? 'accent' : 'neutral'}>P3 In-Band</Badge>
        </div>
        <div className="card flex items-center justify-between p-3">
          <div>
            <div className="text-[11.5px] text-muted">OOB 零知识旁路 Offer</div>
            <div className="mt-0.5 text-[16px] font-semibold tabular-nums text-text">
              {offers.length} <span className="text-[12px] font-normal text-muted">生效中</span>
              {data.oobUsage ? (
                <span className="ml-2 text-[11px] font-normal text-muted">
                  {fmtBytes(data.oobUsage.used_bytes || 0)} /{' '}
                  {Number(data.oobUsage.max_total_bytes || 0) > 0
                    ? fmtBytes(data.oobUsage.max_total_bytes)
                    : '不限'}
                </span>
              ) : null}
            </div>
            <div className="mt-0.5 text-[10.5px] text-muted">
              {data.oobUsage?.persistent ? '磁盘持久化' : '仅内存'} · 上限 {data.oobUsage?.max_active_offers ?? '-'} offer
            </div>
          </div>
          <Badge tone={data.oobEnabled ? 'ok' : 'warn'}>{data.oobEnabled ? 'Hub 就绪' : '未启用'}</Badge>
        </div>
        <div className="card flex items-center justify-between p-3">
          <div>
            <div className="text-[11.5px] text-muted">L3 Pivot 多路复用流</div>
            <div className="mt-0.5 text-[16px] font-semibold tabular-nums text-text">
              {streams.length} <span className="text-[12px] font-normal text-muted">活动流</span>
            </div>
          </div>
          <Badge tone={streams.length > 0 ? 'accent' : 'neutral'}>信用窗口 64 KiB</Badge>
        </div>
      </div>

      <SectionCard
        title="OOB 零知识大流量渗出面（XChaCha20-Poly1305 + Bearer Token 一次性命名空间）"
        actions={
          <div className="flex flex-wrap items-center gap-1.5">
            <input
              className="input !h-7 !w-20 text-[12px]"
              type="number"
              min={1}
              max={8192}
              value={chunkCount}
              onChange={(e) => setChunkCount(e.target.value)}
              aria-label="OOB 分片数"
              title="分片数 (chunk_count)"
            />
            <input
              className="input !h-7 !w-24 text-[12px]"
              type="number"
              min={30}
              max={86400}
              value={ttlSec}
              onChange={(e) => setTtlSec(e.target.value)}
              aria-label="OOB TTL 秒数"
              title="有效期秒数 (ttl_seconds)"
            />
            <button
              type="button"
              className="btn btn-primary btn-xs"
              disabled={busyOffer || !data.oobEnabled}
              onClick={() => void createOffer()}
            >
              <IconPlus size={11} />
              签发 Offer
            </button>
            <button
              type="button"
              className="icon-btn !h-7 !w-7"
              title="刷新数据面"
              aria-label="刷新数据面"
              onClick={() => void refresh()}
            >
              <IconRefresh size={14} className={loading ? 'animate-spin' : ''} />
            </button>
          </div>
        }
      >
        <DataTable<OOBOfferRow>
          className="data-table-compact"
          columns={[
            {
              label: 'Transfer ID',
              render: (o) => (
                <span className="inline-flex items-center gap-1 font-mono text-[12px]">
                  {shortId(o.transfer_id, 16)}
                  <CopyButton text={o.transfer_id} title="复制 Transfer ID" />
                </span>
              ),
            },
            { label: '分片数', render: (o) => <span className="tabular-nums">{o.chunk_count}</span> },
            {
              label: '已传密文',
              render: (o) => <span className="tabular-nums text-[12px]">{fmtBytes(o.uploaded_bytes || 0)}</span>,
            },
            { label: '到期时间', render: (o) => <span className="text-[11.5px] text-muted">{fmtTime(o.expires_at)}</span> },
            {
              label: '操作',
              headerClassName: 'text-right',
              className: 'text-right',
              render: (o) => (
                <div className="flex justify-end">
                  <button type="button" className="btn btn-xs btn-danger" onClick={() => void burnOffer(o.transfer_id)}>
                    远端焚毁
                  </button>
                </div>
              ),
            },
          ]}
          rows={offers}
          rowKey={(o) => o.transfer_id}
          empty={
            <div className="py-3 text-center text-[12px] text-muted">
              当前没有生效中的 OOB Offer。点击右上角「签发 Offer」可生成一次性零知识旁路命名空间（Hub 仅持密文，密钥需走加密控制通道交付）。
            </div>
          }
        />
      </SectionCard>

      <SectionCard title="带内 Blob 流式分片账本（M8-3 · 断点续传 SACK）">
        <DataTable<BlobTransferRow>
          className="data-table-compact"
          columns={[
            {
              label: 'Transfer / 任务',
              render: (t) => (
                <div className="min-w-0">
                  <div className="flex items-center gap-1 font-mono text-[11.5px]">
                    <span>{shortId(t.transferId, 14)}</span>
                    <CopyButton text={t.transferId} title="复制 Transfer ID" />
                  </div>
                  <div className="font-mono text-[10.5px] text-muted">
                    {t.taskId ? shortId(t.taskId, 12) : '-'} · {t.kind || 'task_result'}
                  </div>
                </div>
              ),
            },
            {
              label: '会话',
              render: (t) => (
                <span className="text-[12px]">{sessionHostOf(sessions, t.sessionId || '')}</span>
              ),
            },
            { label: '方向', render: (t) => <Badge>{t.direction || 'UPLINK'}</Badge> },
            { label: '状态', render: (t) => <StateBadge value={t.state || 'INIT'} /> },
            {
              label: '进度',
              render: (t) => {
                const total = Math.max(1, Number(t.totalBytes || 0));
                const recv = Math.min(total, Number(t.receivedBytes || 0));
                const pct = Math.min(100, Math.round((recv / total) * 100));
                return (
                  <div className="min-w-[120px]">
                    <div className="font-mono text-[11px] tabular-nums text-muted">
                      {fmtBytes(recv)} / {fmtBytes(Number(t.totalBytes || 0))} ({pct}%)
                    </div>
                    <div className="mt-1 h-1.5 w-full overflow-hidden rounded bg-panel-2">
                      <div
                        className={t.state === 'COMMITTED' ? 'h-full bg-good' : t.state === 'ABORTED' ? 'h-full bg-bad' : 'h-full bg-accent'}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              },
            },
            {
              label: '产物',
              render: (t) =>
                t.artifactId ? (
                  <button
                    type="button"
                    className="btn btn-xs"
                    onClick={() => openArtifact(t.artifactId || '')}
                  >
                    检查产物
                  </button>
                ) : (
                  <span className="text-[11px] text-muted">-</span>
                ),
            },
            {
              label: '更新时间',
              render: (t) => <span className="text-[11px] text-muted">{fmtTime(t.updatedAt || t.createdAt)}</span>,
            },
          ]}
          rows={transfers}
          rowKey={(t) => t.transferId}
          empty={
            <EmptyState
              className="!py-6"
              title="暂无 Blob 分片传输记录"
              hint="当植入体回传超过 256 KiB 的任务结果时，会自动经带内 Blob SACK 分片流式上传并在提交后转入产物检查器。"
            />
          }
        />
      </SectionCard>

      <SectionCard title="L3 Pivot 多路复用代理流（流控信用窗口）">
        <DataTable<PivotStreamRow>
          className="data-table-compact"
          columns={[
            {
              label: '会话',
              render: (s) => (
                <div>
                  <div className="text-[12px]">{sessionHostOf(sessions, s.sessionId)}</div>
                  <div className="font-mono text-[10.5px] text-muted">{shortId(s.sessionId, 14)}</div>
                </div>
              ),
            },
            { label: 'Stream ID', render: (s) => <code className="font-mono text-[12px]">#{s.streamId}</code> },
            { label: '待消费入队事件', render: (s) => <span className="tabular-nums">{s.queuedInbound}</span> },
            {
              label: '剩余发送信用',
              render: (s) => (
                <span className="font-mono text-[12px] tabular-nums">{fmtBytes(Math.max(0, Number(s.sendCredit || 0)))}</span>
              ),
            },
          ]}
          rows={streams}
          rowKey={(s) => `${s.sessionId}:${s.streamId}`}
          empty={
            <div className="py-4 text-center text-[12px] text-muted">
              当前没有活动的 L3 代理流或反向监听；通过 c2ctl socks / c2ctl portfwd（本地、反向端口转发、反向 SOCKS）或透明代理发起连接后，实时流控信用水位将显示在这里（反向监听控制流与接受到的连接使用独立 Stream ID）。
            </div>
          }
        />
      </SectionCard>

      {offer ? (
        <Modal
          title="一次性 OOB Offer 已签发"
          subtitle={`${offer.transfer_id} · ${offer.chunk_count} 分片 · 到期 ${fmtTime(offer.expires_at)}`}
          onClose={() => setOffer(null)}
          size="lg"
          footer={
            <>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => saveBlob(new Blob([JSON.stringify(offer, null, 2)], { type: 'application/json' }), `oob-offer-${offer.transfer_id.slice(0, 8)}.json`)}
              >
                <IconDownload size={12} />
                下载 Offer JSON
              </button>
              <div className="flex-1" />
              <button type="button" className="btn btn-primary" onClick={() => setOffer(null)}>
                完成
              </button>
            </>
          }
        >
          <div className="space-y-3 text-[12.5px]">
            <div className="rounded border border-warn/40 bg-warn-soft/40 px-3 py-2 text-[11.5px] text-warn">
              零知识边界：Hub 与本页仅保存密文分片与 Bearer Token，<b>不保存传输对称密钥</b>。请将 offer JSON 与通过 <code className="font-mono">c2ctl oob offer</code> 或控制通道生成/分发的 32 字节十六进制密钥配对使用。
            </div>
            <Field label="Endpoint（PUT/GET/{index}）">
              <div className="flex items-center gap-1.5">
                <code className="break-all rounded bg-panel-2 px-2 py-1 font-mono text-[11.5px]">{offer.endpoint}</code>
                <CopyButton text={offer.endpoint} title="复制 Endpoint" />
              </div>
            </Field>
            <Field label="Bearer Token（一次性）">
              <div className="flex items-center gap-1.5">
                <code className="break-all rounded bg-panel-2 px-2 py-1 font-mono text-[11.5px]">{offer.token}</code>
                <CopyButton text={offer.token} title="复制 Token" />
              </div>
            </Field>
            <pre className="code-pre max-h-56 !text-[11px]">{JSON.stringify(offer, null, 2)}</pre>
          </div>
        </Modal>
      ) : null}
    </div>
  );
}

// --- M7 Pre-flight Readiness & L1–L5 Incident Runbook Ops -------------------

function OpsReadinessTab() {
  const serverInfo = useAppStore((s) => s.serverInfo);
  const authMode = useAppStore((s) => s.authMode);
  const listeners = useAppStore((s) => s.listeners);
  const edges = useAppStore((s) => s.edges);
  const certs = useAppStore((s) => s.certs);
  const sessions = useAppStore((s) => s.sessions);
  const approvals = useAppStore((s) => s.approvals);
  const tasks = useAppStore((s) => s.tasks);
  const footprints = useAppStore((s) => s.footprints);
  const leases = useAppStore((s) => s.leases);
  const envelopes = useAppStore((s) => s.envelopes);

  const [l1SessionId, setL1SessionId] = useState(sessions[0]?.sessionId || '');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!l1SessionId && sessions.length) setL1SessionId(sessions[0].sessionId);
  }, [sessions, l1SessionId]);

  const roeCount = new Set(listeners.flatMap((l) => l.allowedCidrs || []).filter(Boolean)).size;
  const activeEdges = edges.filter((e) => e.status !== 'REVOKED').length;
  const soon = Date.now() + 24 * 3600 * 1000;
  const expiringCerts = certs.filter((c) => !c.revokedAt && c.expiresAt && new Date(c.expiresAt).getTime() < soon).length;
  const pendingApprovals = approvals.filter((a) => a.state === 'PENDING').length;
  const uncertainTasks = tasks.filter((t) => String(t.state || '').includes('UNCERTAIN')).length;
  const pendingFootprints = footprints.filter((f) => f.status !== 'CLEANED' && f.status !== 'VERIFIED_CLEANED').length;
  const aiCerts = certs.filter((c) => !c.revokedAt && c.role === 'ai');
  const activeEnvelopes = envelopes.filter((e) => e.status === 'ACTIVE');

  const checks: { label: string; ok: boolean; warn?: boolean; detail: string }[] = [
    {
      label: '静态信封加密',
      ok: !!serverInfo?.envelopeEncrypted,
      warn: !serverInfo?.envelopeEncrypted,
      detail: serverInfo?.envelopeEncrypted ? 'SQLCipher/信封已启用' : '未启用（仅建议实验环境）',
    },
    {
      label: 'Web 认证模式',
      ok: authMode === 'mtls',
      warn: authMode !== 'mtls',
      detail: authMode === 'mtls' ? '严格 mTLS 角色证书' : '令牌会话（生产建议严格 mTLS）',
    },
    {
      label: 'RoE 白名单',
      ok: roeCount > 0,
      detail: roeCount > 0 ? `已声明 ${roeCount} 个允许 CIDR` : '尚未配置监听器 CIDR',
    },
    {
      label: '边缘节点冗余',
      ok: activeEdges >= 2,
      warn: activeEdges === 1,
      detail: activeEdges > 0 ? `${activeEdges} 个活跃边缘节点` : '直连模式（无边缘反代）',
    },
    {
      label: '证书有效期',
      ok: expiringCerts === 0,
      warn: expiringCerts > 0,
      detail: expiringCerts === 0 ? '无 24h 内临期证书' : `${expiringCerts} 张证书 24h 内到期`,
    },
    {
      label: '审批 / 核查 / 足迹',
      ok: pendingApprovals === 0 && uncertainTasks === 0 && pendingFootprints === 0,
      warn: pendingApprovals > 0 || uncertainTasks > 0 || pendingFootprints > 0,
      detail: `待审批 ${pendingApprovals} · 需核查 ${uncertainTasks} · 未清理足迹 ${pendingFootprints}`,
    },
  ];

  const runL1Contain = async () => {
    const target = sessions.find((s) => s.sessionId === l1SessionId);
    if (!target) return;
    const store = useAppStore.getState();
    const ok = await store.confirm({
      title: 'L1 失陷处置：隔离并吊销植入体',
      message: `将对会话 ${target.hostname || target.sessionId} 执行：\n1. 级联取消该会话及下游 P2P 子会话活动任务\n2. 吊销植入体身份并阻断后续回连\n\n确认立即执行？`,
      confirmLabel: '执行 L1 隔离',
      danger: true,
    });
    if (!ok) return;
    setBusy(true);
    try {
      await store.cancelSessionTasks(target.sessionId, true);
      if (target.implantUuid) {
        await rpc('RevokeImplant', { implant_uuid: target.implantUuid, reason: 'L1 incident containment from web' });
      }
      store.toast('L1 隔离处置已执行，正在打开会话诊断核查', 'ok');
      await store.loadSessions();
      store.openDiagnostics({ session_id: target.sessionId });
    } catch (err) {
      store.toast(`L1 处置失败：${(err as Error).message}`, 'error');
    } finally {
      setBusy(false);
    }
  };

  const runL3IsolateAI = async () => {
    const store = useAppStore.getState();
    const ok = await store.confirm({
      title: 'L3 失陷处置：隔离 AI 凭证与撤销活动包络',
      message: `将立即吊销 ${aiCerts.length} 张活跃 AI 角色证书并撤销 ${activeEnvelopes.length} 个活跃战术包络，阻止 AI 继续派发任务。确认执行？`,
      confirmLabel: '隔离 AI 角色',
      danger: true,
    });
    if (!ok) return;
    setBusy(true);
    try {
      await Promise.allSettled([
        ...aiCerts.map((c) => rpc('RevokeCertificate', { serial: c.serial, reason: 'L3 AI incident isolation' })),
        ...activeEnvelopes.map((e) => rpc('RevokeEnvelope', { envelope_id: e.envelopeId, reason: 'L3 AI incident isolation' })),
      ]);
      store.toast('已吊销活跃 AI 证书并撤销生效包络', 'ok');
      await Promise.all([store.loadCerts(), store.loadEnvelopes(), store.loadLeases()]);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <SectionCard title="授权项目启用就绪自检（M7 检查单实时摘要）">
        <div className="grid gap-2.5 p-3 sm:grid-cols-2 lg:grid-cols-3">
          {checks.map((item) => (
            <div
              key={item.label}
              className="flex items-start gap-2.5 rounded border border-line-soft bg-panel-2/50 px-3 py-2"
            >
              <span className={item.ok ? 'mt-0.5 text-good' : item.warn ? 'mt-0.5 text-warn' : 'mt-0.5 text-bad'}>
                {item.ok ? <IconCheck size={14} /> : <IconAlert size={14} />}
              </span>
              <div className="min-w-0">
                <div className="text-[12px] font-medium text-text">{item.label}</div>
                <div className="text-[11px] text-muted">{item.detail}</div>
              </div>
            </div>
          ))}
        </div>
      </SectionCard>

      <div className="grid gap-3 lg:grid-cols-2">
        <SectionCard title="L1 · 植入体落网隔离">
          <div className="space-y-2.5 p-3 text-[12px]">
            <p className="text-muted">级联取消活动任务、吊销植入体身份并直达会话诊断核查影响面。</p>
            <div className="flex items-center gap-2">
              <select
                className="select !h-7 flex-1 !text-[12px]"
                value={l1SessionId}
                onChange={(e) => setL1SessionId(e.target.value)}
              >
                {sessions.length === 0 ? <option value="">暂无会话</option> : null}
                {sessions.map((s) => (
                  <option key={s.sessionId} value={s.sessionId}>
                    {s.hostname || s.sessionId.slice(-8)} · {labelFor(s.state)}
                  </option>
                ))}
              </select>
              <button
                type="button"
                className="btn btn-danger btn-sm flex-none"
                disabled={busy || !l1SessionId}
                onClick={() => void runL1Contain()}
              >
                执行 L1 隔离
              </button>
            </div>
          </div>
        </SectionCard>

        <SectionCard title="L2 · 边缘节点失陷切换">
          <div className="space-y-2.5 p-3 text-[12px]">
            <p className="text-muted">先吊销受影响边缘节点阻断回源，再通过监听器端点迁移将存量会话切至备用边缘。</p>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => useAppStore.getState().setInfraTab('edges')}
              >
                1. 吊销边缘节点
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => {
                  useAppStore.getState().setView('listeners');
                  useAppStore.getState().setListenerTab('listeners');
                }}
              >
                2. 监听器端点迁移
              </button>
            </div>
          </div>
        </SectionCard>

        <SectionCard title="L3 · AI 运行时 / 凭证隔离">
          <div className="space-y-2.5 p-3 text-[12px]">
            <p className="text-muted">
              当前活跃 AI 证书 <b>{aiCerts.length}</b> 张、生效包络 <b>{activeEnvelopes.length}</b> 个、活动租约{' '}
              <b>{leases.filter((l) => l.lockMode && l.lockMode !== 'LEASE_MODE_FREE').length}</b> 个。
            </p>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                className="btn btn-danger btn-sm"
                disabled={busy || (aiCerts.length === 0 && activeEnvelopes.length === 0)}
                onClick={() => void runL3IsolateAI()}
              >
                一键吊销 AI 证书并撤销包络
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  useAppStore.getState().setView('governance');
                  useAppStore.getState().setGovernanceTab('leases');
                }}
              >
                核查并抢占租约
              </button>
            </div>
          </div>
        </SectionCard>

        <SectionCard title="L4 / L5 · 终端吊销与控制面应急冷锁">
          <div className="space-y-2 p-3 text-[12px]">
            <p className="text-muted">
              <b>L4 终端遗失</b>：立即前往「PKI 与密钥」吊销对应 operator 证书；
              <br />
              <b>L5 Teamserver 应急</b>：默认优先<b>可逆冷锁</b>而非不可逆焚毁。为守住防误触与硬件签名安全边界，
              <code className="mx-1 rounded bg-panel-2 px-1 font-mono text-[11px]">FreezeServer</code> 与需 Ed25519 双确认的{' '}
              <code className="mx-1 rounded bg-panel-2 px-1 font-mono text-[11px]">ShredEnvelope</code> 保留在运维 CLI（
              <code className="font-mono text-[11px]">c2ctl incident freeze / shred</code>）执行。
            </p>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => useAppStore.getState().setInfraTab('certs')}
              >
                <IconShield size={12} />
                前往 PKI 吊销证书
              </button>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => useAppStore.getState().setInfraTab('diagnostics')}
              >
                打开诊断中心
              </button>
            </div>
          </div>
        </SectionCard>
      </div>
    </div>
  );
}

// --- view shell -------------------------------------------------------------

export function InfraView() {
  const tab = useAppStore((s) => s.infraTab);
  const setTab = useAppStore((s) => s.setInfraTab);
  const edgeCount = useAppStore((s) => s.edges.length);
  const certCount = useAppStore((s) => s.certs.length);
  const lastDiag = useAppStore((s) => s.lastDiagnostics);

  return (
    <Page>
      <PageHeader
        title="基础设施"
        subtitle="边缘节点、PKI 与静态密钥双槽轮换、TraceID 诊断中心、数据面与代理流、就绪自检与 L1–L5 应急"
        actions={
          tab === 'diagnostics' && lastDiag ? (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() =>
                saveBlob(
                  new Blob([JSON.stringify(lastDiag, null, 2)], { type: 'application/json' }),
                  `diagnostics-${Date.now()}.json`,
                )
              }
            >
              <IconDownload size={12} />
              导出诊断 JSON
            </button>
          ) : undefined
        }
        tabs={
          <Tabs
            tabs={[
              { key: 'edges' as const, label: '边缘节点', badge: edgeCount || undefined },
              { key: 'certs' as const, label: 'PKI 与密钥', badge: certCount || undefined },
              { key: 'diagnostics' as const, label: '诊断中心' },
              { key: 'flows' as const, label: '数据面与代理流' },
              { key: 'ops' as const, label: '应急与就绪自检' },
            ]}
            value={tab}
            onChange={setTab}
          />
        }
      />
      <PageBody>
        {tab === 'edges' ? <EdgesTab /> : null}
        {tab === 'certs' ? <CertsTab /> : null}
        {tab === 'diagnostics' ? <DiagnosticsPanel /> : null}
        {tab === 'flows' ? <DataPlaneTab /> : null}
        {tab === 'ops' ? <OpsReadinessTab /> : null}
      </PageBody>
    </Page>
  );
}
