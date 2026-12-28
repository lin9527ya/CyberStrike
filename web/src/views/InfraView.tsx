import { useEffect, useMemo, useState, type ReactNode } from 'react';
import { rpc } from '../api/client';
import type {
  CertificateRecord,
  EdgeCreateResponse,
  EdgeNode,
  IssueCertResponse,
  ShapingProfile,
} from '../api/types';
import { DiagnosticsPanel } from '../components/DiagnosticsPanel';
import { IconDownload, IconPencil, IconPlus, IconRefresh, IconSearch, IconTrash } from '../components/Icon';
import { Badge, CopyButton, DataTable, EmptyState, Field, Modal, SectionCard, StateBadge, Tabs } from '../components/ui';
import { fmtTime, fromBase64Utf8, saveBlob, shortId } from '../lib/format';
import { labelFor } from '../lib/labels';
import { useAppStore } from '../store';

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
            <div className="mb-1.5 flex items-center justify-between gap-2">
              <span className="text-[12px] font-medium text-muted">{b.label}</span>
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => saveBlob(new Blob([b.text || ''], { type: 'text/plain' }), b.name)}
              >
                <IconDownload size={13} />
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

function EdgeDialog({ node, onClose, onCreated }: { node?: EdgeNode; onClose: () => void; onCreated: (resp: EdgeCreateResponse) => void }) {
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
        className="space-y-3.5"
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
        {error ? <div className="whitespace-pre-wrap text-[12.5px] text-bad">{error}</div> : null}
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
      message: `确认吊销边缘节点 ${node.name || node.edgeId}？该节点的回源 mTLS 连接将立即断开，后续请求会被拒绝。`,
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
        <div className="relative">
          <IconSearch size={14} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-muted" />
          <input
            className="input !w-60 !pl-8"
            placeholder="搜索名称 / 主机 / ID"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        <div className="flex items-center gap-2">
          <button type="button" className="icon-btn" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
            <IconRefresh size={16} className={refreshing ? 'animate-spin' : ''} />
          </button>
          <button type="button" className="btn btn-primary" onClick={() => setDialog({})}>
            <IconPlus size={14} />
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
                  <div className="mt-0.5 flex items-center gap-1 font-mono text-[11.5px] text-muted">
                    {shortId(n.edgeId, 14)}
                    <CopyButton text={n.edgeId} title="复制 edgeId" />
                  </div>
                </div>
              ),
            },
            { label: '主机', render: (n) => n.host || '-' },
            { label: '状态', render: (n) => <StateBadge value={n.status || 'ACTIVE'} /> },
            { label: '证书到期', render: (n) => <span className="text-[12px] text-muted">{fmtTime(n.certNotAfter)}</span> },
            {
              label: '最近在线',
              render: (n) => <span className="text-[12px] text-muted">{n.lastSeenAt ? fmtTime(n.lastSeenAt) : '-'}</span>,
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
                      className="btn btn-sm"
                      disabled={revoked}
                      title={revoked ? '已吊销节点不可编辑' : '编辑名称 / 主机'}
                      onClick={() => setDialog({ node: n })}
                    >
                      <IconPencil size={13} />
                      编辑
                    </button>
                    {!revoked ? (
                      <button type="button" className="btn btn-sm btn-danger" onClick={() => void revoke(n)}>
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
                  <button type="button" className="btn btn-primary" onClick={() => setDialog({})}>
                    <IconPlus size={14} />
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
        <EdgeDialog
          node={dialog.node}
          onClose={() => setDialog(null)}
          onCreated={(resp) => setCredential(resp)}
        />
      ) : null}
      {credential ? (
        <PemBlocksModal
          title="边缘节点已创建"
          subtitle={`${credential.node?.name || ''} · ${credential.node?.edgeId || ''}`}
          extra={
            <p className="text-[12.5px] text-muted">
              回源地址（backhaul_addr）：<code className="font-mono text-text">{credential.backhaulAddr || '-'}</code>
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

// --- shaping profiles -------------------------------------------------------

function ProfileDialog({ profile, onClose }: { profile?: ShapingProfile; onClose: () => void }) {
  const listeners = useAppStore((s) => s.listeners);
  const editing = !!profile;
  const [listenerId, setListenerId] = useState(
    profile?.listenerId || useAppStore.getState().listeners[0]?.listenerId || '',
  );
  const [profileId, setProfileId] = useState(profile?.profileId || '');
  const [version, setVersion] = useState(String(profile?.version ?? 1));
  const [specJson, setSpecJson] = useState(profile?.specJson || '');
  const [active, setActive] = useState(profile?.active ?? true);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const fillExample = () => {
    setSpecJson(JSON.stringify({ hosts: ['cdn.example.test'], paths: ['/api/v1/telemetry'] }, null, 2));
  };

  const submit = async () => {
    if (!listenerId || !profileId.trim() || !specJson.trim()) {
      setError('请填写监听器、Profile ID 与 Spec JSON');
      return;
    }
    try {
      JSON.parse(specJson);
    } catch (err) {
      setError(`Spec JSON 无效：${(err as Error).message}`);
      return;
    }
    setBusy(true);
    setError('');
    try {
      const store = useAppStore.getState();
      await rpc('PublishShapingProfile', {
        listener_id: listenerId,
        profile_id: profileId.trim(),
        version: Number(version) || 1,
        spec_json: specJson.trim(),
        active,
      });
      store.toast(`Profile ${profileId.trim()}@${Number(version) || 1} 已发布`, 'ok');
      await store.loadProfiles();
      onClose();
    } catch (err) {
      setError((err as Error).message || String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title={editing ? '编辑塑形 Profile' : '发布塑形 Profile'}
      subtitle="按 (profile_id, version) 覆盖写入；同版本的 active 可切换启用/停用"
      onClose={onClose}
      size="lg"
      footer={
        <>
          <button type="button" className="btn btn-sm" onClick={fillExample}>
            填充示例
          </button>
          <div className="flex-1" />
          <button type="button" className="btn" onClick={onClose}>
            取消
          </button>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void submit()}>
            {busy ? '发布中…' : '发布 Profile'}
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
        <Field label="监听器">
          <select className="select" value={listenerId} onChange={(e) => setListenerId(e.target.value)}>
            {listeners.length === 0 ? <option value="">请先创建监听器</option> : null}
            {listeners.map((l) => (
              <option key={l.listenerId} value={l.listenerId}>
                {l.name} · {l.url}
              </option>
            ))}
          </select>
        </Field>
        <div className="grid gap-3 sm:grid-cols-[1fr_120px]">
          <Field label="Profile ID">
            <input className="input" value={profileId} onChange={(e) => setProfileId(e.target.value)} placeholder="例如：p1" />
          </Field>
          <Field label="版本">
            <input className="input" type="number" min={1} value={version} onChange={(e) => setVersion(e.target.value)} />
          </Field>
        </div>
        <Field label="Spec（JSON）" hint="必须通过 shaping 契约校验：至少包含 hosts 与 paths；其余字段留空会填充默认值。">
          <textarea
            className="textarea"
            rows={9}
            spellCheck={false}
            value={specJson}
            onChange={(e) => setSpecJson(e.target.value)}
            placeholder={'{\n  "hosts": ["cdn.example.test"],\n  "paths": ["/api/v1/telemetry"]\n}'}
          />
        </Field>
        <label className="flex items-center gap-2 text-[13px]">
          <input type="checkbox" checked={active} onChange={(e) => setActive(e.target.checked)} />
          发布后立即启用（active）
        </label>
        {error ? <div className="whitespace-pre-wrap text-[12.5px] text-bad">{error}</div> : null}
      </form>
    </Modal>
  );
}

function ProfilesTab() {
  const profiles = useAppStore((s) => s.profiles);
  const listeners = useAppStore((s) => s.listeners);
  const filter = useAppStore((s) => s.profileListenerFilter);
  const setFilter = useAppStore((s) => s.setProfileListenerFilter);
  const [dialog, setDialog] = useState<{ profile?: ShapingProfile } | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  useEffect(() => {
    void useAppStore.getState().loadProfiles().catch(() => {});
  }, []);

  const refresh = async () => {
    setRefreshing(true);
    try {
      await useAppStore.getState().loadProfiles();
    } catch (err) {
      useAppStore.getState().toast(`刷新 Profile 失败：${(err as Error).message}`, 'error');
    } finally {
      setRefreshing(false);
    }
  };

  const listenerName = (id: string | undefined) => {
    if (!id) return '-';
    const l = listeners.find((x) => x.listenerId === id);
    return l ? l.name : shortId(id, 12);
  };

  const toggleActive = async (p: ShapingProfile) => {
    const store = useAppStore.getState();
    try {
      await rpc('PublishShapingProfile', {
        listener_id: p.listenerId,
        profile_id: p.profileId,
        version: p.version,
        spec_json: p.specJson,
        active: !p.active,
      });
      store.toast(p.active ? 'Profile 已停用' : 'Profile 已启用', 'ok');
      await store.loadProfiles();
    } catch (err) {
      store.toast(`切换失败：${(err as Error).message}`, 'error');
    }
  };

  const remove = async (p: ShapingProfile) => {
    const store = useAppStore.getState();
    const ok = await store.confirm({
      title: '删除塑形 Profile',
      message: `确认删除 Profile ${p.profileId}@${p.version}（监听器 ${listenerName(p.listenerId)}）？删除后边缘节点会立即失去该塑形配置。`,
      confirmLabel: '删除',
      danger: true,
    });
    if (!ok) return;
    try {
      await rpc('DeleteShapingProfile', {
        listener_id: p.listenerId,
        profile_id: p.profileId,
        version: p.version,
      });
      store.toast('Profile 已删除', 'ok');
      await store.loadProfiles();
    } catch (err) {
      store.toast(`删除失败：${(err as Error).message}`, 'error');
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <label className="flex items-center gap-2 text-xs text-muted">
          <span>监听器</span>
          <select
            className="input !h-8 !w-64 !py-1 !text-[12.5px]"
            value={filter}
            onChange={(e) => void setFilter(e.target.value)}
          >
            <option value="">全部监听器</option>
            {listeners.map((l) => (
              <option key={l.listenerId} value={l.listenerId}>
                {l.name} · {l.url}
              </option>
            ))}
          </select>
        </label>
        <div className="flex items-center gap-2">
          <button type="button" className="icon-btn" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
            <IconRefresh size={16} className={refreshing ? 'animate-spin' : ''} />
          </button>
          <button type="button" className="btn btn-primary" onClick={() => setDialog({})}>
            <IconPlus size={14} />
            发布 Profile
          </button>
        </div>
      </div>

      <div className="card overflow-hidden">
        <DataTable<ShapingProfile>
          columns={[
            {
              label: 'Profile',
              render: (p) => (
                <div>
                  <code className="font-mono text-[12.5px] font-medium">{p.profileId}</code>
                  <span className="ml-1.5 text-[11.5px] text-muted">v{p.version}</span>
                  <div className="mt-0.5 text-[11.5px] text-muted">监听器 {listenerName(p.listenerId)}</div>
                </div>
              ),
            },
            {
              label: '状态',
              render: (p) => (p.active ? <Badge tone="ok">生效中</Badge> : <Badge>已停用</Badge>),
            },
            { label: '更新时间', render: (p) => <span className="text-[12px] text-muted">{fmtTime(p.updatedAt)}</span> },
            {
              label: 'Spec',
              render: (p) => (
                <div className="flex max-w-[340px] items-center gap-1">
                  <code className="truncate font-mono text-[11.5px] text-muted" title={p.specJson || ''}>
                    {String(p.specJson || '').slice(0, 72)}
                    {String(p.specJson || '').length > 72 ? '…' : ''}
                  </code>
                  <CopyButton text={p.specJson || ''} title="复制 Spec JSON" />
                </div>
              ),
            },
            {
              label: '操作',
              headerClassName: 'text-right',
              className: 'text-right',
              render: (p) => (
                <div className="flex justify-end gap-1">
                  <button type="button" className="btn btn-sm" onClick={() => void toggleActive(p)}>
                    {p.active ? '停用' : '启用'}
                  </button>
                  <button type="button" className="btn btn-sm" onClick={() => setDialog({ profile: p })}>
                    <IconPencil size={13} />
                    编辑
                  </button>
                  <button type="button" className="btn btn-sm btn-danger" onClick={() => void remove(p)}>
                    <IconTrash size={13} />
                    删除
                  </button>
                </div>
              ),
            },
          ]}
          rows={profiles}
          rowKey={(p) => `${p.profileId}:${p.version}`}
          empty={
            <EmptyState
              title="暂无塑形 Profile"
              hint="塑形 Profile 控制边缘网关 L1 的 Host/路径门控与上下行编码；发布后通过回源连接推送到边缘节点。"
              action={
                <button type="button" className="btn btn-primary" onClick={() => setDialog({})}>
                  <IconPlus size={14} />
                  发布 Profile
                </button>
              }
            />
          }
        />
      </div>

      {dialog ? <ProfileDialog profile={dialog.profile} onClose={() => setDialog(null)} /> : null}
    </div>
  );
}

// --- certificates -----------------------------------------------------------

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
        className="space-y-3.5"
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
        {error ? <div className="whitespace-pre-wrap text-[12.5px] text-bad">{error}</div> : null}
      </form>
    </Modal>
  );
}

function CertsTab() {
  const certs = useAppStore((s) => s.certs);
  const [issueOpen, setIssueOpen] = useState(false);
  const [credential, setCredential] = useState<IssueCertResponse | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  useEffect(() => {
    void useAppStore.getState().loadCerts().catch(() => {});
  }, []);

  const refresh = async () => {
    setRefreshing(true);
    try {
      await useAppStore.getState().loadCerts();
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
  const cn = credential ? (certs.find((c) => c.serial === credential.serial)?.commonName || 'client') : 'client';
  const base = cn.replace(/[^A-Za-z0-9._-]+/g, '_') || 'client';

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-[12.5px] text-muted">
          控制面角色证书台账（共 {certs.length} 张）。证书内容只读展示，签发后不可编辑，仅可吊销。
        </p>
        <div className="flex items-center gap-2">
          <button type="button" className="icon-btn" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
            <IconRefresh size={16} className={refreshing ? 'animate-spin' : ''} />
          </button>
          <button type="button" className="btn btn-primary" onClick={() => setIssueOpen(true)}>
            <IconPlus size={14} />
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
                  <div className="mt-0.5 text-[11.5px] text-muted">
                    {c.role || '-'} · {c.domain || '-'}
                  </div>
                </div>
              ),
            },
            { label: '通用名', render: (c) => c.commonName || '-' },
            {
              label: '状态',
              render: (c) => {
                if (c.revokedAt) return <Badge tone="bad">已吊销</Badge>;
                if (c.expiresAt && new Date(c.expiresAt).getTime() < now) return <Badge tone="warn">已过期</Badge>;
                return <Badge tone="ok">生效中</Badge>;
              },
            },
            { label: '过期时间', render: (c) => <span className="text-[12px] text-muted">{fmtTime(c.expiresAt)}</span> },
            {
              label: '操作',
              headerClassName: 'text-right',
              className: 'text-right',
              render: (c) =>
                !c.revokedAt ? (
                  <div className="flex justify-end">
                    <button type="button" className="btn btn-sm btn-danger" onClick={() => void revoke(c)}>
                      吊销
                    </button>
                  </div>
                ) : (
                  <span className="text-[11.5px] text-muted">已吊销</span>
                ),
            },
          ]}
          rows={certs}
          rowKey={(c) => c.serial}
          empty={<EmptyState title="暂无角色证书" hint="通过 c2ctl 登录或在此页面签发 mTLS 角色证书。" />}
        />
      </div>

      {issueOpen ? (
        <CertIssueDialog onClose={() => setIssueOpen(false)} onIssued={(resp) => setCredential(resp)} />
      ) : null}
      {credential ? (
        <PemBlocksModal
          title="角色证书已签发"
          subtitle={`序列号 ${credential.serial || '-'} · 过期 ${fmtTime(credential.expiresAt)}`}
          blocks={[
            { name: `${base}.crt`, label: '角色证书（certificate_pem）', text: fromBase64Utf8(credential.certificatePem || '') },
            { name: `${base}.key`, label: '私钥（private_key_pem）', text: fromBase64Utf8(credential.privateKeyPem || '') },
            { name: 'control-ca.crt', label: '控制面 CA（ca_pem）', text: fromBase64Utf8(credential.caPem || '') },
          ]}
          onClose={() => setCredential(null)}
        />
      ) : null}
    </div>
  );
}

// --- view shell -------------------------------------------------------------

export function InfraView() {
  const tab = useAppStore((s) => s.infraTab);
  const setTab = useAppStore((s) => s.setInfraTab);
  const edgeCount = useAppStore((s) => s.edges.length);
  const profileCount = useAppStore((s) => s.profiles.length);
  const certCount = useAppStore((s) => s.certs.length);

  return (
    <div className="flex h-full flex-col overflow-hidden">
      <div className="flex flex-wrap items-end justify-between gap-3 px-6 pb-0 pt-5">
        <div className="pb-3">
          <h1 className="text-[17px] font-semibold tracking-tight">基础设施</h1>
          <p className="mt-0.5 text-[12.5px] text-muted">边缘节点、L1 塑形 Profile、角色证书与诊断中心</p>
        </div>
      </div>
      <div className="px-6">
        <Tabs
          tabs={[
            { key: 'edges' as const, label: '边缘节点', badge: edgeCount || undefined },
            { key: 'profiles' as const, label: '塑形 Profile', badge: profileCount || undefined },
            { key: 'certs' as const, label: '证书', badge: certCount || undefined },
            { key: 'diagnostics' as const, label: '诊断' },
          ]}
          value={tab}
          onChange={setTab}
        />
      </div>
      <div className="min-h-0 flex-1 overflow-auto px-6 pb-6 pt-4">
        {tab === 'edges' ? <EdgesTab /> : null}
        {tab === 'profiles' ? <ProfilesTab /> : null}
        {tab === 'certs' ? <CertsTab /> : null}
        {tab === 'diagnostics' ? <DiagnosticsPanel /> : null}
      </div>
    </div>
  );
}
