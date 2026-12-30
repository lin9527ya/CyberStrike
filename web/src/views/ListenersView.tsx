import { useEffect, useMemo, useState } from 'react';
import { rpc } from '../api/client';
import type { Listener, ShapingProfile } from '../api/types';
import { IconPencil, IconPlus, IconRefresh, IconSwap, IconTrash } from '../components/Icon';
import { Page, PageBody, PageHeader, SearchInput } from '../components/page';
import { Badge, CopyButton, DataTable, EmptyState, Field, Modal, StateBadge, Tabs } from '../components/ui';
import { fmtTime, shortId } from '../lib/format';
import { LISTENER_PROTOCOLS, joinListenerURL, listenerProtocolOf, normalizeListenerProtocol, splitListenerURL } from '../lib/listener';
import { useAppStore } from '../store';

function splitScopes(text: string): string[] {
  return text
    .split(/[\s,，]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function ListenerDialog({ listener, onClose }: { listener?: Listener; onClose: () => void }) {
  const editing = !!listener;
  const initial = splitListenerURL(listener?.url || 'http://127.0.0.1:8080');
  const [name, setName] = useState(listener?.name || '');
  const [protocol, setProtocol] = useState(initial.protocol);
  const [address, setAddress] = useState(initial.address);
  const [vrf, setVrf] = useState(listener?.vrfId || 'vrf-lab');
  const [scopes, setScopes] = useState((listener?.allowedCidrs || ['127.0.0.0/8']).join('\n'));
  const [preferOob, setPreferOob] = useState(!!listener?.preferOob);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const meta = LISTENER_PROTOCOLS.find((p) => p.value === protocol) || LISTENER_PROTOCOLS[0];

  const handleAddressChange = (value: string) => {
    const m = /^([a-z][a-z0-9+.-]*):\/\/(.*)$/i.exec(value.trim());
    if (m) {
      const scheme = m[1].toLowerCase();
      if (LISTENER_PROTOCOLS.some((p) => p.value === scheme)) {
        setProtocol(scheme);
        setAddress(m[2]);
        return;
      }
      if (scheme === 'dohs') {
        setProtocol('doh');
        setAddress(m[2]);
        return;
      }
    }
    setAddress(value);
  };

  const submit = async () => {
    const cleanScopes = splitScopes(scopes);
    const rawAddress = address.trim();
    if (!name.trim() || !rawAddress || (!editing && !vrf.trim()) || cleanScopes.length === 0) {
      setError('请填写名称、协议/上线地址、VRF 与至少一个 RoE CIDR');
      return;
    }
    if (rawAddress.includes('://')) {
      setError('上线地址只需填写 host:port（协议请在协议下拉框选择）');
      return;
    }
    const fullURL = joinListenerURL(protocol, rawAddress);
    setBusy(true);
    setError('');
    try {
      const store = useAppStore.getState();
      if (editing && listener) {
        await rpc('UpdateListener', {
          listener_id: listener.listenerId,
          name: name.trim(),
          url: fullURL,
          allowed_cidrs: cleanScopes,
          prefer_oob: preferOob,
        });
        store.toast('监听器已更新', 'ok');
      } else {
        const resp = await rpc<{ listener?: Listener }>('CreateListener', {
          name: name.trim(),
          url: fullURL,
          vrf_id: vrf.trim(),
          allowed_cidrs: cleanScopes,
          prefer_oob: preferOob,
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
      subtitle={
        editing
          ? '修改协议、上线地址与 RoE 范围；VRF 创建后不可修改'
          : '选择植入体上线协议并填写 Teamserver 或边缘网关地址'
      }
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
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <Field label="名称">
          <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="例如：lab-http" />
        </Field>
        <Field label="协议" hint={meta.hint}>
          <select
            className="select"
            value={protocol}
            onChange={(e) => setProtocol(normalizeListenerProtocol(e.target.value))}
          >
            {LISTENER_PROTOCOLS.map((p) => (
              <option key={p.value} value={p.value}>
                {p.label}
              </option>
            ))}
          </select>
        </Field>
        <Field
          label="上线地址"
          hint={
            meta.local
              ? '填写 host:port（也可粘贴完整 URL，协议会自动识别）。保存后 Teamserver 会立即绑定对应端口。'
              : '填写 host:port（也可粘贴完整 URL）。该协议需要边缘网关或反向代理终结 TLS，Teamserver 不直接绑定端口。'
          }
        >
          <input
            className="input font-mono text-[12px]"
            value={address}
            onChange={(e) => handleAddressChange(e.target.value)}
            placeholder={protocol === 'tcp' ? '127.0.0.1:7447' : '127.0.0.1:8080'}
          />
          <div className="mt-1.5 flex flex-wrap items-center gap-1 text-[11.5px] text-muted">
            <span>完整上线地址：</span>
            <code className="maskable font-mono text-[11.5px] text-text">
              {joinListenerURL(protocol, address.trim() || 'host:port')}
            </code>
          </div>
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
        <label className="flex items-start gap-2 text-[12.5px]">
          <input
            type="checkbox"
            className="mt-0.5"
            checked={preferOob}
            onChange={(e) => setPreferOob(e.target.checked)}
          />
          <span>
            偏好 OOB 大结果交接
            <span className="block text-[11.5px] text-muted">
              HTTP/HTTPS/WS/WSS/DoH 载体可用 /oob/ 上传；TCP 载体无 HTTP 数据面，不会触发 OOB。
            </span>
          </span>
        </label>
        {error ? <div className="whitespace-pre-wrap text-[12px] text-bad">{error}</div> : null}
      </form>
    </Modal>
  );
}

function ProtocolBadge({ listener }: { listener: Listener }) {
  const meta = listenerProtocolOf(listener);
  return (
    <div className="flex flex-col items-start gap-1">
      <Badge tone={meta.local ? 'accent' : 'warn'} title={meta.hint}>
        {meta.short}
      </Badge>
      {listener.preferOob ? (
        <Badge tone="ok" title="该监听器的大结果优先走 OOB 交接">
          OOB
        </Badge>
      ) : null}
    </div>
  );
}

function EndpointsMigrationDialog({ listener, onClose }: { listener: Listener; onClose: () => void }) {
  const [rows, setRows] = useState<{ uri: string; transport: string; priority: string }[]>([
    { uri: listener.url || '', transport: 'http', priority: '1' },
  ]);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const addRow = () => {
    setRows((prev) => [...prev, { uri: '', transport: 'http', priority: String(prev.length + 1) }]);
  };

  const updateRow = (idx: number, patch: Partial<{ uri: string; transport: string; priority: string }>) => {
    setRows((prev) => prev.map((r, i) => (i === idx ? { ...r, ...patch } : r)));
  };

  const removeRow = (idx: number) => {
    setRows((prev) => prev.filter((_, i) => i !== idx));
  };

  const submit = async () => {
    const clean = rows
      .map((r) => ({
        uri: r.uri.trim(),
        transport: r.transport.trim() || 'http',
        priority: Number(r.priority) || 1,
      }))
      .filter((r) => r.uri);
    if (clean.length === 0) {
      setError('请至少填写一个有效端点 URI');
      return;
    }
    setBusy(true);
    setError('');
    try {
      const resp = await rpc<{ generation?: number }>('SetListenerEndpoints', {
        listener_id: listener.listenerId,
        endpoints: clean,
      });
      useAppStore
        .getState()
        .toast(
          `已向监听器「${listener.name}」发布端点迁移（代次 #${resp.generation ?? 1}），存量会话将在下次心跳同步切换`,
          'ok',
        );
      onClose();
    } catch (err) {
      setError((err as Error).message || String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title="端点热迁移（SetListenerEndpoints）"
      subtitle={`${listener.name} · ${listener.listenerId} · 用于 L2 边缘失陷后将存量会话无感切换至备用边缘地址`}
      onClose={onClose}
      size="lg"
      footer={
        <>
          <button type="button" className="btn btn-sm" onClick={addRow}>
            <IconPlus size={12} />
            添加备用端点
          </button>
          <div className="flex-1" />
          <button type="button" className="btn" onClick={onClose}>
            取消
          </button>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void submit()}>
            {busy ? '发布中…' : '发布端点迁移'}
          </button>
        </>
      }
    >
      <div className="space-y-2.5">
        <p className="text-[12px] text-muted">
          优先级数字越小越优先（1 为主端点，2/3 为备用回退端点）。发布后会向归属该监听器的在线植入体下发 UpdateEndpoints 帧。
        </p>
        {rows.map((r, i) => (
          <div key={i} className="grid grid-cols-[1fr_92px_72px_auto] items-center gap-2">
            <input
              className="input font-mono text-[12px]"
              placeholder="https://edge-backup.example.test:443"
              value={r.uri}
              onChange={(e) => updateRow(i, { uri: e.target.value })}
            />
            <select
              className="select !text-[12px]"
              value={r.transport}
              onChange={(e) => updateRow(i, { transport: e.target.value })}
            >
              <option value="http">http(s)</option>
              <option value="ws">ws</option>
              <option value="doh">doh</option>
            </select>
            <input
              className="input text-center font-mono text-[12px]"
              type="number"
              min={1}
              value={r.priority}
              onChange={(e) => updateRow(i, { priority: e.target.value })}
              title="优先级（数字越小越优先）"
            />
            <button
              type="button"
              className="btn btn-sm btn-danger"
              disabled={rows.length <= 1}
              onClick={() => removeRow(i)}
            >
              移除
            </button>
          </div>
        ))}
        {error ? <div className="whitespace-pre-wrap text-[12px] text-bad">{error}</div> : null}
      </div>
    </Modal>
  );
}

// --- shaping profiles (unified under Listeners) -----------------------------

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

  const dryRun = (() => {
    const raw = specJson.trim();
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      const host = Array.isArray(parsed.hosts) && typeof parsed.hosts[0] === 'string' ? parsed.hosts[0] : 'cdn.example.test';
      const path = Array.isArray(parsed.paths) && typeof parsed.paths[0] === 'string' ? parsed.paths[0] : '/api/v1/telemetry';
      // Deterministic synthetic payload preview + Shannon entropy gauge.
      const sample = `POST ${path} HTTP/1.1\r\nHost: ${host}\r\nContent-Type: application/json\r\nX-Client-Trace: ${'a1b2c3d4e5f6'.repeat(3)}\r\nContent-Length: 96\r\n\r\n{"v":1,"seq":1024,"ts":1735440000,"pad":"${'x9k2m7q1p4w8'.repeat(4)}"}`;
      const counts = new Map<string, number>();
      for (const ch of sample) counts.set(ch, (counts.get(ch) || 0) + 1);
      let ent = 0;
      for (const c of counts.values()) {
        const p = c / sample.length;
        ent -= p * Math.log2(p);
      }
      const keys = Object.keys(parsed);
      const issues: string[] = [];
      if (Array.isArray(parsed.hosts) && (parsed.hosts as unknown[]).length === 0) issues.push('hosts 为空');
      if (Array.isArray(parsed.paths) && (parsed.paths as unknown[]).length === 0) issues.push('paths 为空');
      if (path.length > 1024) issues.push('路径超过代理常见 1KB 限制');
      return { host, path, sample, entropy: ent, keys, issues };
    } catch {
      return null;
    }
  })();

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
        className="space-y-3"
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
        <div className="grid gap-3 sm:grid-cols-[1fr_110px]">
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
        <label className="flex items-center gap-2 text-[12.5px]">
          <input type="checkbox" checked={active} onChange={(e) => setActive(e.target.checked)} />
          发布后立即启用（active）
        </label>
        {dryRun ? (
          <div className="space-y-2 rounded border border-line bg-panel-2/60 p-3 text-[12px]">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-semibold text-text">Dry-Run 模拟报文预览</span>
              <Badge tone={dryRun.entropy < 5.8 ? 'ok' : dryRun.entropy < 6.8 ? 'warn' : 'bad'}>
                香农熵 {dryRun.entropy.toFixed(2)} bits/byte
              </Badge>
            </div>
            <pre className="code-pre max-h-36 !text-[11px]">{dryRun.sample}</pre>
            <div className="text-[11.5px] text-muted">
              字段：{dryRun.keys.join(', ') || '（无）'}
              {dryRun.issues.length ? ` · 告警：${dryRun.issues.join('；')}` : ' · 静态门禁预检无异常'}
            </div>
          </div>
        ) : null}
        {error ? <div className="whitespace-pre-wrap text-[12px] text-bad">{error}</div> : null}
      </form>
    </Modal>
  );
}

function ProfilesPanel() {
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
        <label className="flex items-center gap-2 text-[12px] text-muted">
          <span>按监听器筛选</span>
          <select
            className="input !h-7 !w-64 !py-0.5 !text-[12px]"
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
        <div className="flex items-center gap-1.5">
          <button type="button" className="icon-btn" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
            <IconRefresh size={15} className={refreshing ? 'animate-spin' : ''} />
          </button>
          <button type="button" className="btn btn-primary btn-sm" onClick={() => setDialog({})}>
            <IconPlus size={13} />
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
                  <code className="font-mono text-[12px] font-medium">{p.profileId}</code>
                  <span className="ml-1.5 text-[11px] text-muted">v{p.version}</span>
                  <div className="text-[11px] text-muted">监听器 {listenerName(p.listenerId)}</div>
                </div>
              ),
            },
            {
              label: '状态',
              render: (p) => (p.active ? <Badge tone="ok">生效中</Badge> : <Badge>已停用</Badge>),
            },
            { label: '更新时间', render: (p) => <span className="text-[11.5px] text-muted">{fmtTime(p.updatedAt)}</span> },
            {
              label: 'Spec',
              render: (p) => (
                <div className="flex max-w-[340px] items-center gap-1">
                  <code className="maskable truncate font-mono text-[11px] text-muted" title={p.specJson || ''}>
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
                  <button type="button" className="btn btn-xs" onClick={() => void toggleActive(p)}>
                    {p.active ? '停用' : '启用'}
                  </button>
                  <button type="button" className="btn btn-xs" onClick={() => setDialog({ profile: p })}>
                    <IconPencil size={12} />
                    编辑
                  </button>
                  <button type="button" className="btn btn-xs btn-danger" onClick={() => void remove(p)}>
                    <IconTrash size={12} />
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
                <button type="button" className="btn btn-primary btn-sm" onClick={() => setDialog({})}>
                  <IconPlus size={13} />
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

export function ListenersView() {
  const tab = useAppStore((s) => s.listenerTab);
  const setTab = useAppStore((s) => s.setListenerTab);
  const listeners = useAppStore((s) => s.listeners);
  const profiles = useAppStore((s) => s.profiles);
  const [query, setQuery] = useState('');
  const [dialog, setDialog] = useState<{ listener?: Listener } | null>(null);
  const [migrateTarget, setMigrateTarget] = useState<Listener | null>(null);
  const [loading, setLoading] = useState(false);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return listeners;
    return listeners.filter((l) =>
      [l.name, l.listenerId, l.kind, l.url, l.vrfId, l.status, ...(l.allowedCidrs || [])]
        .join(' ')
        .toLowerCase()
        .includes(q),
    );
  }, [listeners, query]);

  const roeCidrs = useMemo(() => new Set(listeners.flatMap((l) => l.allowedCidrs || [])), [listeners]);

  const refresh = async () => {
    setLoading(true);
    try {
      await Promise.all([useAppStore.getState().loadListeners(), useAppStore.getState().loadProfiles()]);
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
    <Page>
      <PageHeader
        title="监听器"
        subtitle={`${listeners.length} 个监听器 · ${roeCidrs.size} 个 RoE 允许范围 · 接入与流量塑形`}
        actions={
          tab === 'listeners' ? (
            <>
              <SearchInput className="w-48" value={query} onChange={setQuery} placeholder="搜索名称 / URL / VRF" />
              <button type="button" className="icon-btn" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
                <IconRefresh size={15} className={loading ? 'animate-spin' : ''} />
              </button>
              <button type="button" className="btn btn-primary btn-sm" onClick={() => setDialog({})}>
                <IconPlus size={13} />
                新建监听器
              </button>
            </>
          ) : undefined
        }
        tabs={
          <Tabs
            tabs={[
              { key: 'listeners' as const, label: '监听器', badge: listeners.length || undefined },
              { key: 'profiles' as const, label: '流量塑形 Profile', badge: profiles.length || undefined },
            ]}
            value={tab}
            onChange={setTab}
          />
        }
      />

      <PageBody>
        {tab === 'listeners' ? (
          <div className="card overflow-hidden">
            <DataTable<Listener>
              columns={[
                {
                  label: '名称',
                  render: (l) => (
                    <div className="min-w-0">
                      <div className="font-medium">{l.name}</div>
                      <div className="flex items-center gap-1 font-mono text-[11px] text-muted">
                        {shortId(l.listenerId, 12)}
                        <CopyButton text={l.listenerId} title="复制监听器 ID" />
                      </div>
                    </div>
                  ),
                },
                { label: '协议', render: (l) => <ProtocolBadge listener={l} /> },
                {
                  label: '上线地址',
                  render: (l) => <code className="maskable font-mono text-[12px]">{l.url}</code>,
                },
                { label: 'VRF', render: (l) => l.vrfId || '-' },
                {
                  label: 'RoE 范围',
                  render: (l) => (
                    <div className="maskable flex max-w-[300px] flex-wrap gap-1">
                      {(l.allowedCidrs || []).map((cidr) => (
                        <code key={cidr} className="rounded bg-panel-2 px-1.5 py-0.5 font-mono text-[11px] text-muted">
                          {cidr}
                        </code>
                      ))}
                    </div>
                  ),
                },
                { label: '状态', render: (l) => <StateBadge value={l.status || 'ACTIVE'} /> },
                { label: '创建时间', render: (l) => <span className="text-[11.5px] text-muted">{fmtTime(l.createdAt)}</span> },
                {
                  label: '操作',
                  headerClassName: 'text-right',
                  className: 'text-right',
                  render: (l) => (
                    <div className="flex justify-end gap-1">
                      <button type="button" className="btn btn-xs" onClick={() => setDialog({ listener: l })}>
                        <IconPencil size={12} />
                        编辑
                      </button>
                      <button
                        type="button"
                        className="btn btn-xs"
                        title="发布主备端点切换（SetListenerEndpoints）"
                        onClick={() => setMigrateTarget(l)}
                      >
                        <IconSwap size={12} />
                        端点迁移
                      </button>
                      <button
                        type="button"
                        className="btn btn-xs"
                        onClick={() => {
                          const store = useAppStore.getState();
                          store.setView('payloads');
                          store.setBuildListenerId(l.listenerId);
                        }}
                      >
                        用于载荷
                      </button>
                      <button type="button" className="btn btn-xs btn-danger" onClick={() => void remove(l)}>
                        <IconTrash size={12} />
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
                      <button type="button" className="btn btn-primary btn-sm" onClick={() => setDialog({})}>
                        <IconPlus size={13} />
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
        ) : (
          <ProfilesPanel />
        )}
      </PageBody>

      {dialog ? <ListenerDialog listener={dialog.listener} onClose={() => setDialog(null)} /> : null}
      {migrateTarget ? <EndpointsMigrationDialog listener={migrateTarget} onClose={() => setMigrateTarget(null)} /> : null}
    </Page>
  );
}
