import { useEffect, useState } from 'react';
import { webApi } from '../api/client';
import type { CapabilityInfo, FootprintRecord, PayloadRecord } from '../api/types';
import { IconCopy, IconDownload, IconEye, IconKey, IconLock, IconPlay, IconRefresh, IconTrash, IconX } from '../components/Icon';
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

interface PlaybookInfo {
  id: string;
  name: string;
  description?: string;
  errorPolicy?: string;
  maxNoiseTier?: number;
  nodes?: { id: string; capabilityId: string; label?: string; kind?: string; condition?: string; delayMs?: number }[];
}

function CapabilitiesTab() {
  const capabilities = useAppStore((s) => s.capabilities);
  const sessions = useAppStore((s) => s.sessions);
  const selectedSessionId = useAppStore((s) => s.selectedSessionId);
  const openRunCapability = useAppStore((s) => s.openRunCapability);
  const [refreshing, setRefreshing] = useState(false);
  const [playbooks, setPlaybooks] = useState<PlaybookInfo[]>([]);
  const [targetSessionId, setTargetSessionId] = useState(selectedSessionId);
  const [portTarget, setPortTarget] = useState('');
  const [runningBook, setRunningBook] = useState('');

  useEffect(() => {
    if (!targetSessionId && selectedSessionId) setTargetSessionId(selectedSessionId);
  }, [selectedSessionId, targetSessionId]);

  const loadPlaybooks = async () => {
    try {
      const resp = await webApi<{ playbooks?: PlaybookInfo[] }>('/api/web/playbook');
      setPlaybooks(resp.playbooks || []);
    } catch {
      // silently keep previous list
    }
  };

  useEffect(() => {
    void loadPlaybooks();
  }, []);

  const refresh = async () => {
    setRefreshing(true);
    try {
      await Promise.all([useAppStore.getState().loadCapabilities(), loadPlaybooks()]);
    } catch (err) {
      useAppStore.getState().toast(`刷新能力失败：${(err as Error).message}`, 'error');
    } finally {
      setRefreshing(false);
    }
  };

  const runPlaybook = async (pb: PlaybookInfo) => {
    const sid = targetSessionId || selectedSessionId || sessions[0]?.sessionId || '';
    if (!sid) {
      useAppStore.getState().toast('请先选择或上线一个目标会话', 'error');
      return;
    }
    const body: Record<string, unknown> = { playbookId: pb.id, sessionId: sid };
    if (pb.id === 'port-probe') {
      let target = portTarget.trim();
      if (!target) {
        const ans = await useAppStore.getState().prompt({
          title: '定向端口探测',
          message: '请输入目标 host:port（如 127.0.0.1:22）',
          fields: [{ name: 'target', label: '目标 host:port', placeholder: '127.0.0.1:22', value: '127.0.0.1:22' }],
          confirmLabel: '执行探测',
        });
        target = String(ans?.target || '').trim();
        if (!target) return;
      }
      body.params = { port_check: { target, timeout_ms: 1000 } };
    }
    const ok = await useAppStore.getState().confirm({
      title: `执行 Playbook：${pb.name}`,
      message: `将在会话 ${sessionHostOf(sessions, sid)} 上按确定性拓扑顺序提交 ${pb.nodes?.length || 0} 步能力（仍受 RoE/OPSEC 与任务账本约束）。`,
      confirmLabel: '提交执行',
    });
    if (!ok) return;
    setRunningBook(pb.id);
    try {
      const resp = await webApi<{
        run?: { submitted?: number; completed?: number; failed?: number; order?: string[]; traceId?: string };
      }>('/api/web/playbook', { method: 'POST', body });
      const r = resp.run || {};
      const ctrl = r.completed ? ` / 完成 ${r.completed} 个控制节点` : '';
      useAppStore.getState().toast(
        `Playbook ${pb.id} 已提交 ${r.submitted ?? 0} 步${ctrl}（失败 ${r.failed ?? 0}）`,
        (r.failed ?? 0) > 0 ? 'info' : 'ok',
      );
      void useAppStore.getState().loadTasks().catch(() => {});
    } catch (err) {
      useAppStore.getState().toast(`Playbook 执行失败：${(err as Error).message}`, 'error');
    } finally {
      setRunningBook('');
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-2">
        <p className="text-[12px] text-muted">能力契约来自 Teamserver 注册表；「运行」会在当前会话提交任务并预填参数模板。</p>
        <button type="button" className="icon-btn" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
          <IconRefresh size={15} className={refreshing ? 'animate-spin' : ''} />
        </button>
      </div>
      {playbooks.length > 0 ? (
        <div className="card p-3">
          <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
            <div className="text-[12.5px] font-medium text-text">确定性 Playbook DAG（零 LLM 编排）</div>
            <div className="flex items-center gap-2">
              <select
                className="input !h-7 !w-[240px] text-[12px]"
                value={targetSessionId}
                onChange={(e) => setTargetSessionId(e.target.value)}
                aria-label="Playbook 目标会话"
              >
                <option value="">选择目标会话…</option>
                {sessions.map((s) => (
                  <option key={s.sessionId} value={s.sessionId}>
                    {s.hostname || s.sessionId.slice(-8)} · {s.username || '-'}
                  </option>
                ))}
              </select>
              <input
                className="input !h-7 !w-[150px] font-mono text-[12px]"
                placeholder="port-probe 目标"
                value={portTarget}
                onChange={(e) => setPortTarget(e.target.value)}
              />
            </div>
          </div>
          <div className="grid grid-cols-1 gap-2 md:grid-cols-3">
            {playbooks.map((pb) => (
              <button
                key={pb.id}
                type="button"
                disabled={!!runningBook}
                className="rounded-md border border-line bg-panel-2/50 p-2.5 text-left transition-colors hover:border-accent hover:bg-accent-soft/30 disabled:opacity-50"
                onClick={() => void runPlaybook(pb)}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[12.5px] font-medium text-text">{pb.name}</span>
                  <code className="font-mono text-[11px] text-accent">{pb.id}</code>
                </div>
                <div className="mt-1 text-[11.5px] text-muted">{pb.description || '-'}</div>
                <div className="mt-1.5 flex flex-wrap items-center gap-1 font-mono text-[10.5px] text-muted">
                  {(pb.nodes || []).map((n, idx) => {
                    const label = n.kind === 'condition'
                      ? `条件 ${(n.condition || '').slice(0, 22)}${(n.condition || '').length > 22 ? '…' : ''}`
                      : n.kind === 'delay'
                        ? `延迟 ${n.delayMs ?? 0}ms`
                        : n.capabilityId;
                    return (
                      <span key={n.id} title={n.condition || n.capabilityId} className="max-w-[190px] truncate rounded bg-panel px-1.5 py-px border border-line-soft">
                        {idx + 1}.{label}
                      </span>
                    );
                  })}
                </div>
              </button>
            ))}
          </div>
        </div>
      ) : null}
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

interface VaultCredential {
  credentialId: string;
  name: string;
  kind: string;
  username?: string;
  target?: string;
  metadataJson?: string;
  createdBy?: string;
  createdAt?: number;
  updatedAt?: number;
}

function CredentialsTab() {
  const sessions = useAppStore((s) => s.sessions);
  const tasks = useAppStore((s) => s.tasks);
  const selectedSessionId = useAppStore((s) => s.selectedSessionId);
  const authMode = useAppStore((s) => s.authMode);
  const [targetId, setTargetId] = useState(selectedSessionId);
  const [busyCap, setBusyCap] = useState('');

  // Encrypted credential vault (DEK-sealed server side + second unlock).
  const [creds, setCreds] = useState<VaultCredential[]>([]);
  const [vaultBusy, setVaultBusy] = useState(false);
  const [unlockInput, setUnlockInput] = useState('');
  const [unlockToken, setUnlockToken] = useState('');
  const [unlockExp, setUnlockExp] = useState(0);
  const [nowMs, setNowMs] = useState(Date.now());
  const [revealed, setRevealed] = useState<Record<string, { secret: string; notes?: string; hideAt: number }>>({});
  const [showForm, setShowForm] = useState(false);
  const [form, setForm] = useState({ name: '', kind: 'password', username: '', target: '', secret: '', notes: '' });
  const [formBusy, setFormBusy] = useState(false);

  const loadCreds = async () => {
    try {
      const resp = await webApi<{ credentials?: VaultCredential[] }>('/api/web/vault/credentials');
      setCreds(resp.credentials || []);
    } catch (err) {
      useAppStore.getState().toast(`读取凭据金库失败：${(err as Error).message}`, 'error');
    }
  };

  useEffect(() => {
    void loadCreds();
  }, []);

  useEffect(() => {
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  useEffect(() => {
    if (unlockToken && unlockExp <= nowMs) {
      setUnlockToken('');
      setRevealed({});
      useAppStore.getState().toast('凭据金库解锁已过期，已自动上锁', 'info');
    }
  }, [unlockExp, nowMs, unlockToken]);

  useEffect(() => {
    const overdue = Object.entries(revealed).filter(([, v]) => v.hideAt <= nowMs);
    if (!overdue.length) return;
    setRevealed((prev) => {
      const next = { ...prev };
      for (const [id] of overdue) delete next[id];
      return next;
    });
  }, [nowMs, revealed]);

  const unlocked = !!unlockToken && unlockExp > nowMs;
  const unlockRemain = unlocked ? Math.max(0, Math.ceil((unlockExp - nowMs) / 1000)) : 0;

  const unlockVault = async () => {
    if (authMode !== 'mtls' && !unlockInput.trim()) {
      useAppStore.getState().toast('请输入操作员令牌完成二次解锁', 'error');
      return;
    }
    setVaultBusy(true);
    try {
      const body = authMode === 'mtls' ? { confirm: 'UNLOCK' } : { token: unlockInput.trim() };
      const resp = await webApi<{ unlockToken: string; expiresAt: number }>('/api/web/vault/unlock', {
        method: 'POST',
        body,
      });
      setUnlockToken(resp.unlockToken);
      setUnlockExp(resp.expiresAt);
      setNowMs(Date.now());
      setUnlockInput('');
      useAppStore.getState().toast('凭据金库已解锁（5 分钟内有效）', 'ok');
    } catch (err) {
      useAppStore.getState().toast(`解锁失败：${(err as Error).message}`, 'error');
    } finally {
      setVaultBusy(false);
    }
  };

  const lockVault = async () => {
    try {
      await webApi('/api/web/vault/lock', { method: 'POST', body: {} });
    } catch {
      // local lock still applies
    }
    setUnlockToken('');
    setUnlockExp(0);
    setRevealed({});
    useAppStore.getState().toast('凭据金库已上锁', 'info');
  };

  const createCredential = async () => {
    if (!form.name.trim() || !form.secret) {
      useAppStore.getState().toast('名称与密文必填', 'error');
      return;
    }
    setFormBusy(true);
    try {
      await webApi('/api/web/vault/credentials', {
        method: 'POST',
        body: {
          name: form.name.trim(),
          kind: form.kind,
          username: form.username.trim(),
          target: form.target.trim(),
          secret: form.secret,
          notes: form.notes.trim(),
        },
      });
      setForm({ name: '', kind: 'password', username: '', target: '', secret: '', notes: '' });
      setShowForm(false);
      useAppStore.getState().toast('凭据已加密入库', 'ok');
      await loadCreds();
    } catch (err) {
      useAppStore.getState().toast(`保存凭据失败：${(err as Error).message}`, 'error');
    } finally {
      setFormBusy(false);
    }
  };

  const revealCredential = async (cred: VaultCredential) => {
    if (!unlocked) {
      useAppStore.getState().toast('请先二次解锁凭据金库', 'error');
      return;
    }
    try {
      const resp = await webApi<{ secret: string; notes?: string }>(
        `/api/web/vault/credentials/${encodeURIComponent(cred.credentialId)}/reveal`,
        { method: 'POST', headers: { 'X-Vault-Unlock': unlockToken } },
      );
      setRevealed((prev) => ({
        ...prev,
        [cred.credentialId]: { secret: resp.secret, notes: resp.notes, hideAt: Date.now() + 30_000 },
      }));
    } catch (err) {
      useAppStore.getState().toast(`获取凭据失败：${(err as Error).message}`, 'error');
    }
  };

  const copySecret = async (credID: string, secret: string) => {
    try {
      if (!navigator.clipboard?.writeText) throw new Error('浏览器不支持剪贴板');
      await navigator.clipboard.writeText(secret);
      useAppStore.getState().toast('已复制密文；30 秒后自动覆写剪贴板并隐藏', 'ok');
      window.setTimeout(() => {
        void navigator.clipboard?.writeText('').catch(() => {});
        setRevealed((prev) => {
          if (!prev[credID]) return prev;
          const next = { ...prev };
          delete next[credID];
          return next;
        });
        useAppStore.getState().toast('剪贴板已覆写，凭据显示已隐藏', 'info');
      }, 30_000);
    } catch (err) {
      useAppStore.getState().toast(`复制失败：${(err as Error).message}`, 'error');
    }
  };

  const deleteCredential = async (cred: VaultCredential) => {
    const ok = await useAppStore.getState().confirm({
      title: `删除凭据：${cred.name}`,
      message: '将永久删除该凭据的加密密文与元数据（审计日志保留事件，不含密文）。',
      confirmLabel: '删除凭据',
      danger: true,
    });
    if (!ok) return;
    try {
      await webApi(`/api/web/vault/credentials/${encodeURIComponent(cred.credentialId)}`, { method: 'DELETE' });
      setRevealed((prev) => {
        const next = { ...prev };
        delete next[cred.credentialId];
        return next;
      });
      useAppStore.getState().toast('凭据已删除', 'ok');
      await loadCreds();
    } catch (err) {
      useAppStore.getState().toast(`删除失败：${(err as Error).message}`, 'error');
    }
  };

  useEffect(() => {
    if (!targetId && selectedSessionId) setTargetId(selectedSessionId);
  }, [selectedSessionId, targetId]);

  const session = sessions.find((s) => s.sessionId === targetId) || null;
  const related = tasks
    .filter(
      (t) =>
        (!targetId || t.sessionId === targetId) &&
        ['linux.cred_enum', 'linux.reg', 'linux.cron', 'linux.users'].includes(t.capabilityId || ''),
    )
    .slice(0, 20);

  const runCred = async (capabilityId: string) => {
    if (!targetId) {
      useAppStore.getState().toast('请先选择目标会话', 'error');
      return;
    }
    setBusyCap(capabilityId);
    try {
      await useAppStore.getState().runQuickCapability(targetId, capabilityId);
    } finally {
      setBusyCap('');
    }
  };

  const actions: { id: string; label: string; hint: string; danger?: boolean }[] = [
    { id: 'linux.cred_enum', label: '凭据线索枚举', hint: 'L2 · 只读本地配置与历史文件（结果脱敏、禁 AI）', danger: true },
    { id: 'linux.cron', label: '持久化项枚举', hint: 'L1 · cron / systemd / init.d / 计划任务' },
    { id: 'linux.reg', label: '注册表/启动项枚举', hint: 'L1 · Windows 注册表 Run/服务键或 Linux 启动项' },
    { id: 'linux.users', label: '本地账户枚举', hint: 'L1 · /etc/passwd 或本机用户列表' },
  ];

  return (
    <div className="space-y-3">
      <div className="card p-3">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <IconKey size={15} className="text-accent" />
            <span className="text-[13px] font-medium text-text">加密凭据金库</span>
            <Badge tone={unlocked ? 'ok' : 'neutral'}>
              {unlocked ? `已解锁 · ${unlockRemain}s` : '已上锁'}
            </Badge>
            <span className="text-[11.5px] text-muted">密文以 DEK 密封存储，仅元数据可列出</span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <button type="button" className="btn btn-xs" onClick={() => setShowForm((v) => !v)}>
              {showForm ? <IconX size={12} /> : <IconLock size={12} />}
              {showForm ? '收起' : '登记凭据'}
            </button>
            <button type="button" className="btn btn-xs" onClick={() => void loadCreds()}>
              <IconRefresh size={12} />
              刷新
            </button>
            {unlocked ? (
              <button type="button" className="btn btn-xs" onClick={() => void lockVault()}>
                <IconLock size={12} />
                立即上锁
              </button>
            ) : null}
          </div>
        </div>
        {!unlocked ? (
          <div className="flex flex-wrap items-center gap-2 rounded-md border border-line bg-panel-2/50 p-2">
            {authMode === 'mtls' ? (
              <span className="text-[12px] text-muted">
                mTLS 严格模式：证书逐请求校验后，请确认二次解锁（输入确认口令或直接解锁）。
              </span>
            ) : (
              <input
                type="password"
                autoComplete="off"
                className="input !h-7 !w-[280px] max-w-full text-[12px]"
                placeholder="重新输入操作员令牌完成二次解锁"
                value={unlockInput}
                onChange={(e) => setUnlockInput(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void unlockVault();
                }}
              />
            )}
            <button type="button" className="btn btn-primary btn-xs" disabled={vaultBusy} onClick={() => void unlockVault()}>
              {vaultBusy ? '解锁中…' : '二次解锁'}
            </button>
            <span className="text-[11px] text-muted">解锁令牌 5 分钟有效；查看密文需再次确认，显示/剪贴板 30 秒后自动清除。</span>
          </div>
        ) : (
          <div className="text-[11.5px] text-muted">
            金库已解锁（剩余 {unlockRemain}s）。查看密文默认遮罩，显示后 30 秒自动隐藏；复制后 30 秒自动覆写剪贴板。
          </div>
        )}
        {showForm ? (
          <div className="mt-2 grid gap-2 rounded-md border border-line bg-panel-2/40 p-2 sm:grid-cols-2 lg:grid-cols-3">
            <input className="input !h-7 text-[12px]" placeholder="名称（必填）" value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })} />
            <select className="input !h-7 text-[12px]" value={form.kind}
              onChange={(e) => setForm({ ...form, kind: e.target.value })}>
              <option value="password">password</option>
              <option value="ntlm_hash">ntlm_hash</option>
              <option value="ssh_key">ssh_key</option>
              <option value="api_token">api_token</option>
              <option value="cloud_key">cloud_key</option>
              <option value="api_key">api_key</option>
              <option value="other">other</option>
            </select>
            <input className="input !h-7 text-[12px]" placeholder="用户名" value={form.username}
              onChange={(e) => setForm({ ...form, username: e.target.value })} />
            <input className="input !h-7 text-[12px]" placeholder="目标（主机/服务）" value={form.target}
              onChange={(e) => setForm({ ...form, target: e.target.value })} />
            <textarea className="textarea text-[12px] sm:col-span-2 lg:col-span-2" rows={2} placeholder="密文（必填，加密存储，不回显）"
              value={form.secret} onChange={(e) => setForm({ ...form, secret: e.target.value })} />
            <input className="input !h-7 text-[12px] sm:col-span-2 lg:col-span-3" placeholder="备注（可选，随密文加密）" value={form.notes}
              onChange={(e) => setForm({ ...form, notes: e.target.value })} />
            <div className="flex items-center gap-1.5 sm:col-span-2 lg:col-span-3">
              <button type="button" className="btn btn-primary btn-xs" disabled={formBusy} onClick={() => void createCredential()}>
                {formBusy ? '加密保存中…' : '加密保存凭据'}
              </button>
              <span className="text-[11px] text-muted">密文不会写入审计、事件或列表接口。</span>
            </div>
          </div>
        ) : null}
        <div className="mt-2 overflow-hidden rounded-md border border-line-soft">
          <DataTable<VaultCredential>
            columns={[
              {
                label: '凭据',
                render: (c) => (
                  <div className="min-w-0">
                    <div className="text-[12px] font-medium">{c.name}</div>
                    <div className="font-mono text-[11px] text-muted">{c.credentialId}</div>
                  </div>
                ),
              },
              { label: '类型', render: (c) => <code className="font-mono text-[11px]">{c.kind}</code> },
              {
                label: '身份 / 目标',
                render: (c) => (
                  <div className="text-[11.5px]">
                    <div>{c.username || '-'}</div>
                    <div className="text-muted">{c.target || '-'}</div>
                  </div>
                ),
              },
              {
                label: '密文',
                render: (c) => {
                  const entry = revealed[c.credentialId];
                  if (!entry) return <span className="font-mono text-[11.5px] text-muted">••••••••••••（已加密）</span>;
                  return (
                    <div className="max-w-[320px]">
                      <code className="break-all font-mono text-[11.5px] text-warn">{entry.secret}</code>
                      {entry.notes ? <div className="mt-0.5 text-[11px] text-muted">{entry.notes}</div> : null}
                    </div>
                  );
                },
              },
              {
                label: '操作',
                headerClassName: 'text-right',
                className: 'text-right',
                render: (c) => {
                  const entry = revealed[c.credentialId];
                  return (
                    <div className="flex justify-end gap-1">
                      {entry ? (
                        <>
                          <button type="button" className="btn btn-xs" title="复制密文，30 秒后覆写剪贴板" onClick={() => void copySecret(c.credentialId, entry.secret)}>
                            <IconCopy size={11} />
                            复制
                          </button>
                          <button type="button" className="btn btn-xs" onClick={() => setRevealed((prev) => {
                            const next = { ...prev };
                            delete next[c.credentialId];
                            return next;
                          })}>
                            隐藏
                          </button>
                        </>
                      ) : (
                        <button type="button" className="btn btn-xs" disabled={!unlocked} onClick={() => void revealCredential(c)}>
                          <IconEye size={11} />
                          查看密文
                        </button>
                      )}
                      <button type="button" className="btn btn-xs btn-danger" onClick={() => void deleteCredential(c)}>
                        <IconTrash size={11} />
                      </button>
                    </div>
                  );
                },
              },
            ]}
            rows={creds}
            rowKey={(c) => c.credentialId}
            empty={<EmptyState title="凭据金库为空" hint="登记凭据后密文经 DEK 密封保存；需二次解锁并再次确认才能查看或复制。" />}
          />
        </div>
      </div>

      <div className="flex flex-wrap items-end justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <label className="text-[12px] text-muted" htmlFor="cred-session-select">
            目标会话
          </label>
          <select
            id="cred-session-select"
            className="input !h-7 !w-[280px] text-[12px]"
            value={targetId}
            onChange={(e) => setTargetId(e.target.value)}
          >
            <option value="">选择在线会话…</option>
            {sessions.map((s) => (
              <option key={s.sessionId} value={s.sessionId}>
                {s.hostname || s.sessionId.slice(-8)} · {s.username || '-'} · {s.state}
              </option>
            ))}
          </select>
          {session ? (
            <span className="font-mono text-[11px] text-muted">
              {shortId(session.sessionId, 14)} · {session.osBuild || '-'}
            </span>
          ) : null}
        </div>
        <span className="text-[11.5px] text-muted">
          输出仅保留路径/来源与摘要，不回显明文密钥；详情可在任务抽屉与产物检查中查看。
        </span>
      </div>

      <div className="grid grid-cols-1 gap-2 md:grid-cols-2 xl:grid-cols-4">
        {actions.map((a) => (
          <button
            key={a.id}
            type="button"
            className={`card flex flex-col items-start gap-1 p-3 text-left transition-colors hover:border-accent ${a.danger ? 'border-bad/40' : ''}`}
            disabled={!targetId || !!busyCap}
            onClick={() => void runCred(a.id)}
          >
            <div className="flex w-full items-center justify-between gap-2">
              <span className="text-[13px] font-medium text-text">{a.label}</span>
              <IconPlay size={12} className={busyCap === a.id ? 'animate-pulse text-accent' : 'text-accent'} />
            </div>
            <code className="font-mono text-[11px] text-accent">{a.id}</code>
            <span className="text-[11.5px] text-muted">{a.hint}</span>
          </button>
        ))}
      </div>

      <div className="card overflow-hidden">
        <div className="flex items-center justify-between border-b border-line bg-panel-2/60 px-3 py-2 text-[12px] text-muted">
          <span>最近凭据 / 持久化枚举任务{targetId ? `（${related.length}）` : '（全部会话）'}</span>
          <button type="button" className="btn btn-xs" onClick={() => void useAppStore.getState().loadTasks()}>
            <IconRefresh size={12} />
            刷新任务
          </button>
        </div>
        <DataTable
          columns={[
            {
              label: '能力',
              render: (t) => (
                <div>
                  <code className="font-mono text-[12px]">{t.capabilityId}</code>
                  <div className="font-mono text-[11px] text-muted">{shortId(t.taskId, 14)}</div>
                </div>
              ),
            },
            {
              label: '会话',
              render: (t) => (
                <span className="text-[12px]">{sessionHostOf(sessions, t.sessionId)}</span>
              ),
            },
            { label: '状态', render: (t) => <StateBadge value={t.state || ''} /> },
            {
              label: '时间',
              render: (t) => <span className="text-[11.5px] text-muted">{fmtTime(t.createdAt)}</span>,
            },
            {
              label: '操作',
              headerClassName: 'text-right',
              className: 'text-right',
              render: (t) => (
                <div className="flex justify-end">
                  <button
                    type="button"
                    className="btn btn-xs"
                    onClick={() => useAppStore.getState().openTaskDetail(t.taskId, false)}
                  >
                    查看详情
                  </button>
                </div>
              ),
            },
          ]}
          rows={related}
          rowKey={(t) => t.taskId}
          empty={
            <EmptyState
              title="暂无凭据或持久化枚举记录"
              hint="选择目标会话后点击上方卡片即可提交结构化枚举任务；所有操作均受任务账本与审计策略约束。"
            />
          }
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
              { key: 'credentials' as const, label: '凭据线索' },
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
        {tab === 'credentials' ? <CredentialsTab /> : null}
        {tab === 'footprints' ? <FootprintsTab /> : null}
      </PageBody>
    </Page>
  );
}
