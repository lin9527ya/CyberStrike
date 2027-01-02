import { useEffect, useMemo, useState } from 'react';
import { rpc, webApi } from '../api/client';
import type {
  Approval,
  CapabilityInfo,
  PolicyRulesResponse,
  PolicyVerdict,
  SessionLease,
  SessionSummary,
  TacticalEnvelope,
} from '../api/types';
import { IconActivity, IconPlus, IconRefresh } from '../components/Icon';
import {
  Badge,
  CopyButton,
  DataTable,
  Drawer,
  EmptyState,
  Field,
  Modal,
  SectionCard,
  StateBadge,
  Tabs,
} from '../components/ui';
import { Page, PageBody, PageHeader } from '../components/page';
import { fmtTime, leaseTokenForActor, shortId } from '../lib/format';
import { labelFor } from '../lib/labels';
import { sessionHostOf, useAppStore } from '../store';
import { AccessTab } from './GovernanceAccessTab';
import { ArsenalTab } from './GovernanceArsenalTab';
import { ModulesTab } from './GovernanceModulesTab';
import { RateLimitsTab } from './GovernanceRateLimitsTab';

function splitList(text: string): string[] {
  return text
    .split(/[\s,，]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

// --- approvals --------------------------------------------------------------

function ApprovalsTab() {
  const approvals = useAppStore((s) => s.approvals);
  const includeDecided = useAppStore((s) => s.approvalsIncludeDecided);
  const setIncludeDecided = useAppStore((s) => s.setApprovalsIncludeDecided);
  const sessions = useAppStore((s) => s.sessions);
  const decideApproval = useAppStore((s) => s.decideApproval);
  const openTaskDetail = useAppStore((s) => s.openTaskDetail);
  const [refreshing, setRefreshing] = useState(false);

  const refresh = async () => {
    setRefreshing(true);
    try {
      await useAppStore.getState().loadApprovals();
    } catch (err) {
      useAppStore.getState().toast(`刷新审批失败：${(err as Error).message}`, 'error');
    } finally {
      setRefreshing(false);
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <label className="flex items-center gap-2 text-[12.5px] text-muted">
          <input
            type="checkbox"
            checked={includeDecided}
            onChange={(e) => void setIncludeDecided(e.target.checked)}
          />
          显示已处理（批准 / 驳回 / 失效）
        </label>
        <button type="button" className="icon-btn" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
          <IconRefresh size={16} className={refreshing ? 'animate-spin' : ''} />
        </button>
      </div>

      <div className="card overflow-hidden">
        <DataTable<Approval>
          columns={[
            {
              label: '任务',
              render: (a) => (
                <button
                  type="button"
                  className="text-left font-mono text-[12px] text-accent hover:underline"
                  onClick={() => openTaskDetail(a.taskId, a.state === 'PENDING')}
                >
                  {shortId(a.taskId, 14)}
                </button>
              ),
            },
            { label: '会话', render: (a) => sessionHostOf(sessions, a.sessionId) },
            { label: '能力', render: (a) => <code className="font-mono text-[12px]">{a.capabilityId}</code> },
            { label: '状态', render: (a) => <StateBadge value={a.state || 'PENDING'} /> },
            {
              label: '申请',
              render: (a) => (
                <div>
                  <div className="text-[12px]">{fmtTime(a.requestedAt)}</div>
                  <div className="text-[11.5px] text-muted">{a.requestedBy || '-'}</div>
                </div>
              ),
            },
            { label: '原因', render: (a) => <span className="text-[12.5px]">{a.reason || '-'}</span> },
            {
              label: '操作',
              headerClassName: 'text-right',
              className: 'text-right',
              render: (a) =>
                a.state === 'PENDING' ? (
                  <div className="flex justify-end gap-1">
                    <button type="button" className="btn btn-primary btn-sm" onClick={() => void decideApproval(a.taskId, true)}>
                      批准
                    </button>
                    <button type="button" className="btn btn-danger btn-sm" onClick={() => void decideApproval(a.taskId, false)}>
                      驳回
                    </button>
                  </div>
                ) : (
                  <span className="text-[12px] text-muted">{a.decidedBy || '-'}</span>
                ),
            },
          ]}
          rows={approvals}
          rowKey={(a) => a.approvalId || a.taskId}
          empty={
            <EmptyState
              title="暂无待审批项"
              hint="需要人工审批的高噪声（L≥3）或策略要求 HITL 的任务会出现在这里；批准或驳回时会记录原因。"
            />
          }
        />
      </div>
    </div>
  );
}

// --- envelopes --------------------------------------------------------------

function EnvelopeDialog({ template, onClose }: { template?: TacticalEnvelope; onClose: () => void }) {
  const [vrfId, setVrfId] = useState(template?.vrfId || 'vrf-lab');
  const [caps, setCaps] = useState((template?.capabilityIds || []).join(', '));
  const [tags, setTags] = useState((template?.intentTags || []).join(', '));
  const [maxNoise, setMaxNoise] = useState(String(template?.maxNoiseTier ?? 1));
  const [budget, setBudget] = useState(String(template?.riskBudget ?? 10));
  const [ttl, setTtl] = useState('3600');
  const [reason, setReason] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const copying = !!template;

  const submit = async () => {
    if (!vrfId.trim()) {
      setError('请填写 VRF');
      return;
    }
    setBusy(true);
    setError('');
    try {
      const store = useAppStore.getState();
      const resp = await rpc<{ envelope?: TacticalEnvelope }>('CreateEnvelope', {
        vrf_id: vrfId.trim(),
        capability_ids: splitList(caps),
        intent_tags: splitList(tags),
        max_noise_tier: Number(maxNoise) || 0,
        risk_budget: Number(budget) || 0,
        ttl_seconds: Number(ttl) || 3600,
        reason: reason.trim() || (copying ? `复制自包络 ${template?.envelopeId || ''}` : ''),
      });
      store.toast(`包络 ${resp.envelope?.envelopeId || ''} 已创建`, 'ok');
      await store.loadEnvelopes();
      onClose();
    } catch (err) {
      setError((err as Error).message || String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title={copying ? '复制为新包络' : '新建战术包络'}
      subtitle={
        copying
          ? `基于已撤销/现有包络 ${template?.envelopeId} 预填；包络本身不可修改，只能撤销后重新创建`
          : '战术包络在有效期内覆盖指定 VRF 的高噪声审批要求，并受噪声上限与风险预算约束'
      }
      onClose={onClose}
      size="lg"
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            取消
          </button>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void submit()}>
            {busy ? '创建中…' : copying ? '创建新包络' : '创建包络'}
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
        <Field label="VRF">
          <input className="input" value={vrfId} onChange={(e) => setVrfId(e.target.value)} placeholder="vrf-lab" />
        </Field>
        <Field label="允许的能力 ID" hint="逗号分隔；留空表示按意图标签匹配任意能力">
          <input className="input" value={caps} onChange={(e) => setCaps(e.target.value)} placeholder="linux.ps, linux.ls" />
        </Field>
        <Field label="意图标签" hint="逗号分隔，例如 recon, collection">
          <input className="input" value={tags} onChange={(e) => setTags(e.target.value)} placeholder="recon" />
        </Field>
        <div className="grid gap-3 sm:grid-cols-3">
          <Field label="最大噪声等级" hint="0-3">
            <input className="input" type="number" min={0} max={3} value={maxNoise} onChange={(e) => setMaxNoise(e.target.value)} />
          </Field>
          <Field label="风险预算">
            <input className="input" type="number" min={0} value={budget} onChange={(e) => setBudget(e.target.value)} />
          </Field>
          <Field label="有效期（秒）">
            <input className="input" type="number" min={60} value={ttl} onChange={(e) => setTtl(e.target.value)} />
          </Field>
        </div>
        <Field label="签发原因">
          <input className="input" value={reason} onChange={(e) => setReason(e.target.value)} placeholder="例如：HVAC 网段资产清点" />
        </Field>
        {error ? <div className="whitespace-pre-wrap text-[12.5px] text-bad">{error}</div> : null}
      </form>
    </Modal>
  );
}

function EnvelopesTab() {
  const envelopes = useAppStore((s) => s.envelopes);
  const revokeEnvelope = useAppStore((s) => s.revokeEnvelope);
  const [dialog, setDialog] = useState<{ template?: TacticalEnvelope } | null>(null);
  const [refreshing, setRefreshing] = useState(false);

  const refresh = async () => {
    setRefreshing(true);
    try {
      await useAppStore.getState().loadEnvelopes();
    } catch (err) {
      useAppStore.getState().toast(`刷新包络失败：${(err as Error).message}`, 'error');
    } finally {
      setRefreshing(false);
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-[12.5px] text-muted">包络不可编辑；需要调整时请复制为新包络，或撤销后重新创建。</p>
        <div className="flex items-center gap-2">
          <button type="button" className="icon-btn" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
            <IconRefresh size={16} className={refreshing ? 'animate-spin' : ''} />
          </button>
          <button type="button" className="btn btn-primary" onClick={() => setDialog({})}>
            <IconPlus size={14} />
            新建包络
          </button>
        </div>
      </div>

      <div className="card overflow-hidden">
        <DataTable<TacticalEnvelope>
          columns={[
            {
              label: '包络',
              render: (e) => (
                <div className="min-w-0">
                  <div className="flex items-center gap-1 font-mono text-[12px]">
                    {shortId(e.envelopeId, 14)}
                    <CopyButton text={e.envelopeId} title="复制包络 ID" />
                  </div>
                  <div className="mt-0.5 text-[11.5px] text-muted">{e.vrfId || '-'}</div>
                </div>
              ),
            },
            { label: '状态', render: (e) => <StateBadge value={e.status || 'ACTIVE'} /> },
            {
              label: '范围',
              render: (e) => (
                <div className="max-w-[280px]">
                  <div className="text-[12.5px]">{(e.capabilityIds || []).join(', ') || '任意能力'}</div>
                  <div className="text-[11.5px] text-muted">{(e.intentTags || []).join(', ') || '—'}</div>
                </div>
              ),
            },
            { label: '最大噪声', render: (e) => `L${e.maxNoiseTier ?? 0}` },
            {
              label: '风险预算',
              render: (e) => (
                <span className="font-mono text-[12px]">
                  {e.riskSpent ?? 0}/{e.riskBudget ?? 0}
                </span>
              ),
            },
            { label: '过期时间', render: (e) => <span className="text-[12px] text-muted">{fmtTime(e.expiresAt)}</span> },
            {
              label: '操作',
              headerClassName: 'text-right',
              className: 'text-right',
              render: (e) => (
                <div className="flex justify-end gap-1">
                  <button type="button" className="btn btn-sm" onClick={() => setDialog({ template: e })}>
                    复制为新包络
                  </button>
                  {e.status === 'ACTIVE' ? (
                    <button type="button" className="btn btn-sm btn-danger" onClick={() => void revokeEnvelope(e.envelopeId)}>
                      撤销
                    </button>
                  ) : null}
                </div>
              ),
            },
          ]}
          rows={envelopes}
          rowKey={(e) => e.envelopeId}
          empty={
            <EmptyState
              title="暂无战术包络"
              hint="为一段连续操作预先授权目标范围、能力集合、噪声上限与风险预算，避免逐步人工审批。"
              action={
                <button type="button" className="btn btn-primary" onClick={() => setDialog({})}>
                  <IconPlus size={14} />
                  新建包络
                </button>
              }
            />
          }
        />
      </div>

      {dialog ? <EnvelopeDialog template={dialog.template} onClose={() => setDialog(null)} /> : null}
    </div>
  );
}

// --- leases -----------------------------------------------------------------

function holderLabel(lease: SessionLease): string {
  if (lease.holders && lease.holders.length > 1) {
    return lease.holders.map((h) => `${h.holderId || '-'}（p${h.holderPriority ?? '-'}）`).join('、');
  }
  const holder = lease.holders && lease.holders.length === 1 ? lease.holders[0] : null;
  const id = lease.holderId || holder?.holderId || '-';
  const kind = lease.holderKind || holder?.holderKind || '';
  const priority = lease.holderPriority ?? holder?.holderPriority;
  return `${id}${kind ? ` · ${labelFor(kind)}` : ''}${priority !== undefined ? ` · 优先级 ${priority}` : ''}`;
}

function LeasesTab() {
  const leases = useAppStore((s) => s.leases);
  const sessions = useAppStore((s) => s.sessions);
  const operator = useAppStore((s) => s.operator);
  const openLeaseDialog = useAppStore((s) => s.openLeaseDialog);
  const renewLease = useAppStore((s) => s.renewLease);
  const releaseLease = useAppStore((s) => s.releaseLease);
  const [refreshing, setRefreshing] = useState(false);

  const refresh = async () => {
    setRefreshing(true);
    try {
      await useAppStore.getState().loadLeases();
    } catch (err) {
      useAppStore.getState().toast(`刷新租约失败：${(err as Error).message}`, 'error');
    } finally {
      setRefreshing(false);
    }
  };

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-[12.5px] text-muted">人类优先级高于 AI；高优先级可抢占并递增栅栏令牌，写任务必须携带持有的栅栏令牌。</p>
        <div className="flex items-center gap-2">
          <button type="button" className="icon-btn" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
            <IconRefresh size={16} className={refreshing ? 'animate-spin' : ''} />
          </button>
          <button type="button" className="btn btn-primary" onClick={() => openLeaseDialog('acquire')}>
            <IconPlus size={14} />
            申请租约
          </button>
        </div>
      </div>

      <div className="card overflow-hidden">
        <DataTable<SessionLease>
          columns={[
            {
              label: '会话',
              render: (l) => (
                <div>
                  <div className="text-[12.5px]">{sessionHostOf(sessions, l.sessionId)}</div>
                  <div className="font-mono text-[11.5px] text-muted">{shortId(l.sessionId, 14)}</div>
                </div>
              ),
            },
            { label: '模式', render: (l) => <StateBadge value={l.lockMode || '-'} /> },
            { label: '持有者', render: (l) => <span className="text-[12.5px]">{holderLabel(l)}</span> },
            {
              label: '栅栏令牌',
              render: (l) => {
                const own = leaseTokenForActor(l, operator);
                return <code className="font-mono text-[12px]">{own || String(l.fencingToken ?? '-')}</code>;
              },
            },
            { label: '阶段', render: (l) => labelFor(l.leasePhase || '-') },
            { label: '过期时间', render: (l) => <span className="text-[12px] text-muted">{fmtTime(l.expiresAt)}</span> },
            {
              label: '操作',
              headerClassName: 'text-right',
              className: 'text-right',
              render: (l) => {
                if (!l.lockMode || l.lockMode === 'LEASE_MODE_FREE') return '';
                const token = leaseTokenForActor(l, operator);
                if (!token) return <span className="text-[11.5px] text-muted">非本人持有</span>;
                return (
                  <div className="flex justify-end gap-1">
                    <button type="button" className="btn btn-sm" onClick={() => openLeaseDialog('renew', l.sessionId)}>
                      续期
                    </button>
                    <button type="button" className="btn btn-sm btn-danger" onClick={() => void releaseLease(l.sessionId)}>
                      释放
                    </button>
                  </div>
                );
              },
            },
          ]}
          rows={leases}
          rowKey={(l) => l.sessionId}
          empty={<EmptyState title="暂无租约" hint="在会话页或此处申请独占写 / 共享读租约；空闲会话会显示 FREE 租约。" />}
        />
      </div>
      <div className="text-[11.5px] text-muted">
        {leases.filter((l) => l.lockMode && l.lockMode !== 'LEASE_MODE_FREE').length} 个活动租约 · 会话总数 {sessions.length}
      </div>
    </div>
  );
}

// --- policy -----------------------------------------------------------------

function PolicyTab() {
  const policy = useAppStore((s) => s.policy);
  const listeners = useAppStore((s) => s.listeners);
  const capabilities = useAppStore((s) => s.capabilities);
  const sessions = useAppStore((s) => s.sessions);
  const envelopes = useAppStore((s) => s.envelopes);
  const selectedSessionId = useAppStore((s) => s.selectedSessionId);
  const [sessionId, setSessionId] = useState(selectedSessionId);
  const [capabilityId, setCapabilityId] = useState(useAppStore.getState().capabilities[0]?.id || '');
  const [envelopeId, setEnvelopeId] = useState('');
  const [force, setForce] = useState(false);
  const [result, setResult] = useState<PolicyVerdict | null>(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [reloadOpen, setReloadOpen] = useState(false);
  const [bundleYaml, setBundleYaml] = useState('');
  const [reloading, setReloading] = useState(false);

  const roeCidrs = useMemo(
    () => Array.from(new Set(listeners.flatMap((l) => l.allowedCidrs || []).filter(Boolean))),
    [listeners],
  );

  const reloadPolicy = async () => {
    setReloading(true);
    try {
      const resp = await rpc<{ policyVersion?: string; ruleCount?: number }>('ReloadPolicy', {
        bundle_yaml: bundleYaml.trim(),
      });
      useAppStore
        .getState()
        .toast(`策略已热重载（${resp.policyVersion || '最新'} · ${resp.ruleCount ?? 0} 条规则）`, 'ok');
      setReloadOpen(false);
      setBundleYaml('');
      await useAppStore.getState().loadPolicy();
    } catch (err) {
      useAppStore.getState().toast(`策略热重载失败：${(err as Error).message}`, 'error');
    } finally {
      setReloading(false);
    }
  };

  useEffect(() => {
    if (!sessionId || !sessions.some((s) => s.sessionId === sessionId)) {
      const preferred = sessions.find((s) => s.sessionId === selectedSessionId) || sessions[0];
      setSessionId(preferred ? preferred.sessionId : '');
    }
    if (!capabilityId && capabilities.length) setCapabilityId(capabilities[0].id);
  }, [sessions, selectedSessionId, capabilities, sessionId, capabilityId]);

  const refresh = async () => {
    setRefreshing(true);
    try {
      await Promise.all([
        useAppStore.getState().loadPolicy(),
        useAppStore.getState().loadCapabilities(),
        useAppStore.getState().loadEnvelopes(),
      ]);
    } catch (err) {
      useAppStore.getState().toast(`刷新策略失败：${(err as Error).message}`, 'error');
    } finally {
      setRefreshing(false);
    }
  };

  const simulate = async () => {
    setError('');
    setResult(null);
    setBusy(true);
    try {
      const resp = await rpc<{ verdict?: PolicyVerdict }>('SimulatePolicy', {
        session_id: sessionId,
        capability_id: capabilityId,
        force,
        envelope_id: envelopeId.trim(),
      });
      setResult(resp.verdict || null);
    } catch (err) {
      setError((err as Error).message || String(err));
    } finally {
      setBusy(false);
    }
  };

  const rules = policy.rules || [];
  const activeEnvelopes = envelopes.filter((e) => e.status === 'ACTIVE');

  return (
    <div className="space-y-3">
      <div className="card flex flex-wrap items-center justify-between gap-2 px-3 py-2 text-[12px]">
        <div className="flex flex-wrap items-center gap-2">
          <Badge tone={roeCidrs.length > 0 ? 'ok' : 'warn'}>RoE 硬围栏 · {policy.roeVersion || 'default'}</Badge>
          <span className="text-muted">不可被 AI 或人工 --force 越过：</span>
          <div className="maskable flex flex-wrap gap-1">
            {roeCidrs.length === 0 ? (
              <span className="text-warn">尚未配置任何允许 CIDR</span>
            ) : (
              roeCidrs.slice(0, 8).map((c) => (
                <code key={c} className="rounded bg-panel-2 px-1.5 py-px font-mono text-[11px] text-text">
                  {c}
                </code>
              ))
            )}
            {roeCidrs.length > 8 ? <span className="text-[11px] text-muted">+{roeCidrs.length - 8}</span> : null}
          </div>
        </div>
        <button type="button" className="btn btn-xs" onClick={() => setReloadOpen(true)}>
          热重载策略 (ReloadPolicy)
        </button>
      </div>

      <div className="grid items-start gap-3 xl:grid-cols-[minmax(0,1fr)_360px]">
      <SectionCard
        title={`策略规则（${rules.length}）`}
        actions={
          <>
            <span className="text-[11px] text-muted">
              {policy.policyVersion || '-'} · RoE {policy.roeVersion || '-'}
            </span>
            <button type="button" className="icon-btn !h-6 !w-6" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
              <IconRefresh size={13} className={refreshing ? 'animate-spin' : ''} />
            </button>
          </>
        }
      >
        <DataTable
          columns={[
            { label: '优先级', render: (r) => <span className="font-mono text-[12px]">{r.priority}</span> },
            { label: '轨道', render: (r) => labelFor(r.track) },
            { label: '动作', render: (r) => <StateBadge value={r.action} /> },
            {
              label: '规则',
              render: (r) => (
                <div className="max-w-[360px]">
                  <code className="font-mono text-[12px]">{r.id}</code>
                  <div className="text-[11.5px] text-muted">{r.reason}</div>
                </div>
              ),
            },
          ]}
          rows={rules}
          rowKey={(r, i) => r.id || String(i)}
          empty={<EmptyState title="暂无策略规则" hint="策略规则来自确定性 Go/CEL 管线：RoE 硬约束、OPSEC、速率限制等。" />}
        />
      </SectionCard>

      <SectionCard title="策略模拟器">
        <form
          className="space-y-3.5 p-4"
          onSubmit={(e) => {
            e.preventDefault();
            void simulate();
          }}
        >
          <Field label="会话">
            <select className="select" value={sessionId} onChange={(e) => setSessionId(e.target.value)}>
              {sessions.length === 0 ? <option value="">暂无会话</option> : null}
              {sessions.map((s: SessionSummary) => (
                <option key={s.sessionId} value={s.sessionId}>
                  {s.hostname || s.sessionId.slice(-8)} · {s.vrfId || ''} · {labelFor(s.state)}
                </option>
              ))}
            </select>
          </Field>
          <Field label="能力">
            <select className="select" value={capabilityId} onChange={(e) => setCapabilityId(e.target.value)}>
              {capabilities.length === 0 ? <option value="">暂无能力</option> : null}
              {capabilities.map((c: CapabilityInfo) => (
                <option key={c.id} value={c.id}>
                  {c.id}@{c.version || ''} · L{c.noiseTier ?? 0}
                </option>
              ))}
            </select>
          </Field>
          <Field label="战术包络 ID（可选）">
            <input
              className="input"
              list="sim-envelope-list"
              value={envelopeId}
              onChange={(e) => setEnvelopeId(e.target.value)}
              placeholder="envelope id"
            />
            <datalist id="sim-envelope-list">
              {activeEnvelopes.map((e) => (
                <option key={e.envelopeId} value={e.envelopeId}>
                  {e.vrfId} · 预算 {e.riskBudget}
                </option>
              ))}
            </datalist>
          </Field>
          <label className="flex items-center gap-2 text-[13px]">
            <input type="checkbox" checked={force} onChange={(e) => setForce(e.target.checked)} />
            模拟人工 --force（仅降级 OPSEC 警告）
          </label>
          <button type="submit" className="btn btn-primary w-full" disabled={busy || !sessionId || !capabilityId}>
            {busy ? '模拟中…' : '模拟策略判定'}
          </button>
          {error ? <div className="whitespace-pre-wrap text-[12.5px] text-bad">{error}</div> : null}
          {result ? (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-1.5">
                <StateBadge value={result.verdict} />
                <Badge>{labelFor(result.track || '-')}</Badge>
                {result.matchedRuleId ? <code className="font-mono text-[11.5px] text-muted">{result.matchedRuleId}</code> : null}
              </div>
              {result.reason ? <div className="text-[12.5px] leading-5">{result.reason}</div> : null}
              {(result.suggestedAlternatives || []).length ? (
                <div className="text-[12px] text-muted">
                  替代建议：
                  {(result.suggestedAlternatives || []).map((a) => a.capabilityId).join(', ')}
                </div>
              ) : null}
              <pre className="code-pre max-h-64">{JSON.stringify(result, null, 2)}</pre>
            </div>
          ) : null}
        </form>
      </SectionCard>
      </div>

      {reloadOpen ? (
        <Modal
          title="热重载策略包（ReloadPolicy）"
          subtitle="留空将从 Teamserver 磁盘配置重新加载；也可粘贴完整策略 YAML 在线热更新"
          onClose={() => setReloadOpen(false)}
          size="lg"
          footer={
            <>
              <button type="button" className="btn" onClick={() => setReloadOpen(false)}>
                取消
              </button>
              <button type="button" className="btn btn-primary" disabled={reloading} onClick={() => void reloadPolicy()}>
                {reloading ? '重载中…' : '执行热重载'}
              </button>
            </>
          }
        >
          <Field label="策略 YAML（可选，留空重载当前文件）">
            <textarea
              className="textarea"
              rows={10}
              spellCheck={false}
              value={bundleYaml}
              onChange={(e) => setBundleYaml(e.target.value)}
              placeholder="# 留空则直接热重载 Teamserver 磁盘策略文件"
            />
          </Field>
        </Modal>
      ) : null}
    </div>
  );
}

// --- AI runtime drawer (read-only, hidden when no AI activity exists) ------

interface AIRuntimeSnapshot {
  available: boolean;
  summary: Record<string, number>;
  mcp: {
    staticTools?: { role: string; tools: { name: string; description?: string }[] }[];
    capabilityTools?: { id: string; summary?: string; noiseTier?: number; mutatesState?: boolean; cleanupRecipeId?: string; roles?: string[] }[];
  };
  redaction?: { enforcement?: string; notes?: string[] };
  trajectories?: {
    traceId: string;
    actorId: string;
    startedAt: number;
    updatedAt: number;
    taskCount: number;
    capabilities: string[];
    states: string[];
    tasks: { taskId: string; capabilityId: string; state: string; sessionId: string; verdict?: string; matchedRule?: string; policyReason?: string; createdAt: number }[];
  }[];
  playbookRuns?: { runId: string; playbookId: string; sessionId: string; traceId: string; actorId: string; submitted: number; failed: number; skipped: number; startedAt: number; finishedAt: number }[];
  audits?: { auditId: string; action: string; targetType: string; targetId: string; traceId: string; actorId: string; createdAt: number }[];
}

function AIRuntimeDrawer({ snapshot, onClose, onRefresh, refreshing }: {
  snapshot: AIRuntimeSnapshot;
  onClose: () => void;
  onRefresh: () => void;
  refreshing: boolean;
}) {
  const s = snapshot.summary || {};
  return (
    <Drawer
      title="AI 运行态（只读）"
      subtitle="Teamserver 观测到的 AI_AGENT 任务、Playbook 运行、MCP 工具面与脱敏契约；不调用任何 LLM"
      onClose={onClose}
    >
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap gap-1.5">
            <Badge tone="accent">任务 {s.aiTasks ?? 0}</Badge>
            <Badge>Playbook 运行 {s.aiPlaybookRuns ?? 0}</Badge>
            <Badge>审计 {s.aiAudits ?? 0}</Badge>
            <Badge>MCP 角色 {s.mcpRoles ?? 0}</Badge>
            <Badge>静态工具 {s.mcpStaticTools ?? 0}</Badge>
            <Badge>AI 可用能力 {s.aiAllowedCapabilities ?? 0}</Badge>
          </div>
          <button type="button" className="btn btn-xs" onClick={onRefresh} disabled={refreshing}>
            <IconRefresh size={12} className={refreshing ? 'animate-spin' : ''} />
            刷新
          </button>
        </div>

        <SectionCard title="脱敏与输出契约" bodyClassName="p-3" actions={<span className="text-[11px] text-muted">与 agentd / MCP 适配器保持一致</span>}>
          <div className="space-y-1.5">
            <div className="text-[12px] text-text">{snapshot.redaction?.enforcement || '-'}</div>
            <ul className="list-disc space-y-1 pl-4 text-[11.5px] text-muted">
              {(snapshot.redaction?.notes || []).map((n, i) => (
                <li key={i}>{n}</li>
              ))}
            </ul>
          </div>
        </SectionCard>

        <SectionCard title="MCP 工具面" bodyClassName="p-3" actions={<span className="text-[11px] text-muted">静态工具按角色过滤；能力工具遵循 AI_ALLOWED 与角色规则</span>}>
          <div className="space-y-2">
            <div className="grid grid-cols-1 gap-1.5 md:grid-cols-2">
              {(snapshot.mcp?.staticTools || []).map((r) => (
                <div key={r.role} className="rounded-md border border-line-soft bg-panel-2/40 p-2">
                  <div className="mb-1 flex items-center gap-1.5">
                    <code className="font-mono text-[11.5px] text-accent">{r.role}</code>
                    <span className="text-[11px] text-muted">{r.tools.length} 个静态工具</span>
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {r.tools.map((t) => (
                      <span key={t.name} title={t.description || ''} className="rounded border border-line-soft bg-panel px-1.5 py-px font-mono text-[10.5px] text-muted">
                        {t.name}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
            <div className="overflow-x-auto rounded-md border border-line-soft">
              <table className="w-full text-left text-[11.5px]">
                <thead className="bg-panel-2/60 text-muted">
                  <tr>
                    <th className="px-2 py-1.5 font-medium">能力</th>
                    <th className="px-2 py-1.5 font-medium">噪声</th>
                    <th className="px-2 py-1.5 font-medium">变更</th>
                    <th className="px-2 py-1.5 font-medium">可调用角色</th>
                  </tr>
                </thead>
                <tbody>
                  {(snapshot.mcp?.capabilityTools || []).map((c) => (
                    <tr key={c.id} className="border-t border-line-soft">
                      <td className="px-2 py-1.5">
                        <code className="font-mono text-[11px] text-accent">{c.id}</code>
                        <div className="text-[10.5px] text-muted">{c.summary || '-'}</div>
                      </td>
                      <td className="px-2 py-1.5">L{c.noiseTier ?? 0}</td>
                      <td className="px-2 py-1.5">{c.mutatesState ? '是' : '否'}</td>
                      <td className="px-2 py-1.5 font-mono text-[10.5px]">{(c.roles || []).join(', ')}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </SectionCard>

        <SectionCard title="AI 轨迹（按 trace 聚合）" bodyClassName="p-3" actions={<span className="text-[11px] text-muted">最近 {snapshot.trajectories?.length || 0} 条轨迹</span>}>
          {(snapshot.trajectories || []).length ? (
            <div className="space-y-2">
              {(snapshot.trajectories || []).map((tr) => (
                <div key={tr.traceId} className="rounded-md border border-line-soft p-2">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <code className="font-mono text-[11px] text-accent">{shortId(tr.traceId, 18)}</code>
                    <Badge>{tr.actorId}</Badge>
                    <span className="text-[11px] text-muted">{tr.taskCount} 个任务 · {fmtTime(tr.startedAt)}</span>
                  </div>
                  <div className="mt-1 flex flex-wrap gap-1">
                    {tr.capabilities.map((c) => (
                      <span key={c} className="rounded bg-panel px-1.5 py-px font-mono text-[10.5px] border border-line-soft">{c}</span>
                    ))}
                  </div>
                  <div className="mt-1.5 space-y-0.5">
                    {tr.tasks.map((t) => (
                      <div key={t.taskId} className="flex flex-wrap items-center gap-1.5 text-[11px]">
                        <StateBadge value={t.state} />
                        <code className="font-mono text-[10.5px]">{t.capabilityId}</code>
                        {t.matchedRule ? <span className="text-[10.5px] text-muted">rule={t.matchedRule}</span> : null}
                        {t.policyReason ? <span className="text-[10.5px] text-muted">{t.policyReason}</span> : null}
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <div className="text-[12px] text-muted">暂无 AI_AGENT 轨迹。</div>
          )}
        </SectionCard>

        <SectionCard title="AI Playbook 运行" bodyClassName="p-3" actions={<span className="text-[11px] text-muted">以 AI_AGENT 身份提交，逐步受策略/审批/租约约束</span>}>
          {(snapshot.playbookRuns || []).length ? (
            <div className="space-y-1">
              {(snapshot.playbookRuns || []).map((r) => (
                <div key={r.runId} className="flex flex-wrap items-center gap-1.5 rounded border border-line-soft px-2 py-1.5 text-[11.5px]">
                  <code className="font-mono text-[11px] text-accent">{r.playbookId}</code>
                  <Badge>提交 {r.submitted}</Badge>
                  {r.failed ? <Badge tone="warn">失败 {r.failed}</Badge> : null}
                  {r.skipped ? <Badge>跳过 {r.skipped}</Badge> : null}
                  <span className="font-mono text-[10.5px] text-muted">{shortId(r.traceId, 14)}</span>
                  <span className="text-[10.5px] text-muted">{fmtTime(r.startedAt)}</span>
                </div>
              ))}
            </div>
          ) : (
            <div className="text-[12px] text-muted">暂无 AI Playbook 运行记录。</div>
          )}
        </SectionCard>

        <SectionCard title="AI 审计事件" bodyClassName="p-3" actions={<span className="text-[11px] text-muted">最近 30 条 AI_AGENT 审计</span>}>
          {(snapshot.audits || []).length ? (
            <div className="space-y-0.5">
              {(snapshot.audits || []).map((a) => (
                <div key={a.auditId} className="flex flex-wrap items-center gap-1.5 border-b border-line-soft py-1 text-[11px] last:border-0">
                  <span className="font-mono text-[10.5px] text-muted">{fmtTime(a.createdAt)}</span>
                  <code className="font-mono text-[10.5px] text-accent">{a.action}</code>
                  <span className="text-muted">{a.targetType}/{shortId(a.targetId, 14)}</span>
                  <span className="text-muted">{a.actorId}</span>
                </div>
              ))}
            </div>
          ) : (
            <div className="text-[12px] text-muted">暂无 AI 审计事件。</div>
          )}
        </SectionCard>
      </div>
    </Drawer>
  );
}

// --- view shell -------------------------------------------------------------

export function GovernanceView() {
  const tab = useAppStore((s) => s.governanceTab);
  const setTab = useAppStore((s) => s.setGovernanceTab);
  const pendingApprovals = useAppStore((s) => s.approvals.filter((a) => a.state === 'PENDING').length);
  const activeEnvelopes = useAppStore((s) => s.envelopes.filter((e) => e.status === 'ACTIVE').length);
  const activeLeases = useAppStore((s) => s.leases.filter((l) => l.lockMode && l.lockMode !== 'LEASE_MODE_FREE').length);
  const [aiRuntime, setAiRuntime] = useState<AIRuntimeSnapshot | null>(null);
  const [aiDrawerOpen, setAiDrawerOpen] = useState(false);
  const [aiLoading, setAiLoading] = useState(false);

  const loadAIRuntime = async () => {
    setAiLoading(true);
    try {
      const snap = await webApi<AIRuntimeSnapshot>('/api/web/ai-runtime');
      setAiRuntime(snap);
      if (!snap.available) setAiDrawerOpen(false);
    } catch {
      // AI runtime is optional; never surface noise when agentd is absent.
      setAiRuntime((prev) => prev || null);
    } finally {
      setAiLoading(false);
    }
  };

  useEffect(() => {
    void loadAIRuntime();
  }, []);

  const tabs = useMemo(
    () => [
      { key: 'approvals' as const, label: '审批', badge: pendingApprovals || undefined },
      { key: 'envelopes' as const, label: '战术包络', badge: activeEnvelopes || undefined },
      { key: 'leases' as const, label: '租约', badge: activeLeases || undefined },
      { key: 'policy' as const, label: '策略' },
      { key: 'access' as const, label: '访问控制' },
      { key: 'ratelimits' as const, label: '速率锁' },
      { key: 'arsenal' as const, label: '武器库' },
      { key: 'modules' as const, label: '模块仓库' },
    ],
    [pendingApprovals, activeEnvelopes, activeLeases],
  );

  return (
    <Page>
      <PageHeader
        title="治理"
        subtitle="人工审批、战术包络、会话租约、确定性策略边界与访问控制"
        actions={
          aiRuntime?.available ? (
            <button type="button" className="btn btn-sm" onClick={() => { setAiDrawerOpen(true); void loadAIRuntime(); }}>
              <IconActivity size={13} />
              AI 运行态
              <span className="font-mono text-[11px] text-muted">{aiRuntime.summary?.aiTasks ?? 0}</span>
            </button>
          ) : null
        }
        tabs={<Tabs tabs={tabs} value={tab} onChange={setTab} />}
      />
      <PageBody>
        {tab === 'approvals' ? <ApprovalsTab /> : null}
        {tab === 'envelopes' ? <EnvelopesTab /> : null}
        {tab === 'leases' ? <LeasesTab /> : null}
        {tab === 'policy' ? <PolicyTab /> : null}
        {tab === 'access' ? <AccessTab /> : null}
        {tab === 'ratelimits' ? <RateLimitsTab /> : null}
        {tab === 'arsenal' ? <ArsenalTab /> : null}
        {tab === 'modules' ? <ModulesTab /> : null}
      </PageBody>
      {aiDrawerOpen && aiRuntime?.available ? (
        <AIRuntimeDrawer
          snapshot={aiRuntime}
          onClose={() => setAiDrawerOpen(false)}
          onRefresh={() => void loadAIRuntime()}
          refreshing={aiLoading}
        />
      ) : null}
    </Page>
  );
}

