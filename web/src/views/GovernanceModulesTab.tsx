import { useCallback, useEffect, useState } from 'react';
import { rpc } from '../api/client';
import { IconKey, IconPackage, IconPlay, IconRefresh, IconTrash } from '../components/Icon';
import { Badge, CopyButton, DataTable, EmptyState, Field, Modal, SectionCard } from '../components/ui';
import { fmtBytes, fmtTime, shortId, toBase64Utf8 } from '../lib/format';
import { useAppStore } from '../store';

interface ModulePackage {
  packageId: string;
  name: string;
  version: string;
  unitKind?: string;
  entrypoint?: string;
  abiVersion?: string;
  artifactSha256?: string;
  sizeBytes?: number | string;
  manifestJson?: string;
  signatureVerified?: boolean;
  capabilityIds?: string[];
  os?: string[];
  arch?: string[];
  dependencies?: string[];
  extraDllImports?: string[];
  aiAllowed?: boolean;
  status?: string;
  vrfId?: string;
  createdBy?: string;
  createdAt?: string;
  updatedAt?: string;
}

interface DispatchResult {
  taskId: string;
  state: string;
  capabilityId?: string;
}

function kindShort(kind?: string): string {
  const raw = String(kind || '').toUpperCase();
  if (raw.includes('COFF_BOF')) return 'coff_bof';
  if (raw.includes('BOF_PE')) return 'bof_pe';
  if (raw.includes('REFLECTIVE_PE')) return 'reflective_pe';
  if (raw.includes('BYTECODE')) return 'bytecode';
  if (raw.includes('NATIVE')) return 'native';
  return (kind || '').toLowerCase() || '-';
}

function runtimeCapability(kind: string): string {
  switch (kind) {
    case 'coff_bof':
      return 'linux.bof';
    case 'bof_pe':
      return 'linux.bof_pe';
    case 'bytecode':
      return 'linux.bytecode';
    default:
      return '';
  }
}

export function ModulesTab() {
  const sessions = useAppStore((s) => s.sessions);
  const [packages, setPackages] = useState<ModulePackage[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [kindFilter, setKindFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [queryFilter, setQueryFilter] = useState('');

  const [target, setTarget] = useState<ModulePackage | null>(null);
  const [sessionId, setSessionId] = useState('');
  const [args, setArgs] = useState('');
  const [paramsJson, setParamsJson] = useState('{}');
  const [maxSteps, setMaxSteps] = useState('');
  const [timeoutMs, setTimeoutMs] = useState('');
  const [envelope, setEnvelope] = useState('');
  const [force, setForce] = useState(false);
  const [dispatching, setDispatching] = useState(false);
  const [dispatchError, setDispatchError] = useState('');
  const [dispatchResult, setDispatchResult] = useState<DispatchResult | null>(null);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const resp = await rpc<{ packages?: ModulePackage[] }>('ListModulePackages', {
        unit_kind: kindFilter,
        status: statusFilter,
        query: queryFilter.trim(),
      });
      setPackages(resp.packages || []);
    } catch (err) {
      setError((err as Error).message || String(err));
    } finally {
      setLoading(false);
    }
  }, [kindFilter, statusFilter, queryFilter]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const openDispatch = (pkg: ModulePackage) => {
    setTarget(pkg);
    const firstOnline = sessions.find((s) => String(s.state || '').toUpperCase().includes('ONLINE'));
    setSessionId(firstOnline?.sessionId || sessions[0]?.sessionId || '');
    setArgs('');
    setParamsJson('{}');
    setMaxSteps('');
    setTimeoutMs('');
    setEnvelope('');
    setForce(false);
    setDispatchError('');
    setDispatchResult(null);
  };

  const closeDispatch = () => {
    if (dispatching) return;
    setTarget(null);
    setDispatchError('');
    setDispatchResult(null);
  };

  const dispatch = async () => {
    if (!target) return;
    if (!sessionId.trim()) {
      setDispatchError('请选择目标会话');
      return;
    }
    const kind = kindShort(target.unitKind);
    const capabilityId = runtimeCapability(kind);
    if (!capabilityId) {
      setDispatchError(`模块类型 ${kind} 尚无内存运行时派发路径`);
      return;
    }
    const body: Record<string, unknown> = {
      package_id: target.packageId,
      session_id: sessionId.trim(),
      force,
    };
    if (envelope.trim()) body.envelope_id = envelope.trim();
    if (kind === 'coff_bof' || kind === 'bof_pe') {
      const trimmed = args.trim();
      if (trimmed) body.args = kind === 'bof_pe' ? toBase64Utf8(trimmed) : trimmed;
    }
    if (kind === 'coff_bof' && timeoutMs.trim()) {
      const parsed = Number(timeoutMs.trim());
      if (!Number.isFinite(parsed) || parsed <= 0) {
        setDispatchError('执行超时必须是正整数毫秒');
        return;
      }
      body.timeout_ms = parsed;
    }
    if (kind === 'bytecode') {
      if (paramsJson.trim()) {
        try {
          const parsed = JSON.parse(paramsJson);
          if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
            throw new Error('params 必须是 JSON 对象');
          }
        } catch (err) {
          setDispatchError(`参数 JSON 无效：${(err as Error).message}`);
          return;
        }
        body.params_json = paramsJson.trim();
      }
      if (maxSteps.trim()) {
        const parsed = Number(maxSteps.trim());
        if (!Number.isFinite(parsed) || parsed <= 0 || parsed > 1000000) {
          setDispatchError('max_steps 必须在 1..1000000 之间');
          return;
        }
        body.max_steps = parsed;
      }
    }
    setDispatching(true);
    setDispatchError('');
    try {
      const resp = await rpc<{ task?: { taskId?: string; state?: string; capabilityId?: string } }>('DispatchModulePackage', body);
      const task = resp.task || {};
      const result = { taskId: task.taskId || '', state: task.state || '', capabilityId: task.capabilityId };
      setDispatchResult(result);
      useAppStore.getState().toast(
        `模块 ${target.name} 已派发：任务 ${shortId(result.taskId, 14)}（${result.state || '-'}）`,
        result.state.includes('REJECTED') ? 'error' : 'ok',
      );
    } catch (err) {
      setDispatchError((err as Error).message || String(err));
    } finally {
      setDispatching(false);
    }
  };

  const remove = async (pkg: ModulePackage) => {
    const ok = await useAppStore.getState().confirm({
      title: '删除模块包记录',
      message: `确认删除模块包 ${pkg.name}@${pkg.version}（${pkg.packageId}）？共享 Blob 制品会保留；已派发的任务不受影响。`,
      confirmLabel: '删除',
      danger: true,
    });
    if (!ok) return;
    try {
      await rpc('DeleteModulePackage', { package_id: pkg.packageId });
      useAppStore.getState().toast(`模块包 ${pkg.name} 已删除`, 'ok');
      await refresh();
    } catch (err) {
      setError((err as Error).message || String(err));
    }
  };

  const targetKind = target ? kindShort(target.unitKind) : '';
  const targetCapability = runtimeCapability(targetKind);

  return (
    <div className="space-y-4">
      <div className="text-[12px] leading-5 text-muted">
        签名模块仓库：冷端 Ed25519 联合签名（artifact + manifest）经发布登记后，由服务端在派发时重新加载并验签/校验哈希、平台与能力声明，
        再通过标准 <code className="font-mono">CreateTask</code> 注入受治理能力进入策略、RoE、审批/包络、租约与审计管线；
        开启信封加密时制品在 Blob 仓中加密落盘，响应与审计/outbox 均不回显制品字节。高噪声模块仍需人工审批或包络。
      </div>

      {error ? (
        <div className="whitespace-pre-wrap rounded border border-bad/40 bg-bad-soft px-3 py-2 text-[12px] text-bad">{error}</div>
      ) : null}

      <SectionCard
        title={`模块仓库（${packages.length}）`}
        bodyClassName=""
        actions={
          <button type="button" className="btn btn-sm" disabled={loading} onClick={() => void refresh()}>
            <IconRefresh size={13} className={loading ? 'animate-spin' : ''} />
            刷新
          </button>
        }
      >
        <div className="grid grid-cols-1 gap-2 border-b border-line-soft p-3 md:grid-cols-[170px_140px_1fr_auto] md:items-end">
          <Field label="类型筛选">
            <select className="input" value={kindFilter} onChange={(e) => setKindFilter(e.target.value)}>
              <option value="">全部</option>
              <option value="coff_bof">coff_bof</option>
              <option value="bof_pe">bof_pe</option>
              <option value="bytecode">bytecode</option>
              <option value="reflective_pe">reflective_pe</option>
              <option value="native">native</option>
            </select>
          </Field>
          <Field label="状态筛选">
            <select className="input" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
              <option value="">全部</option>
              <option value="ACTIVE">ACTIVE</option>
              <option value="RETIRED">RETIRED</option>
            </select>
          </Field>
          <Field label="关键字">
            <input
              className="input"
              value={queryFilter}
              onChange={(e) => setQueryFilter(e.target.value)}
              placeholder="名称 / 版本 / SHA-256 / 能力 ID / 依赖"
            />
          </Field>
          <button type="button" className="btn btn-sm" disabled={loading} onClick={() => void refresh()}>
            查询
          </button>
        </div>

        {packages.length === 0 && !loading ? (
          <EmptyState
            icon={<IconPackage size={22} />}
            title="模块仓库暂无已发布包"
            hint="使用 c2ctl module sign/publish 登记签名制品与严格 manifest；发布后可从本页查看并派发到目标会话。"
          />
        ) : (
          <DataTable<ModulePackage>
            columns={[
              {
                label: '模块',
                render: (p) => {
                  const kind = kindShort(p.unitKind);
                  return (
                    <div>
                      <div className="text-[12.5px] font-medium">
                        {p.name} <span className="font-mono text-[11px] text-muted">@{p.version}</span>
                      </div>
                      <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[10.5px] text-muted">
                        <span className="font-mono">{p.packageId}</span>
                        <Badge>{kind}</Badge>
                        {p.vrfId ? <span>VRF {p.vrfId}</span> : <span>全局</span>}
                      </div>
                    </div>
                  );
                },
              },
              {
                label: '平台 / 能力',
                render: (p) => (
                  <div className="space-y-1">
                    <div className="flex flex-wrap gap-1">
                      {(p.os || []).map((v) => (
                        <Badge key={`os-${v}`}>{v}</Badge>
                      ))}
                      {(p.arch || []).map((v) => (
                        <Badge key={`arch-${v}`}>{v}</Badge>
                      ))}
                    </div>
                    <div className="flex max-w-[280px] flex-wrap gap-1">
                      {(p.capabilityIds || []).map((c) => (
                        <span key={c} className="rounded border border-line-soft bg-panel px-1.5 py-px font-mono text-[10.5px]">
                          {c}
                        </span>
                      ))}
                    </div>
                  </div>
                ),
              },
              {
                label: '制品 / 签名',
                render: (p) => (
                  <div className="space-y-1 text-[11px]">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-[10.5px] text-muted">{fmtBytes(Number(p.sizeBytes || 0))}</span>
                      <Badge tone={p.signatureVerified ? 'ok' : 'warn'}>
                        <IconKey size={10} /> {p.signatureVerified ? '已验签' : '未验签'}
                      </Badge>
                    </div>
                    <div className="flex items-center gap-1 text-[10.5px] text-muted">
                      <span className="font-mono" title={p.artifactSha256 || ''}>{shortId(p.artifactSha256 || '', 18)}</span>
                      {p.artifactSha256 ? <CopyButton text={p.artifactSha256} className="!h-5 !w-5 !p-0" /> : null}
                    </div>
                    <div className="text-[10.5px] text-muted">
                      entry {p.entrypoint || '-'} · ABI {p.abiVersion || '-'} · AI {p.aiAllowed ? '允许' : '禁止'}
                    </div>
                  </div>
                ),
              },
              {
                label: '状态 / 更新',
                render: (p) => (
                  <div className="space-y-1 text-[11px]">
                    <Badge tone={p.status === 'ACTIVE' ? 'ok' : 'neutral'}>{p.status || '-'}</Badge>
                    <div className="text-[10.5px] text-muted">{fmtTime(p.updatedAt)}</div>
                  </div>
                ),
              },
              {
                label: '操作',
                headerClassName: 'text-right',
                className: 'text-right',
                render: (p) => {
                  const kind = kindShort(p.unitKind);
                  const supported = Boolean(runtimeCapability(kind));
                  return (
                    <div className="flex justify-end gap-1">
                      <button
                        type="button"
                        className="btn btn-sm btn-primary"
                        disabled={p.status !== 'ACTIVE' || !supported}
                        title={!supported ? `${kind} 暂无运行时派发路径` : p.status !== 'ACTIVE' ? '仅 ACTIVE 包可派发' : '派发到会话'}
                        onClick={() => openDispatch(p)}
                      >
                        <IconPlay size={12} />
                        派发
                      </button>
                      <button type="button" className="btn btn-sm btn-danger" onClick={() => void remove(p)}>
                        <IconTrash size={12} />
                      </button>
                    </div>
                  );
                },
              },
            ]}
            rows={packages}
            rowKey={(p) => p.packageId}
          />
        )}
      </SectionCard>

      {target ? (
        <Modal
          title={`派发模块 ${target.name}@${target.version}`}
          subtitle={`${target.packageId} · ${targetKind} → ${targetCapability || '无运行时路径'} · 经 CreateTask 受策略/RoE/审批/租约约束`}
          onClose={closeDispatch}
          size="lg"
          footer={
            dispatchResult ? (
              <>
                <button type="button" className="btn" onClick={closeDispatch}>
                  关闭
                </button>
                {dispatchResult.taskId ? (
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={() => {
                      const taskId = dispatchResult.taskId;
                      closeDispatch();
                      useAppStore.getState().openTaskDetail(taskId, false);
                    }}
                  >
                    查看任务
                  </button>
                ) : null}
              </>
            ) : (
              <>
                <button type="button" className="btn" disabled={dispatching} onClick={closeDispatch}>
                  取消
                </button>
                <button type="button" className="btn btn-primary" disabled={dispatching || !sessionId} onClick={() => void dispatch()}>
                  {dispatching ? '派发中…' : '派发到会话'}
                </button>
              </>
            )
          }
        >
          <div className="space-y-3.5">
            {targetCapability ? null : (
              <div className="rounded border border-warn/40 bg-warn-soft px-3 py-2 text-[12px] text-warn">
                该模块类型（{targetKind}）尚无内存运行时派发路径；当前支持 coff_bof、bof_pe 与 bytecode。
              </div>
            )}
            {dispatchError ? (
              <div className="whitespace-pre-wrap rounded border border-bad/40 bg-bad-soft px-3 py-2 text-[12px] text-bad">{dispatchError}</div>
            ) : null}
            {dispatchResult ? (
              <div className="space-y-1 rounded border border-line bg-panel-2/50 px-3 py-2 text-[12px]">
                <div>
                  已创建任务 <code className="font-mono">{dispatchResult.taskId}</code>（{dispatchResult.state || '-'}
                  {dispatchResult.capabilityId ? ` · ${dispatchResult.capabilityId}` : ''}）
                </div>
                <div className="text-[11.5px] text-muted">
                  若为 PENDING_APPROVAL，请到「审批」页人工批准/驳回；若被策略拒绝，请查看任务策略判定。派发响应不回显模块制品。
                </div>
              </div>
            ) : null}

            <Field label="目标会话">
              <select className="select" value={sessionId} onChange={(e) => setSessionId(e.target.value)} disabled={Boolean(dispatchResult)}>
                <option value="">请选择会话</option>
                {sessions.map((s) => (
                  <option key={s.sessionId} value={s.sessionId}>
                    {s.hostname || shortId(s.sessionId, 12)} · {s.vrfId || 'no-vrf'} · {s.arch || s.osBuild || ''} {s.state}
                  </option>
                ))}
              </select>
            </Field>

            {targetKind === 'coff_bof' || targetKind === 'bof_pe' ? (
              <Field
                label={targetKind === 'coff_bof' ? 'BOF 打包参数（base64，可选）' : 'BOF-PE 参数（原始文本，可选）'}
                hint={
                  targetKind === 'coff_bof'
                    ? '对应 runtime 的 args_base64；先用 c2ctl bof 相同的参数打包格式生成，或留空使用空参数。'
                    : '文本会按 UTF-8 原始字节作为 args_base64 传给导出入口。'
                }
              >
                <input
                  className="input font-mono text-[12px]"
                  value={args}
                  onChange={(e) => setArgs(e.target.value)}
                  disabled={Boolean(dispatchResult)}
                  placeholder={targetKind === 'coff_bof' ? 'AAAAAA==...' : 'hello'}
                  spellCheck={false}
                />
              </Field>
            ) : null}

            {targetKind === 'coff_bof' ? (
              <Field label="执行超时（毫秒，可选）" hint="1..600000；留空使用能力默认 30000ms。">
                <input
                  className="input"
                  type="number"
                  min={1}
                  max={600000}
                  value={timeoutMs}
                  onChange={(e) => setTimeoutMs(e.target.value)}
                  disabled={Boolean(dispatchResult)}
                  placeholder="30000"
                />
              </Field>
            ) : null}

            {targetKind === 'bytecode' ? (
              <>
                <Field label="VM 参数（JSON 对象）">
                  <textarea
                    className="textarea font-mono text-[12px]"
                    rows={3}
                    value={paramsJson}
                    onChange={(e) => setParamsJson(e.target.value)}
                    disabled={Boolean(dispatchResult)}
                    spellCheck={false}
                  />
                </Field>
                <Field label="最大步数（可选）" hint="1..1000000；留空使用能力默认值。">
                  <input
                    className="input"
                    type="number"
                    min={1}
                    max={1000000}
                    value={maxSteps}
                    onChange={(e) => setMaxSteps(e.target.value)}
                    disabled={Boolean(dispatchResult)}
                    placeholder="200000"
                  />
                </Field>
              </>
            ) : null}

            <Field label="策略包络 ID（可选）">
              <input
                className="input"
                value={envelope}
                onChange={(e) => setEnvelope(e.target.value)}
                disabled={Boolean(dispatchResult)}
                placeholder="envelope id"
              />
            </Field>
            <label className="flex items-center gap-2 text-[12.5px]">
              <input type="checkbox" checked={force} onChange={(e) => setForce(e.target.checked)} disabled={Boolean(dispatchResult)} />
              人工 --force 标记（仅降级 OPSEC 警告，不能绕过 RoE / HITL 规则）
            </label>
          </div>
        </Modal>
      ) : null}
    </div>
  );
}
