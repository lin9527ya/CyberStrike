import { useCallback, useEffect, useState } from 'react';
import { rpc } from '../api/client';
import { IconPlus, IconRefresh, IconShield, IconTrash } from '../components/Icon';
import { Badge, DataTable, EmptyState, Field, SectionCard } from '../components/ui';
import { fmtTime } from '../lib/format';
import { useAppStore } from '../store';

interface ArsenalEntry {
  entryId: string;
  name: string;
  kind: string;
  severity: string;
  summary: string;
  vrfId: string;
  matchJson: string;
  capabilityIds: string[];
  tags: string[];
  status: string;
  createdBy: string;
  createdAt?: string;
  updatedAt?: string;
}

interface ArsenalMatch {
  entryId: string;
  name: string;
  kind: string;
  severity: string;
  targetType: string;
  targetId: string;
  targetLabel: string;
  vrfId: string;
  matchedRule: string;
  capabilityIds: string[];
}

const KIND_OPTIONS = [
  { value: 'weapon', label: 'weapon · 武器契约' },
  { value: 'zeroday', label: 'zeroday · 私有 0-day / N-day' },
  { value: 'fingerprint', label: 'fingerprint · 资产/样本指纹' },
  { value: 'recipe', label: 'recipe · 清理/逆向配方' },
];

function splitList(text: string): string[] {
  return text
    .split(/[\s,，]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function severityTone(sev: string): 'ok' | 'warn' | 'bad' | 'neutral' {
  switch (sev) {
    case 'critical':
      return 'bad';
    case 'high':
      return 'warn';
    case 'medium':
      return 'ok';
    default:
      return 'neutral';
  }
}

const EMPTY_FORM = {
  entryId: '',
  name: '',
  kind: 'zeroday',
  severity: 'high',
  status: 'ACTIVE',
  vrfId: '',
  summary: '',
  matchJson: '{}',
  capabilities: '',
  tags: '',
};

export function ArsenalTab() {
  const [entries, setEntries] = useState<ArsenalEntry[]>([]);
  const [matches, setMatches] = useState<ArsenalMatch[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [matching, setMatching] = useState(false);
  const [error, setError] = useState('');
  const [kindFilter, setKindFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [queryFilter, setQueryFilter] = useState('');
  const [matchProject, setMatchProject] = useState('');
  const [form, setForm] = useState({ ...EMPTY_FORM });

  const refresh = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const resp = await rpc<{ entries?: ArsenalEntry[] }>('ListArsenalEntries', {
        kind: kindFilter,
        status: statusFilter,
        query: queryFilter.trim(),
      });
      setEntries(resp.entries || []);
    } catch (err) {
      setError((err as Error).message || String(err));
    } finally {
      setLoading(false);
    }
  }, [kindFilter, statusFilter, queryFilter]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const editEntry = (e: ArsenalEntry) => {
    setForm({
      entryId: e.entryId,
      name: e.name,
      kind: e.kind,
      severity: e.severity,
      status: e.status,
      vrfId: e.vrfId || '',
      summary: e.summary || '',
      matchJson: e.matchJson || '{}',
      capabilities: (e.capabilityIds || []).join(', '),
      tags: (e.tags || []).join(', '),
    });
  };

  const resetForm = () => setForm({ ...EMPTY_FORM });

  const save = async () => {
    if (!form.name.trim()) {
      setError('请填写条目名称');
      return;
    }
    if (!form.kind.trim()) {
      setError('请选择条目类型');
      return;
    }
    setSaving(true);
    setError('');
    try {
      const resp = await rpc<{ entry?: ArsenalEntry }>('UpsertArsenalEntry', {
        entry: {
          entry_id: form.entryId.trim(),
          name: form.name.trim(),
          kind: form.kind,
          severity: form.severity,
          status: form.status,
          vrf_id: form.vrfId.trim(),
          summary: form.summary.trim(),
          match_json: form.matchJson.trim() || '{}',
          capability_ids: splitList(form.capabilities),
          tags: splitList(form.tags),
        },
      });
      const saved = resp.entry;
      useAppStore.getState().toast(`武器库条目 ${saved?.name || form.name} 已保存`, 'ok');
      if (saved?.entryId) {
        setForm((prev) => ({ ...prev, entryId: saved.entryId }));
      }
      await refresh();
    } catch (err) {
      setError((err as Error).message || String(err));
    } finally {
      setSaving(false);
    }
  };

  const remove = async (e: ArsenalEntry) => {
    const ok = await useAppStore.getState().confirm({
      title: '删除武器库条目',
      message: `确认删除 ${e.name}（${e.entryId}）？关联的能力契约与匹配规则会一并移除，已生成的任务不受影响。`,
      confirmLabel: '删除',
      danger: true,
    });
    if (!ok) return;
    setError('');
    try {
      await rpc('DeleteArsenalEntry', { entry_id: e.entryId });
      useAppStore.getState().toast(`条目 ${e.name} 已删除`, 'ok');
      if (form.entryId === e.entryId) resetForm();
      await refresh();
    } catch (err) {
      setError((err as Error).message || String(err));
    }
  };

  const runMatch = async () => {
    setMatching(true);
    setError('');
    try {
      const resp = await rpc<{ matches?: ArsenalMatch[] }>('MatchArsenal', { vrf_id: matchProject.trim() });
      setMatches(resp.matches || []);
    } catch (err) {
      setError((err as Error).message || String(err));
    } finally {
      setMatching(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="text-[12px] leading-5 text-muted">
        武器库是声明式契约与私有 0-day / N-day 指纹注册中心：条目只绑定能力契约 ID 与确定性匹配规则，不会直接执行任何操作；
        命中结果中的能力仍需经 <code className="font-mono">CreateTask</code> 走策略、RoE、审批与租约闸口。
        全局条目仅管理员可见；项目范围账号仅能看到并匹配绑定到自身项目的条目。
      </div>

      {error ? (
        <div className="whitespace-pre-wrap rounded border border-bad/40 bg-bad-soft px-3 py-2 text-[12px] text-bad">{error}</div>
      ) : null}

      <SectionCard
        title={form.entryId ? `编辑条目 ${form.entryId}` : '注册武器 / 0-day 指纹'}
        bodyClassName="p-3"
        actions={
          form.entryId ? (
            <button type="button" className="btn btn-sm" onClick={resetForm}>
              <IconPlus size={13} />
              新建条目
            </button>
          ) : null
        }
      >
        <div className="grid grid-cols-1 gap-2 md:grid-cols-6">
          <Field label="名称" className="md:col-span-2">
            <input
              className="input"
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
              placeholder="例如 Nginx 1.18 私有 N-day"
            />
          </Field>
          <Field label="类型">
            <select className="input" value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })}>
              {KIND_OPTIONS.map((o) => (
                <option key={o.value} value={o.value}>
                  {o.label}
                </option>
              ))}
            </select>
          </Field>
          <Field label="严重度">
            <select className="input" value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
              <option value="low">low</option>
              <option value="medium">medium</option>
              <option value="high">high</option>
              <option value="critical">critical</option>
            </select>
          </Field>
          <Field label="状态">
            <select className="input" value={form.status} onChange={(e) => setForm({ ...form, status: e.target.value })}>
              <option value="ACTIVE">ACTIVE</option>
              <option value="RETIRED">RETIRED</option>
            </select>
          </Field>
          <Field label="项目 / VRF（留空为全局）">
            <input
              className="input font-mono !text-[12px]"
              value={form.vrfId}
              onChange={(e) => setForm({ ...form, vrfId: e.target.value })}
              placeholder="vrf-1"
            />
          </Field>
          <Field label="绑定能力契约（逗号分隔）" className="md:col-span-2">
            <input
              className="input font-mono !text-[12px]"
              value={form.capabilities}
              onChange={(e) => setForm({ ...form, capabilities: e.target.value })}
              placeholder="linux.whoami, linux.cat"
            />
          </Field>
          <Field label="标签（逗号分隔）">
            <input
              className="input"
              value={form.tags}
              onChange={(e) => setForm({ ...form, tags: e.target.value })}
              placeholder="nginx, 1.18"
            />
          </Field>
          <Field label="摘要" className="md:col-span-3">
            <input
              className="input"
              value={form.summary}
              onChange={(e) => setForm({ ...form, summary: e.target.value })}
              placeholder="适用版本、前置条件或 EDR 兼容说明"
            />
          </Field>
          <Field
            label="指纹匹配规则（match_json）"
            hint='示例：{"entity_types":["ENTITY_TYPE_HOST"],"anchor_type":"hostname","all_contains":["nginx","1.18"],"any_contains":["ubuntu","debian"]}；样本规则使用 artifact_sha256 / artifact_mime_contains / artifact_summary_contains / artifact_min_bytes / artifact_max_bytes。'
            className="md:col-span-6"
          >
            <textarea
              className="input min-h-[92px] font-mono !text-[11.5px]"
              value={form.matchJson}
              onChange={(e) => setForm({ ...form, matchJson: e.target.value })}
              spellCheck={false}
            />
          </Field>
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <button type="button" className="btn btn-primary btn-sm" disabled={saving} onClick={() => void save()}>
            <IconShield size={13} />
            {saving ? '保存中…' : form.entryId ? '更新条目' : '注册条目'}
          </button>
          <span className="text-[11px] text-muted">
            zeroday / fingerprint 条目必须提供非空匹配规则；capability_ids 必须存在于能力注册中心。写入需 admin 角色并记录审计与 outbox。
          </span>
        </div>
      </SectionCard>

      <SectionCard
        title={`武器库条目（${entries.length}）`}
        bodyClassName=""
        actions={
          <button type="button" className="btn btn-sm" disabled={loading} onClick={() => void refresh()}>
            <IconRefresh size={13} className={loading ? 'animate-spin' : ''} />
            刷新
          </button>
        }
      >
        <div className="grid grid-cols-1 gap-2 border-b border-line-soft p-3 md:grid-cols-[150px_140px_1fr_auto] md:items-end">
          <Field label="类型筛选">
            <select className="input" value={kindFilter} onChange={(e) => setKindFilter(e.target.value)}>
              <option value="">全部</option>
              {KIND_OPTIONS.map((o) => (
                <option key={o.value} value={o.value}>
                  {o.value}
                </option>
              ))}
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
              placeholder="名称 / 摘要 / 标签 / 能力 ID"
            />
          </Field>
          <button type="button" className="btn btn-sm" disabled={loading} onClick={() => void refresh()}>
            查询
          </button>
        </div>
        {entries.length === 0 && !loading ? (
          <EmptyState
            icon={<IconShield size={22} />}
            title="尚未注册武器库条目"
            hint="在上方注册第一条私有 0-day / 指纹规则，或使用 c2ctl arsenal upsert 管理。"
          />
        ) : (
          <DataTable<ArsenalEntry>
            columns={[
              {
                label: '条目',
                render: (e) => (
                  <div>
                    <button
                      type="button"
                      className="text-left text-[12.5px] font-medium text-accent hover:underline"
                      onClick={() => editEntry(e)}
                    >
                      {e.name}
                    </button>
                    <div className="mt-0.5 flex flex-wrap items-center gap-1 text-[10.5px] text-muted">
                      <span className="font-mono">{e.entryId}</span>
                      <span>· {e.kind}</span>
                      {e.vrfId ? <span>· VRF {e.vrfId}</span> : <span>· 全局</span>}
                    </div>
                    {e.summary ? <div className="mt-0.5 text-[11px] text-muted">{e.summary}</div> : null}
                  </div>
                ),
              },
              {
                label: '严重度 / 状态',
                render: (e) => (
                  <div className="flex flex-wrap items-center gap-1">
                    <Badge tone={severityTone(e.severity)}>{e.severity}</Badge>
                    <Badge tone={e.status === 'ACTIVE' ? 'ok' : 'neutral'}>{e.status}</Badge>
                  </div>
                ),
              },
              {
                label: '能力契约',
                render: (e) => (
                  <div className="flex max-w-[280px] flex-wrap gap-1">
                    {(e.capabilityIds || []).length ? (
                      e.capabilityIds.map((c) => (
                        <span key={c} className="rounded border border-line-soft bg-panel px-1.5 py-px font-mono text-[10.5px]">
                          {c}
                        </span>
                      ))
                    ) : (
                      <span className="text-[11px] text-muted">-</span>
                    )}
                  </div>
                ),
              },
              {
                label: '标签 / 更新',
                render: (e) => (
                  <div className="text-[11.5px]">
                    <div className="flex flex-wrap gap-1">{(e.tags || []).map((t) => <Badge key={t}>{t}</Badge>)}</div>
                    <div className="mt-1 text-[10.5px] text-muted">{fmtTime(e.updatedAt)}</div>
                  </div>
                ),
              },
              {
                label: '操作',
                headerClassName: 'text-right',
                className: 'text-right',
                render: (e) => (
                  <div className="flex justify-end gap-1">
                    <button type="button" className="btn btn-sm" onClick={() => editEntry(e)}>
                      编辑
                    </button>
                    <button type="button" className="btn btn-sm btn-danger" onClick={() => void remove(e)}>
                      <IconTrash size={12} />
                      删除
                    </button>
                  </div>
                ),
              },
            ]}
            rows={entries}
            rowKey={(e) => e.entryId}
            empty="暂无条目"
          />
        )}
      </SectionCard>

      <SectionCard
        title="世界模型 / 样本指纹匹配"
        bodyClassName="p-3"
        actions={
          <button type="button" className="btn btn-primary btn-sm" disabled={matching} onClick={() => void runMatch()}>
            <IconRefresh size={13} className={matching ? 'animate-spin' : ''} />
            {matching ? '匹配中…' : '执行匹配'}
          </button>
        }
      >
        <div className="mb-3 grid grid-cols-1 gap-2 md:grid-cols-[240px_1fr] md:items-end">
          <Field label="限定项目 / VRF（留空按账号范围）">
            <input
              className="input font-mono !text-[12px]"
              value={matchProject}
              onChange={(e) => setMatchProject(e.target.value)}
              placeholder="vrf-1"
            />
          </Field>
          <div className="text-[11.5px] leading-5 text-muted">
            确定性本地匹配：先按条目类型/锚点/文本/哈希/大小过滤，再与当前世界模型节点和产物 Blob 求交；
            命中条目会带出可提交的能力契约建议，不会自动创建任务。
          </div>
        </div>
        {matches == null ? (
          <div className="text-[12px] text-muted">点击「执行匹配」查看私有漏洞/指纹命中结果。</div>
        ) : matches.length === 0 ? (
          <EmptyState
            icon={<IconShield size={22} />}
            title="没有任何命中"
            hint="当前世界模型实体与产物未命中已激活的武器库指纹；可调整匹配规则或先采集更多资产/样本。"
          />
        ) : (
          <DataTable<ArsenalMatch>
            columns={[
              {
                label: '条目',
                render: (m) => (
                  <div>
                    <div className="text-[12.5px] font-medium">{m.name}</div>
                    <div className="text-[10.5px] text-muted font-mono">{m.entryId} · {m.kind}</div>
                  </div>
                ),
              },
              {
                label: '目标',
                render: (m) => (
                  <div>
                    <div className="text-[12px]">{m.targetLabel || m.targetId}</div>
                    <div className="text-[10.5px] text-muted font-mono">
                      {m.targetType} · {m.targetId} · VRF {m.vrfId || '-'}
                    </div>
                  </div>
                ),
              },
              {
                label: '严重度',
                render: (m) => <Badge tone={severityTone(m.severity)}>{m.severity}</Badge>,
              },
              {
                label: '建议能力',
                render: (m) => (
                  <div className="flex max-w-[240px] flex-wrap gap-1">
                    {(m.capabilityIds || []).map((c) => (
                      <span key={c} className="rounded border border-line-soft bg-panel px-1.5 py-px font-mono text-[10.5px]">
                        {c}
                      </span>
                    ))}
                  </div>
                ),
              },
              {
                label: '命中规则',
                render: (m) => <code className="font-mono text-[10.5px] text-muted break-all">{m.matchedRule}</code>,
              },
            ]}
            rows={matches}
            rowKey={(m) => `${m.entryId}:${m.targetType}:${m.targetId}`}
            empty="暂无命中"
          />
        )}
      </SectionCard>
    </div>
  );
}
