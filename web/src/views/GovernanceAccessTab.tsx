import { useCallback, useEffect, useMemo, useState } from 'react';
import { rpc } from '../api/client';
import type { OperatorAccount, Project, Team, TeamInvite, TeamMember } from '../api/types';
import { IconKey, IconPencil, IconPlus, IconRefresh, IconTrash } from '../components/Icon';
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
} from '../components/ui';
import { fmtTime } from '../lib/format';
import { labelFor } from '../lib/labels';
import { useAppStore } from '../store';

function splitProjects(text: string): string[] {
  return Array.from(
    new Set(
      text
        .split(/[\s,，]+/)
        .map((s) => s.trim())
        .filter(Boolean),
    ),
  );
}

function inviteStatus(inv: TeamInvite): string {
  if (Number(inv.acceptedAt || 0) > 0) return 'ACCEPTED';
  if (Number(inv.revokedAt || 0) > 0) return 'REVOKED';
  if (inv.expiresAt && new Date(inv.expiresAt).getTime() <= Date.now()) return 'EXPIRED';
  return 'PENDING_INVITE';
}

function TokenRevealModal({
  title,
  subtitle,
  token,
  onClose,
}: {
  title: string;
  subtitle?: string;
  token: string;
  onClose: () => void;
}) {
  return (
    <Modal
      title={title}
      subtitle={subtitle}
      onClose={onClose}
      footer={
        <>
          <CopyButton text={token} label="复制令牌" className="btn-primary" />
          <button type="button" className="btn" onClick={onClose}>
            我已保存，关闭
          </button>
        </>
      }
    >
      <div className="space-y-3">
        <div className="rounded-lg border border-warn/50 bg-warn-soft px-3 py-2 text-[12px] leading-5 text-warn">
          此令牌仅显示一次；服务端只保存哈希，关闭后无法再次查看。请立即复制并安全交付。
        </div>
        <pre className="code-pre select-all whitespace-pre-wrap break-all">{token}</pre>
      </div>
    </Modal>
  );
}

// --- operators --------------------------------------------------------------

function OperatorDialog({
  operator,
  onClose,
  onSaved,
}: {
  operator?: OperatorAccount;
  onClose: () => void;
  onSaved: (message: string, token?: string, title?: string) => void;
}) {
  const editing = !!operator;
  const [name, setName] = useState(operator?.name || '');
  const [role, setRole] = useState(operator?.role || 'operator');
  const [status, setStatus] = useState(operator?.status || 'ACTIVE');
  const [allProjects, setAllProjects] = useState((operator?.projects || []).includes('*'));
  const [projectsText, setProjectsText] = useState(
    (operator?.projects || []).filter((p) => p !== '*').join('\n'),
  );
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    if (!name.trim()) {
      setError('请填写操作员登录名');
      return;
    }
    const projects = allProjects ? ['*'] : splitProjects(projectsText);
    setBusy(true);
    setError('');
    try {
      if (editing && operator) {
        await rpc('UpdateOperator', {
          operator_id: operator.operatorId,
          name: name.trim(),
          role,
          status,
          projects,
          projects_set: true,
        });
        onSaved(`操作员 ${name.trim()} 已更新`);
      } else {
        const resp = await rpc<{ operator?: OperatorAccount; token?: string }>('CreateOperator', {
          name: name.trim(),
          role,
          projects,
        });
        onSaved(
          `操作员 ${resp.operator?.name || name.trim()} 已创建`,
          resp.token || '',
          '一次性操作员令牌',
        );
      }
    } catch (err) {
      setError((err as Error).message || String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title={editing ? '编辑操作员' : '新建操作员'}
      subtitle={
        editing
          ? '角色、项目范围、状态或改名变更会立即吊销该账户在线会话'
          : '创建后一次性展示 csop_ 令牌；服务端仅保存 SHA-256 哈希'
      }
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            取消
          </button>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void submit()}>
            {busy ? '保存中…' : editing ? '保存修改' : '创建操作员'}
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
        <Field label="登录名" hint="2..64 位字母数字与 _ . @ -">
          <input
            className="input"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="alice"
            autoFocus
          />
        </Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="角色">
            <select className="select" value={role} onChange={(e) => setRole(e.target.value)}>
              <option value="admin">admin · 管理员</option>
              <option value="operator">operator · 操作员</option>
              <option value="auditor">auditor · 审计只读</option>
            </select>
          </Field>
          {editing ? (
            <Field label="状态">
              <select className="select" value={status} onChange={(e) => setStatus(e.target.value)}>
                <option value="ACTIVE">ACTIVE · 启用</option>
                <option value="DISABLED">DISABLED · 禁用</option>
              </select>
            </Field>
          ) : (
            <Field label="状态">
              <input className="input" value="ACTIVE" disabled />
            </Field>
          )}
        </div>
        <Field label="直接项目范围">
          <label className="mb-2 flex items-center gap-2 text-[12.5px]">
            <input
              type="checkbox"
              checked={allProjects}
              onChange={(e) => setAllProjects(e.target.checked)}
            />
            全部项目（通配符 *）
          </label>
          <textarea
            className="textarea font-mono text-[12px]"
            rows={4}
            disabled={allProjects}
            value={projectsText}
            onChange={(e) => setProjectsText(e.target.value)}
            placeholder={'vrf-lab\nvrf-prod'}
          />
        </Field>
        <div className="text-[11.5px] leading-4 text-muted">
          每行或用逗号分隔一个项目 / VRF ID。留空表示没有直接项目范围，可仅通过所属团队拥有项目访问权。
        </div>
        {error ? <div className="whitespace-pre-wrap text-[12px] text-bad">{error}</div> : null}
      </form>
    </Modal>
  );
}

// --- team create/edit -------------------------------------------------------

function TeamDialog({
  team,
  onClose,
  onSaved,
}: {
  team?: Team;
  onClose: () => void;
  onSaved: (message: string) => void;
}) {
  const editing = !!team;
  const [name, setName] = useState(team?.name || '');
  const [description, setDescription] = useState(team?.description || '');
  const [status, setStatus] = useState(team?.status || 'ACTIVE');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    if (!name.trim()) {
      setError('请填写团队名称');
      return;
    }
    setBusy(true);
    setError('');
    try {
      if (editing && team) {
        await rpc('UpdateTeam', {
          team_id: team.teamId,
          name: name.trim(),
          description: description.trim(),
          description_set: true,
          status,
        });
        onSaved(`团队 ${name.trim()} 已更新`);
      } else {
        await rpc('CreateTeam', { name: name.trim(), description: description.trim() });
        onSaved(`团队 ${name.trim()} 已创建`);
      }
    } catch (err) {
      setError((err as Error).message || String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title={editing ? '编辑团队' : '新建团队'}
      subtitle={editing ? '改名/描述/归档状态；归档后不可新增成员、邀请或接收项目' : '操作员账户创建的团队会自动成为其所有者'}
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn" onClick={onClose}>
            取消
          </button>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void submit()}>
            {busy ? '保存中…' : editing ? '保存修改' : '创建团队'}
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
        <Field label="团队名称">
          <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="红队一组" autoFocus />
        </Field>
        <Field label="描述">
          <textarea
            className="textarea"
            rows={3}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="可选：团队职责、项目范围说明"
          />
        </Field>
        {editing ? (
          <Field label="状态">
            <select className="select" value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="ACTIVE">ACTIVE · 活跃</option>
              <option value="ARCHIVED">ARCHIVED · 已归档</option>
            </select>
          </Field>
        ) : null}
        {error ? <div className="whitespace-pre-wrap text-[12px] text-bad">{error}</div> : null}
      </form>
    </Modal>
  );
}

// --- team detail drawer -----------------------------------------------------

function TeamDetailDrawer({
  team,
  operators,
  canManage,
  onClose,
  onChanged,
}: {
  team: Team;
  operators: OperatorAccount[];
  canManage: boolean;
  onClose: () => void;
  onChanged: () => void;
}) {
  const [members, setMembers] = useState<TeamMember[]>([]);
  const [invites, setInvites] = useState<TeamInvite[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [addOperatorId, setAddOperatorId] = useState('');
  const [addRole, setAddRole] = useState('member');
  const [inviteOperatorId, setInviteOperatorId] = useState('');
  const [inviteRole, setInviteRole] = useState('member');
  const [inviteTtl, setInviteTtl] = useState('86400');
  const [busy, setBusy] = useState(false);
  const [tokenReveal, setTokenReveal] = useState<{ title: string; subtitle?: string; token: string } | null>(null);

  const memberIds = useMemo(() => new Set(members.map((m) => m.operatorId)), [members]);
  const candidateOperators = useMemo(
    () => operators.filter((o) => (o.status || 'ACTIVE') === 'ACTIVE' && !memberIds.has(o.operatorId)),
    [operators, memberIds],
  );

  const refresh = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [mResp, iResp] = await Promise.all([
        rpc<{ members?: TeamMember[] }>('ListTeamMembers', { team_id: team.teamId }),
        rpc<{ invites?: TeamInvite[] }>('ListTeamInvites', { team_id: team.teamId }),
      ]);
      setMembers(mResp.members || []);
      setInvites(iResp.invites || []);
    } catch (err) {
      setError((err as Error).message || String(err));
    } finally {
      setLoading(false);
    }
  }, [team.teamId]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    if (!addOperatorId && candidateOperators.length > 0) setAddOperatorId(candidateOperators[0].operatorId);
    if (!inviteOperatorId && candidateOperators.length > 0) setInviteOperatorId(candidateOperators[0].operatorId);
  }, [addOperatorId, inviteOperatorId, candidateOperators]);

  const fail = (err: unknown) => {
    const message = (err as Error).message || String(err);
    setError(message);
    useAppStore.getState().toast(message, 'error');
  };

  const addMember = async () => {
    if (!addOperatorId.trim()) {
      setError('请选择或填写 operator_id');
      return;
    }
    setBusy(true);
    setError('');
    try {
      await rpc('AddTeamMember', {
        team_id: team.teamId,
        operator_id: addOperatorId.trim(),
        team_role: addRole,
      });
      useAppStore.getState().toast('团队成员已添加，项目范围已即时更新', 'ok');
      setAddOperatorId('');
      await refresh();
      onChanged();
    } catch (err) {
      fail(err);
    } finally {
      setBusy(false);
    }
  };

  const changeRole = async (member: TeamMember, role: string) => {
    if (role === member.teamRole) return;
    setError('');
    try {
      await rpc('UpdateTeamMember', {
        team_id: team.teamId,
        operator_id: member.operatorId,
        team_role: role,
      });
      useAppStore.getState().toast('成员角色已更新', 'ok');
      await refresh();
      onChanged();
    } catch (err) {
      fail(err);
      await refresh();
    }
  };

  const removeMember = async (member: TeamMember) => {
    const ok = await useAppStore.getState().confirm({
      title: '移除团队成员',
      message: `确认将 ${member.operatorName || member.operatorId} 从团队「${team.name}」移除？其通过该团队获得的项目访问范围会立即失效。`,
      confirmLabel: '移除',
      danger: true,
    });
    if (!ok) return;
    setError('');
    try {
      await rpc('RemoveTeamMember', { team_id: team.teamId, operator_id: member.operatorId });
      useAppStore.getState().toast('团队成员已移除', 'ok');
      await refresh();
      onChanged();
    } catch (err) {
      fail(err);
    }
  };

  const createInvite = async () => {
    if (!inviteOperatorId.trim()) {
      setError('请选择或填写目标 operator_id');
      return;
    }
    setBusy(true);
    setError('');
    try {
      const resp = await rpc<{ invite?: TeamInvite; token?: string }>('CreateTeamInvite', {
        team_id: team.teamId,
        operator_id: inviteOperatorId.trim(),
        team_role: inviteRole,
        ttl_seconds: Number(inviteTtl) || 0,
      });
      await refresh();
      onChanged();
      if (resp.token) {
        setTokenReveal({
          title: '一次性团队邀请令牌',
          subtitle: `绑定账户 ${resp.invite?.operatorName || resp.invite?.operatorId || inviteOperatorId} · 角色 ${labelFor(resp.invite?.teamRole || inviteRole)}`,
          token: resp.token,
        });
      }
    } catch (err) {
      fail(err);
    } finally {
      setBusy(false);
    }
  };

  const revokeInvite = async (inv: TeamInvite) => {
    const ok = await useAppStore.getState().confirm({
      title: '撤销团队邀请',
      message: `确认撤销邀请 ${inv.inviteId}？撤销后对应令牌立即失效。`,
      confirmLabel: '撤销',
      danger: true,
    });
    if (!ok) return;
    setError('');
    try {
      await rpc('RevokeTeamInvite', { invite_id: inv.inviteId });
      useAppStore.getState().toast('邀请已撤销', 'ok');
      await refresh();
      onChanged();
    } catch (err) {
      fail(err);
    }
  };

  return (
    <>
      <Drawer
        title={`团队 · ${team.name}`}
        subtitle={`${team.teamId} · ${labelFor(team.status)} · 成员 ${members.length} · 项目 ${team.projectCount ?? 0}`}
        onClose={onClose}
        footer={
          <div className="flex w-full items-center justify-between gap-2">
            <span className="text-[11.5px] text-muted">
              {canManage ? '你是该团队管理者；成员/项目范围变更即时生效' : '只读视图（成员可查看，管理者可编辑）'}
            </span>
            <div className="flex items-center gap-1.5">
              <button type="button" className="btn btn-sm" disabled={loading} onClick={() => void refresh()}>
                <IconRefresh size={13} className={loading ? 'animate-spin' : ''} />
                刷新
              </button>
              <button type="button" className="btn" onClick={onClose}>
                关闭
              </button>
            </div>
          </div>
        }
      >
        <div className="space-y-4">
          {error ? (
            <div className="whitespace-pre-wrap rounded border border-bad/40 bg-bad-soft px-3 py-2 text-[12px] text-bad">
              {error}
            </div>
          ) : null}
          {team.description ? <p className="text-[12.5px] leading-5 text-muted">{team.description}</p> : null}

          <SectionCard
            title={`成员（${members.length}）`}
            bodyClassName=""
            actions={
              canManage ? (
                <span className="text-[11px] text-muted">角色变更 / 移除 / 添加</span>
              ) : null
            }
          >
            <DataTable<TeamMember>
              columns={[
                {
                  label: '成员',
                  render: (m) => (
                    <div>
                      <div className="font-medium">{m.operatorName || '-'}</div>
                      <div className="font-mono text-[10.5px] text-muted">{m.operatorId}</div>
                    </div>
                  ),
                },
                {
                  label: '角色',
                  render: (m) =>
                    canManage ? (
                      <select
                        className="select !h-7 !w-[108px] !py-0 !text-[12px]"
                        value={m.teamRole}
                        onChange={(e) => void changeRole(m, e.target.value)}
                      >
                        <option value="owner">owner · 所有者</option>
                        <option value="admin">admin · 管理员</option>
                        <option value="member">member · 成员</option>
                      </select>
                    ) : (
                      <Badge tone={m.teamRole === 'owner' ? 'accent' : m.teamRole === 'admin' ? 'warn' : 'neutral'}>
                        {labelFor(m.teamRole)}
                      </Badge>
                    ),
                },
                { label: '添加人', render: (m) => <span className="text-[12px] text-muted">{m.addedBy || '-'}</span> },
                { label: '加入时间', render: (m) => <span className="text-[12px] text-muted">{fmtTime(m.addedAt)}</span> },
                {
                  label: '操作',
                  headerClassName: 'text-right',
                  className: 'text-right',
                  render: (m) =>
                    canManage ? (
                      <button
                        type="button"
                        className="btn btn-sm btn-danger"
                        title="移除成员（最后一名所有者不可移除）"
                        onClick={() => void removeMember(m)}
                      >
                        <IconTrash size={12} />
                        移除
                      </button>
                    ) : (
                      <span className="text-[11.5px] text-muted">-</span>
                    ),
                },
              ]}
              rows={members}
              rowKey={(m) => m.operatorId}
              empty="暂无团队成员"
            />
            {canManage ? (
              <div className="space-y-2 border-t border-line-soft bg-panel-2/40 px-3 py-3">
                <div className="text-[12px] font-medium text-text">添加成员</div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-[1fr_120px_auto]">
                  {operators.length > 0 ? (
                    <select
                      className="select !text-[12px]"
                      value={addOperatorId}
                      onChange={(e) => setAddOperatorId(e.target.value)}
                    >
                      <option value="">选择操作员…</option>
                      {candidateOperators.map((o) => (
                        <option key={o.operatorId} value={o.operatorId}>
                          {o.name}（{o.role} · {o.operatorId}）
                        </option>
                      ))}
                    </select>
                  ) : (
                    <input
                      className="input !text-[12px]"
                      value={addOperatorId}
                      onChange={(e) => setAddOperatorId(e.target.value)}
                      placeholder="目标 operator_id（需已存在且启用）"
                    />
                  )}
                  <select className="select !text-[12px]" value={addRole} onChange={(e) => setAddRole(e.target.value)}>
                    <option value="member">member</option>
                    <option value="admin">admin</option>
                    <option value="owner">owner</option>
                  </select>
                  <button type="button" className="btn btn-primary btn-sm" disabled={busy} onClick={() => void addMember()}>
                    <IconPlus size={12} />
                    添加成员
                  </button>
                </div>
                <div className="text-[11px] text-muted">
                  添加后目标操作员的项目访问范围会即时并入该团队拥有的项目，无需重新登录。
                </div>
              </div>
            ) : null}
          </SectionCard>

          <SectionCard title={`邀请（${invites.length}）`} bodyClassName="">
            <DataTable<TeamInvite>
              columns={[
                {
                  label: '目标账户',
                  render: (inv) => (
                    <div>
                      <div className="font-medium">{inv.operatorName || '-'}</div>
                      <div className="font-mono text-[10.5px] text-muted">{inv.operatorId}</div>
                    </div>
                  ),
                },
                { label: '授予角色', render: (inv) => <Badge>{labelFor(inv.teamRole)}</Badge> },
                { label: '过期时间', render: (inv) => <span className="text-[12px] text-muted">{fmtTime(inv.expiresAt)}</span> },
                { label: '状态', render: (inv) => <StateBadge value={inviteStatus(inv)} /> },
                {
                  label: '操作',
                  headerClassName: 'text-right',
                  className: 'text-right',
                  render: (inv) =>
                    canManage && inviteStatus(inv) === 'PENDING_INVITE' ? (
                      <button type="button" className="btn btn-sm btn-danger" onClick={() => void revokeInvite(inv)}>
                        撤销
                      </button>
                    ) : (
                      <span className="text-[11.5px] text-muted">-</span>
                    ),
                },
              ]}
              rows={invites}
              rowKey={(inv) => inv.inviteId}
              empty="暂无邀请记录"
            />
            {canManage ? (
              <div className="space-y-2 border-t border-line-soft bg-panel-2/40 px-3 py-3">
                <div className="text-[12px] font-medium text-text">生成一次性邀请</div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-[1fr_110px_110px_auto]">
                  {operators.length > 0 ? (
                    <select
                      className="select !text-[12px]"
                      value={inviteOperatorId}
                      onChange={(e) => setInviteOperatorId(e.target.value)}
                    >
                      <option value="">选择操作员…</option>
                      {candidateOperators.map((o) => (
                        <option key={o.operatorId} value={o.operatorId}>
                          {o.name}（{o.operatorId}）
                        </option>
                      ))}
                    </select>
                  ) : (
                    <input
                      className="input !text-[12px]"
                      value={inviteOperatorId}
                      onChange={(e) => setInviteOperatorId(e.target.value)}
                      placeholder="目标 operator_id"
                    />
                  )}
                  <select className="select !text-[12px]" value={inviteRole} onChange={(e) => setInviteRole(e.target.value)}>
                    <option value="member">member</option>
                    <option value="admin">admin</option>
                    <option value="owner">owner</option>
                  </select>
                  <input
                    className="input !text-[12px]"
                    type="number"
                    min={300}
                    max={604800}
                    value={inviteTtl}
                    title="有效期（秒），300..604800"
                    onChange={(e) => setInviteTtl(e.target.value)}
                  />
                  <button type="button" className="btn btn-primary btn-sm" disabled={busy} onClick={() => void createInvite()}>
                    <IconPlus size={12} />
                    生成邀请
                  </button>
                </div>
                <div className="text-[11px] text-muted">
                  邀请令牌绑定目标账户，目标操作员登录后执行 <code className="font-mono">c2ctl team invite accept &lt;token&gt;</code> 或 POST AcceptTeamInvite 接受。
                </div>
              </div>
            ) : null}
          </SectionCard>
          <div className="pb-2 text-[11px] text-muted">
            提示：邀请需要目标操作员账户已存在且处于启用状态；同一邀请只能被接受一次。
          </div>
        </div>
      </Drawer>
      {tokenReveal ? (
        <TokenRevealModal
          title={tokenReveal.title}
          subtitle={tokenReveal.subtitle}
          token={tokenReveal.token}
          onClose={() => setTokenReveal(null)}
        />
      ) : null}
    </>
  );
}

// --- access tab -------------------------------------------------------------

export function AccessTab() {
  const projects = useAppStore((s) => s.projects);
  const loadProjects = useAppStore((s) => s.loadProjects);
  const [teams, setTeams] = useState<Team[]>([]);
  const [operators, setOperators] = useState<OperatorAccount[]>([]);
  const [canManageOperators, setCanManageOperators] = useState(false);
  const [operatorNotice, setOperatorNotice] = useState('');
  const [loading, setLoading] = useState(false);
  const [operatorDialog, setOperatorDialog] = useState<{ mode: 'create' } | { mode: 'edit'; op: OperatorAccount } | null>(null);
  const [teamDialog, setTeamDialog] = useState<{ mode: 'create' } | { mode: 'edit'; team: Team } | null>(null);
  const [detailTeamId, setDetailTeamId] = useState('');
  const [tokenReveal, setTokenReveal] = useState<{ title: string; subtitle?: string; token: string } | null>(null);
  const [projectBusy, setProjectBusy] = useState('');
  const [acceptToken, setAcceptToken] = useState('');
  const [acceptBusy, setAcceptBusy] = useState(false);

  const loadTeams = useCallback(async () => {
    const resp = await rpc<{ teams?: Team[] }>('ListTeams', {});
    setTeams(resp.teams || []);
  }, []);

  const loadOperators = useCallback(async () => {
    try {
      const resp = await rpc<{ operators?: OperatorAccount[] }>('ListOperators', {});
      setOperators(resp.operators || []);
      setCanManageOperators(true);
      setOperatorNotice('');
    } catch (err) {
      setOperators([]);
      setCanManageOperators(false);
      const message = (err as Error).message || '';
      setOperatorNotice(message || '仅 admin 角色可查看与操作员账户');
    }
  }, []);

  const loadAll = useCallback(async () => {
    setLoading(true);
    const results = await Promise.allSettled([loadTeams(), loadOperators(), loadProjects()]);
    setLoading(false);
    const failed = results.find((r): r is PromiseRejectedResult => r.status === 'rejected');
    if (failed) useAppStore.getState().toast(`加载失败：${(failed.reason as Error).message || failed.reason}`, 'error');
  }, [loadTeams, loadOperators, loadProjects]);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const activeTeam = teams.find((t) => t.teamId === detailTeamId) || null;

  const canManageTeam = (team: Team) =>
    canManageOperators || team.callerRole === 'owner' || team.callerRole === 'admin';

  const rotateOperator = async (op: OperatorAccount) => {
    const ok = await useAppStore.getState().confirm({
      title: '轮换操作员令牌',
      message: `确认轮换 ${op.name} 的账户令牌？旧令牌与其在线会话将立即失效。`,
      confirmLabel: '轮换令牌',
      danger: true,
    });
    if (!ok) return;
    try {
      const resp = await rpc<{ operator?: OperatorAccount; token?: string }>('RotateOperatorToken', {
        operator_id: op.operatorId,
      });
      await loadOperators();
      if (resp.token) {
        setTokenReveal({
          title: '一次性操作员令牌',
          subtitle: `${resp.operator?.name || op.name} 的新令牌（旧令牌已失效）`,
          token: resp.token,
        });
      }
    } catch (err) {
      useAppStore.getState().toast(`轮换失败：${(err as Error).message}`, 'error');
    }
  };

  const deleteOperator = async (op: OperatorAccount) => {
    const ok = await useAppStore.getState().confirm({
      title: '删除操作员',
      message: `确认删除操作员 ${op.name}？其在线会话会被立即吊销，团队成员关系与未接受邀请会被清理。`,
      confirmLabel: '删除',
      danger: true,
    });
    if (!ok) return;
    try {
      await rpc('DeleteOperator', { operator_id: op.operatorId });
      useAppStore.getState().toast(`操作员 ${op.name} 已删除`, 'ok');
      await Promise.all([loadOperators(), loadTeams()]);
    } catch (err) {
      useAppStore.getState().toast(`删除失败：${(err as Error).message}`, 'error');
    }
  };

  const deleteTeam = async (team: Team) => {
    const ok = await useAppStore.getState().confirm({
      title: '删除团队',
      message: `确认删除团队「${team.name}」？仅当团队没有归属项目时可删除；成员关系与邀请记录会被清理。`,
      confirmLabel: '删除',
      danger: true,
    });
    if (!ok) return;
    try {
      await rpc('DeleteTeam', { team_id: team.teamId });
      useAppStore.getState().toast(`团队「${team.name}」已删除`, 'ok');
      if (detailTeamId === team.teamId) setDetailTeamId('');
      await Promise.all([loadTeams(), loadOperators()]);
    } catch (err) {
      useAppStore.getState().toast(`删除失败：${(err as Error).message}`, 'error');
    }
  };

  const assignProjectTeam = async (project: Project, teamId: string) => {
    setProjectBusy(project.projectId);
    try {
      if (project.implicit) {
        await rpc('UpsertProject', {
          project: {
            project_id: project.projectId,
            name: project.name || project.projectId,
            description: project.description || '',
            color: project.color || '',
            status: 'ACTIVE',
          },
        });
      }
      await rpc('SetProjectTeam', { project_id: project.projectId, team_id: teamId });
      useAppStore.getState().toast(
        teamId ? `项目 ${project.projectId} 已归属团队` : `项目 ${project.projectId} 已解除团队归属`,
        'ok',
      );
      await Promise.all([loadProjects(), loadTeams()]);
    } catch (err) {
      useAppStore.getState().toast(`项目团队归属更新失败：${(err as Error).message}`, 'error');
    } finally {
      setProjectBusy('');
    }
  };

  const acceptInvite = async () => {
    const token = acceptToken.trim();
    if (!token) return;
    setAcceptBusy(true);
    try {
      const resp = await rpc<{ member?: TeamMember; team?: Team }>('AcceptTeamInvite', { token });
      useAppStore.getState().toast(
        `已加入团队「${resp.team?.name || resp.member?.teamId || ''}」（角色：${labelFor(resp.member?.teamRole || 'member')}）`,
        'ok',
      );
      setAcceptToken('');
      await Promise.all([loadTeams(), loadOperators(), useAppStore.getState().refreshAll()]);
    } catch (err) {
      useAppStore.getState().toast(`接受邀请失败：${(err as Error).message}`, 'error');
    } finally {
      setAcceptBusy(false);
    }
  };

  const saveOperator = async (message: string, token?: string, title?: string) => {
    setOperatorDialog(null);
    useAppStore.getState().toast(message, 'ok');
    if (token) setTokenReveal({ title: title || '一次性令牌', token });
    await Promise.all([loadOperators(), loadTeams()]);
  };

  const saveTeam = async (message: string) => {
    setTeamDialog(null);
    useAppStore.getState().toast(message, 'ok');
    await Promise.all([loadTeams(), loadOperators()]);
  };

  return (
    <>
      <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-[12px] text-muted">
              团队拥有项目并向成员继承项目范围；操作员直接项目范围与团队项目取并集。变更即时刷新在线会话权限。
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <form
                className="flex items-center gap-1.5"
                onSubmit={(e) => {
                  e.preventDefault();
                  void acceptInvite();
                }}
              >
                <input
                  className="input !h-7.5 !w-[240px] font-mono !text-[11.5px]"
                  placeholder="csinv_… 团队邀请令牌"
                  value={acceptToken}
                  onChange={(e) => setAcceptToken(e.target.value)}
                  aria-label="团队邀请令牌"
                />
                <button type="submit" className="btn btn-sm" disabled={acceptBusy || !acceptToken.trim()}>
                  {acceptBusy ? '加入中…' : '接受邀请'}
                </button>
              </form>
              <button type="button" className="btn btn-sm" disabled={loading} onClick={() => void loadAll()}>
                <IconRefresh size={13} className={loading ? 'animate-spin' : ''} />
                刷新
              </button>
            </div>
          </div>

          <SectionCard
            title={`操作员账户（${canManageOperators ? operators.length : '-'}）`}
            bodyClassName=""
            actions={
              canManageOperators ? (
                <button type="button" className="btn btn-primary btn-sm" onClick={() => setOperatorDialog({ mode: 'create' })}>
                  <IconPlus size={12} />
                  新建操作员
                </button>
              ) : null
            }
          >
            {canManageOperators ? (
              <DataTable<OperatorAccount>
                columns={[
                  {
                    label: '操作员',
                    render: (o) => (
                      <div>
                        <div className="font-medium">{o.name}</div>
                        <div className="font-mono text-[10.5px] text-muted">{o.operatorId}</div>
                      </div>
                    ),
                  },
                  {
                    label: '角色',
                    render: (o) => (
                      <Badge tone={o.role === 'admin' ? 'accent' : o.role === 'auditor' ? 'warn' : 'neutral'}>
                        {labelFor(o.role)}
                      </Badge>
                    ),
                  },
                  {
                    label: '直接项目范围',
                    render: (o) => {
                      const list = o.projects || [];
                      if (list.includes('*')) return <Badge tone="ok">全部项目 (*)</Badge>;
                      if (list.length === 0) return <span className="text-[11.5px] text-muted">仅团队项目</span>;
                      return (
                        <div className="flex flex-wrap gap-1">
                          {list.map((p) => (
                            <code key={p} className="rounded bg-panel-2 px-1.5 py-px font-mono text-[10.5px]">
                              {p}
                            </code>
                          ))}
                        </div>
                      );
                    },
                  },
                  { label: '状态', render: (o) => <StateBadge value={o.status || 'ACTIVE'} /> },
                  { label: '创建时间', render: (o) => <span className="text-[11.5px] text-muted">{fmtTime(o.createdAt)}</span> },
                  {
                    label: '操作',
                    headerClassName: 'text-right',
                    className: 'text-right',
                    render: (o) => (
                      <div className="flex justify-end gap-1">
                        <button
                          type="button"
                          className="btn btn-sm"
                          title="编辑角色 / 项目范围 / 状态"
                          onClick={() => setOperatorDialog({ mode: 'edit', op: o })}
                        >
                          <IconPencil size={12} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          title="轮换令牌"
                          onClick={() => void rotateOperator(o)}
                        >
                          <IconKey size={12} />
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          title="删除操作员"
                          onClick={() => void deleteOperator(o)}
                        >
                          <IconTrash size={12} />
                        </button>
                      </div>
                    ),
                  },
                ]}
                rows={operators}
                rowKey={(o) => o.operatorId}
                empty="尚未创建命名操作员账户"
              />
            ) : (
              <div className="px-3 py-6 text-center text-[12px] leading-5 text-muted">
                {operatorNotice || '仅 admin 角色可查看与管理操作员账户'}
                <div className="mt-1 text-[11px]">团队成员与项目归属仍可在下方查看/管理（取决于团队角色）。</div>
              </div>
            )}
          </SectionCard>

          <SectionCard
            title={`团队（${teams.length}）`}
            bodyClassName=""
            actions={
              <button type="button" className="btn btn-primary btn-sm" onClick={() => setTeamDialog({ mode: 'create' })}>
                <IconPlus size={12} />
                新建团队
              </button>
            }
          >
            <DataTable<Team>
              columns={[
                {
                  label: '团队',
                  render: (t) => (
                    <div>
                      <div className="font-medium">{t.name}</div>
                      <div className="max-w-[360px] truncate text-[11px] text-muted">{t.description || t.teamId}</div>
                    </div>
                  ),
                },
                { label: '状态', render: (t) => <StateBadge value={t.status || 'ACTIVE'} /> },
                {
                  label: '我的角色',
                  render: (t) =>
                    t.callerRole ? (
                      <Badge tone={t.callerRole === 'owner' ? 'accent' : t.callerRole === 'admin' ? 'warn' : 'neutral'}>
                        {labelFor(t.callerRole)}
                      </Badge>
                    ) : (
                      <span className="text-[11.5px] text-muted">{canManageOperators ? '账户管理员' : '-'}</span>
                    ),
                },
                { label: '成员', render: (t) => <span className="tabular-nums">{t.memberCount ?? 0}</span> },
                { label: '项目', render: (t) => <span className="tabular-nums">{t.projectCount ?? 0}</span> },
                {
                  label: '操作',
                  headerClassName: 'text-right',
                  className: 'text-right',
                  render: (t) => (
                    <div className="flex justify-end gap-1">
                      <button type="button" className="btn btn-sm" onClick={() => setDetailTeamId(t.teamId)}>
                        成员 / 邀请
                      </button>
                      {canManageTeam(t) ? (
                        <button
                          type="button"
                          className="btn btn-sm"
                          title="编辑团队"
                          onClick={() => setTeamDialog({ mode: 'edit', team: t })}
                        >
                          <IconPencil size={12} />
                        </button>
                      ) : null}
                      {canManageOperators || t.callerRole === 'owner' ? (
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          title="删除团队（需无归属项目）"
                          onClick={() => void deleteTeam(t)}
                        >
                          <IconTrash size={12} />
                        </button>
                      ) : null}
                    </div>
                  ),
                },
              ]}
              rows={teams}
              rowKey={(t) => t.teamId}
              empty="暂无可见团队；点击「新建团队」开始"
            />
          </SectionCard>

          <SectionCard
            title={`项目工作区与团队归属（${projects.length}）`}
            bodyClassName=""
            actions={
              <span className="text-[11px] text-muted">
                归属后，该团队所有成员继承项目 VRF 的会话 / 任务 / 事件访问范围
              </span>
            }
          >
            <DataTable<Project>
              columns={[
                {
                  label: '项目',
                  render: (p) => (
                    <div className="flex items-center gap-2">
                      <span
                        aria-hidden="true"
                        className="h-4 w-1 flex-none rounded-full"
                        style={{ background: p.color || '#4f8cff' }}
                      />
                      <div>
                        <div className="font-medium">{p.name || p.projectId}</div>
                        <div className="font-mono text-[10.5px] text-muted">{p.projectId}</div>
                      </div>
                    </div>
                  ),
                },
                { label: '状态', render: (p) => <StateBadge value={p.status || 'ACTIVE'} /> },
                {
                  label: '类型',
                  render: (p) => (
                    <Badge tone={p.implicit ? 'warn' : 'neutral'}>{p.implicit ? '隐式 VRF' : '显式项目'}</Badge>
                  ),
                },
                {
                  label: '归属团队',
                  render: (p) => (
                    <select
                      className="select !h-7 !w-[220px] !py-0 !text-[12px]"
                      value={p.teamId || ''}
                      disabled={projectBusy === p.projectId}
                      onChange={(e) => void assignProjectTeam(p, e.target.value)}
                      title={p.implicit ? '选择团队时会自动登记为显式项目工作区' : '变更项目归属团队'}
                    >
                      <option value="">（未归属团队）</option>
                      {teams.map((t) => (
                        <option key={t.teamId} value={t.teamId}>
                          {t.name}
                          {t.status === 'ARCHIVED' ? '（已归档）' : ''}
                        </option>
                      ))}
                    </select>
                  ),
                },
              ]}
              rows={projects}
              rowKey={(p) => p.projectId}
              empty="暂无项目工作区"
            />
          </SectionCard>

          <div className="pb-2 text-[11px] leading-4 text-muted">
            边界：项目 ID 仍是 VRF 命名空间；独立团队/成员邀请不等同于数据库级分区或 SSO。受限账户的全局基础设施查询与全局事件仍按 M11 既有策略处理。
          </div>
      </div>

      {operatorDialog ? (
        <OperatorDialog
          operator={operatorDialog.mode === 'edit' ? operatorDialog.op : undefined}
          onClose={() => setOperatorDialog(null)}
          onSaved={(message, token, title) => void saveOperator(message, token, title)}
        />
      ) : null}
      {teamDialog ? (
        <TeamDialog
          team={teamDialog.mode === 'edit' ? teamDialog.team : undefined}
          onClose={() => setTeamDialog(null)}
          onSaved={(message) => void saveTeam(message)}
        />
      ) : null}
      {activeTeam ? (
        <TeamDetailDrawer
          team={activeTeam}
          operators={operators}
          canManage={canManageTeam(activeTeam)}
          onClose={() => setDetailTeamId('')}
          onChanged={() => void Promise.all([loadTeams(), loadOperators()])}
        />
      ) : null}
      {tokenReveal ? (
        <TokenRevealModal
          title={tokenReveal.title}
          subtitle={tokenReveal.subtitle}
          token={tokenReveal.token}
          onClose={() => setTokenReveal(null)}
        />
      ) : null}
    </>
  );
}
