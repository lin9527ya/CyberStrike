import { useState } from 'react';
import type { SessionSummary, Task } from '../../api/types';
import { HeartbeatPolicyDialog } from '../../components/HeartbeatPolicyDialog';
import { Badge, CopyButton, KeyValue, SectionCard, StateBadge } from '../../components/ui';
import { findActiveLease, fmtAgo, fmtTime, leaseTokenForActor, shortId } from '../../lib/format';
import { isTerminalTask, labelFor } from '../../lib/labels';
import { useAppStore } from '../../store';

const QUICK_CAPS: { label: string; cap: string; params?: Record<string, unknown>; title: string }[] = [
  { label: '身份', cap: 'linux.whoami', title: '当前身份 whoami' },
  { label: '进程 ps', cap: 'linux.ps', title: '进程列表' },
  { label: '网络', cap: 'linux.netstat', title: '网络连接与监听' },
  { label: '系统信息', cap: 'linux.sysinfo', title: '系统信息' },
  { label: '本地账户', cap: 'linux.users', title: '本地账户' },
  { label: '环境变量', cap: 'linux.env', title: '环境变量' },
  { label: '主机名', cap: 'linux.hostname', title: '主机名' },
  { label: '目录', cap: 'linux.ls', params: { path: '.' }, title: '列出当前目录' },
];

export function OverviewTab({ session }: { session: SessionSummary }) {
  const [heartbeatOpen, setHeartbeatOpen] = useState(false);
  const leases = useAppStore((s) => s.leases);
  const operator = useAppStore((s) => s.operator);
  const tasks = useAppStore((s) => s.tasks);
  const sessions = useAppStore((s) => s.sessions);
  const listeners = useAppStore((s) => s.listeners);
  const runQuickCapability = useAppStore((s) => s.runQuickCapability);
  const openRunCapability = useAppStore((s) => s.openRunCapability);
  const openLeaseDialog = useAppStore((s) => s.openLeaseDialog);
  const renewLease = useAppStore((s) => s.renewLease);
  const releaseLease = useAppStore((s) => s.releaseLease);
  const openTaskDetail = useAppStore((s) => s.openTaskDetail);
  const setWorkspaceTab = useAppStore((s) => s.setWorkspaceTab);
  const selectSession = useAppStore((s) => s.selectSession);
  const graph = useAppStore((s) => s.graph);
  const setView = useAppStore((s) => s.setView);

  const lease = findActiveLease(leases, session.sessionId);
  const mine = lease ? leaseTokenForActor(lease, operator) : '';
  const parent = session.parentSessionId ? sessions.find((s) => s.sessionId === session.parentSessionId) : null;
  const children = sessions.filter((s) => s.parentSessionId === session.sessionId);
  const listener = listeners.find((l) => l.listenerId === session.listenerId);
  const sessionTasks = tasks
    .filter((t) => t.sessionId === session.sessionId)
    .slice()
    .sort((a, b) => new Date(b.updatedAt || b.createdAt || 0).getTime() - new Date(a.updatedAt || a.createdAt || 0).getTime())
    .slice(0, 5);
  const graphNodes = graph.nodes || [];
  const graphEdges = graph.edges || [];
  const hostEntity = session.hostEntityId
    ? graphNodes.find((n) => n.entityId === session.hostEntityId) || null
    : null;
  const typeCounts: Record<string, number> = {};
  for (const n of graphNodes) {
    const k = n.entityType || 'UNKNOWN';
    typeCounts[k] = (typeCounts[k] || 0) + 1;
  }

  return (
    <div className="h-full overflow-auto p-4">
      <div className="grid items-start gap-4 lg:grid-cols-2">
        <SectionCard title="会话信息">
          <div className="p-4">
            <KeyValue
              items={[
                ['主机', session.hostname || '-'],
                [
                  '会话 ID',
                  <span className="inline-flex flex-wrap items-center gap-1">
                    <code className="break-all font-mono text-[11.5px]">{session.sessionId}</code>
                    <CopyButton text={session.sessionId} title="复制会话 ID" />
                  </span>,
                ],
                ['用户', session.username || '-'],
                ['VRF', session.vrfId || '-'],
                ['IP 地址', (session.ips || []).join(', ') || '-'],
                ['系统', `${session.osBuild || '-'} · ${session.arch || '-'}`],
                ['状态', <StateBadge value={session.state} />],
                [
                  '休眠',
                  `${session.sleepSec ?? '-'}s · 抖动 ${session.jitterPct ?? '-'}%${session.heartbeatPolicy ? '（策略覆盖）' : ''}`,
                ],
                ...(session.heartbeatPolicy
                  ? [['工作窗口', session.heartbeatPolicy.workWindow || '全天'] as [string, string]]
                  : []),
                ['密钥代次', `#${session.keyEpoch ?? 1}`],
                ['最近在线', `${fmtTime(session.lastSeenAt)}（${fmtAgo(session.lastSeenAt)}）`],
                [
                  '父会话',
                  parent ? (
                    <button type="button" className="text-accent hover:underline" onClick={() => selectSession(parent.sessionId)}>
                      {parent.hostname || parent.sessionId.slice(-8)}
                    </button>
                  ) : (
                    '-'
                  ),
                ],
                [
                  '子会话',
                  children.length ? (
                    <span className="inline-flex flex-wrap gap-2">
                      {children.map((c) => (
                        <button
                          key={c.sessionId}
                          type="button"
                          className="text-accent hover:underline"
                          onClick={() => selectSession(c.sessionId)}
                        >
                          {c.hostname || c.sessionId.slice(-8)}
                        </button>
                      ))}
                    </span>
                  ) : (
                    '-'
                  ),
                ],
                [
                  '植入体',
                  <span className="inline-flex flex-wrap items-center gap-1">
                    <code className="break-all font-mono text-[11.5px]">{session.implantUuid || '-'}</code>
                    {session.implantUuid ? <CopyButton text={session.implantUuid} title="复制植入体 ID" /> : null}
                  </span>,
                ],
                ['监听器', listener ? `${listener.name}（${shortId(listener.listenerId, 10)}）` : session.listenerId ? shortId(session.listenerId, 12) : '-'],
              ]}
            />
            <div className="mt-3 flex items-center justify-between gap-2 border-t border-line-soft pt-3">
              <span className="text-[12px] text-muted">
                {session.heartbeatPolicy ? '已应用操作员心跳覆盖与工作窗口' : '使用植入体上报/编译期的心跳参数'}
              </span>
              <button type="button" className="btn btn-sm" onClick={() => setHeartbeatOpen(true)}>
                心跳策略…
              </button>
            </div>
            {heartbeatOpen ? (
              <HeartbeatPolicyDialog session={session} onClose={() => setHeartbeatOpen(false)} />
            ) : null}
          </div>
        </SectionCard>

        <SectionCard title="租约">
          <div className="space-y-3 p-4">
            {lease ? (
              <>
                <KeyValue
                  items={[
                    ['模式', <StateBadge value={lease.lockMode} />],
                    ['持有者', `${lease.holderId || '-'}${lease.holderKind ? ` · ${labelFor(lease.holderKind)}` : ''}`],
                    [
                      '栅栏令牌',
                      <code className="font-mono text-[12px]">{mine || String(lease.fencingToken ?? '-')}</code>,
                    ],
                    ['阶段', labelFor(lease.leasePhase || '-')],
                    ['过期', fmtTime(lease.expiresAt)],
                  ]}
                />
                {lease.lockMode === 'LEASE_MODE_SHARED_READ' && (lease.holders || []).length > 0 ? (
                  <div className="space-y-1 rounded-md border border-line-soft bg-panel-2 p-2.5 text-[12px]">
                    <div className="text-[11.5px] font-medium text-muted">共享持有者</div>
                    {(lease.holders || []).map((h) => (
                      <div key={h.holderId} className="flex flex-wrap justify-between gap-2">
                        <span>
                          {h.holderId} · 优先级 {h.holderPriority ?? '-'}
                        </span>
                        <span className="font-mono text-muted">
                          令牌 {String(h.fencingToken ?? '-')} · {fmtTime(h.expiresAt)}
                        </span>
                      </div>
                    ))}
                  </div>
                ) : null}
                <div className="flex flex-wrap gap-1.5">
                  {mine ? (
                    <>
                      <button type="button" className="btn btn-sm" onClick={() => openLeaseDialog('renew', session.sessionId)}>
                        续期
                      </button>
                      <button type="button" className="btn btn-sm btn-danger" onClick={() => void releaseLease(session.sessionId)}>
                        释放
                      </button>
                    </>
                  ) : (
                    <>
                      <button
                        type="button"
                        className="btn btn-sm btn-primary"
                        onClick={() => openLeaseDialog('acquire', session.sessionId, 'LEASE_MODE_EXCLUSIVE_MUTATE')}
                      >
                        申请独占接管
                      </button>
                      <span className="self-center text-[11.5px] text-muted">当前由其他操作员 / AI 持有</span>
                    </>
                  )}
                </div>
              </>
            ) : (
              <>
                <p className="text-[12.5px] leading-5 text-muted">
                  当前没有活动租约；创建写任务前需先独占接管，或由战术包络覆盖审批要求。共享读租约可与其他只读持有者并存。
                </p>
                <div className="flex flex-wrap gap-1.5">
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    onClick={() => openLeaseDialog('acquire', session.sessionId, 'LEASE_MODE_EXCLUSIVE_MUTATE')}
                  >
                    申请独占写
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => openLeaseDialog('acquire', session.sessionId, 'LEASE_MODE_SHARED_READ')}
                  >
                    申请共享读
                  </button>
                </div>
              </>
            )}
          </div>
        </SectionCard>

        <SectionCard title="快速侦察">
          <div className="grid grid-cols-3 gap-1.5 p-4 sm:grid-cols-4">
            {QUICK_CAPS.map((q) => (
              <button
                key={q.cap}
                type="button"
                className="btn btn-sm !justify-start"
                title={q.title}
                onClick={() => void runQuickCapability(session.sessionId, q.cap, q.params || {})}
              >
                {q.label}
              </button>
            ))}
            <button
              type="button"
              className="btn btn-sm !justify-start"
              title="计算文件 SHA-256"
              onClick={() => openRunCapability('linux.hash', null, session.sessionId)}
            >
              哈希…
            </button>
            <button
              type="button"
              className="btn btn-sm !justify-start"
              title="显式 argv 启动短进程"
              onClick={() => openRunCapability('linux.exec', null, session.sessionId)}
            >
              exec…
            </button>
            <button
              type="button"
              className="btn btn-sm !justify-start"
              title="列出目录"
              onClick={() => openRunCapability('linux.ls', null, session.sessionId)}
            >
              ls…
            </button>
            <button
              type="button"
              className="btn btn-sm !justify-start"
              title="选择任意能力"
              onClick={() => openRunCapability('', null, session.sessionId)}
            >
              自定义…
            </button>
          </div>
        </SectionCard>

        <SectionCard
          title="最近任务"
          actions={
            <button type="button" className="btn btn-sm btn-ghost" onClick={() => setWorkspaceTab('tasks', session.sessionId)}>
              查看全部
            </button>
          }
        >
          <div className="p-2">
            {sessionTasks.length === 0 ? (
              <div className="px-2 py-4 text-center text-[12.5px] text-muted">该会话暂无任务。</div>
            ) : (
              <div className="space-y-1">
                {sessionTasks.map((t: Task) => (
                  <button
                    key={t.taskId}
                    type="button"
                    className="flex w-full items-center justify-between gap-2 rounded-md px-2 py-1.5 text-left hover:bg-hover"
                    onClick={() => openTaskDetail(t.taskId, !isTerminalTask(t.state))}
                  >
                    <span className="min-w-0 flex-1 truncate">
                      <code className="font-mono text-[12px]">{t.capabilityId}</code>
                      <span className="ml-2 font-mono text-[11px] text-muted">{shortId(t.taskId, 10)}</span>
                    </span>
                    <StateBadge value={t.state} />
                    <span className="w-16 flex-none text-right text-[11px] text-muted">{fmtAgo(t.updatedAt || t.createdAt)}</span>
                  </button>
                ))}
              </div>
            )}
          </div>
        </SectionCard>

        <div className="lg:col-span-2">
          <SectionCard
            title="世界模型"
            actions={
              <button type="button" className="btn btn-sm" onClick={() => setView('world')}>
                打开态势视图
              </button>
            }
          >
            <div className="space-y-2.5 p-4">
              {graphNodes.length === 0 ? (
                <p className="text-[12.5px] leading-5 text-muted">
                  世界模型为空。会话注册、主机发现与观测会投影为节点和关系；可切换顶部 VRF 过滤后查看。
                </p>
              ) : (
                <>
                  <div className="flex flex-wrap items-center gap-2 text-[12.5px] text-muted">
                    <span>
                      版本 {String(graph.worldVersion ?? 0)} · {graphNodes.length} 节点 / {graphEdges.length} 边
                    </span>
                    {hostEntity ? (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => {
                          setView('world');
                          useAppStore.getState().openEntity(hostEntity.entityId);
                        }}
                      >
                        定位到当前主机实体
                      </button>
                    ) : null}
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {Object.entries(typeCounts).map(([k, v]) => (
                      <Badge key={k}>
                        {labelFor(k)} {v}
                      </Badge>
                    ))}
                  </div>
                  <p className="text-[11.5px] text-muted">
                    图谱已移至「态势」视图：支持全屏画布、搜索筛选、实体检视与窗口适配。
                  </p>
                </>
              )}
            </div>
          </SectionCard>
        </div>
      </div>
    </div>
  );
}
