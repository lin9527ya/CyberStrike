import { useState } from 'react';
import type { SessionSummary, Task } from '../../api/types';
import { HeartbeatPolicyDialog } from '../../components/HeartbeatPolicyDialog';
import { TrafficPolicyDialog } from '../../components/TrafficPolicyDialog';
import { Badge, CopyButton, KeyValue, SectionCard, StateBadge } from '../../components/ui';
import { findActiveLease, fmtAgo, fmtTime, leaseTokenForActor, shortId } from '../../lib/format';
import { isTerminalTask, labelFor } from '../../lib/labels';
import { useAppStore } from '../../store';

export function OverviewTab({ session }: { session: SessionSummary }) {
  const [heartbeatOpen, setHeartbeatOpen] = useState(false);
  const [trafficOpen, setTrafficOpen] = useState(false);
  const leases = useAppStore((s) => s.leases);
  const operator = useAppStore((s) => s.operator);
  const tasks = useAppStore((s) => s.tasks);
  const sessions = useAppStore((s) => s.sessions);
  const listeners = useAppStore((s) => s.listeners);
  const openLeaseDialog = useAppStore((s) => s.openLeaseDialog);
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
    .slice(0, 6);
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
    <div className="h-full overflow-auto p-3">
      <div className="grid items-start gap-3 lg:grid-cols-2">
        <SectionCard
          title="主机与会话态势"
          actions={
            <span className="inline-flex items-center gap-1">
              <button type="button" className="btn btn-xs" onClick={() => setHeartbeatOpen(true)}>
                心跳策略…
              </button>
              <button type="button" className="btn btn-xs" onClick={() => setTrafficOpen(true)}>
                速率策略…
              </button>
            </span>
          }
        >
          <div className="p-3">
            <KeyValue
              className="!text-[12px]"
              items={[
                ['主机', <span className="maskable">{session.hostname || '-'}</span>],
                [
                  '会话 ID',
                  <span className="inline-flex flex-wrap items-center gap-1">
                    <code className="break-all font-mono text-[11px]">{session.sessionId}</code>
                    <CopyButton text={session.sessionId} title="复制会话 ID" />
                  </span>,
                ],
                ['用户', <span className="maskable font-mono">{session.username || '-'}</span>],
                ['VRF', session.vrfId || '-'],
                ['IP 地址', <span className="maskable font-mono">{(session.ips || []).join(', ') || '-'}</span>],
                ['系统', `${session.osBuild || '-'} · ${session.arch || '-'}`],
                ['状态', <StateBadge value={session.state} />],
                [
                  '休眠 / 抖动',
                  `${session.sleepSec ?? '-'}s · ±${session.jitterPct ?? 0}%${session.heartbeatPolicy ? '（策略覆盖）' : ''}`,
                ],
                ...(session.heartbeatPolicy
                  ? [['工作窗口', session.heartbeatPolicy.workWindow || '全天'] as [string, string]]
                  : []),
                ...(session.heartbeatPolicy?.longTailPct
                  ? [['长尾心跳', `+${session.heartbeatPolicy.longTailPct}%`] as [string, string]]
                  : []),
                ['密钥代次', <code className="font-mono">#{session.keyEpoch ?? 1}</code>],
                [
                  '速率策略',
                  session.trafficPolicy
                    ? `Blob/OOB ${session.trafficPolicy.blobKbps || '不限'} KiB/s · 任务 ${session.trafficPolicy.tasksPerMin || '不限'} 次/分（代次 #${session.trafficPolicyGeneration ?? 0}）`
                    : '不限速（未设置覆盖）',
                ],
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
                    <code className="break-all font-mono text-[11px]">{session.implantUuid || '-'}</code>
                    {session.implantUuid ? <CopyButton text={session.implantUuid} title="复制植入体 ID" /> : null}
                  </span>,
                ],
                ['监听器', listener ? `${listener.name}（${shortId(listener.listenerId, 10)}）` : session.listenerId ? shortId(session.listenerId, 12) : '-'],
              ]}
            />
            {heartbeatOpen ? (
              <HeartbeatPolicyDialog session={session} onClose={() => setHeartbeatOpen(false)} />
            ) : null}
            {trafficOpen ? (
              <TrafficPolicyDialog session={session} onClose={() => setTrafficOpen(false)} />
            ) : null}
          </div>
        </SectionCard>

        <div className="space-y-3">
          <SectionCard title="租约锁状态">
            <div className="space-y-2.5 p-3">
              {lease ? (
                <>
                  <KeyValue
                    className="!text-[12px]"
                    items={[
                      ['模式', <StateBadge value={lease.lockMode} />],
                      ['持有者', `${lease.holderId || '-'}${lease.holderKind ? ` · ${labelFor(lease.holderKind)}` : ''}`],
                      [
                        '栅栏令牌',
                        <code className="font-mono text-[11.5px]">{mine || String(lease.fencingToken ?? '-')}</code>,
                      ],
                      ['阶段', labelFor(lease.leasePhase || '-')],
                      ['过期', fmtTime(lease.expiresAt)],
                    ]}
                  />
                  {lease.lockMode === 'LEASE_MODE_SHARED_READ' && (lease.holders || []).length > 0 ? (
                    <div className="space-y-1 rounded border border-line-soft bg-panel-2 p-2 text-[11.5px]">
                      <div className="font-medium text-muted">共享持有者</div>
                      {(lease.holders || []).map((h) => (
                        <div key={h.holderId} className="flex flex-wrap justify-between gap-2">
                          <span>
                            {h.holderId} · p{h.holderPriority ?? '-'}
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
                        <button type="button" className="btn btn-xs" onClick={() => openLeaseDialog('renew', session.sessionId)}>
                          续期
                        </button>
                        <button type="button" className="btn btn-xs btn-danger" onClick={() => void releaseLease(session.sessionId)}>
                          释放
                        </button>
                      </>
                    ) : (
                      <>
                        <button
                          type="button"
                          className="btn btn-xs btn-primary"
                          onClick={() => openLeaseDialog('acquire', session.sessionId, 'LEASE_MODE_EXCLUSIVE_MUTATE')}
                        >
                          申请独占接管
                        </button>
                        <span className="self-center text-[11px] text-muted">当前由其他操作员 / AI 持有</span>
                      </>
                    )}
                  </div>
                </>
              ) : (
                <>
                  <p className="text-[12px] leading-5 text-muted">
                    当前空闲；写任务需申请独占接管或由战术包络覆盖审批。
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    <button
                      type="button"
                      className="btn btn-xs btn-primary"
                      onClick={() => openLeaseDialog('acquire', session.sessionId, 'LEASE_MODE_EXCLUSIVE_MUTATE')}
                    >
                      申请独占写
                    </button>
                    <button
                      type="button"
                      className="btn btn-xs"
                      onClick={() => openLeaseDialog('acquire', session.sessionId, 'LEASE_MODE_SHARED_READ')}
                    >
                      申请共享读
                    </button>
                  </div>
                </>
              )}
            </div>
          </SectionCard>

          <SectionCard
            title="最近任务"
            actions={
              <button type="button" className="btn btn-xs btn-ghost" onClick={() => setWorkspaceTab('tasks', session.sessionId)}>
                全部任务
              </button>
            }
          >
            <div className="p-1.5">
              {sessionTasks.length === 0 ? (
                <div className="px-2 py-3 text-center text-[12px] text-muted">该会话暂无任务。</div>
              ) : (
                <div className="space-y-0.5">
                  {sessionTasks.map((t: Task) => (
                    <button
                      key={t.taskId}
                      type="button"
                      className="flex w-full items-center justify-between gap-2 rounded px-2 py-1 text-left text-[12px] hover:bg-hover"
                      onClick={() => openTaskDetail(t.taskId, !isTerminalTask(t.state))}
                    >
                      <span className="min-w-0 flex-1 truncate">
                        <code className="font-mono">{t.capabilityId}</code>
                        <span className="ml-2 font-mono text-[10.5px] text-muted">{shortId(t.taskId, 10)}</span>
                      </span>
                      <StateBadge value={t.state} />
                      <span className="w-14 flex-none text-right font-mono text-[10.5px] tabular-nums text-muted">
                        {fmtAgo(t.updatedAt || t.createdAt)}
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </div>
          </SectionCard>

          <SectionCard
            title="世界模型关联"
            actions={
              <button type="button" className="btn btn-xs" onClick={() => setView('world')}>
                打开拓扑视图
              </button>
            }
          >
            <div className="space-y-2 p-3">
              {graphNodes.length === 0 ? (
                <p className="text-[12px] text-muted">当前 VRF 下世界模型暂无节点。</p>
              ) : (
                <>
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[12px] text-muted">
                    <span>
                      v{String(graph.worldVersion ?? 0)} · {graphNodes.length} 节点 / {graphEdges.length} 边
                    </span>
                    {hostEntity ? (
                      <button
                        type="button"
                        className="btn btn-xs"
                        onClick={() => {
                          setView('world');
                          useAppStore.getState().openEntity(hostEntity.entityId);
                        }}
                      >
                        定位当前主机实体
                      </button>
                    ) : null}
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {Object.entries(typeCounts).map(([k, v]) => (
                      <Badge key={k}>
                        {labelFor(k)} {v}
                      </Badge>
                    ))}
                  </div>
                </>
              )}
            </div>
          </SectionCard>
        </div>
      </div>
    </div>
  );
}
