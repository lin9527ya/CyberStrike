import { useEffect, useRef, useState } from 'react';
import type { DiagnosticsResponse, DiagnosticFinding, DiagnosticEvent, TaskTransition } from '../api/types';
import { fmtTime, shortId } from '../lib/format';
import { labelFor, stateTone } from '../lib/labels';
import { useAppStore, type DiagnosticsQuery } from '../store';
import { Badge, DataTable, StateBadge } from './ui';

function diagTone(status: string | undefined): 'ok' | 'warn' | 'bad' | 'neutral' {
  const s = String(status || '').toUpperCase();
  if (s === 'OK') return 'ok';
  if (s === 'WARN' || s === 'INFO') return 'warn';
  if (s === 'BLOCKED' || s === 'FAILED') return 'bad';
  return 'neutral';
}

function diagTime(ms: string | number | undefined): string {
  if (ms === undefined || ms === null || ms === '') return '-';
  const n = Number(ms);
  if (!Number.isFinite(n)) return String(ms);
  return fmtTime(n);
}

export function DiagnosticsResultView({ resp }: { resp: DiagnosticsResponse }) {
  const openTaskDetail = useAppStore((s) => s.openTaskDetail);
  const findings = resp.findings || [];
  const tasks = resp.tasks || [];
  const transitions = (resp.transitions || [])
    .slice()
    .sort((a, b) => new Date(a.occurredAt || 0).getTime() - new Date(b.occurredAt || 0).getTime())
    .slice(0, 30);
  const events = (resp.events || []).slice(0, 30);
  const leases = resp.leases || [];
  const audits = resp.audit || [];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-1.5">
        <Badge tone={resp.probableLayer ? 'warn' : 'ok'}>疑似层：{resp.probableLayer || '-'}</Badge>
        <Badge>{findings.length} findings</Badge>
        <Badge>{tasks.length} 任务</Badge>
        <Badge>{events.length} 事件</Badge>
        <Badge>{audits.length} 审计</Badge>
        {resp.generatedAt ? <span className="text-[11.5px] text-muted">生成于 {fmtTime(resp.generatedAt)}</span> : null}
      </div>
      <p className="text-[13px] leading-6">{resp.summary || '（无摘要）'}</p>

      {leases.length ? (
        <div>
          <div className="mb-1.5 text-[12px] font-semibold text-muted">租约</div>
          <div className="space-y-1 text-[12.5px]">
            {leases.slice(0, 5).map((l, i) => (
              <div key={i} className="rounded-md border border-line-soft px-2.5 py-1.5">
                <code className="font-mono text-xs">{shortId(l.sessionId, 12)}</code> · {labelFor(l.lockMode || '')} · {l.holderId || '-'} · 令牌 {String(l.fencingToken ?? '-')}
              </div>
            ))}
          </div>
        </div>
      ) : null}

      <div>
        <div className="mb-1.5 text-[12px] font-semibold text-muted">Findings</div>
        {findings.length ? (
          <DataTable<DiagnosticFinding>
            columns={[
              { label: '层', render: (f) => <code className="font-mono text-xs">{f.layer}</code> },
              { label: '状态', render: (f) => <Badge tone={diagTone(f.status)}>{f.status || '-'}</Badge> },
              { label: '详情', render: (f) => f.detail || '' },
              {
                label: '证据',
                render: (f) => (
                  <code className="break-all font-mono text-[11.5px] text-muted">{JSON.stringify(f.evidence || {})}</code>
                ),
              },
            ]}
            rows={findings}
            rowKey={(_, i) => String(i)}
          />
        ) : (
          <div className="text-[12.5px] text-muted">没有 findings</div>
        )}
      </div>

      <div>
        <div className="mb-1.5 text-[12px] font-semibold text-muted">任务</div>
        {tasks.length ? (
          <DataTable
            columns={[
              { label: '任务', render: (t) => <code className="font-mono text-xs">{shortId(t.taskId, 14)}</code> },
              { label: '能力', render: (t) => <code className="font-mono text-xs">{t.capabilityId}</code> },
              { label: '状态', render: (t) => <StateBadge value={t.state} /> },
              { label: '错误', render: (t) => <span className="text-[12px] text-muted">{t.errorDetail || ''}</span> },
              {
                label: '',
                render: (t) => (
                  <button type="button" className="btn btn-sm" onClick={() => openTaskDetail(t.taskId, !/TASK_STATE_(COMMITTED|REJECTED|CANCELLED|INVALIDATED|EXPIRED|FAILED|UNCERTAIN|COMPLETED_AFTER_CANCEL)/.test(t.state || ''))}>
                    详情
                  </button>
                ),
              },
            ]}
            rows={tasks}
            rowKey={(t) => t.taskId}
          />
        ) : (
          <div className="text-[12.5px] text-muted">没有关联任务</div>
        )}
      </div>

      <div>
        <div className="mb-1.5 text-[12px] font-semibold text-muted">状态迁移</div>
        {transitions.length ? (
          <ol className="space-y-2 border-l border-line pl-3.5">
            {transitions.map((tr: TaskTransition, i) => (
              <li key={tr.transitionId || i} className="relative">
                <span className="absolute -left-[19px] top-2 h-1.5 w-1.5 rounded-full bg-muted" />
                <div className="flex flex-wrap items-center gap-1.5">
                  <StateBadge value={tr.fromState} />
                  <span className="text-muted">→</span>
                  <StateBadge value={tr.toState} />
                </div>
                <div className="mt-0.5 text-[11.5px] text-muted">
                  {tr.reason || ''} · {fmtTime(tr.occurredAt)} {tr.taskId ? `· ${shortId(tr.taskId, 12)}` : ''}
                </div>
              </li>
            ))}
          </ol>
        ) : (
          <div className="text-[12.5px] text-muted">没有迁移记录</div>
        )}
      </div>

      <div>
        <div className="mb-1.5 text-[12px] font-semibold text-muted">事件</div>
        {events.length ? (
          <div className="space-y-1.5">
            {events.map((ev: DiagnosticEvent) => (
              <div key={`${ev.seq}-${ev.topic}`} className="rounded-md border border-line-soft px-2.5 py-1.5">
                <div className="flex flex-wrap items-center gap-2 text-[12.5px]">
                  <span className="font-mono text-accent">{ev.topic}</span>
                  <span className="text-muted">
                    #{ev.seq} · {diagTime(ev.occurredAtMs)} · {ev.aggregateType || ''}:{ev.aggregateId || ''}
                  </span>
                </div>
                <div className="mt-0.5 break-all font-mono text-[11.5px] text-muted">
                  {String(ev.payloadJson || '').slice(0, 300)}
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="text-[12.5px] text-muted">没有关联事件</div>
        )}
      </div>

      {audits.length ? (
        <div>
          <div className="mb-1.5 text-[12px] font-semibold text-muted">审计</div>
          <div className="space-y-1 text-[12px]">
            {audits.slice(0, 12).map((a, i) => (
              <div key={a.auditId || i} className="flex flex-wrap gap-x-2 text-muted">
                <span className="font-mono text-text">{a.action}</span>
                <span>
                  {a.actorKind}:{a.actorId}
                </span>
                <span>
                  {a.targetType}:{shortId(a.targetId, 12)}
                </span>
                <span>{diagTime(a.createdAtMs)}</span>
              </div>
            ))}
          </div>
        </div>
      ) : null}
    </div>
  );
}

export function DiagnosticsPanel({
  initialQuery = { trace_id: '', task_id: '', session_id: '' },
  autoRun = false,
}: {
  initialQuery?: DiagnosticsQuery;
  autoRun?: boolean;
}) {
  const [traceId, setTraceId] = useState(initialQuery.trace_id || '');
  const [taskId, setTaskId] = useState(initialQuery.task_id || '');
  const [sessionId, setSessionId] = useState(initialQuery.session_id || '');
  const [running, setRunning] = useState(false);
  const last = useAppStore((s) => s.lastDiagnostics);
  const sessions = useAppStore((s) => s.sessions);
  const ranOnce = useRef(false);

  const run = async (query: DiagnosticsQuery) => {
    setRunning(true);
    try {
      await useAppStore.getState().runDiagnostics(query);
    } finally {
      setRunning(false);
    }
  };

  useEffect(() => {
    if (!autoRun || ranOnce.current) return;
    const q = {
      trace_id: initialQuery.trace_id || '',
      task_id: initialQuery.task_id || '',
      session_id: initialQuery.session_id || '',
    };
    if (q.trace_id || q.task_id || q.session_id) {
      ranOnce.current = true;
      void run(q);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoRun]);

  return (
    <div className="space-y-4">
      <form
        className="card grid gap-3 p-4 sm:grid-cols-3"
        onSubmit={(e) => {
          e.preventDefault();
          void run({ trace_id: traceId, task_id: taskId, session_id: sessionId });
        }}
      >
        <div>
          <span className="label">追踪 ID（trace）</span>
          <input className="input" placeholder="可选" value={traceId} onChange={(e) => setTraceId(e.target.value)} />
        </div>
        <div>
          <span className="label">任务 ID（task）</span>
          <input className="input" placeholder="可选" value={taskId} onChange={(e) => setTaskId(e.target.value)} />
        </div>
        <div>
          <span className="label">会话 ID（session）</span>
          <input
            className="input"
            list="diag-session-list"
            placeholder="可选"
            value={sessionId}
            onChange={(e) => setSessionId(e.target.value)}
          />
          <datalist id="diag-session-list">
            {sessions.map((s) => (
              <option key={s.sessionId} value={s.sessionId}>
                {s.hostname || s.sessionId.slice(-8)} · {s.vrfId || ''}
              </option>
            ))}
          </datalist>
        </div>
        <div className="flex items-center justify-between gap-2 sm:col-span-3">
          <span className="text-[12px] text-muted">按 trace / task / session 聚合控制面、任务、租约、事件与审计证据。</span>
          <button type="submit" className="btn btn-primary" disabled={running}>
            {running ? '查询中…' : '运行诊断'}
          </button>
        </div>
      </form>
      {last ? (
        <DiagnosticsResultView resp={last} />
      ) : (
        <div className="text-[12.5px] text-muted">尚未运行诊断。</div>
      )}
    </div>
  );
}
