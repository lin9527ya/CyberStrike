import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { rpc } from '../api/client';
import type { Task, TraceResponse } from '../api/types';
import { fromBase64Utf8, parseMaybeJson, prettyMaybeJson } from '../lib/format';
import { isTerminalTask, labelFor } from '../lib/labels';
import { useAppStore } from '../store';
import { ResultView } from './ResultView';
import { Badge, CopyButton, KeyValue, StateBadge } from './ui';

function TaskDetailInner({
  taskId,
  initialWatch,
  onClose,
}: {
  taskId: string;
  initialWatch: boolean;
  onClose: () => void;
}) {
  const close = onClose;
  const tick = useAppStore((s) => s.taskDetailTick);
  const [task, setTask] = useState<Task | null>(null);
  const [trace, setTrace] = useState<TraceResponse | null>(null);
  const [result, setResult] = useState<unknown>(null);
  const [resultType, setResultType] = useState('');
  const [resultError, setResultError] = useState('');
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [watching, setWatching] = useState(initialWatch);
  const watchingRef = useRef(initialWatch);
  watchingRef.current = watching;

  const refresh = useCallback(async () => {
    try {
      const resp = await rpc<{ task: Task }>('GetTask', { task_id: taskId });
      const t = resp.task;
      setTask(t);
      setLoadError('');
      if (t.traceId) {
        try {
          const tr = await rpc<TraceResponse>('GetTrace', { trace_id: t.traceId });
          setTrace(tr);
        } catch {
          // trace is optional
        }
      }
      if (t.resultPayload || t.resultArtifactId) {
        try {
          const r = await useAppStore.getState().fetchTaskResult(taskId);
          setResult(r.result ?? null);
          setResultType(r.type || t.resultPayloadType || '');
          setResultError('');
        } catch (err) {
          setResultError((err as Error).message || String(err));
        }
      } else {
        setResult(null);
        setResultType('');
        setResultError('');
      }
      setLoading(false);
      if (watchingRef.current && isTerminalTask(t.state)) {
        setWatching(false);
        void useAppStore.getState().loadTasks().catch(() => {});
      }
    } catch (err) {
      setLoading(false);
      setLoadError((err as Error).message || String(err));
    }
  }, [taskId]);

  useEffect(() => {
    void refresh();
  }, [refresh, tick]);

  useEffect(() => {
    if (!watching || !task || isTerminalTask(task.state)) return;
    const timer = setInterval(() => {
      void refresh();
    }, 1000);
    return () => clearInterval(timer);
  }, [watching, task?.state, refresh]);

  const store = useAppStore.getState();
  const active = !!task && !isTerminalTask(task.state);
  const paramsText = task?.params ? fromBase64Utf8(task.params) : '';
  const paramsPretty = paramsText ? prettyMaybeJson(paramsText) : '{}';
  const verdict = task?.policyVerdict || null;
  const transitions = (trace?.transitions || [])
    .slice()
    .sort((a, b) => new Date(a.occurredAt || 0).getTime() - new Date(b.occurredAt || 0).getTime());
  const hasError = !!task && ((task.errorCode && task.errorCode !== 'SEMANTIC_ERROR_CODE_OK') || task.errorDetail);

  let resultBlock: ReactNode;
  if (task?.resultArtifactId) {
    resultBlock = (
      <div className="space-y-2.5">
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge tone="ok">结果已存入 Blob 产物</Badge>
          <CopyButton text={task.resultArtifactId} label="复制产物 ID" />
        </div>
        <div className="break-all font-mono text-xs text-muted">{task.resultArtifactId}</div>
        {result !== null && result !== undefined && resultType ? (
          <ResultView result={result} type={resultType} />
        ) : resultError ? (
          <div className="text-[12.5px] text-bad">结构化结果读取失败：{resultError}</div>
        ) : null}
      </div>
    );
  } else if (task?.resultPayload) {
    resultBlock =
      result !== null && result !== undefined ? (
        <ResultView result={result} type={resultType || task.resultPayloadType} />
      ) : (
        <pre className="code-pre max-h-96">{prettyMaybeJson(fromBase64Utf8(task.resultPayload))}</pre>
      );
  } else {
    resultBlock = <div className="text-[12.5px] text-muted">任务尚未产生结构化结果。</div>;
  }

  const rerun = () => {
    if (!task) return;
    const parsed = parseMaybeJson(paramsText);
    const params = parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : {};
    close();
    store.openRunCapability(task.capabilityId, params, task.sessionId);
  };

  const gotoSession = () => {
    if (!task?.sessionId) return;
    const exists = useAppStore.getState().sessions.some((s) => s.sessionId === task.sessionId);
    close();
    if (exists) {
      useAppStore.getState().setView('sessions');
      store.selectSession(task.sessionId);
      store.toast(`已定位到会话 ${task.sessionId.slice(-8)}`, 'info');
    } else {
      store.toast('该会话不在当前会话列表中', 'error');
    }
  };

  return (
    <div className="space-y-3 p-4">
      <div className="flex flex-wrap items-center gap-1.5">
        <button type="button" className="btn btn-sm" onClick={() => void refresh()}>
          刷新
        </button>
        <CopyButton text={taskId} label="复制任务 ID" />
        <div className="flex-1" />
        <span className="max-w-[180px] truncate font-mono text-[11px] text-muted" title={taskId}>
          {taskId}
        </span>
      </div>
      {loading ? (
        <div className="py-12 text-center text-[13px] text-muted">正在加载任务详情…</div>
      ) : loadError && !task ? (
        <div className="text-[13px] text-bad">加载失败：{loadError}</div>
      ) : !task ? (
        <div className="text-[13px] text-muted">任务不存在。</div>
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-1.5">
            <StateBadge value={task.state} />
            {watching && active ? <Badge tone="accent">自动刷新中</Badge> : null}
            <Badge>{task.capabilityId}</Badge>
            {task.deliverySemantics ? <Badge>{labelFor(task.deliverySemantics)}</Badge> : null}
          </div>

          <div className="flex flex-wrap gap-1.5">
            {active ? (
              <button type="button" className="btn btn-sm btn-danger" onClick={() => void store.cancelTask(task.taskId)}>
                取消任务
              </button>
            ) : null}
            <button type="button" className="btn btn-sm" onClick={rerun}>
              重新运行…
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                close();
                useAppStore.getState().openDiagnostics({ task_id: task.taskId });
              }}
            >
              诊断此任务
            </button>
            {task.resultArtifactId ? (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  close();
                  void useAppStore.getState().openArtifact(task.resultArtifactId || '');
                }}
              >
                打开产物
              </button>
            ) : null}
            <button type="button" className="btn btn-sm" onClick={gotoSession}>
              定位会话
            </button>
          </div>

          <KeyValue
            items={[
              ['任务 ID', <code className="break-all font-mono text-[12px]">{task.taskId}</code>],
              ['能力', <code className="font-mono text-[12px]">{task.capabilityId}@{task.capabilityVersion || ''}</code>],
              ['会话', task.sessionId || '-'],
              ['目标实体', <code className="break-all font-mono text-[12px]">{task.targetEntityId || '-'}</code>],
              ['发起者', task.actor ? `${task.actor.actorId || '-'}（${labelFor(task.actor.kind || '')}）` : '-'],
              ['栅栏令牌', String(task.fencingToken ?? '-')],
              ['追踪', <span className="inline-flex items-center gap-1"><code className="break-all font-mono text-[12px]">{task.traceId || '-'}</code>{task.traceId ? <CopyButton text={task.traceId} title="复制追踪 ID" /> : null}</span>],
              ['审批 / 包络', `${task.approvalId || '-'} / ${task.envelopeId || '-'}`],
              ['创建时间', formatDate(task.createdAt)],
              ['更新时间', formatDate(task.updatedAt)],
              ['截止时间', formatDate(task.deadline)],
              ['版本', String(task.version ?? '-')],
            ]}
          />

          {hasError ? (
            <div className="rounded-lg border border-bad/40 bg-bad-soft px-3 py-2.5 text-[12.5px]">
              <div className="font-medium text-bad">错误 · {labelFor(task.errorCode || '')}</div>
              {task.errorDetail ? <div className="mt-1 whitespace-pre-wrap break-words text-text">{task.errorDetail}</div> : null}
            </div>
          ) : null}

          {verdict && verdict.verdict ? (
            <div>
              <div className="mb-2 text-[12px] font-semibold text-muted">策略判定</div>
              <KeyValue
                items={[
                  ['判定', <StateBadge value={verdict.verdict} />],
                  ['轨道', labelFor(verdict.track || '-')],
                  ['规则', <code className="font-mono text-[12px]">{verdict.matchedRuleId || '-'}</code>],
                  ['原因', verdict.reason || '-'],
                  [
                    '替代建议',
                    (verdict.suggestedAlternatives || []).map((a) => a.capabilityId).filter(Boolean).join(', ') || '-',
                  ],
                ]}
              />
            </div>
          ) : null}

          <div>
            <div className="mb-1.5 text-[12px] font-semibold text-muted">参数</div>
            <pre className="code-pre max-h-56">{paramsPretty}</pre>
          </div>

          <div>
            <div className="mb-1.5 text-[12px] font-semibold text-muted">结果</div>
            {resultBlock}
          </div>

          <div>
            <div className="mb-1.5 text-[12px] font-semibold text-muted">状态时间线</div>
            {transitions.length ? (
              <ol className="space-y-2 border-l border-line pl-3.5">
                {transitions.map((tr, i) => (
                  <li key={tr.transitionId || i} className="relative">
                    <span className="absolute -left-[19px] top-2 h-1.5 w-1.5 rounded-full bg-muted" />
                    <div className="flex flex-wrap items-center gap-1.5">
                      <StateBadge value={tr.fromState} />
                      <span className="text-muted">→</span>
                      <StateBadge value={tr.toState} />
                    </div>
                    <div className="mt-0.5 text-[11.5px] text-muted">
                      {tr.reason || ''} · {tr.actorId || ''} · {formatDate(tr.occurredAt)}
                    </div>
                  </li>
                ))}
              </ol>
            ) : (
              <div className="text-[12.5px] text-muted">暂无状态迁移记录。</div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

function formatDate(value: string | undefined): string {
  if (!value) return '-';
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? value : d.toLocaleString('zh-CN', { hour12: false });
}

/** Body rendered inside the app-level inspector panel. */
export function TaskDetailContent({ taskId, watch, onClose }: { taskId: string; watch: boolean; onClose: () => void }) {
  return <TaskDetailInner key={`${taskId}:${watch ? 1 : 0}`} taskId={taskId} initialWatch={watch} onClose={onClose} />;
}
