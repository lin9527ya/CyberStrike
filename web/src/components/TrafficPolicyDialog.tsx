import { useState } from 'react';
import type { SessionSummary } from '../api/types';
import { useAppStore } from '../store';
import { Field, Modal } from './ui';

// TrafficPolicyDialog edits one session's soft Blob/OOB upload budget and
// task-start rate limit. Both zero (or 清除) reverts to unlimited.
export function TrafficPolicyDialog({ session, onClose }: { session: SessionSummary; onClose: () => void }) {
  const active = session.trafficPolicy;
  const [blobKbps, setBlobKbps] = useState(String(active?.blobKbps ?? 0));
  const [tasksPerMin, setTasksPerMin] = useState(String(active?.tasksPerMin ?? 0));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const submit = async (clear: boolean) => {
    setError('');
    const blob = clear ? 0 : Number(blobKbps);
    const tasks = clear ? 0 : Number(tasksPerMin);
    if (!clear) {
      if (!Number.isInteger(blob) || blob < 0 || blob > 1048576) {
        setError('Blob/OOB 上传上限需为 0–1048576 KiB/s 的整数（0 = 不限）');
        return;
      }
      if (!Number.isInteger(tasks) || tasks < 0 || tasks > 60000) {
        setError('任务启动上限需为 0–60000 次/分的整数（0 = 不限）');
        return;
      }
    }
    setBusy(true);
    const ok = await useAppStore
      .getState()
      .setSessionTrafficPolicy(session.sessionId, { blobKbps: blob, tasksPerMin: tasks });
    setBusy(false);
    if (ok) onClose();
    else setError('设置失败，请查看提示信息');
  };

  return (
    <Modal
      title="速率策略"
      subtitle={`${session.hostname || session.sessionId.slice(-8)} · 会话 ${session.sessionId.slice(-8)}`}
      onClose={onClose}
      footer={
        <>
          {active ? (
            <button type="button" className="btn btn-danger" disabled={busy} onClick={() => void submit(true)}>
              清除覆盖
            </button>
          ) : null}
          <button type="button" className="btn" disabled={busy} onClick={onClose}>
            取消
          </button>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void submit(false)}>
            {busy ? '下发中…' : '下发策略'}
          </button>
        </>
      }
    >
      <div className="space-y-3.5">
        <div className="rounded-md border border-line-soft bg-panel-2 px-3 py-2 text-[12.5px]">
          {active
            ? `当前生效：Blob/OOB 上传 ${active.blobKbps || '不限'} KiB/s · 任务启动 ${active.tasksPerMin || '不限'} 次/分`
            : '当前未设置覆盖：植入体按不限速运行（受并发上限约束）。'}
        </div>
        <Field
          label="Blob / OOB 上传上限（KiB/s）"
          hint="0 表示不限。对带内 Blob 分片和 OOB 分片 PUT 共享的柔和令牌桶限速，首个 64 KiB 分片可立即发送，其后按预算平滑节流。"
        >
          <input
            className="input"
            type="number"
            min={0}
            max={1048576}
            value={blobKbps}
            onChange={(e) => setBlobKbps(e.target.value)}
          />
        </Field>
        <Field
          label="任务启动上限（次/分钟）"
          hint="0 表示不限。植入体工作池按令牌桶节拍启动任务，超出预算的任务留在有界队列中等待；不阻塞心跳、取消和探测。"
        >
          <input
            className="input"
            type="number"
            min={0}
            max={60000}
            value={tasksPerMin}
            onChange={(e) => setTasksPerMin(e.target.value)}
          />
        </Field>
        <p className="text-[12px] leading-5 text-muted">
          策略经认证轮询的 P0 TrafficPolicy 帧下发，重连/换钥后自动重发；两项均为 0 时视为清除覆盖。需要交互式加速的能力（如 linux.inject）在任务运行期间会自动提升轮询频率。
        </p>
        {error ? <p className="text-[12px] text-bad">{error}</p> : null}
      </div>
    </Modal>
  );
}
