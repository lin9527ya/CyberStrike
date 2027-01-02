import { useCallback, useEffect, useState } from 'react';
import { rpc } from '../../api/client';
import type { SessionSummary } from '../../api/types';
import { IconRefresh, IconX } from '../../components/Icon';
import { Badge, cx } from '../../components/ui';
import { useAppStore } from '../../store';

interface JobRow {
  jobId: string;
  kind: string;
  state: string;
  sessionId: string;
  target?: string;
  summary?: string;
  operator?: string;
  bytesIn?: string | number;
  bytesOut?: string | number;
  startedAt?: string;
  finishedAt?: string;
  cancelable?: boolean;
  error?: string;
}

const KIND_LABELS: Record<string, string> = {
  pty: 'PTY 终端',
  tunnel_forward: '本地转发',
  tunnel_reverse: '反向转发',
  bof_async: '异步 BOF',
};

const STATE_TONE: Record<string, 'ok' | 'warn' | 'bad' | 'neutral' | 'accent'> = {
  RUNNING: 'ok',
  CANCELLING: 'warn',
  CANCELLED: 'warn',
  COMPLETED: 'neutral',
  FAILED: 'bad',
};

function formatBytes(v: string | number | undefined): string {
  const n = Number(v || 0);
  if (!Number.isFinite(n) || n <= 0) return '0';
  if (n < 1024) return String(n);
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)}K`;
  return `${(n / 1024 / 1024).toFixed(1)}M`;
}

function shortTime(iso?: string): string {
  if (!iso) return '-';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString([], { hour12: false });
}

export function JobsTab({ session }: { session: SessionSummary }) {
  const [jobs, setJobs] = useState<JobRow[]>([]);
  const [loading, setLoading] = useState(false);
  const toast = useAppStore((s) => s.toast);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const resp = await rpc<{ jobs?: JobRow[] }>('ListJobs', {
        session_id: session.sessionId,
        include_finished: true,
        limit: 100,
      });
      setJobs(resp.jobs || []);
      setError('');
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setLoading(false);
    }
  }, [session.sessionId]);

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => void load(), 2500);
    return () => window.clearInterval(timer);
  }, [load]);

  const cancelJob = async (job: JobRow) => {
    try {
      await rpc('CancelJob', { job_id: job.jobId, reason: 'operator_cancel' });
      toast(`已在取消作业 ${job.jobId.slice(-8)}（${KIND_LABELS[job.kind] || job.kind}）`, 'info');
      await load();
    } catch (err) {
      toast(`取消作业失败：${(err as Error).message}`, 'error');
    }
  };

  const active = jobs.filter((j) => j.state === 'RUNNING' || j.state === 'CANCELLING');
  const finished = jobs.filter((j) => j.state !== 'RUNNING' && j.state !== 'CANCELLING');

  const renderRow = (j: JobRow) => (
    <tr key={j.jobId} className="border-b border-line-soft last:border-0">
      <td className="px-2 py-1.5 font-mono text-[11px] text-muted">{j.jobId.slice(-10)}</td>
      <td className="px-2 py-1.5">{KIND_LABELS[j.kind] || j.kind}</td>
      <td className="px-2 py-1.5">
        <Badge tone={STATE_TONE[j.state] || 'neutral'}>{j.state}</Badge>
      </td>
      <td className="maskable px-2 py-1.5 font-mono text-[11.5px]">{j.target || '-'}</td>
      <td className="px-2 py-1.5 text-[11.5px] text-muted">
        ↑{formatBytes(j.bytesIn)} / ↓{formatBytes(j.bytesOut)}
      </td>
      <td className="px-2 py-1.5 font-mono text-[11px] text-muted">{shortTime(j.startedAt)}</td>
      <td className="max-w-[280px] truncate px-2 py-1.5 text-[11.5px]" title={j.error || j.summary}>
        {j.error || j.summary || '-'}
      </td>
      <td className="px-2 py-1.5 text-right">
        {j.cancelable && j.state === 'RUNNING' ? (
          <button type="button" className="btn btn-xs btn-danger" onClick={() => void cancelJob(j)}>
            <IconX size={11} />
            取消
          </button>
        ) : null}
      </td>
    </tr>
  );

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex flex-none items-center justify-between gap-2 border-b border-line px-3 py-1.5 text-[12px]">
        <div className="flex items-center gap-2 text-muted">
          <span className="font-medium text-text">运行中 {active.length}</span>
          <span>· 最近结束 {finished.length}</span>
          <span className="text-[11px]">（PTY、端口转发等长连接作业，2.5s 刷新）</span>
        </div>
        <button type="button" className="btn btn-xs" disabled={loading} onClick={() => void load()}>
          <IconRefresh size={11} />
          刷新
        </button>
      </div>
      {error ? <div className="px-3 py-2 text-[12px] text-bad">{error}</div> : null}
      <div className="min-h-0 flex-1 overflow-auto">
        {jobs.length === 0 ? (
          <div className="p-6 text-center text-[12px] text-muted">
            当前会话没有运行中的作业。打开 PTY 终端或端口转发后会在这里出现，可随时取消。
          </div>
        ) : (
          <table className="w-full text-left text-[12px]">
            <thead className="sticky top-0 z-10 bg-panel-2 text-[11px] text-muted">
              <tr>
                <th className="px-2 py-1.5 font-medium">JOB</th>
                <th className="px-2 py-1.5 font-medium">类型</th>
                <th className="px-2 py-1.5 font-medium">状态</th>
                <th className="px-2 py-1.5 font-medium">目标</th>
                <th className="px-2 py-1.5 font-medium">流量</th>
                <th className="px-2 py-1.5 font-medium">开始</th>
                <th className="px-2 py-1.5 font-medium">摘要 / 错误</th>
                <th className="px-2 py-1.5" />
              </tr>
            </thead>
            <tbody className={cx(loading && jobs.length === 0 && 'opacity-60')}>
              {[...active, ...finished].map(renderRow)}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
