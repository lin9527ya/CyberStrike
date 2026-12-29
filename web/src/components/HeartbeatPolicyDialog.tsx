import { useState } from 'react';
import type { SessionSummary } from '../api/types';
import { useAppStore } from '../store';
import { Field, Modal } from './ui';

// HeartbeatPolicyDialog edits the per-session heartbeat override and work
// window (M9). Clearing sends sleep_sec = 0 so the implant reverts to its
// compiled-in sleep/jitter.
export function HeartbeatPolicyDialog({ session, onClose }: { session: SessionSummary; onClose: () => void }) {
  const active = session.heartbeatPolicy;
  const [sleep, setSleep] = useState(String(active?.sleepSec ?? session.sleepSec ?? 1));
  const [jitter, setJitter] = useState(String(active?.jitterPct ?? session.jitterPct ?? 10));
  const [windowText, setWindowText] = useState(active?.workWindow || '');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  const submit = async (clear: boolean) => {
    setError('');
    let sleepSec = 0;
    let jitterPct = 0;
    let workWindow = '';
    if (!clear) {
      sleepSec = Number(sleep);
      jitterPct = Number(jitter);
      workWindow = windowText.trim();
      if (!Number.isInteger(sleepSec) || sleepSec < 1 || sleepSec > 86400) {
        setError('休眠需为 1–86400 的整数秒');
        return;
      }
      if (!Number.isInteger(jitterPct) || jitterPct < 0 || jitterPct > 90) {
        setError('抖动需为 0–90 的整数百分比');
        return;
      }
    }
    setBusy(true);
    const ok = await useAppStore
      .getState()
      .setSessionHeartbeatPolicy(session.sessionId, { sleepSec, jitterPct, workWindow });
    setBusy(false);
    if (ok) onClose();
    else setError('设置失败，请查看提示信息');
  };

  return (
    <Modal
      title="心跳策略"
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
            ? `当前覆盖生效：休眠 ${active.sleepSec ?? '-'}s · 抖动 ${active.jitterPct ?? '-'}% · 工作窗口 ${active.workWindow || '全天'}`
            : '当前未设置覆盖：植入体使用上报/编译期的心跳参数。'}
        </div>
        <div className="grid grid-cols-2 gap-3">
          <Field label="休眠（秒）">
            <input
              className="input"
              type="number"
              min={1}
              max={86400}
              value={sleep}
              onChange={(e) => setSleep(e.target.value)}
            />
          </Field>
          <Field label="抖动（%）">
            <input
              className="input"
              type="number"
              min={0}
              max={90}
              value={jitter}
              onChange={(e) => setJitter(e.target.value)}
            />
          </Field>
        </div>
        <Field
          label="工作窗口"
          hint='留空表示全天；格式 "<days> <HH:MM>-<HH:MM>[,<HH:MM>-<HH:MM>...] [时区]"，如 Mon-Fri 09:00-19:00 Asia/Shanghai 或 "* 00:00-24:00 UTC"。'
        >
          <input
            className="input"
            placeholder="Mon-Fri 09:00-19:00 Asia/Shanghai"
            value={windowText}
            onChange={(e) => setWindowText(e.target.value)}
          />
        </Field>
        <p className="text-[12px] leading-5 text-muted">
          窗口外植入体一次休眠到下一次开窗，服务端不会因此将会话判为离线/失联；开窗后按休眠±抖动正常回连。清除覆盖后植入体恢复编译期休眠与抖动。
        </p>
        {error ? <p className="text-[12px] text-bad">{error}</p> : null}
      </div>
    </Modal>
  );
}
