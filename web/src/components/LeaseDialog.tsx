import { useEffect, useState } from 'react';
import { leaseTokenForActor } from '../lib/format';
import { labelFor } from '../lib/labels';
import { useAppStore } from '../store';
import { Field, Modal } from './ui';

export function LeaseDialog() {
  const request = useAppStore((s) => s.leaseDialog);
  const close = useAppStore((s) => s.closeLeaseDialog);
  const sessions = useAppStore((s) => s.sessions);
  const leases = useAppStore((s) => s.leases);
  const selectedSessionId = useAppStore((s) => s.selectedSessionId);

  const [sessionId, setSessionId] = useState('');
  const [lockMode, setLockMode] = useState('LEASE_MODE_EXCLUSIVE_MUTATE');
  const [ttl, setTtl] = useState('600');
  const [phase, setPhase] = useState('LEASE_PHASE_HUMAN_CLAIM');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!request) return;
    setSessionId(request.sessionId || selectedSessionId || sessions[0]?.sessionId || '');
    setLockMode(request.defaultLockMode || 'LEASE_MODE_EXCLUSIVE_MUTATE');
    setTtl('600');
    setPhase('LEASE_PHASE_HUMAN_CLAIM');
    setBusy(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [request]);

  if (!request) return null;
  const lease = leases.find((l) => l.sessionId === request.sessionId && l.lockMode && l.lockMode !== 'LEASE_MODE_FREE');
  const renewing = request.mode === 'renew';

  const submit = async () => {
    const sid = renewing ? request.sessionId || '' : sessionId;
    const ttlSeconds = Number(ttl) || 600;
    if (!sid) return;
    setBusy(true);
    try {
      if (renewing) {
        await useAppStore.getState().renewLease(sid, ttlSeconds);
        close();
      } else {
        await useAppStore.getState().acquireLease({ sessionId: sid, lockMode, ttlSeconds, phase });
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title={renewing ? '续期租约' : '申请会话租约'}
      subtitle={renewing ? `会话 ${request.sessionId}` : '独占写租约允许携带栅栏令牌创建写任务；共享读租约可与其他只读持有者并存。'}
      onClose={close}
      footer={
        <>
          <button type="button" className="btn" onClick={close}>
            取消
          </button>
          <button type="button" className="btn btn-primary" disabled={busy} onClick={() => void submit()}>
            {renewing ? '续期' : '申请租约'}
          </button>
        </>
      }
    >
      <div className="space-y-3.5">
        {renewing ? (
          <div className="rounded-md border border-line-soft bg-panel-2 px-3 py-2 text-[12.5px]">
            {lease ? (
              <>
                {labelFor(lease.lockMode)} · 当前令牌 {leaseTokenForActor(lease, useAppStore.getState().operator) || lease.fencingToken || '-'}
              </>
            ) : (
              '该会话当前没有活动租约。'
            )}
          </div>
        ) : (
          <>
            <Field label="会话">
              <select className="select" value={sessionId} onChange={(e) => setSessionId(e.target.value)}>
                {sessions.length === 0 ? <option value="">暂无会话</option> : null}
                {sessions.map((s) => (
                  <option key={s.sessionId} value={s.sessionId}>
                    {s.hostname || s.sessionId.slice(-8)} · {s.vrfId || '-'} · {labelFor(s.state)}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="租约模式">
              <select className="select" value={lockMode} onChange={(e) => setLockMode(e.target.value)}>
                <option value="LEASE_MODE_EXCLUSIVE_MUTATE">独占写（EXCLUSIVE_MUTATE）</option>
                <option value="LEASE_MODE_SHARED_READ">共享读（SHARED_READ）</option>
              </select>
            </Field>
            <Field label="阶段">
              <select className="select" value={phase} onChange={(e) => setPhase(e.target.value)}>
                <option value="LEASE_PHASE_HUMAN_CLAIM">人工接管（HUMAN_CLAIM）</option>
                <option value="LEASE_PHASE_THINKING">思考中（THINKING）</option>
                <option value="LEASE_PHASE_AWAITING_TASK">等待任务（AWAITING_TASK）</option>
              </select>
            </Field>
          </>
        )}
        <Field label={renewing ? '新增有效期（秒）' : '有效期（秒）'}>
          <input
            className="input"
            type="number"
            min={10}
            max={86400}
            value={ttl}
            onChange={(e) => setTtl(e.target.value)}
          />
        </Field>
        {!renewing ? (
          <p className="text-[12px] leading-5 text-muted">
            高优先级人类（优先级 1）可抢占低优先级持有者；抢占会递增栅栏令牌并取消对方的排队/挂起任务。
          </p>
        ) : null}
      </div>
    </Modal>
  );
}
