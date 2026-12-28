import { useEffect, useState } from 'react';
import { labelFor } from '../lib/labels';
import { useAppStore } from '../store';
import { Field, Modal } from './ui';

export const CAPABILITY_PRESETS: Record<string, Record<string, unknown>> = {
  'linux.ls': { path: '.' },
  'linux.cat': { path: '', max_bytes: 65536 },
  'linux.stat': { path: '' },
  'linux.hash': { path: '' },
  'linux.rm': { path: '' },
  'linux.bof': { path: '' },
  'linux.exec': { argv: ['/bin/id'] },
  'linux.upload_chunk': { path: '', offset: 0, data_base64: '' },
  'linux.netstat': {},
  'linux.users': {},
  'linux.env': {},
  'linux.sysinfo': {},
  'linux.whoami': {},
  'linux.hostname': {},
  'linux.ps': {},
  'linux.p2p_listen': { listen: '127.0.0.1:1080', target: '127.0.0.1:8080', transport: 'tcp' },
};

export function capabilityPreset(capabilityId: string): Record<string, unknown> {
  if (!capabilityId) return {};
  if (CAPABILITY_PRESETS[capabilityId]) return CAPABILITY_PRESETS[capabilityId];
  const suffix = capabilityId.split('.').slice(-1)[0];
  for (const [key, value] of Object.entries(CAPABILITY_PRESETS)) {
    if (key.split('.').slice(-1)[0] === suffix) return value;
  }
  return {};
}

export function RunCapabilityDialog() {
  const request = useAppStore((s) => s.runCapability);
  const close = useAppStore((s) => s.closeRunCapability);
  const capabilities = useAppStore((s) => s.capabilities);
  const envelopes = useAppStore((s) => s.envelopes);
  const sessions = useAppStore((s) => s.sessions);

  const [capabilityId, setCapabilityId] = useState('');
  const [paramsText, setParamsText] = useState('{}');
  const [envelopeId, setEnvelopeId] = useState('');
  const [force, setForce] = useState(false);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!request) return;
    const initialCap = request.capabilityId || capabilities[0]?.id || '';
    setCapabilityId(initialCap);
    const initialParams = request.initialParams ?? capabilityPreset(initialCap);
    setParamsText(JSON.stringify(initialParams || {}, null, 2));
    setEnvelopeId('');
    setForce(false);
    setError('');
    setSubmitting(false);
    // Reset only when a new dialog request object is opened.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [request]);

  if (!request) return null;
  const session = sessions.find((s) => s.sessionId === request.sessionId);
  const cap = capabilities.find((c) => c.id === capabilityId);
  const activeEnvelopes = envelopes.filter((e) => e.status === 'ACTIVE');
  const metaLine = cap
    ? `${cap.id}@${cap.version || ''} · 噪声 L${cap.noiseTier ?? 0} · ${labelFor(cap.delivery || '')} · ${cap.summary || ''}`
    : '选择能力后显示说明；高噪声（L≥3）能力需要人工审批或战术包络。';

  const changeCapability = (id: string) => {
    setCapabilityId(id);
    setParamsText(JSON.stringify(capabilityPreset(id), null, 2));
  };

  const submit = async () => {
    if (!capabilityId) {
      setError('请选择能力');
      return;
    }
    let params: Record<string, unknown>;
    try {
      const parsed = JSON.parse(paramsText || '{}');
      if (!parsed || Array.isArray(parsed) || typeof parsed !== 'object') throw new Error('参数必须是 JSON 对象');
      params = parsed as Record<string, unknown>;
    } catch (err) {
      setError(`参数 JSON 无效：${(err as Error).message}`);
      return;
    }
    setError('');
    setSubmitting(true);
    try {
      const store = useAppStore.getState();
      const task = await store.submitTask({
        sessionId: request.sessionId,
        capabilityId,
        params,
        force,
        envelopeId: envelopeId.trim(),
      });
      store.toast(`任务已创建：${labelFor(task.state)}`, 'ok');
      void store.loadTasks().catch(() => {});
      close();
      if (task.state === 'TASK_STATE_PENDING_APPROVAL') {
        useAppStore.setState({ view: 'governance', governanceTab: 'approvals' });
        store.toast('任务需要人工审批，已前往治理页', 'info');
        void store.loadApprovals().catch(() => {});
        return;
      }
      store.openTaskDetail(task.taskId, !/TASK_STATE_(COMMITTED|REJECTED|CANCELLED|INVALIDATED|EXPIRED|FAILED|UNCERTAIN|COMPLETED_AFTER_CANCEL)/.test(task.state || ''));
    } catch (err) {
      setError((err as Error).message || String(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Modal
      title="运行能力"
      subtitle={`目标会话：${session ? session.hostname || session.sessionId : request.sessionId}（${request.sessionId}）`}
      onClose={close}
      size="lg"
      footer={
        <>
          <button type="button" className="btn btn-sm" onClick={() => setParamsText(JSON.stringify(capabilityPreset(capabilityId), null, 2))}>
            填充参数模板
          </button>
          <div className="flex-1" />
          <button type="button" className="btn" onClick={close}>
            取消
          </button>
          <button type="button" className="btn btn-primary" disabled={submitting} onClick={() => void submit()}>
            {submitting ? '提交中…' : '提交任务'}
          </button>
        </>
      }
    >
      <form
        className="space-y-3.5"
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <Field label="能力">
          <select className="select" value={capabilityId} onChange={(e) => changeCapability(e.target.value)}>
            {capabilities.length === 0 ? <option value="">暂无能力</option> : null}
            {capabilities.map((c) => (
              <option key={c.id} value={c.id}>
                {c.id}@{c.version || ''} · L{c.noiseTier ?? 0} · {c.summary || ''}
              </option>
            ))}
          </select>
        </Field>
        <div className="text-xs text-muted">{metaLine}</div>
        <Field label="参数（JSON）">
          <textarea
            className="textarea"
            rows={7}
            spellCheck={false}
            value={paramsText}
            onChange={(e) => setParamsText(e.target.value)}
          />
        </Field>
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="战术包络 ID（可选）" hint="高噪声能力可绑定一个生效中的包络，而不是逐次审批">
            <input
              className="input"
              list="run-envelope-list"
              placeholder="envelope id"
              value={envelopeId}
              onChange={(e) => setEnvelopeId(e.target.value)}
            />
            <datalist id="run-envelope-list">
              {activeEnvelopes.map((e) => (
                <option key={e.envelopeId} value={e.envelopeId}>
                  {e.vrfId} · 预算 {e.riskBudget}
                </option>
              ))}
            </datalist>
          </Field>
          <label className="mt-6 flex items-start gap-2 text-[13px]">
            <input type="checkbox" className="mt-1" checked={force} onChange={(e) => setForce(e.target.checked)} />
            <span>
              人工 --force
              <span className="block text-[11.5px] text-muted">只降级 OPSEC 警告，不能绕过 RoE 硬拒绝</span>
            </span>
          </label>
        </div>
        {error ? <div className="text-[12.5px] text-bad">{error}</div> : null}
      </form>
    </Modal>
  );
}
