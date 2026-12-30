import { useCallback, useEffect, useMemo, useState } from 'react';
import { rpc } from '../api/client';
import type { TargetRateLock } from '../api/types';
import { IconKey, IconPlus, IconRefresh, IconTrash } from '../components/Icon';
import { Badge, DataTable, EmptyState, Field, SectionCard } from '../components/ui';
import { fmtTime } from '../lib/format';
import { useAppStore } from '../store';

function fmtTtl(expires: string | number | undefined): string {
  if (!expires) return '-';
  const ms = new Date(expires).getTime() - Date.now();
  if (ms <= 0) return '已过期';
  if (ms < 60000) return `${Math.max(1, Math.round(ms / 1000))} 秒后`;
  if (ms < 3600000) return `${Math.round(ms / 60000)} 分钟后`;
  return `${(ms / 3600000).toFixed(1)} 小时后`;
}

export function RateLimitsTab() {
  const [locks, setLocks] = useState<TargetRateLock[]>([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [lockKey, setLockKey] = useState('');
  const [maxReq, setMaxReq] = useState('1');
  const [windowSec, setWindowSec] = useState('60');
  const [ttlSec, setTtlSec] = useState('600');

  const refresh = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const resp = await rpc<{ locks?: TargetRateLock[] }>('ListTargetRateLocks', {});
      setLocks(resp.locks || []);
    } catch (err) {
      setError((err as Error).message || String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const sorted = useMemo(
    () => locks.slice().sort((a, b) => String(a.lockKey).localeCompare(String(b.lockKey))),
    [locks],
  );

  const acquire = async () => {
    const key = lockKey.trim();
    if (!key) {
      setError('请填写锁定键，例如 target=10.0.0.5 或 pid=1234');
      return;
    }
    const req = Number(maxReq);
    const win = Number(windowSec);
    const ttl = Number(ttlSec);
    if (!Number.isInteger(req) || req < 1 || req > 1000000) {
      setError('每窗口最大请求数需为 1–1000000 的整数');
      return;
    }
    if (!Number.isInteger(win) || win < 1 || win > 86400) {
      setError('窗口秒数需为 1–86400 的整数');
      return;
    }
    if (!Number.isInteger(ttl) || ttl < 1 || ttl > 604800) {
      setError('锁有效期需为 1–604800 秒的整数');
      return;
    }
    setBusy('acquire');
    setError('');
    try {
      await rpc('AcquireTargetRateLock', {
        lock_key: key,
        max_req_per_window: req,
        window_seconds: win,
        ttl_seconds: ttl,
      });
      useAppStore.getState().toast(`目标速率锁 ${key} 已获取`, 'ok');
      setLockKey('');
      await refresh();
    } catch (err) {
      setError((err as Error).message || String(err));
    } finally {
      setBusy('');
    }
  };

  const renew = async (lock: TargetRateLock) => {
    const values = await useAppStore.getState().prompt({
      title: '续期目标速率锁',
      message: `${lock.lockKey} · 当前持有者 ${lock.activeHolderId || '-'}`,
      confirmLabel: '续期',
      fields: [
        { name: 'ttl_seconds', label: '新的有效期（秒）', type: 'number', value: 600, min: 1, max: 604800, required: true },
      ],
    });
    if (!values) return;
    setBusy(lock.lockKey);
    setError('');
    try {
      await rpc('RenewTargetRateLock', {
        lock_key: lock.lockKey,
        ttl_seconds: Number(values.ttl_seconds) || 600,
      });
      useAppStore.getState().toast(`目标速率锁 ${lock.lockKey} 已续期`, 'ok');
      await refresh();
    } catch (err) {
      setError((err as Error).message || String(err));
    } finally {
      setBusy('');
    }
  };

  const release = async (lock: TargetRateLock) => {
    const ok = await useAppStore.getState().confirm({
      title: '释放目标速率锁',
      message: `确认释放 ${lock.lockKey}（持有者 ${lock.activeHolderId || '-'}）？释放后该锁定键不再限制任务提交。`,
      confirmLabel: '释放',
      danger: true,
    });
    if (!ok) return;
    setBusy(lock.lockKey);
    setError('');
    try {
      await rpc('ReleaseTargetRateLock', { lock_key: lock.lockKey });
      useAppStore.getState().toast(`目标速率锁 ${lock.lockKey} 已释放`, 'ok');
      await refresh();
    } catch (err) {
      setError((err as Error).message || String(err));
    } finally {
      setBusy('');
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="text-[12px] leading-5 text-muted">
          目标速率锁用于跨会话互斥与请求配额：能力元数据 <code className="font-mono">runtime_semantics.target_locks</code>
          声明的参数会生成 <code className="font-mono">参数名=值</code> 锁定键（如 <code className="font-mono">target=10.0.0.5</code>）；
          存在有效锁时，只有持有者可提交匹配任务，并按窗口计数；不存在锁时不受限制。
        </div>
        <button type="button" className="btn btn-sm" disabled={loading} onClick={() => void refresh()}>
          <IconRefresh size={13} className={loading ? 'animate-spin' : ''} />
          刷新
        </button>
      </div>

      {error ? (
        <div className="whitespace-pre-wrap rounded border border-bad/40 bg-bad-soft px-3 py-2 text-[12px] text-bad">{error}</div>
      ) : null}

      <SectionCard title="获取目标速率锁" bodyClassName="p-3">
        <form
          className="grid grid-cols-1 gap-2 md:grid-cols-[1fr_110px_110px_120px_auto] md:items-end"
          onSubmit={(e) => {
            e.preventDefault();
            void acquire();
          }}
        >
          <Field label="锁定键">
            <input
              className="input font-mono !text-[12px]"
              value={lockKey}
              onChange={(e) => setLockKey(e.target.value)}
              placeholder="target=10.0.0.5"
            />
          </Field>
          <Field label="每窗口请求数">
            <input
              className="input"
              type="number"
              min={1}
              max={1000000}
              value={maxReq}
              onChange={(e) => setMaxReq(e.target.value)}
            />
          </Field>
          <Field label="窗口（秒）">
            <input
              className="input"
              type="number"
              min={1}
              max={86400}
              value={windowSec}
              onChange={(e) => setWindowSec(e.target.value)}
            />
          </Field>
          <Field label="有效期（秒）">
            <input
              className="input"
              type="number"
              min={1}
              max={604800}
              value={ttlSec}
              onChange={(e) => setTtlSec(e.target.value)}
            />
          </Field>
          <button type="submit" className="btn btn-primary btn-sm" disabled={busy !== ''}>
            <IconKey size={13} />
            {busy === 'acquire' ? '获取中…' : '获取锁'}
          </button>
        </form>
      </SectionCard>

      <SectionCard title={`活动速率锁（${sorted.length}）`} bodyClassName="">
        {sorted.length === 0 && !loading ? (
          <EmptyState
            icon={<IconKey size={22} />}
            title="暂无活动目标速率锁"
            hint="当需要串行化高噪声/凭据试探类任务时，在上方获取锁定键；也可通过 c2ctl ratelock acquire 管理。"
          />
        ) : (
          <DataTable<TargetRateLock>
            columns={[
              {
                label: '锁定键',
                render: (l) => (
                  <div>
                    <code className="font-mono text-[12px] text-text">{l.lockKey}</code>
                    <div className="mt-0.5 text-[10.5px] text-muted">持有者：{l.activeHolderId || '-'}</div>
                  </div>
                ),
              },
              {
                label: '窗口配额',
                render: (l) => (
                  <Badge tone={Number(l.windowReqCount || 0) >= Number(l.maxReqPerWindow || 0) ? 'warn' : 'ok'}>
                    {l.windowReqCount ?? 0} / {l.maxReqPerWindow ?? '-'}
                  </Badge>
                ),
              },
              {
                label: '窗口',
                render: (l) => (
                  <div className="text-[12px]">
                    <span className="tabular-nums">{l.windowSeconds ?? 60}s</span>
                    <div className="text-[10.5px] text-muted">起始 {fmtTime(l.windowStartAt)}</div>
                  </div>
                ),
              },
              {
                label: '过期',
                render: (l) => (
                  <div className="text-[12px]">
                    <div>{fmtTime(l.expiresAt)}</div>
                    <div className="text-[10.5px] text-muted">{fmtTtl(l.expiresAt)}</div>
                  </div>
                ),
              },
              {
                label: '操作',
                headerClassName: 'text-right',
                className: 'text-right',
                render: (l) => (
                  <div className="flex justify-end gap-1">
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={busy === l.lockKey}
                      onClick={() => void renew(l)}
                    >
                      <IconPlus size={12} />
                      续期
                    </button>
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      disabled={busy === l.lockKey}
                      onClick={() => void release(l)}
                    >
                      <IconTrash size={12} />
                      释放
                    </button>
                  </div>
                ),
              },
            ]}
            rows={sorted}
            rowKey={(l) => l.lockKey}
            empty="暂无活动目标速率锁"
          />
        )}
      </SectionCard>

      <div className="pb-2 text-[11px] leading-4 text-muted">
        边界：速率锁当前为全局控制面资源（不按 VRF 分区）；锁定键匹配任务创建时从 params 提取的字符串/数字标量参数。
        窗口/配额在任务进入 QUEUED 或 PENDING_APPROVAL 时原子扣减，策略拒绝或幂等重放不扣减。
      </div>
    </div>
  );
}
