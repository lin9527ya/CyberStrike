import { useEffect, useMemo, useState } from 'react';
import { rpc, webApi } from '../api/client';
import type { Listener, WebBuild } from '../api/types';
import { IconDownload, IconPencil, IconRefresh, IconTrash } from '../components/Icon';
import { Page, PageBody, PageHeader } from '../components/page';
import { Badge, CopyButton, DataTable, EmptyState, Field, SectionCard } from '../components/ui';
import { fmtBytes, fmtTime, localDateTimeValue, shortId } from '../lib/format';
import { listenerProtocolOf } from '../lib/listener';
import { useAppStore } from '../store';

interface PreflightCheck {
  id: string;
  status: string;
  detail?: string;
  evidence?: Record<string, unknown>;
}

interface PreflightResp {
  passed: boolean;
  goos: string;
  goarch: string;
  ghost: boolean;
  sizeBytes: number;
  checks: PreflightCheck[];
}

export function PayloadsView() {
  const listeners = useAppStore((s) => s.listeners);
  const builds = useAppStore((s) => s.builds);
  const buildInfo = useAppStore((s) => s.buildInfo);
  const buildListenerId = useAppStore((s) => s.buildListenerId);

  const activeListeners = useMemo(() => listeners.filter((l) => l.status === 'ACTIVE'), [listeners]);
  const [listenerId, setListenerId] = useState('');
  const [name, setName] = useState('');
  const [goos, setGoos] = useState('windows');
  const [goarch, setGoarch] = useState('amd64');
  const [ghost, setGhost] = useState(false);
  const [sleepSec, setSleepSec] = useState('5');
  const [jitterPct, setJitterPct] = useState('20');
  const [checkinDelaySec, setCheckinDelaySec] = useState('0');
  const [dripDelayMs, setDripDelayMs] = useState('0');
  const [envGuard, setEnvGuard] = useState('off');
  const [indirectSyscall, setIndirectSyscall] = useState(false);
  const [telemetryEvasion, setTelemetryEvasion] = useState(false);
  const [apiUnhook, setApiUnhook] = useState(false);
  const [callStackSpoof, setCallStackSpoof] = useState(false);
  const [killDate, setKillDate] = useState(() => localDateTimeValue(new Date(Date.now() + 7 * 24 * 3600 * 1000)));
  const [serverURL, setServerURL] = useState('');
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [messageError, setMessageError] = useState(false);
  const [lastBuild, setLastBuild] = useState<WebBuild | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [preflight, setPreflight] = useState<PreflightResp | null>(null);
  const [preflightBusy, setPreflightBusy] = useState(false);
  const [preflightError, setPreflightError] = useState('');

  useEffect(() => {
    if (activeListeners.length === 0) {
      setListenerId('');
      return;
    }
    if (listenerId && activeListeners.some((l) => l.listenerId === listenerId)) return;
    const preferred = buildListenerId && activeListeners.find((l) => l.listenerId === buildListenerId);
    setListenerId(preferred ? preferred.listenerId : activeListeners[0].listenerId);
  }, [activeListeners, buildListenerId, listenerId]);

  useEffect(() => {
    if (goos !== 'windows') {
      setGhost(false);
      setIndirectSyscall(false);
      setTelemetryEvasion(false);
      setApiUnhook(false);
      setCallStackSpoof(false);
    }
  }, [goos]);

  const listenerName = (id: string | undefined) => {
    if (!id) return '-';
    const l = listeners.find((x) => x.listenerId === id);
    return l ? l.name : shortId(id, 12);
  };

  const refresh = async () => {
    setRefreshing(true);
    try {
      await Promise.all([
        useAppStore.getState().loadBuilds(),
        useAppStore.getState().loadBuildInfo(),
        useAppStore.getState().loadListeners(),
        useAppStore.getState().loadPayloads(),
      ]);
    } catch (err) {
      useAppStore.getState().toast(`刷新失败：${(err as Error).message}`, 'error');
    } finally {
      setRefreshing(false);
    }
  };

  const runPreflight = async () => {
    if (preflightBusy) return;
    setPreflightBusy(true);
    setPreflightError('');
    setPreflight(null);
    try {
      const resp = await webApi<PreflightResp>('/api/web/preflight', {
        method: 'POST',
        body: { goos, goarch, ghost, sleep_sec: Number(sleepSec || 5), jitter_pct: Number(jitterPct || 0), checkin_delay_sec: Number(checkinDelaySec || 0), drip_delay_ms: Number(dripDelayMs || 0), env_guard: envGuard, indirect_syscall: indirectSyscall, telemetry_evasion: telemetryEvasion, api_unhook: apiUnhook, call_stack_spoof: callStackSpoof },
      });
      setPreflight(resp);
      useAppStore.getState().toast(resp.passed ? '投递前预检通过' : '投递前预检发现告警/失败项', resp.passed ? 'ok' : 'info');
    } catch (err) {
      setPreflightError((err as Error).message || String(err));
    } finally {
      setPreflightBusy(false);
    }
  };

  const submit = async () => {
    if (busy) return;
    const store = useAppStore.getState();
    if (!listenerId) {
      store.toast('请先创建并选择监听器', 'error');
      return;
    }
    if (!buildInfo.enabled) {
      store.toast(buildInfo.reason || 'Web 载荷构建未启用', 'error');
      return;
    }
    setBusy(true);
    setMessage('正在构建载荷，请保持页面打开（通常需要几十秒）…');
    setMessageError(false);
    setLastBuild(null);
    try {
      const resp = await webApi<{ build: WebBuild }>('/api/web/build', {
        method: 'POST',
        body: {
          listener_id: listenerId,
          name: name.trim(),
          goos,
          goarch,
          ghost,
          sleep_sec: Number(sleepSec || 5),
          jitter_pct: Number(jitterPct || 0),
          checkin_delay_sec: Number(checkinDelaySec || 0),
          drip_delay_ms: Number(dripDelayMs || 0),
          env_guard: envGuard,
          indirect_syscall: indirectSyscall,
          telemetry_evasion: telemetryEvasion,
          api_unhook: apiUnhook,
          call_stack_spoof: callStackSpoof,
          kill_date: killDate ? new Date(killDate).toISOString() : '',
          server_url: serverURL.trim(),
        },
      });
      const build = resp.build;
      setLastBuild(build);
      setMessage('');
      setMessageError(false);
      store.toast('载荷已生成，可在构建记录中再次下载', 'ok');
      void store.loadBuilds().catch(() => {});
      void store.loadPayloads().catch(() => {});
      void store.downloadBuild(build);
    } catch (err) {
      setMessage(`构建失败：${(err as Error).message}`);
      setMessageError(true);
      store.toast('载荷构建失败', 'error');
    } finally {
      setBusy(false);
    }
  };

  const renameBuild = async (build: WebBuild) => {
    const store = useAppStore.getState();
    const values = await store.prompt({
      title: '重命名构建记录',
      message: `构建 ${build.buildId} 与对应载荷血缘将同步更新名称。`,
      confirmLabel: '保存',
      fields: [{ name: 'name', label: '载荷名称', type: 'text', value: build.name, required: true }],
    });
    if (!values) return;
    try {
      await webApi(`/api/web/builds/${encodeURIComponent(build.buildId)}`, {
        method: 'PATCH',
        body: { name: String(values.name || '').trim() },
      });
      store.toast('名称已更新', 'ok');
      await Promise.all([store.loadBuilds(), store.loadPayloads()]);
    } catch (err) {
      store.toast(`重命名失败：${(err as Error).message}`, 'error');
    }
  };

  const deleteBuild = async (build: WebBuild) => {
    const store = useAppStore.getState();
    const ok = await store.confirm({
      title: '删除构建记录',
      message: `确认删除构建记录「${build.name}」？\n\n仅移除工作台记录；内容寻址制品、植入体身份与载荷血缘保留用于审计。已下载的二进制不受影响。`,
      confirmLabel: '删除',
      danger: true,
    });
    if (!ok) return;
    try {
      await webApi(`/api/web/builds/${encodeURIComponent(build.buildId)}`, { method: 'DELETE' });
      store.toast('构建记录已删除', 'ok');
      if (lastBuild?.buildId === build.buildId) setLastBuild(null);
      await Promise.all([store.loadBuilds(), store.loadPayloads()]);
    } catch (err) {
      store.toast(`删除失败：${(err as Error).message}`, 'error');
    }
  };

  return (
    <Page>
      <PageHeader
        title="载荷"
        subtitle="生成 Workhorse 植入体并下载；构建记录可重命名或删除"
        actions={
          <button type="button" className="icon-btn" title="刷新" aria-label="刷新" onClick={() => void refresh()}>
            <IconRefresh size={16} className={refreshing ? 'animate-spin' : ''} />
          </button>
        }
      />

      <PageBody>
        <div className="grid items-start gap-3.5 lg:grid-cols-[360px_minmax(0,1fr)]">
          <SectionCard title="生成载荷">
            <form
              className="space-y-3.5 p-4"
              onSubmit={(e) => {
                e.preventDefault();
                void submit();
              }}
            >
              <Field label="监听器">
                <select className="select" value={listenerId} onChange={(e) => setListenerId(e.target.value)}>
                  {activeListeners.length === 0 ? <option value="">请先创建启用中的监听器</option> : null}
                  {activeListeners.map((l: Listener) => (
                    <option key={l.listenerId} value={l.listenerId}>
                      {l.name} · [{listenerProtocolOf(l).short}] {l.url}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label="载荷名称" hint="留空时自动生成 web-<os>-<后缀>">
                <input className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="可选" />
              </Field>
              <div className="grid grid-cols-2 gap-3">
                <Field label="目标系统">
                  <select className="select" value={goos} onChange={(e) => setGoos(e.target.value)}>
                    <option value="windows">windows</option>
                    <option value="linux">linux</option>
                  </select>
                </Field>
                <Field label="架构">
                  <select className="select" value={goarch} onChange={(e) => setGoarch(e.target.value)}>
                    <option value="amd64">amd64</option>
                  </select>
                </Field>
              </div>
              <label className="flex items-start gap-2 text-[13px]">
                <input
                  type="checkbox"
                  className="mt-1"
                  checked={ghost}
                  disabled={goos !== 'windows'}
                  onChange={(e) => setGhost(e.target.checked)}
                />
                <span>
                  Ghost 裁剪档
                  <span className="block text-[11.5px] text-muted">仅 Windows；剥离 Pivot / P2P / relay 运行时</span>
                </span>
              </label>
              <div className="grid grid-cols-2 gap-3">
                <Field label="休眠（秒）">
                  <input
                    className="input"
                    type="number"
                    min={1}
                    value={sleepSec}
                    onChange={(e) => setSleepSec(e.target.value)}
                  />
                </Field>
                <Field label="抖动（%）">
                  <input
                    className="input"
                    type="number"
                    min={0}
                    max={100}
                    value={jitterPct}
                    onChange={(e) => setJitterPct(e.target.value)}
                  />
                </Field>
              </div>
              <Field
                label="首次回连延迟（秒）"
                hint="启动完成到首次握手的静默等待，用于打断加载与外联的时序关联；0 关闭（最大 3600）"
              >
                <input
                  className="input"
                  type="number"
                  min={0}
                  max={3600}
                  value={checkinDelaySec}
                  onChange={(e) => setCheckinDelaySec(e.target.value)}
                />
              </Field>
              <Field
                label="分滴加载延迟（毫秒）"
                hint="BOF/BOF-PE 内存写入与 Ghost 核心落盘按 64 KiB 分片并间隔等待，削弱瞬时大块写入特征；0 关闭（最大 1000）"
              >
                <input
                  className="input"
                  type="number"
                  min={0}
                  max={1000}
                  value={dripDelayMs}
                  onChange={(e) => setDripDelayMs(e.target.value)}
                />
              </Field>
              <label className="flex items-start gap-2 text-[13px]">
                <input
                  type="checkbox"
                  className="mt-1"
                  checked={indirectSyscall}
                  disabled={goos !== 'windows'}
                  onChange={(e) => {
                    setIndirectSyscall(e.target.checked);
                    if (!e.target.checked) setCallStackSpoof(false);
                  }}
                />
                <span>
                  Windows 间接系统调用（indirect syscall）
                  <span className="block text-[11.5px] text-muted">仅 Windows/amd64；BOF/BOF-PE 加载器内存分配/保护/释放改走 ntdll 系统调用存根；默认关闭</span>
                </span>
              </label>
              <label className="flex items-start gap-2 text-[13px]">
                <input
                  type="checkbox"
                  className="mt-1"
                  checked={telemetryEvasion}
                  disabled={goos !== 'windows'}
                  onChange={(e) => setTelemetryEvasion(e.target.checked)}
                />
                <span>
                  用户态遥测规避（ETW/AMSI）
                  <span className="block text-[11.5px] text-muted">仅 Windows/amd64；启动时修补 ntdll ETW 写出导出，并在 amsi.dll 已加载时修补 AmsiScanBuffer/AmsiScanString/AmsiOpenSession；默认关闭</span>
                </span>
              </label>
              <label className="flex items-start gap-2 text-[13px]">
                <input
                  type="checkbox"
                  className="mt-1"
                  checked={apiUnhook}
                  disabled={goos !== 'windows'}
                  onChange={(e) => setApiUnhook(e.target.checked)}
                />
                <span>
                  API 去钩子（ntdll unhook）
                  <span className="block text-[11.5px] text-muted">仅 Windows/amd64；启动时读取干净 System32\ntdll.dll 并恢复被修改的导出入口字节；默认关闭</span>
                </span>
              </label>
              <label className="flex items-start gap-2 text-[13px]">
                <input
                  type="checkbox"
                  className="mt-1"
                  checked={callStackSpoof}
                  disabled={goos !== 'windows' || !indirectSyscall}
                  onChange={(e) => setCallStackSpoof(e.target.checked)}
                />
                <span>
                  调用栈混淆（间接系统调用返回地址链）
                  <span className="block text-[11.5px] text-muted">仅 Windows/amd64 且需启用间接系统调用；系统调用期间压入两个 ntdll 返回地址帧并复制栈参数；默认关闭</span>
                </span>
              </label>
              <Field
                label="运行期环境守卫"
                hint="启动后、首次回连前检测分析环境，命中则静默退出（状态 0，不联网）；构建自检跳过该检查；默认关闭"
              >
                <select className="select" value={envGuard} onChange={(e) => setEnvGuard(e.target.value)}>
                  <option value="off">off（默认，关闭）</option>
                  <option value="debugger">debugger（仅调试器）</option>
                  <option value="sandbox">sandbox（调试器 + 分析工具进程）</option>
                  <option value="strict">strict（再叠加 VM/容器）</option>
                </select>
              </Field>
              <Field label="失效时间">
                <input
                  className="input"
                  type="datetime-local"
                  value={killDate}
                  onChange={(e) => setKillDate(e.target.value)}
                />
              </Field>
              <Field
                label="服务器地址覆盖"
                hint="可选：嵌入配置中的上线 URL，默认使用监听器 URL；支持 http/https/ws/wss/tcp/dns/doh+http/doh/dohs"
              >
                <input
                  className="input font-mono text-[12.5px]"
                  value={serverURL}
                  onChange={(e) => setServerURL(e.target.value)}
                  placeholder="http://、ws://、tcp://、dns:// 或 doh+http://"
                />
              </Field>

              <div
                className={`rounded-md border px-3 py-2 text-[12px] leading-5 ${
                  !buildInfo.enabled
                    ? 'border-bad/40 bg-bad-soft text-bad'
                    : 'border-line-soft bg-panel-2 text-muted'
                }`}
              >
                {!buildInfo.enabled
                  ? buildInfo.reason || 'Web 载荷构建未启用。'
                  : activeListeners.length === 0
                    ? 'Web 载荷构建已启用。请先创建一个启用中的监听器。'
                    : `Web 载荷构建已启用（Rust/cargo 工具链可用，单次构建超时 ${buildInfo.timeoutSeconds || 180} 秒）。`}
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  className="btn flex-1"
                  disabled={preflightBusy || !buildInfo.enabled}
                  onClick={() => void runPreflight()}
                >
                  {preflightBusy ? '预检中…' : '投递前预检'}
                </button>
                <button
                  type="submit"
                  className="btn btn-primary flex-1"
                  disabled={busy || !buildInfo.enabled || activeListeners.length === 0}
                >
                  {busy ? '构建中…' : '构建并下载'}
                </button>
              </div>

              {preflightError ? (
                <div className="rounded-md border border-bad/40 bg-bad-soft px-3 py-2 text-[12px] text-bad">
                  预检失败：{preflightError}
                </div>
              ) : null}

              {preflight ? (
                <div className="space-y-2 rounded-md border border-line bg-panel-2/60 p-3 text-[12px]">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-text">投递前预检计分卡</span>
                    <Badge tone={preflight.passed ? 'ok' : 'warn'}>
                      {preflight.passed ? '通过' : '需关注'} · {fmtBytes(preflight.sizeBytes)}
                    </Badge>
                  </div>
                  <div className="space-y-1">
                    {preflight.checks.map((c) => (
                      <div key={c.id} className="flex items-start justify-between gap-2 rounded bg-panel px-2 py-1">
                        <div className="min-w-0">
                          <code className="font-mono text-[11.5px] text-text">{c.id}</code>
                          {c.detail ? <div className="text-[11px] text-muted">{c.detail}</div> : null}
                        </div>
                        <Badge tone={c.status === 'PASS' ? 'ok' : c.status === 'FAIL' ? 'bad' : c.status === 'WARN' ? 'warn' : 'neutral'}>
                          {c.status}
                        </Badge>
                      </div>
                    ))}
                  </div>
                </div>
              ) : null}

              {message ? (
                <div
                  className={`whitespace-pre-wrap break-words rounded-md border px-3 py-2 text-[12px] leading-5 ${
                    messageError ? 'border-bad/40 bg-bad-soft text-bad' : 'border-line-soft bg-panel-2 text-muted'
                  }`}
                >
                  {message}
                </div>
              ) : null}

              {lastBuild ? (
                <div className="rounded-md border border-good/40 bg-good-soft/40 p-3 text-[12.5px]">
                  <div className="font-medium">载荷已生成：{lastBuild.name}</div>
                  <div className="mt-1 text-muted">
                    目标：{lastBuild.goos}/{lastBuild.goarch}
                    {lastBuild.ghost ? ' · Ghost' : ''} · 大小：{fmtBytes(lastBuild.sizeBytes)}
                  </div>
                  <div className="mt-1 break-all font-mono text-[11.5px] text-muted">植入体：{lastBuild.implantUuid}</div>
                  <div className="mt-1 break-all font-mono text-[11.5px] text-muted">SHA-256：{lastBuild.sha256}</div>
                  <div className="mt-2 flex items-center gap-2">
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      onClick={() => void useAppStore.getState().downloadBuild(lastBuild)}
                    >
                      <IconDownload size={13} />
                      下载载荷
                    </button>
                    <span className="text-[11.5px] text-muted">已自动触发下载；如被浏览器拦截请点击按钮。</span>
                  </div>
                </div>
              ) : null}
            </form>
          </SectionCard>

          <SectionCard title={`构建记录（${builds.length}）`}>
            <DataTable<WebBuild>
              columns={[
                {
                  label: '载荷名称',
                  render: (b) => (
                    <div className="min-w-0">
                      <div className="font-medium">{b.name}</div>
                      <div className="mt-0.5 font-mono text-[11.5px] text-muted">{shortId(b.buildId, 12)}</div>
                    </div>
                  ),
                },
                {
                  label: '目标',
                  render: (b) => (
                    <span className="inline-flex items-center gap-1.5">
                      <code className="font-mono text-[12px]">
                        {b.goos}/{b.goarch}
                      </code>
                      {b.ghost ? <Badge tone="accent">Ghost</Badge> : null}
                    </span>
                  ),
                },
                { label: '监听器', render: (b) => listenerName(b.listenerId) },
                { label: '大小', render: (b) => fmtBytes(b.sizeBytes) },
                {
                  label: 'SHA-256',
                  render: (b) => (
                    <span className="inline-flex items-center gap-1 font-mono text-[11.5px] text-muted">
                      {String(b.sha256 || '').slice(0, 12)}…
                      <CopyButton text={b.sha256 || ''} title="复制 SHA-256" />
                    </span>
                  ),
                },
                { label: '创建时间', render: (b) => <span className="text-[12px] text-muted">{fmtTime(b.createdAt)}</span> },
                {
                  label: '操作',
                  headerClassName: 'text-right',
                  className: 'text-right',
                  render: (b) => (
                    <div className="flex justify-end gap-1">
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => void useAppStore.getState().downloadBuild(b)}
                      >
                        <IconDownload size={13} />
                        下载
                      </button>
                      <button type="button" className="btn btn-sm" onClick={() => void renameBuild(b)}>
                        <IconPencil size={13} />
                        重命名
                      </button>
                      <button type="button" className="btn btn-sm btn-danger" onClick={() => void deleteBuild(b)}>
                        <IconTrash size={13} />
                        删除
                      </button>
                    </div>
                  ),
                },
              ]}
              rows={builds}
              rowKey={(b) => b.buildId}
              empty={
                <EmptyState
                  title="暂无浏览器构建记录"
                  hint="在左侧选择监听器与目标平台后点击「构建并下载」，生成的载荷会出现在这里。"
                />
              }
            />
          </SectionCard>
        </div>
      </PageBody>
    </Page>
  );
}
