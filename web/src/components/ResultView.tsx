import type { ReactNode } from 'react';
import { bytesToHexDump, fmtBytes, fmtTime, fromBase64Bytes, looksBinary } from '../lib/format';
import { Badge, CopyButton, KeyValue } from './ui';

function MiniTable({
  columns,
  rows,
  empty = '（空）',
}: {
  columns: { label: string; render: (row: Record<string, any>) => ReactNode }[];
  rows: Record<string, any>[];
  empty?: string;
}) {
  if (!rows || rows.length === 0) return <div className="text-[12.5px] text-muted">{empty}</div>;
  return (
    <div className="overflow-x-auto rounded-md border border-line-soft">
      <table className="data-table">
        <thead>
          <tr>
            {columns.map((c) => (
              <th key={c.label}>{c.label}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, i) => (
            <tr key={i}>
              {columns.map((c) => (
                <td key={c.label}>{c.render(row)}</td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function str(v: unknown): string {
  if (v === null || v === undefined) return '';
  return typeof v === 'object' ? JSON.stringify(v) : String(v);
}

export function ResultView({ result, type }: { result: unknown; type?: string }) {
  if (result === null || result === undefined) {
    return <div className="text-[12.5px] text-muted">该任务没有结构化结果。</div>;
  }
  const t = String(type || '');
  const r = result as Record<string, any>;

  if (t.endsWith('ProcessListResult')) {
    return (
      <MiniTable
        columns={[
          { label: 'PID', render: (p) => str(p.pid) },
          { label: 'PPID', render: (p) => str(p.ppid) },
          { label: 'UID', render: (p) => str(p.uid) },
          { label: '名称', render: (p) => str(p.name) },
          { label: '命令行', render: (p) => <span className="font-mono text-[12px]">{str(p.cmdline)}</span> },
        ]}
        rows={r.processes || []}
      />
    );
  }
  if (t.endsWith('DirectoryListingResult')) {
    return (
      <div className="space-y-2">
        <div className="text-xs text-muted">
          路径 <code className="font-mono">{str(r.path)}</code>
          {r.truncated ? ' · 结果已截断' : ''}
        </div>
        <MiniTable
          columns={[
            { label: '名称', render: (e) => `${e.isDir ? '📁 ' : ''}${str(e.name)}` },
            { label: '类型', render: (e) => (e.isDir ? '目录' : '文件') },
            { label: '大小', render: (e) => (e.isDir ? '-' : fmtBytes(Number(e.size || 0))) },
            { label: '模式', render: (e) => str(e.mode) },
            { label: '修改时间', render: (e) => fmtTime(e.modifiedAt) },
          ]}
          rows={r.entries || []}
        />
      </div>
    );
  }
  if (t.endsWith('NetstatResult')) {
    return (
      <div className="space-y-2">
        <div className="text-xs text-muted">
          {(r.connections || []).length} 条连接{r.truncated ? ' · 结果已截断' : ''}
        </div>
        <MiniTable
          columns={[
            { label: '协议', render: (c) => str(c.protocol) },
            { label: '本地地址', render: (c) => `${str(c.localAddress)}:${c.localPort ?? ''}` },
            { label: '远端地址', render: (c) => `${str(c.remoteAddress)}:${c.remotePort ?? ''}` },
            { label: '状态', render: (c) => str(c.state) },
            { label: 'PID', render: (c) => str(c.pid) },
            { label: '进程', render: (c) => str(c.processName) },
          ]}
          rows={r.connections || []}
        />
      </div>
    );
  }
  if (t.endsWith('LocalUsersResult')) {
    return (
      <MiniTable
        columns={[
          { label: '用户名', render: (u) => str(u.username) },
          { label: 'UID', render: (u) => str(u.uid) },
          { label: 'GID', render: (u) => str(u.gid) },
          { label: '管理员', render: (u) => (u.admin ? '是' : '') },
          { label: '家目录', render: (u) => str(u.home) },
          { label: 'Shell', render: (u) => str(u.shell) },
          { label: '组', render: (u) => (u.groups || []).join(', ') },
        ]}
        rows={r.users || []}
      />
    );
  }
  if (t.endsWith('EnvResult')) {
    return (
      <MiniTable
        columns={[
          { label: '变量', render: (v) => <span className="font-mono text-[12px]">{str(v.name)}</span> },
          { label: '值', render: (v) => <span className="break-all font-mono text-[12px]">{str(v.value)}</span> },
        ]}
        rows={r.vars || []}
      />
    );
  }
  if (t.endsWith('SysInfoResult')) {
    return (
      <KeyValue
        items={[
          ['主机名', str(r.hostname)],
          ['系统', `${str(r.osFamily)} ${str(r.osVersion)}`.trim()],
          ['内核', str(r.kernel)],
          ['架构', str(r.arch)],
          ['域', str(r.domain)],
          ['CPU', str(r.cpuModel)],
          ['CPU 核数', str(r.cpuCount)],
          ['内存', fmtBytes(Number(r.memoryTotalBytes || 0))],
          ['启动时间', fmtTime(r.bootTime)],
          ['运行时长', r.uptimeSec ? `${Math.floor(Number(r.uptimeSec) / 3600)} 小时` : ''],
        ]}
      />
    );
  }
  if (t.endsWith('FileHashResult')) {
    return (
      <div className="space-y-2.5">
        <KeyValue
          items={[
            ['路径', str(r.path)],
            ['大小', fmtBytes(Number(r.sizeBytes || 0))],
            ['SHA-256', <code className="break-all font-mono text-[12px]">{str(r.sha256)}</code>],
          ]}
        />
        <CopyButton text={str(r.sha256)} label="复制 SHA-256" />
      </div>
    );
  }
  if (t.endsWith('ExecResult')) {
    return (
      <div className="space-y-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge tone={r.exitCode === 0 ? 'ok' : 'bad'}>退出码 {str(r.exitCode ?? '-')}</Badge>
          {r.timedOut ? <Badge tone="warn">已超时</Badge> : null}
          <Badge>{str(r.durationMs ?? 0)} ms</Badge>
        </div>
        <div className="text-xs text-muted">
          argv：<code className="break-all font-mono">{(r.argv || []).join(' ')}</code>
        </div>
        {r.stdout ? (
          <div>
            <div className="mb-1 text-xs text-muted">stdout{r.stdoutTruncated ? '（已截断）' : ''}</div>
            <pre className="code-pre max-h-72">{str(r.stdout)}</pre>
          </div>
        ) : null}
        {r.stderr ? (
          <div>
            <div className="mb-1 text-xs text-muted">stderr{r.stderrTruncated ? '（已截断）' : ''}</div>
            <pre className="code-pre max-h-72">{str(r.stderr)}</pre>
          </div>
        ) : null}
      </div>
    );
  }
  if (t.endsWith('FileContentResult')) {
    const bytes = fromBase64Bytes(String(r.data || ''));
    const textMode = !looksBinary(bytes);
    const text = textMode ? new TextDecoder('utf-8', { fatal: false }).decode(bytes).slice(0, 8000) : '';
    return (
      <div className="space-y-2">
        <div className="text-xs text-muted">
          路径 <code className="font-mono">{str(r.path)}</code> · 大小 {fmtBytes(Number(r.size || bytes.length))}
          {r.truncated ? ' · 已截断' : ''}
        </div>
        <pre className="code-pre max-h-96">{textMode ? text : bytesToHexDump(bytes, 2048)}</pre>
      </div>
    );
  }
  if (t.endsWith('WhoamiResult')) {
    return (
      <KeyValue
        items={[
          ['用户', str(r.username)],
          ['UID', str(r.uid)],
          ['GID', str(r.gid)],
          ['组', (r.groups || []).join(', ')],
        ]}
      />
    );
  }
  if (t.endsWith('HostnameResult')) {
    return <KeyValue items={[['主机名', str(r.hostname)]]} />;
  }
  if (t.endsWith('BofResult')) {
    return (
      <div className="space-y-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge>entry {str(r.entry || '-')}</Badge>
          <Badge>返回值 {str(r.returnValue ?? '-')}</Badge>
        </div>
        {r.output ? <pre className="code-pre max-h-72">{str(r.output)}</pre> : <div className="text-[12.5px] text-muted">BOF 没有输出</div>}
      </div>
    );
  }
  if (t.endsWith('FileUploadResult')) {
    return (
      <KeyValue
        items={[
          ['路径', str(r.path)],
          ['大小', fmtBytes(Number(r.sizeBytes || 0))],
          ['SHA-256', <code className="break-all font-mono text-[12px]">{str(r.sha256)}</code>],
        ]}
      />
    );
  }
  if (t.endsWith('FileDeleteResult')) {
    return (
      <KeyValue
        items={[
          ['路径', str(r.path)],
          ['此前存在', r.existed ? '是' : '否'],
        ]}
      />
    );
  }
  if (t.endsWith('FileStatResult')) {
    return (
      <KeyValue
        items={[
          ['路径', str(r.path)],
          ['存在', r.exists ? '是' : '否'],
          ['大小', fmtBytes(Number(r.sizeBytes || 0))],
          ['模式', str(r.mode)],
        ]}
      />
    );
  }
  if (t.endsWith('P2PListenResult')) {
    return (
      <KeyValue
        items={[
          ['监听', str(r.listenAddr)],
          ['目标', str(r.target)],
        ]}
      />
    );
  }
  if (t === 'google.protobuf.Struct' || t === 'google.protobuf.Value') {
    if (Array.isArray(r.entries)) {
      return (
        <MiniTable
          columns={[
            { label: '名称', render: (e) => <span className="font-mono text-[12px]">{str(e.name)}</span> },
            { label: '类型', render: (e) => str(e.kind) || '-' },
            {
              label: '路径/目标',
              render: (e) => (
                <span className="break-all font-mono text-[11.5px]">{str(e.path || e.target || e.value)}</span>
              ),
            },
            {
              label: '摘要',
              render: (e) => <span className="text-[11.5px] text-muted">{str(e.note || e.detail || e.source || '')}</span>,
            },
          ]}
          rows={r.entries}
        />
      );
    }
    if (Array.isArray(r.matches) || Array.isArray(r.findings)) {
      const rows = (r.matches || r.findings || []) as Record<string, any>[];
      return (
        <div className="space-y-2">
          {r.summary ? <div className="text-[12px] text-muted">{str(r.summary)}</div> : null}
          <MiniTable
            columns={[
              { label: '类别', render: (m) => <Badge tone="warn">{str(m.kind || m.category || 'finding')}</Badge> },
              { label: '来源', render: (m) => <span className="break-all font-mono text-[11.5px]">{str(m.source || m.path || '-')}</span> },
              { label: '摘要（已脱敏）', render: (m) => <span className="font-mono text-[11.5px]">{str(m.redacted || m.preview || m.sha256 || '-')}</span> },
            ]}
            rows={rows}
          />
        </div>
      );
    }
    if (r.target !== undefined && r.reachable !== undefined) {
      return (
        <KeyValue
          items={[
            ['目标', <code key="t" className="font-mono">{str(r.target)}</code>],
            ['可达', r.reachable ? '是 (TCP 已连接)' : '否'],
            ['耗时', `${str(r.latencyMs ?? 0)} ms`],
            ['错误', str(r.error || '-')],
          ]}
        />
      );
    }
    const entries = Object.entries(r);
    if (entries.length > 0) {
      return <KeyValue items={entries.map(([k, v]) => [k, str(v) || '-'])} />;
    }
  }
  return <pre className="code-pre max-h-96">{JSON.stringify(result, null, 2)}</pre>;
}
