import { rpc, webApi } from './api/client';
import type { Task, TaskResultResponse } from './api/types';
import {
  findSessionByRef,
  useAppStore,
} from './store';
import { fromBase64Bytes, fromBase64Utf8, fmtBytes, prettyMaybeJson, shortId, sleep } from './lib/format';
import { isTerminalTask, labelFor, stateTone } from './lib/labels';

export const CONSOLE_HELP = [
  '可用命令：',
  '  help                              显示帮助',
  '  sessions                          列出会话',
  '  use <会话ID/主机名>              选择目标会话（支持 Tab 补全）',
  '  whoami | hostname | ps            执行常用能力',
  '  ls [路径] | cat <路径> | stat <路径> | rm <路径> | bof <路径>',
  '  netstat | users | env | sysinfo   网络连接、本地账户、环境变量、系统信息',
  '  reg | cron | credenum            注册表/启动项、持久化项、凭据线索枚举（脱敏）',
  '  portcheck <host:port> [ms]       TCP 端口连通性检查',
  '  hash <路径>                       计算文件 SHA-256',
  '  exec <程序> [参数...]             以显式 argv 启动短进程（不经 shell）',
  '  run [--force] <能力ID> [JSON]     执行任意已注册能力',
  '  playbook <PlaybookID> [target]    执行确定性 Playbook DAG（如 recon-5 / persist-cred-audit / port-probe）',
  '  task <任务ID> | tasks             查看任务',
  '  detail <任务ID>                   打开任务详情（结果、时间线、审批、产物）',
  '  cancel <任务ID>                   取消任务',
  '  claim | release                   独占接管 / 释放当前会话租约',
  '  diag [会话ID]                     打开诊断中心（预填会话）',
  '  events                            查看最近事件',
  '  clear                             清空控制台',
  '快捷键：↑/↓ 历史命令（本地持久化），Tab 补全命令/能力/会话/任务，Ctrl+L 清屏。',
  '说明：Workhorse 使用结构化能力而非 shell；exec 只接受显式 argv、不解析 shell 语法；大结果用 detail 查看。',
].join('\n');

export const CONSOLE_COMMANDS = [
  'help',
  'clear',
  'sessions',
  'use',
  'whoami',
  'hostname',
  'ps',
  'ls',
  'cat',
  'stat',
  'rm',
  'bof',
  'netstat',
  'users',
  'env',
  'sysinfo',
  'reg',
  'cron',
  'credenum',
  'portcheck',
  'hash',
  'exec',
  'run',
  'playbook',
  'task',
  'tasks',
  'cancel',
  'claim',
  'release',
  'events',
  'detail',
  'open',
  'diag',
  'shell',
];

function out(sessionId: string, text: string, kind: 'out' | 'muted' | 'error' | 'result' = 'out'): void {
  useAppStore.getState().consoleAppend(sessionId, { kind, text });
}

function toneKind(value: string | undefined): 'out' | 'error' {
  return stateTone(value) === 'bad' ? 'error' : 'out';
}

async function printTaskResult(sessionId: string, task: Task, includeDetails = false): Promise<void> {
  if (!task) return;
  if (includeDetails) {
    out(sessionId, `追踪 ID：${task.traceId || '-'}`, 'muted');
    if (task.errorDetail) {
      out(sessionId, `详情：${task.errorDetail}`, stateTone(task.state) === 'bad' ? 'error' : 'muted');
    }
  }
  if (task.resultPayload || task.resultArtifactId) {
    try {
      const resp: TaskResultResponse = await useAppStore.getState().fetchTaskResult(task.taskId);
      const result = (resp.result || {}) as Record<string, unknown>;
      const type = String(resp.type || '');
      if (type.endsWith('FileContentResult')) {
        const bytes = fromBase64Bytes(String(result.data || ''));
        const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
        out(
          sessionId,
          `${String(result.path || '')} · ${fmtBytes(Number(result.size || bytes.length))}${result.truncated ? ' · 已截断' : ''}`,
          'out',
        );
        out(sessionId, text.slice(0, 12000), 'out');
      } else {
        useAppStore.getState().consoleAppend(sessionId, {
          kind: 'result',
          taskId: task.taskId,
          result: resp.result,
          resultType: type || task.resultPayloadType || '',
        });
      }
    } catch (err) {
      if (task.resultPayload) {
        let text = fromBase64Utf8(task.resultPayload);
        try {
          text = JSON.stringify(JSON.parse(text), null, 2);
        } catch {
          // keep raw text
        }
        out(sessionId, text.slice(0, 8000), 'out');
      } else {
        out(sessionId, `结构化结果读取失败：${(err as Error).message}`, 'error');
      }
    }
  } else if (task.errorDetail && !includeDetails) {
    out(sessionId, `详情：${task.errorDetail}`, stateTone(task.state) === 'bad' ? 'error' : 'muted');
  }
  if (task.resultArtifactId) {
    out(sessionId, `产物：${task.resultArtifactId}（可在「证据」页查看）`, 'muted');
  }
}

async function printTaskToConsole(sessionId: string, task: Task, includeSummary = false): Promise<void> {
  if (!task) return;
  out(
    sessionId,
    `任务 ${task.taskId} · ${labelFor(task.state)} · ${task.capabilityId} · 会话 ${task.sessionId}`,
    'out',
  );
  await printTaskResult(sessionId, task, includeSummary);
}

async function watchConsoleTask(sessionId: string, taskId: string, lastState: string | undefined): Promise<void> {
  let seen = lastState;
  const short = String(taskId).slice(-8);
  for (let i = 0; i < 60; i += 1) {
    await sleep(700);
    let task: Task;
    try {
      task = (await rpc<{ task: Task }>('GetTask', { task_id: taskId })).task;
    } catch (err) {
      out(sessionId, `任务 ${short} 查询失败：${(err as Error).message}`, 'error');
      return;
    }
    if (task.state !== seen) {
      seen = task.state;
      out(sessionId, `任务 ${short} → ${labelFor(task.state)}`, toneKind(task.state));
    }
    if (isTerminalTask(task.state)) {
      await printTaskResult(sessionId, task);
      void useAppStore.getState().loadTasks().catch(() => {});
      useAppStore.getState().bumpTaskDetail();
      return;
    }
  }
  out(sessionId, `任务 ${short} 仍在执行，可用 task ${taskId} 查看最新状态。`, 'muted');
}

async function handleCreatedTask(sessionId: string, task: Task): Promise<void> {
  out(
    sessionId,
    `任务 ${task.taskId} 已创建 → ${labelFor(task.state)}（${task.capabilityId}）`,
    toneKind(task.state),
  );
  if (task.state === 'TASK_STATE_PENDING_APPROVAL') {
    out(sessionId, '任务等待人工审批，请前往「治理」页处理。', 'muted');
    return;
  }
  if (isTerminalTask(task.state)) {
    void printTaskResult(sessionId, task).catch(() => {});
    return;
  }
  void watchConsoleTask(sessionId, task.taskId, task.state).catch(() => {});
}

async function submitFromConsole(
  sessionId: string,
  capabilityId: string,
  params: Record<string, unknown>,
  force = false,
): Promise<void> {
  try {
    const task = await useAppStore.getState().submitTask({ sessionId, capabilityId, params, force });
    void handleCreatedTask(sessionId, task);
    void useAppStore.getState().loadTasks().catch(() => {});
  } catch (err) {
    out(sessionId, `提交失败：${(err as Error).message}`, 'error');
  }
}

export async function executeConsoleCommand(sessionId: string, line: string): Promise<void> {
  out(sessionId, `› ${line}`, 'out');
  const firstSpace = line.search(/\s/);
  const cmd = (firstSpace < 0 ? line : line.slice(0, firstSpace)).toLowerCase();
  const rest = (firstSpace < 0 ? '' : line.slice(firstSpace + 1)).trim();
  const store = useAppStore.getState();
  const session = store.sessions.find((s) => s.sessionId === sessionId) || null;

  if (cmd === 'help') {
    out(sessionId, CONSOLE_HELP, 'muted');
    return;
  }
  if (cmd === 'clear') {
    store.consoleClear(sessionId);
    return;
  }
  if (cmd === 'sessions') {
    if (!store.sessions.length) {
      out(sessionId, '当前没有会话。', 'muted');
      return;
    }
    for (const s of store.sessions) {
      out(
        sessionId,
        `${s.sessionId}  ${s.hostname || '-'}  ${labelFor(s.state)}  ${s.vrfId || '-'}  ${s.username || '-'}`,
        toneKind(s.state),
      );
    }
    return;
  }
  if (cmd === 'use') {
    if (!rest) {
      out(sessionId, '用法：use <会话ID或主机名>', 'error');
      return;
    }
    try {
      const target = findSessionByRef(store.sessions, rest);
      if (!target) {
        out(sessionId, `找不到会话：${rest}`, 'error');
        return;
      }
      store.selectSession(target.sessionId);
      out(sessionId, `当前目标：${target.hostname || target.sessionId}（${target.sessionId}）`, 'out');
    } catch (err) {
      out(sessionId, (err as Error).message, 'error');
    }
    return;
  }
  if (cmd === 'task') {
    if (!rest) {
      out(sessionId, '用法：task <任务ID>', 'error');
      return;
    }
    try {
      const resp = await rpc<{ task: Task }>('GetTask', { task_id: rest });
      await printTaskToConsole(sessionId, resp.task, true);
    } catch (err) {
      out(sessionId, `查询失败：${(err as Error).message}`, 'error');
    }
    return;
  }
  if (cmd === 'tasks') {
    await store.loadTasks().catch(() => {});
    const tasks = useAppStore.getState().tasks;
    if (!tasks.length) {
      out(sessionId, '暂无任务。', 'muted');
      return;
    }
    for (const t of tasks.slice(0, 12)) {
      out(sessionId, `${t.taskId}  ${labelFor(t.state)}  ${t.capabilityId}`, 'out');
    }
    return;
  }
  if (cmd === 'cancel') {
    if (!rest) {
      out(sessionId, '用法：cancel <任务ID>', 'error');
      return;
    }
    try {
      const resp = await rpc<{ task: Task }>('CancelTask', {
        task_id: rest,
        reason: 'operator cancelled from web console',
      });
      out(sessionId, `任务 ${rest} → ${labelFor(resp.task.state)}`, 'out');
      void useAppStore.getState().loadTasks().catch(() => {});
    } catch (err) {
      out(sessionId, `取消失败：${(err as Error).message}`, 'error');
    }
    return;
  }
  if (cmd === 'claim') {
    store.openLeaseDialog('acquire', sessionId, 'LEASE_MODE_EXCLUSIVE_MUTATE');
    return;
  }
  if (cmd === 'release') {
    await useAppStore.getState().releaseLease(sessionId);
    return;
  }
  if (cmd === 'events') {
    await store.loadEvents().catch(() => {});
    const events = useAppStore.getState().events;
    for (const ev of events.slice(0, 8)) {
      out(sessionId, `#${ev.seq} ${ev.topic} ${ev.aggregateId || ''}`, 'muted');
    }
    return;
  }
  if (cmd === 'shell') {
    out(
      sessionId,
      'Workhorse 是结构化能力植入体，不提供任意 shell。请使用 run <能力ID> {JSON}（例如 run linux.ps {}）；一次性命令可用 exec <程序> [参数...]，它按显式 argv 启动、不解析 shell 语法。',
      'muted',
    );
    return;
  }
  if (cmd === 'detail' || cmd === 'open') {
    if (!rest) {
      out(sessionId, '用法：detail <任务ID>', 'error');
      return;
    }
    store.openTaskDetail(rest, true);
    return;
  }
  if (cmd === 'diag') {
    store.openDiagnostics({ session_id: rest || sessionId });
    return;
  }
  if (cmd === 'playbook') {
    const parts = rest.split(/\s+/).filter(Boolean);
    if (!parts.length) {
      out(sessionId, '用法：playbook <recon-5|persist-cred-audit|port-probe> [host:port]', 'error');
      return;
    }
    const pbId = parts[0];
    const body: Record<string, unknown> = { playbookId: pbId, sessionId };
    if (pbId === 'port-probe') {
      if (!parts[1]) {
        out(sessionId, '用法：playbook port-probe <host:port> [timeout_ms]', 'error');
        return;
      }
      const params: Record<string, unknown> = { target: parts[1] };
      if (parts[2] && Number.isFinite(Number(parts[2]))) params.timeout_ms = Number(parts[2]);
      body.params = { port_check: params };
    }
    try {
      const resp = await webApi<{ run?: { submitted?: number; failed?: number; order?: string[]; traceId?: string } }>(
        '/api/web/playbook',
        { method: 'POST', body },
      );
      const r = resp.run || {};
      out(
        sessionId,
        `Playbook ${pbId} 已提交 ${r.submitted ?? 0} 步（失败 ${r.failed ?? 0}）· 顺序：${(r.order || []).join(' → ')}`,
        (r.failed ?? 0) > 0 ? 'muted' : 'out',
      );
      void useAppStore.getState().loadTasks().catch(() => {});
    } catch (err) {
      out(sessionId, `Playbook 执行失败：${(err as Error).message}`, 'error');
    }
    return;
  }

  // Commands that need a session target.
  const requireSession = (): boolean => {
    if (!session) {
      out(sessionId, '未选择会话。请先在会话列表中选择，或用 use <会话ID/主机名> 指定。', 'error');
      return false;
    }
    return true;
  };

  let capabilityId = '';
  let params: Record<string, unknown> = {};
  let force = false;

  if (cmd === 'run') {
    let remainder = rest;
    if (remainder.startsWith('--force')) {
      force = true;
      remainder = remainder.slice('--force'.length).trim();
    }
    if (!remainder) {
      out(sessionId, '用法：run [--force] <能力ID> [JSON]', 'error');
      return;
    }
    const split = remainder.search(/\s/);
    capabilityId = split < 0 ? remainder : remainder.slice(0, split);
    const jsonText = (split < 0 ? '' : remainder.slice(split + 1)).trim() || '{}';
    try {
      const parsed = JSON.parse(jsonText);
      if (!parsed || Array.isArray(parsed) || typeof parsed !== 'object') throw new Error('参数必须是 JSON 对象');
      params = parsed as Record<string, unknown>;
    } catch (err) {
      out(sessionId, `参数 JSON 无效：${(err as Error).message}`, 'error');
      return;
    }
    if (!requireSession()) return;
  } else if (cmd === 'whoami') {
    if (!requireSession()) return;
    capabilityId = 'linux.whoami';
  } else if (cmd === 'hostname') {
    if (!requireSession()) return;
    capabilityId = 'linux.hostname';
  } else if (cmd === 'ps') {
    if (!requireSession()) return;
    capabilityId = 'linux.ps';
  } else if (cmd === 'ls') {
    if (!requireSession()) return;
    capabilityId = 'linux.ls';
    params = { path: rest || '.' };
  } else if (cmd === 'cat') {
    if (!requireSession()) return;
    if (!rest) {
      out(sessionId, '用法：cat <路径>', 'error');
      return;
    }
    capabilityId = 'linux.cat';
    params = { path: rest };
  } else if (cmd === 'stat') {
    if (!requireSession()) return;
    if (!rest) {
      out(sessionId, '用法：stat <路径>', 'error');
      return;
    }
    capabilityId = 'linux.stat';
    params = { path: rest };
  } else if (cmd === 'rm') {
    if (!requireSession()) return;
    if (!rest) {
      out(sessionId, '用法：rm <路径>', 'error');
      return;
    }
    capabilityId = 'linux.rm';
    params = { path: rest };
  } else if (cmd === 'bof') {
    if (!requireSession()) return;
    if (!rest) {
      out(sessionId, '用法：bof <路径>', 'error');
      return;
    }
    capabilityId = 'linux.bof';
    params = { path: rest };
  } else if (cmd === 'netstat') {
    if (!requireSession()) return;
    capabilityId = 'linux.netstat';
  } else if (cmd === 'users') {
    if (!requireSession()) return;
    capabilityId = 'linux.users';
  } else if (cmd === 'env') {
    if (!requireSession()) return;
    capabilityId = 'linux.env';
  } else if (cmd === 'sysinfo') {
    if (!requireSession()) return;
    capabilityId = 'linux.sysinfo';
  } else if (cmd === 'reg') {
    if (!requireSession()) return;
    capabilityId = 'linux.reg';
  } else if (cmd === 'cron') {
    if (!requireSession()) return;
    capabilityId = 'linux.cron';
  } else if (cmd === 'credenum' || cmd === 'cred_enum') {
    if (!requireSession()) return;
    capabilityId = 'linux.cred_enum';
  } else if (cmd === 'portcheck' || cmd === 'port_check') {
    if (!requireSession()) return;
    const parts = rest.split(/\s+/).filter(Boolean);
    if (!parts.length) {
      out(sessionId, '用法：portcheck <host:port> [timeout_ms]', 'error');
      return;
    }
    capabilityId = 'linux.port_check';
    params = { target: parts[0] };
    if (parts[1] && Number.isFinite(Number(parts[1]))) params.timeout_ms = Number(parts[1]);
  } else if (cmd === 'hash') {
    if (!requireSession()) return;
    if (!rest) {
      out(sessionId, '用法：hash <路径>', 'error');
      return;
    }
    capabilityId = 'linux.hash';
    params = { path: rest };
  } else if (cmd === 'exec') {
    if (!requireSession()) return;
    const parts = rest.split(/\s+/).filter(Boolean);
    if (!parts.length) {
      out(sessionId, '用法：exec <程序> [参数...]（按显式 argv 启动，不解析 shell 语法）', 'error');
      return;
    }
    capabilityId = 'linux.exec';
    params = { argv: parts };
  } else {
    out(sessionId, `未知命令：${cmd}。输入 help 查看帮助。`, 'error');
    return;
  }

  await submitFromConsole(sessionId, capabilityId, params, force);
}

export function completeConsoleInput(
  sessionId: string,
  inputValue: string,
): { next: string | null; hint: string | null } {
  const value = inputValue || '';
  const trimmedStart = value.replace(/^\s+/, '');
  const firstSpace = trimmedStart.search(/\s/);
  if (firstSpace < 0) {
    const prefix = trimmedStart.toLowerCase();
    const matches = CONSOLE_COMMANDS.filter((c) => c.startsWith(prefix));
    if (matches.length === 1) return { next: `${matches[0]} `, hint: null };
    if (matches.length > 1) return { next: null, hint: `匹配命令：${matches.join(' ')}` };
    return { next: null, hint: null };
  }
  const cmd = trimmedStart.slice(0, firstSpace).toLowerCase();
  const rest = trimmedStart.slice(firstSpace + 1);
  if (rest.includes(' ') && cmd !== 'run') return { next: null, hint: null };
  const state = useAppStore.getState();
  if (cmd === 'use') {
    const prefix = rest.trim().toLowerCase();
    const matches = state.sessions.filter(
      (s) => s.sessionId.toLowerCase().startsWith(prefix) || String(s.hostname || '').toLowerCase().startsWith(prefix),
    );
    if (matches.length === 1) return { next: `use ${matches[0].sessionId}`, hint: null };
    if (matches.length > 1) {
      return {
        next: null,
        hint: `匹配会话：${matches
          .slice(0, 8)
          .map((s) => s.hostname || s.sessionId.slice(0, 8))
          .join(' ')}`,
      };
    }
    return { next: null, hint: null };
  }
  if (cmd === 'run') {
    const prefix = rest.trim().startsWith('--force') ? '' : rest.trim();
    if (!prefix) return { next: null, hint: null };
    const matches = state.capabilities.map((c) => c.id).filter((id) => id.startsWith(prefix));
    if (matches.length === 1) return { next: `run ${matches[0]} `, hint: null };
    if (matches.length > 1) return { next: null, hint: `匹配能力：${matches.slice(0, 8).join(' ')}` };
    return { next: null, hint: null };
  }
  if (cmd === 'task' || cmd === 'cancel' || cmd === 'detail' || cmd === 'open') {
    const prefix = rest.trim();
    if (!prefix) return { next: null, hint: null };
    const matches = state.tasks.map((t) => t.taskId).filter((id) => id.startsWith(prefix));
    if (matches.length === 1) return { next: `${cmd} ${matches[0]}`, hint: null };
    if (matches.length > 1) return { next: null, hint: `匹配任务：${matches.slice(0, 6).join(' ')}` };
    return { next: null, hint: null };
  }
  return { next: null, hint: null };
}

// Silence unused-import warnings for helpers kept for symmetry with format.ts.
export const _consoleInternals = { prettyMaybeJson, shortId };
