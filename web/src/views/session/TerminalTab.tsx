import { useEffect, useRef, useState } from 'react';
import { FitAddon } from '@xterm/addon-fit';
import { Terminal } from '@xterm/xterm';
import '@xterm/xterm/css/xterm.css';
import { getAuthToken, rpc } from '../../api/client';
import type { SessionSummary } from '../../api/types';
import { Badge } from '../../components/ui';
import { fromBase64Utf8 } from '../../lib/format';
import { useAppStore } from '../../store';

type PtyStatus = 'idle' | 'connecting' | 'open' | 'closed' | 'error';

const STATUS_LABEL: Record<PtyStatus, string> = {
  idle: '未连接',
  connecting: '连接中',
  open: '已连接',
  closed: '已关闭',
  error: '错误',
};

/**
 * Human-only PTY "glass cabinet" terminal. Transport is a WebSocket bridge to
 * the Teamserver PTY stream (xterm.js binary frames for raw PTY bytes, JSON
 * text frames for lifecycle/control). AI/MCP roles are rejected server-side;
 * high-noise policy requires --force or a covering envelope; every session is
 * recorded as an Asciicast v2 artifact on close.
 */
export function TerminalTab({ session }: { session: SessionSummary }) {
  const [status, setStatus] = useState<PtyStatus>('idle');
  const [shell, setShell] = useState('/bin/sh');
  const [force, setForce] = useState(false);
  const [envelopeId, setEnvelopeId] = useState('');
  const [warning, setWarning] = useState('');
  const [errorMsg, setErrorMsg] = useState('');
  const [ptyId, setPtyId] = useState('');
  const [recordingId, setRecordingId] = useState('');
  const [recordingBytes, setRecordingBytes] = useState(0);
  const [recordingTruncated, setRecordingTruncated] = useState(false);
  const [replayBusy, setReplayBusy] = useState(false);
  const [replayLabel, setReplayLabel] = useState('');

  const hostRef = useRef<HTMLDivElement | null>(null);
  const termRef = useRef<Terminal | null>(null);
  const fitRef = useRef<FitAddon | null>(null);
  const wsRef = useRef<WebSocket | null>(null);
  const statusRef = useRef<PtyStatus>('idle');
  statusRef.current = status;

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;
    const term = new Terminal({
      cursorBlink: true,
      convertEol: false,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace',
      fontSize: 12,
      scrollback: 3000,
      theme: {
        background: '#0b1220',
        foreground: '#e5e7eb',
        cursor: '#38bdf8',
        selectionBackground: '#334155',
        black: '#0b1220',
        red: '#f87171',
        green: '#34d399',
        yellow: '#fbbf24',
        blue: '#60a5fa',
        magenta: '#c084fc',
        cyan: '#22d3ee',
        white: '#e5e7eb',
      },
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    term.open(host);
    try {
      fit.fit();
    } catch {
      // container may not be measured yet; ResizeObserver will retry.
    }
    termRef.current = term;
    fitRef.current = fit;
    term.writeln('\x1b[36mCyberStrike PTY 玻璃柜终端（仅限人工）\x1b[0m');
    term.writeln('点击“打开终端”启动远程 PTY；离开页签或关闭终端会终止 Shell 并保存 Asciicast 录像。');
    term.writeln('高噪声策略默认需要“强制确认（--force）”或有效战术包络；RoE 硬拒绝不可覆盖。\x1b[0m');

    const dataDisp = term.onData((data) => {
      const ws = wsRef.current;
      if (!ws || ws.readyState !== WebSocket.OPEN) return;
      ws.send(new TextEncoder().encode(data));
    });
    const resizeDisp = term.onResize(({ cols, rows }) => {
      const ws = wsRef.current;
      if (!ws || ws.readyState !== WebSocket.OPEN) return;
      ws.send(JSON.stringify({ type: 'resize', cols, rows }));
    });
    const ro = new ResizeObserver(() => {
      try {
        fit.fit();
      } catch {
        // ignore transient zero-size measurements while hidden.
      }
    });
    ro.observe(host);

    return () => {
      ro.disconnect();
      dataDisp.dispose();
      resizeDisp.dispose();
      const ws = wsRef.current;
      wsRef.current = null;
      if (ws) {
        if (ws.readyState === WebSocket.OPEN) {
          try {
            ws.send(JSON.stringify({ type: 'close', reset: true }));
          } catch {
            // ignore
          }
        }
        try {
          ws.close();
        } catch {
          // ignore
        }
      }
      term.dispose();
      termRef.current = null;
      fitRef.current = null;
    };
  }, []);

  const sendControl = (payload: Record<string, unknown>): boolean => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) return false;
    ws.send(JSON.stringify(payload));
    return true;
  };

  const sendInput = (text: string) => {
    const ws = wsRef.current;
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    ws.send(new TextEncoder().encode(text));
  };

  const connect = () => {
    const term = termRef.current;
    if (!term) return;
    const existing = wsRef.current;
    if (existing) {
      try {
        existing.close();
      } catch {
        // ignore
      }
      wsRef.current = null;
    }
    setWarning('');
    setErrorMsg('');
    setPtyId('');
    setRecordingId('');
    setRecordingBytes(0);
    setRecordingTruncated(false);
    setReplayLabel('');
    try {
      fitRef.current?.fit();
    } catch {
      // ignore
    }
    const cols = term.cols || 100;
    const rows = term.rows || 30;
    term.reset();
    term.writeln(`\x1b[90m[连接会话 ${session.sessionId} · shell ${shell.trim() || '/bin/sh'} · ${cols}x${rows}]\x1b[0m`);

    const params = new URLSearchParams({
      session_id: session.sessionId,
      cols: String(cols),
      rows: String(rows),
      shell: shell.trim(),
      term: 'xterm-256color',
      force: force ? '1' : '0',
    });
    if (envelopeId.trim()) params.set('envelope_id', envelopeId.trim());
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const protocols = ['cs-pty-v1'];
    const token = getAuthToken();
    if (token) protocols.push(`token.${token}`);
    const ws = new WebSocket(`${proto}//${window.location.host}/api/web/pty?${params.toString()}`, protocols);
    ws.binaryType = 'arraybuffer';
    wsRef.current = ws;
    setStatus('connecting');

    ws.onmessage = (ev) => {
      if (typeof ev.data === 'string') {
        let msg: Record<string, unknown>;
        try {
          msg = JSON.parse(ev.data) as Record<string, unknown>;
        } catch {
          return;
        }
        const type = String(msg.type || '');
        if (type === 'open') {
          setStatus('open');
          setPtyId(String(msg.ptyId || ''));
          setWarning(String(msg.warning || ''));
          term.reset();
          term.writeln(
            `\x1b[32m[PTY ${String(msg.ptyId || '')} 已打开 · shell ${String(msg.shell || shell || '/bin/sh')} · ${cols}x${rows}]\x1b[0m`,
          );
          if (msg.warning) term.writeln(`\x1b[33m[策略警告] ${String(msg.warning)}\x1b[0m`);
          term.focus();
          try {
            fitRef.current?.fit();
          } catch {
            // ignore
          }
          if (ws.readyState === WebSocket.OPEN) {
            ws.send(JSON.stringify({ type: 'resize', cols: term.cols, rows: term.rows }));
          }
        } else if (type === 'close') {
          setStatus('closed');
          setRecordingId(String(msg.recordingArtifactId || ''));
          setRecordingBytes(Number(msg.recordingBytes || 0));
          setRecordingTruncated(!!msg.recordingTruncated);
          term.writeln(
            `\r\n\x1b[36m[PTY 已关闭 · ${String(msg.reason || '')} · 录像 ${String(msg.recordingArtifactId || '-')} · ${Number(
              msg.recordingBytes || 0,
            )} bytes]\x1b[0m`,
          );
        } else if (type === 'error') {
          const message = String(msg.message || 'PTY 错误');
          setErrorMsg(message);
          if (statusRef.current !== 'open') setStatus('error');
          term.writeln(`\r\n\x1b[31m[PTY 错误] ${message}\x1b[0m`);
        }
      } else if (ev.data instanceof ArrayBuffer) {
        term.write(new Uint8Array(ev.data));
      }
    };
    ws.onerror = () => {
      setErrorMsg('WebSocket 连接错误');
      if (statusRef.current !== 'open') setStatus('error');
    };
    ws.onclose = () => {
      if (wsRef.current === ws) wsRef.current = null;
      setStatus((prev) => (prev === 'idle' || prev === 'closed' || prev === 'error' ? prev : 'closed'));
    };
  };

  const replay = async (artifactID: string) => {
    const term = termRef.current;
    if (!term || !artifactID) return;
    if (status === 'open' || status === 'connecting') {
      useAppStore.getState().toast('请先关闭当前终端再回放录像', 'info');
      return;
    }
    setReplayBusy(true);
    setReplayLabel('');
    try {
      const resp = await rpc<{ data?: string }>('GetArtifact', { artifact_id: artifactID });
      const text = fromBase64Utf8(resp.data);
      const lines = text.split('\n').filter((line) => line.trim().length > 0);
      let output = '';
      let version = 0;
      for (const line of lines) {
        try {
          const parsed = JSON.parse(line) as unknown;
          if (Array.isArray(parsed)) {
            if (parsed[1] === 'o' && typeof parsed[2] === 'string') output += parsed[2];
          } else if (parsed && typeof parsed === 'object' && (parsed as { version?: number }).version === 2) {
            version = 2;
          }
        } catch {
          // skip malformed lines
        }
      }
      term.reset();
      term.writeln(
        `\x1b[36m[Asciicast 回放 · ${artifactID.slice(0, 16)}… · ${version === 2 ? 'v2' : '未知版本'}]\x1b[0m`,
      );
      if (output) term.write(output);
      else term.writeln('(录像中没有输出事件)');
      setReplayLabel(`已回放 ${artifactID.slice(0, 16)}…`);
      term.focus();
    } catch (err) {
      useAppStore.getState().toast(`回放失败：${(err as Error).message}`, 'error');
    } finally {
      setReplayBusy(false);
    }
  };

  const connected = status === 'open';
  const busy = status === 'connecting';

  return (
    <div className="flex h-full min-h-0 flex-col bg-panel">
      <div className="flex flex-none flex-wrap items-center gap-2 border-b border-line px-3 py-2 text-[12px]">
        <Badge tone={status === 'open' ? 'ok' : status === 'error' ? 'bad' : status === 'connecting' ? 'warn' : undefined}>
          玻璃柜 PTY · {STATUS_LABEL[status]}
        </Badge>
        <label className="flex items-center gap-1 text-muted">
          Shell
          <input
            className="input !h-7 !w-32 !py-0.5 font-mono !text-[11.5px]"
            value={shell}
            disabled={connected || busy}
            onChange={(e) => setShell(e.target.value)}
            placeholder="/bin/sh"
          />
        </label>
        <label className="flex items-center gap-1 text-muted">
          包络
          <input
            className="input !h-7 !w-28 !py-0.5 font-mono !text-[11.5px]"
            value={envelopeId}
            disabled={connected || busy}
            onChange={(e) => setEnvelopeId(e.target.value)}
            placeholder="可选"
          />
        </label>
        <label className="flex items-center gap-1 text-[11.5px] text-muted">
          <input
            type="checkbox"
            checked={force}
            disabled={connected || busy}
            onChange={(e) => setForce(e.target.checked)}
          />
          强制确认（--force）
        </label>
        <div className="ml-auto flex flex-wrap items-center gap-1.5">
          {connected ? (
            <>
              <button type="button" className="btn btn-xs" onClick={() => sendInput('\x04')}>
                发送 Ctrl-D
              </button>
              <button type="button" className="btn btn-xs" onClick={() => sendControl({ type: 'close', reset: false })}>
                优雅关闭
              </button>
              <button type="button" className="btn btn-xs btn-danger" onClick={() => sendControl({ type: 'close', reset: true })}>
                终止并保存录像
              </button>
            </>
          ) : (
            <button type="button" className="btn btn-primary btn-xs" disabled={busy} onClick={connect}>
              {busy ? '连接中…' : status === 'closed' || status === 'error' ? '重新打开终端' : '打开终端'}
            </button>
          )}
        </div>
      </div>
      <div className="flex flex-none items-start gap-2 border-b border-warn/30 bg-warn-soft px-3 py-1.5 text-[11.5px] leading-4 text-warn">
        <span>
          高危玻璃柜能力：真实 PTY 会在目标上派生交互式 Shell，易触发 EDR/审计；AI/MCP 硬性禁止；高噪声策略默认需人工强制确认或战术包络（RoE
          硬拒绝不可覆盖）；全过程记录为 Asciicast v2 录像（上限 8 MiB，超出截断）。
        </span>
      </div>
      {warning ? (
        <div className="flex-none whitespace-pre-wrap border-b border-warn/30 bg-warn-soft px-3 py-1.5 text-[11.5px] text-warn">
          策略警告：{warning}
        </div>
      ) : null}
      {errorMsg ? (
        <div className="flex-none whitespace-pre-wrap border-b border-bad/30 bg-bad-soft px-3 py-1.5 text-[11.5px] text-bad">
          {errorMsg}
        </div>
      ) : null}
      <div className="min-h-0 flex-1 overflow-hidden bg-[#0b1220] p-1">
        <div ref={hostRef} className="h-full w-full" />
      </div>
      <div className="flex flex-none flex-wrap items-center gap-2 border-t border-line px-3 py-1.5 text-[11.5px] text-muted">
        {ptyId ? (
          <span>
            PTY <code className="font-mono">{ptyId}</code>
          </span>
        ) : null}
        {recordingId ? (
          <>
            <span>
              录像 <code className="font-mono">{recordingId.slice(0, 16)}…</code> · {recordingBytes} bytes
              {recordingTruncated ? '（已截断）' : ''}
            </span>
            <button type="button" className="btn btn-xs" disabled={replayBusy} onClick={() => void replay(recordingId)}>
              {replayBusy ? '回放中…' : '回放录像'}
            </button>
            <button type="button" className="btn btn-xs" onClick={() => void useAppStore.getState().openArtifact(recordingId)}>
              产物台账
            </button>
          </>
        ) : (
          <span>终端关闭后自动生成 Asciicast v2 录像产物；可在会话中回放或打开产物台账。</span>
        )}
        {replayLabel ? <span className="text-good">{replayLabel}</span> : null}
      </div>
    </div>
  );
}
