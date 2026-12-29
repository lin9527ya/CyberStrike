import { useEffect, useRef, useState, type KeyboardEvent } from 'react';
import type { SessionSummary } from '../api/types';
import { completeConsoleInput, executeConsoleCommand } from '../console';
import { IconPlay } from './Icon';
import { ResultView } from './ResultView';
import { newConsoleHistory, saveConsoleHistory, useAppStore, type ConsoleEntry } from '../store';

const QUICK_COMMANDS: { label: string; line: string }[] = [
  { label: 'whoami', line: 'whoami' },
  { label: 'ps', line: 'ps' },
  { label: 'netstat', line: 'netstat' },
  { label: 'sysinfo', line: 'sysinfo' },
  { label: 'cron', line: 'cron' },
  { label: 'reg', line: 'reg' },
  { label: 'credenum', line: 'credenum' },
  { label: 'ls', line: 'ls .' },
  { label: 'users', line: 'users' },
  { label: 'env', line: 'env' },
];

function EntryView({ entry }: { entry: ConsoleEntry }) {
  if (entry.kind === 'cmd') {
    return <div className="whitespace-pre-wrap break-words font-semibold text-[#60a5fa]">› {entry.text}</div>;
  }
  if (entry.kind === 'muted') {
    return <div className="whitespace-pre-wrap break-words text-[var(--term-muted)]">{entry.text}</div>;
  }
  if (entry.kind === 'error') {
    return <div className="whitespace-pre-wrap break-words text-[#f87171]">{entry.text}</div>;
  }
  if (entry.kind === 'result') {
    return (
      <div className="my-1.5 rounded-[5px] border border-line bg-panel p-2.5 font-sans text-[12.5px] text-text">
        <ResultView result={entry.result} type={entry.resultType} />
      </div>
    );
  }
  return <div className="whitespace-pre-wrap break-words text-[var(--term-text)]">{entry.text}</div>;
}

const EMPTY_ENTRIES: ConsoleEntry[] = [];

/**
 * VShell-style dark contrast console (#2A2C34) inside the clean light workspace.
 */
export function ConsolePane({ session }: { session: SessionSummary }) {
  const consoleBySession = useAppStore((s) => s.consoleBySession);
  const entries = consoleBySession[session.sessionId] || EMPTY_ENTRIES;
  const [input, setInput] = useState('');
  const [history, setHistory] = useState<string[]>(() => newConsoleHistory());
  const historyPosRef = useRef(-1);
  const draftRef = useRef('');
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    const el = scrollRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [entries.length]);

  useEffect(() => {
    inputRef.current?.focus();
  }, [session.sessionId]);

  const runLine = async (raw: string) => {
    const line = raw.trim();
    if (!line) return;
    setHistory((prev) => {
      const next = prev[prev.length - 1] === line ? prev : [...prev, line].slice(-200);
      saveConsoleHistory(next);
      return next;
    });
    historyPosRef.current = -1;
    draftRef.current = '';
    setInput('');
    await executeConsoleCommand(session.sessionId, line);
  };

  const onKeyDown = (e: KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'ArrowUp') {
      if (!history.length) return;
      e.preventDefault();
      if (historyPosRef.current === -1) {
        draftRef.current = input;
        historyPosRef.current = history.length - 1;
      } else if (historyPosRef.current > 0) {
        historyPosRef.current -= 1;
      }
      setInput(history[historyPosRef.current] || '');
    } else if (e.key === 'ArrowDown') {
      if (historyPosRef.current === -1) return;
      e.preventDefault();
      if (historyPosRef.current < history.length - 1) {
        historyPosRef.current += 1;
        setInput(history[historyPosRef.current] || '');
      } else {
        historyPosRef.current = -1;
        setInput(draftRef.current || '');
      }
    } else if (e.key === 'Tab') {
      e.preventDefault();
      const result = completeConsoleInput(session.sessionId, input);
      if (result.next !== null) setInput(result.next);
      if (result.hint) {
        useAppStore.getState().consoleAppend(session.sessionId, { kind: 'muted', text: result.hint });
      }
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'l') {
      e.preventDefault();
      useAppStore.getState().consoleClear(session.sessionId);
    }
  };

  const openDialog = (capabilityId: string) => {
    useAppStore.getState().openRunCapability(capabilityId, null, session.sessionId);
  };

  return (
    <div className="term-surface flex h-full min-h-0 flex-col">
      <div ref={scrollRef} className="min-h-0 flex-1 overflow-auto px-3.5 py-2.5 font-mono text-[12.5px] leading-[19px]">
        {entries.length === 0 ? (
          <div className="max-w-2xl space-y-1 font-sans text-[12px] leading-5 text-[var(--term-muted)]">
            <div className="text-[var(--term-text)]">CyberStrike 控制台已就绪。</div>
            <div>
              输入 <code className="rounded bg-white/10 px-1 font-mono text-[var(--term-text)]">help</code> 查看命令，支持{' '}
              <code className="rounded bg-white/10 px-1 font-mono text-[var(--term-text)]">whoami</code>、
              <code className="rounded bg-white/10 px-1 font-mono text-[var(--term-text)]">ps</code>、
              <code className="rounded bg-white/10 px-1 font-mono text-[var(--term-text)]">ls</code>、
              <code className="rounded bg-white/10 px-1 font-mono text-[var(--term-text)]">run</code> 等结构化能力；
              <code className="rounded bg-white/10 px-1 font-mono text-[var(--term-text)]">exec</code> 仅接受显式 argv。
            </div>
          </div>
        ) : (
          <div className="space-y-1">
            {entries.map((entry) => (
              <EntryView key={entry.id} entry={entry} />
            ))}
          </div>
        )}
      </div>

      <div className="term-bar flex-none border-t">
        <div className="flex flex-wrap items-center gap-1 px-3 pt-1.5">
          {QUICK_COMMANDS.map((q) => (
            <button
              key={q.label}
              type="button"
              className="rounded border border-white/15 bg-white/5 px-1.5 py-px font-mono text-[11px] text-[var(--term-muted)] transition-colors hover:border-[#60a5fa] hover:text-white"
              onClick={() => void runLine(q.line)}
            >
              {q.label}
            </button>
          ))}
          <span className="mx-0.5 h-3.5 w-px bg-white/15" />
          <button
            type="button"
            className="rounded border border-white/15 bg-white/5 px-1.5 py-px text-[11px] text-[var(--term-muted)] transition-colors hover:border-[#60a5fa] hover:text-white"
            onClick={() => openDialog('linux.hash')}
          >
            哈希…
          </button>
          <button
            type="button"
            className="rounded border border-white/15 bg-white/5 px-1.5 py-px text-[11px] text-[var(--term-muted)] transition-colors hover:border-[#60a5fa] hover:text-white"
            onClick={() => openDialog('linux.exec')}
          >
            exec…
          </button>
          <button
            type="button"
            className="rounded border border-white/15 bg-white/5 px-1.5 py-px text-[11px] text-[var(--term-muted)] transition-colors hover:border-[#60a5fa] hover:text-white"
            onClick={() => void runLine('playbook recon-5')}
          >
            侦察链
          </button>
          <button
            type="button"
            className="rounded border border-white/15 bg-white/5 px-1.5 py-px text-[11px] text-[var(--term-muted)] transition-colors hover:border-[#60a5fa] hover:text-white"
            onClick={() => openDialog('')}
          >
            运行能力…
          </button>
        </div>
        <form
          className="flex items-center gap-2 px-3 py-1.5"
          onSubmit={(e) => {
            e.preventDefault();
            void runLine(input);
          }}
        >
          <span className="select-none font-mono text-[13px] font-bold text-[#1ab394]">❯</span>
          <input
            ref={inputRef}
            data-testid="console-input"
            className="min-w-0 flex-1 bg-transparent font-mono text-[12.5px] text-white outline-none placeholder:text-[var(--term-muted)]"
            placeholder="输入命令，help 查看帮助；↑/↓ 历史，Tab 补全，Ctrl+L 清屏"
            autoComplete="off"
            spellCheck={false}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={onKeyDown}
          />
          <button type="submit" className="btn btn-primary btn-xs" disabled={!input.trim()}>
            <IconPlay size={11} />
            发送
          </button>
        </form>
      </div>
    </div>
  );
}
