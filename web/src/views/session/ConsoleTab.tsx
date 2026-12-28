import { useEffect, useRef, useState, type KeyboardEvent } from 'react';
import type { SessionSummary } from '../../api/types';
import { completeConsoleInput, executeConsoleCommand } from '../../console';
import { IconPlay } from '../../components/Icon';
import { ResultView } from '../../components/ResultView';
import { newConsoleHistory, saveConsoleHistory, useAppStore, type ConsoleEntry } from '../../store';

const QUICK_COMMANDS: { label: string; line: string }[] = [
  { label: 'whoami', line: 'whoami' },
  { label: 'ps', line: 'ps' },
  { label: 'netstat', line: 'netstat' },
  { label: 'sysinfo', line: 'sysinfo' },
  { label: 'ls', line: 'ls .' },
  { label: 'users', line: 'users' },
  { label: 'env', line: 'env' },
];

function EntryView({ entry }: { entry: ConsoleEntry }) {
  if (entry.kind === 'cmd') {
    return <div className="whitespace-pre-wrap break-words font-semibold text-accent">› {entry.text}</div>;
  }
  if (entry.kind === 'muted') {
    return <div className="whitespace-pre-wrap break-words text-muted">{entry.text}</div>;
  }
  if (entry.kind === 'error') {
    return <div className="whitespace-pre-wrap break-words text-bad">{entry.text}</div>;
  }
  if (entry.kind === 'result') {
    return (
      <div className="my-1.5 rounded-md border border-line-soft bg-panel p-2.5 font-sans text-[13px]">
        <ResultView result={entry.result} type={entry.resultType} />
      </div>
    );
  }
  return <div className="whitespace-pre-wrap break-words text-text">{entry.text}</div>;
}

const EMPTY_ENTRIES: ConsoleEntry[] = [];

export function ConsoleTab({ session }: { session: SessionSummary }) {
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
    <div className="flex h-full min-h-0 flex-col">
      <div ref={scrollRef} className="min-h-0 flex-1 overflow-auto px-4 py-3 font-mono text-[12.5px] leading-5">
        {entries.length === 0 ? (
          <div className="max-w-2xl space-y-2 font-sans text-[12.5px] leading-6 text-muted">
            <div className="text-text">CyberStrike 控制台已就绪。</div>
            <div>
              输入 <code className="rounded bg-panel-2 px-1 font-mono">help</code> 查看命令；先选择会话，再用{' '}
              <code className="rounded bg-panel-2 px-1 font-mono">whoami</code>、
              <code className="rounded bg-panel-2 px-1 font-mono">ls</code>、
              <code className="rounded bg-panel-2 px-1 font-mono">run</code> 等命令操作。
            </div>
            <div>
              Workhorse 是结构化能力植入体，不提供任意 shell；<code className="rounded bg-panel-2 px-1 font-mono">exec</code>{' '}
              只接受显式 argv。
            </div>
          </div>
        ) : (
          <div className="space-y-1.5">
            {entries.map((entry) => (
              <EntryView key={entry.id} entry={entry} />
            ))}
          </div>
        )}
      </div>

      <div className="flex-none border-t border-line">
        <div className="flex flex-wrap items-center gap-1.5 px-4 pt-2">
          {QUICK_COMMANDS.map((q) => (
            <button
              key={q.label}
              type="button"
              className="rounded border border-line bg-panel-2 px-2 py-0.5 font-mono text-[11.5px] text-muted transition-colors hover:border-accent hover:text-text"
              onClick={() => void runLine(q.line)}
            >
              {q.label}
            </button>
          ))}
          <span className="mx-0.5 h-4 w-px bg-line" />
          <button
            type="button"
            className="rounded border border-line bg-panel-2 px-2 py-0.5 text-[11.5px] text-muted transition-colors hover:border-accent hover:text-text"
            onClick={() => openDialog('linux.hash')}
          >
            哈希…
          </button>
          <button
            type="button"
            className="rounded border border-line bg-panel-2 px-2 py-0.5 text-[11.5px] text-muted transition-colors hover:border-accent hover:text-text"
            onClick={() => openDialog('linux.exec')}
          >
            exec…
          </button>
          <button
            type="button"
            className="rounded border border-line bg-panel-2 px-2 py-0.5 text-[11.5px] text-muted transition-colors hover:border-accent hover:text-text"
            onClick={() => openDialog('')}
          >
            运行能力…
          </button>
        </div>
        <form
          className="flex items-center gap-2 px-4 py-2.5"
          onSubmit={(e) => {
            e.preventDefault();
            void runLine(input);
          }}
        >
          <span className="select-none font-mono text-[13px] text-accent">❯</span>
          <input
            ref={inputRef}
            id="console-input"
            data-testid="console-input"
            className="min-w-0 flex-1 bg-transparent font-mono text-[13px] text-text outline-none placeholder:text-muted"
            placeholder="输入命令，help 查看帮助；↑/↓ 历史，Tab 补全，Ctrl+L 清屏"
            autoComplete="off"
            spellCheck={false}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={onKeyDown}
          />
          <button type="submit" className="btn btn-primary btn-sm" disabled={!input.trim()}>
            <IconPlay size={12} />
            发送
          </button>
        </form>
      </div>
    </div>
  );
}
