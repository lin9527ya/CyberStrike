import { create } from 'zustand';
import {
  ApiError,
  downloadAuthenticated,
  getAuthToken,
  isUnauthenticated,
  rpc,
  setAuthToken,
  webApi,
  webSession,
} from './api/client';
import type {
  Approval,
  CapabilityInfo,
  CertificateRecord,
  DiagnosticsResponse,
  EdgeNode,
  EventRecord,
  FootprintRecord,
  Listener,
  PayloadRecord,
  PolicyRulesResponse,
  Project,
  ServerInfo,
  ServerKeyStatusResponse,
  SessionLease,
  SessionSummary,
  ShapingProfile,
  ShapingRollout,
  TacticalEnvelope,
  Task,
  TaskResultResponse,
  WebBuild,
  WebBuildInfo,
  WorldGraph,
} from './api/types';
import {
  copyText,
  findActiveLease,
  fromBase64Bytes,
  leaseTokenForActor,
  loadStoredJSON,
  looksBinary,
  parseMaybeJson,
  randId,
  sleep,
  storeJSON,
  toBase64Utf8,
} from './lib/format';
import { isTerminalTask, labelFor } from './lib/labels';

export type ViewKey = 'sessions' | 'world' | 'listeners' | 'payloads' | 'governance' | 'vault' | 'infra';
export type WorkspaceTab = 'console' | 'terminal' | 'files' | 'tasks' | 'overview' | 'jobs';
export type ListenerTab = 'listeners' | 'profiles';
export type InfraTab = 'edges' | 'certs' | 'diagnostics' | 'flows' | 'ops';
export type GovernanceTab = 'approvals' | 'envelopes' | 'leases' | 'policy' | 'access' | 'ratelimits' | 'arsenal' | 'modules';
export type VaultTab = 'artifact' | 'lineage' | 'capabilities' | 'credentials' | 'footprints';
export type SessionViewMode = 'table' | 'tree' | 'graph';
export type WorkbenchTab = 'events' | 'tasks' | string;
export type Theme = 'dark' | 'light';
export type ToastKind = 'info' | 'ok' | 'error';

export interface LayoutPrefs {
  /** Top session matrix height share in the CS/vshell vertical split (0.20–0.75). */
  sessionSplitRatio: number;
  /** When true, the top session matrix collapses to a 32px summary strip. */
  workbenchMaximized: boolean;
  /** Top pane presentation: compact table, P2P tree table, or inline mini graph. */
  sessionViewMode: SessionViewMode;
  inspectorWidth: number;
  /** Left-pane share of the side-by-side session split (0.25–0.75). */
  splitRatio: number;
}

export type InspectorTarget =
  | { kind: 'task'; taskId: string; watch: boolean }
  | { kind: 'entity'; entityId: string };

export interface ToastItem {
  id: number;
  message: string;
  kind: ToastKind;
}

export interface ConfirmOptions {
  title: string;
  message?: string;
  confirmLabel?: string;
  danger?: boolean;
}

export interface ConfirmRequest extends ConfirmOptions {
  resolve: (ok: boolean) => void;
}

export type PromptFieldType = 'text' | 'textarea' | 'number' | 'select' | 'checkbox';

export interface PromptField {
  name: string;
  label?: string;
  type?: PromptFieldType;
  value?: string | number | boolean;
  options?: { value: string; label: string }[];
  required?: boolean;
  placeholder?: string;
  hint?: string;
  min?: number;
  max?: number;
  rows?: number;
}

export interface PromptOptions {
  title: string;
  subtitle?: string;
  message?: string;
  confirmLabel?: string;
  danger?: boolean;
  wide?: boolean;
  fields: PromptField[];
}

export type PromptValues = Record<string, string | number | boolean>;

export interface PromptRequest extends PromptOptions {
  resolve: (values: PromptValues | null) => void;
}

export interface ConsoleEntry {
  id: number;
  kind: 'cmd' | 'out' | 'muted' | 'error' | 'result';
  text?: string;
  taskId?: string;
  result?: unknown;
  resultType?: string;
  resultError?: string;
}

export interface FileEntry {
  name: string;
  isDir: boolean;
  size?: number | string;
  mode?: string;
  modifiedAt?: string;
}

export interface FileState {
  sessionId: string;
  path: string;
  entries: FileEntry[];
  busy: boolean;
  status: string;
  statusError: boolean;
}

export interface PreviewState {
  sessionId: string;
  remotePath: string;
  name: string;
  path: string;
  bytes: Uint8Array;
  totalSize: number;
  truncated: boolean;
  mode: 'text' | 'hex';
}

export interface HashDialogState {
  path: string;
  sizeBytes: number;
  sha256: string;
}

export interface ArtifactState {
  id: string;
  raw: Uint8Array;
  mime: string;
  size: number;
  mode: 'text' | 'hex';
}

export interface SubmitTaskInput {
  sessionId: string;
  capabilityId: string;
  params?: Record<string, unknown>;
  force?: boolean;
  envelopeId?: string;
}

export interface DiagnosticsQuery {
  trace_id: string;
  task_id: string;
  session_id: string;
}

export interface AppState {
  // auth / runtime
  token: string;
  operator: string;
  role: string;
  authMode: '' | 'token' | 'mtls';
  sessionActive: boolean;
  booting: boolean;
  loginError: string;
  streamOpen: boolean;
  streamFailures: number;
  theme: Theme;
  maskMode: boolean;
  serverInfoOpen: boolean;
  paletteOpen: boolean;
  layout: LayoutPrefs;
  /** Whether the CS-style bottom workbench is visible (opens when a concrete session is clicked). */
  workbenchOpen: boolean;
  /** Active tab in the bottom workbench (sessionId | 'events' | 'tasks'). */
  workbenchTab: WorkbenchTab;

  // navigation
  view: ViewKey;
  listenerTab: ListenerTab;
  infraTab: InfraTab;
  governanceTab: GovernanceTab;
  vaultTab: VaultTab;
  vrfFilter: string;
  selectedSessionId: string;
  workspaceTab: WorkspaceTab;
  /** Open session tabs in the workspace (ordered); `selectedSessionId` is the active one. */
  sessionTabs: string[];
  /** Secondary pane session for the side-by-side view ('' = single pane). */
  splitSessionId: string;
  /** Last workspace sub-tab per session so session tabs restore their own view. */
  workspaceTabBySession: Record<string, WorkspaceTab>;
  sessionSearch: string;
  sessionOnlineOnly: boolean;
  buildListenerId: string;
  profileListenerFilter: string;

  // data
  sessions: SessionSummary[];
  projects: Project[];
  listeners: Listener[];
  leases: SessionLease[];
  capabilities: CapabilityInfo[];
  approvals: Approval[];
  approvalsIncludeDecided: boolean;
  envelopes: TacticalEnvelope[];
  payloads: PayloadRecord[];
  builds: WebBuild[];
  buildInfo: WebBuildInfo;
  edges: EdgeNode[];
  footprints: FootprintRecord[];
  events: EventRecord[];
  tasks: Task[];
  graph: WorldGraph;
  certs: CertificateRecord[];
  profiles: ShapingProfile[];
  rollouts: ShapingRollout[];
  policy: PolicyRulesResponse;
  serverInfo: ServerInfo | null;
  serverKeyStatus: ServerKeyStatusResponse | null;
  lastEventSeq: number;

  // UI overlays
  toasts: ToastItem[];
  confirmState: ConfirmRequest | null;
  promptState: PromptRequest | null;
  inspector: InspectorTarget | null;
  lastInspector: InspectorTarget | null;
  taskDetailTick: number;
  runCapability: { sessionId: string; capabilityId: string; initialParams: Record<string, unknown> | null } | null;
  diagnosticsDialog: DiagnosticsQuery | null;
  leaseDialog: { sessionId?: string; mode: 'acquire' | 'renew'; defaultLockMode?: string } | null;
  preview: PreviewState | null;
  hashDialog: HashDialogState | null;
  lastDiagnostics: DiagnosticsResponse | null;
  lastDiagnosticsQuery: DiagnosticsQuery | null;
  fileStates: Record<string, FileState>;
  consoleBySession: Record<string, ConsoleEntry[]>;
  vaultArtifactId: string;
  vaultArtifact: ArtifactState | null;
  vaultArtifactError: string;

  // auth actions
  init: () => Promise<void>;
  login: (token: string, name: string) => Promise<void>;
  logout: () => void;
  enterApp: () => Promise<void>;
  toggleTheme: () => void;
  toggleMaskMode: () => void;

  // navigation actions
  setView: (view: ViewKey) => void;
  setListenerTab: (tab: ListenerTab) => void;
  setInfraTab: (tab: InfraTab) => void;
  setGovernanceTab: (tab: GovernanceTab) => void;
  setVaultTab: (tab: VaultTab) => void;
  setWorkspaceTab: (tab: WorkspaceTab, sessionId?: string) => void;
  setWorkbenchTab: (tab: WorkbenchTab) => void;
  openWorkbenchPage: (kind: 'events' | 'tasks') => void;
  closeWorkbench: () => void;
  setVrfFilter: (vrf: string) => Promise<void>;
  selectSession: (sessionId: string) => void;
  openSessionTab: (sessionId: string, tab?: WorkspaceTab) => void;
  closeSessionTab: (sessionId: string) => void;
  closeOtherSessionTabs: (sessionId: string) => void;
  openSessionSplit: (sessionId: string) => void;
  toggleSplit: () => void;
  setSplitSession: (sessionId: string) => void;
  setSessionSearch: (value: string) => void;
  setSessionOnlineOnly: (value: boolean) => void;
  setBuildListenerId: (id: string) => void;
  setProfileListenerFilter: (id: string) => Promise<void>;
  setApprovalsIncludeDecided: (value: boolean) => Promise<void>;
  setPaletteOpen: (open: boolean) => void;
  setServerInfoOpen: (open: boolean) => void;
  setLayout: (patch: Partial<LayoutPrefs>) => void;
  toggleWorkbenchMaximized: () => void;

  // loaders
  refreshAll: () => Promise<void>;
  refreshLive: () => Promise<void>;
  loadListeners: () => Promise<void>;
  loadProjects: () => Promise<void>;
  loadSessions: () => Promise<void>;
  loadLeases: () => Promise<void>;
  loadCapabilities: () => Promise<void>;
  loadApprovals: () => Promise<void>;
  loadEnvelopes: () => Promise<void>;
  loadPayloads: () => Promise<void>;
  loadBuilds: () => Promise<void>;
  loadBuildInfo: () => Promise<void>;
  loadEdges: () => Promise<void>;
  loadFootprints: () => Promise<void>;
  loadEvents: () => Promise<void>;
  loadTasks: () => Promise<void>;
  loadPolicy: () => Promise<void>;
  loadWorldGraph: () => Promise<void>;
  loadCerts: () => Promise<void>;
  loadProfiles: (listenerId?: string) => Promise<void>;
  loadRollouts: (listenerId?: string) => Promise<void>;
  loadServerInfo: () => Promise<void>;
  loadServerKeyStatus: () => Promise<void>;

  // UI feedback
  toast: (message: string, kind?: ToastKind) => void;
  dismissToast: (id: number) => void;
  confirm: (opts: ConfirmOptions) => Promise<boolean>;
  respondConfirm: (ok: boolean) => void;
  prompt: (opts: PromptOptions) => Promise<PromptValues | null>;
  respondPrompt: (values: PromptValues | null) => void;
  copy: (text: string, okMessage?: string) => Promise<void>;

  // overlays
  openTaskDetail: (taskId: string, watch?: boolean) => void;
  closeTaskDetail: () => void;
  bumpTaskDetail: () => void;
  openEntity: (entityId: string) => void;
  selectEntity: (entityId: string) => void;
  closeInspector: () => void;
  toggleInspector: () => void;
  openRunCapability: (capabilityId?: string, initialParams?: Record<string, unknown> | null, sessionId?: string) => void;
  closeRunCapability: () => void;
  openDiagnostics: (prefill?: Partial<DiagnosticsQuery>) => void;
  closeDiagnostics: () => void;
  runDiagnostics: (query: Partial<DiagnosticsQuery>) => Promise<DiagnosticsResponse | null>;
  openLeaseDialog: (mode: 'acquire' | 'renew', sessionId?: string, defaultLockMode?: string) => void;
  closeLeaseDialog: () => void;
  openPreview: (preview: PreviewState | null) => void;
  closeHashDialog: () => void;

  // domain actions
  submitTask: (input: SubmitTaskInput) => Promise<Task>;
  fetchTaskResult: (taskId: string) => Promise<TaskResultResponse>;
  runQuickCapability: (sessionId: string, capabilityId: string, params?: Record<string, unknown>) => Promise<void>;
  cancelTask: (taskId: string) => Promise<void>;
  cancelSessionTasks: (sessionId: string, cascade: boolean) => Promise<void>;
  closeSession: (sessionId: string) => Promise<void>;
  revokeImplantForSession: (session: SessionSummary) => Promise<void>;
  setSessionHeartbeatPolicy: (
    sessionId: string,
    policy: { sleepSec: number; jitterPct: number; workWindow: string; longTailPct?: number },
  ) => Promise<boolean>;
  setSessionTrafficPolicy: (
    sessionId: string,
    policy: { blobKbps: number; tasksPerMin: number },
  ) => Promise<boolean>;
  acquireLease: (input: { sessionId: string; lockMode: string; ttlSeconds: number; phase: string }) => Promise<void>;
  renewLease: (sessionId: string, ttlSeconds?: number) => Promise<void>;
  releaseLease: (sessionId: string) => Promise<void>;
  downloadBuild: (build: WebBuild) => Promise<void>;
  runFootprintCleanup: (footprint: FootprintRecord) => Promise<void>;
  openArtifact: (artifactId: string) => Promise<void>;
  fetchArtifact: (artifactId: string) => Promise<void>;
  toggleArtifactMode: () => void;
  downloadArtifact: () => void;
  decideApproval: (taskId: string, approve: boolean) => Promise<void>;
  revokeEnvelope: (envelopeId: string) => Promise<void>;

  // console
  consoleAppend: (sessionId: string, entry: Omit<ConsoleEntry, 'id'>) => void;
  consoleClear: (sessionId: string) => void;

  // files
  browseFiles: (sessionId: string, path: string) => Promise<void>;
  previewRemoteFile: (sessionId: string, remotePath: string, name: string) => Promise<void>;
  downloadRemoteFile: (sessionId: string, remotePath: string, name: string, size: number) => Promise<void>;
  deleteRemoteFile: (sessionId: string, remotePath: string) => Promise<void>;
  uploadFileToDir: (sessionId: string, file: File) => Promise<void>;
  hashRemoteFile: (sessionId: string, remotePath: string) => Promise<void>;
}

const THEME_KEY = 'cs_theme';
const LAYOUT_KEY = 'cs_layout_v2';
const EVENT_BUFFER_LIMIT = 500;

export const DEFAULT_LAYOUT: LayoutPrefs = {
  sessionSplitRatio: 0.45,
  workbenchMaximized: false,
  sessionViewMode: 'table',
  inspectorWidth: 420,
  splitRatio: 0.5,
};
export const LAYOUT_LIMITS = {
  sessionSplitRatio: { min: 0.2, max: 0.75 },
  inspectorWidth: { min: 340, max: 540 },
  splitRatio: { min: 0.25, max: 0.75 },
} as const;

export function clampLayout(input: Partial<LayoutPrefs>): LayoutPrefs {
  const num = (v: unknown, fallback: number) => (typeof v === 'number' && Number.isFinite(v) ? v : fallback);
  const clamp = (v: number, lo: number, hi: number) => Math.round(Math.min(hi, Math.max(lo, v)));
  const clampRatio = (v: unknown, fallback: number, lo: number, hi: number) => {
    const raw = num(v, fallback);
    const bounded = Math.min(hi, Math.max(lo, raw));
    return Math.round(bounded * 10000) / 10000;
  };
  const mode: SessionViewMode =
    input.sessionViewMode === 'tree' || input.sessionViewMode === 'graph' ? input.sessionViewMode : 'table';
  return {
    sessionSplitRatio: clampRatio(
      input.sessionSplitRatio,
      DEFAULT_LAYOUT.sessionSplitRatio,
      LAYOUT_LIMITS.sessionSplitRatio.min,
      LAYOUT_LIMITS.sessionSplitRatio.max,
    ),
    workbenchMaximized: !!input.workbenchMaximized,
    sessionViewMode: mode,
    inspectorWidth: clamp(
      num(input.inspectorWidth, DEFAULT_LAYOUT.inspectorWidth),
      LAYOUT_LIMITS.inspectorWidth.min,
      LAYOUT_LIMITS.inspectorWidth.max,
    ),
    splitRatio: clampRatio(
      input.splitRatio,
      DEFAULT_LAYOUT.splitRatio,
      LAYOUT_LIMITS.splitRatio.min,
      LAYOUT_LIMITS.splitRatio.max,
    ),
  };
}

export function readStoredLayout(): LayoutPrefs {
  const raw = loadStoredJSON<Partial<LayoutPrefs> | null>(LAYOUT_KEY, null);
  return clampLayout(raw && typeof raw === 'object' ? raw : {});
}

let sessionReadyHook: (() => void) | null = null;

/** Registered by the router; fires once app data is loaded after login. */
export function setSessionReadyHook(fn: (() => void) | null): void {
  sessionReadyHook = fn;
}

let layoutPersistTimer: ReturnType<typeof setTimeout> | null = null;
function persistLayout(layout: LayoutPrefs): void {
  if (layoutPersistTimer) clearTimeout(layoutPersistTimer);
  layoutPersistTimer = setTimeout(() => {
    layoutPersistTimer = null;
    storeJSON(LAYOUT_KEY, layout);
  }, 150);
}

// Module-level runtime handles (not part of the reactive state).
let toastSeq = 0;
let consoleSeq = 0;
let pollBusy = false;
let streamAbort: AbortController | null = null;
let streamRetry: ReturnType<typeof setTimeout> | null = null;
let liveInterval: ReturnType<typeof setInterval> | null = null;
let refreshDebounce: ReturnType<typeof setTimeout> | null = null;

export function readStoredTheme(): Theme {
  try {
    const saved = localStorage.getItem(THEME_KEY);
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {
    // ignore
  }
  return 'light';
}

function applyThemeToDOM(theme: Theme): void {
  document.documentElement.dataset.theme = theme;
  document.documentElement.style.colorScheme = theme;
}

function sortFileEntries(entries: FileEntry[]): FileEntry[] {
  return entries.slice().sort((a, b) => {
    if (!!a.isDir !== !!b.isDir) return a.isDir ? -1 : 1;
    return String(a.name).localeCompare(String(b.name));
  });
}

function errorMessage(err: unknown): string {
  if (err instanceof Error) return err.message;
  return String(err);
}

function clearSessionStorage(): void {
  try {
    sessionStorage.removeItem('cs_token');
    sessionStorage.removeItem('cs_operator');
  } catch {
    // ignore
  }
}

function stopStream(): void {
  if (streamAbort) {
    try {
      streamAbort.abort();
    } catch {
      // ignore
    }
    streamAbort = null;
  }
  if (streamRetry) {
    clearTimeout(streamRetry);
    streamRetry = null;
  }
  if (liveInterval) {
    clearInterval(liveInterval);
    liveInterval = null;
  }
  if (refreshDebounce) {
    clearTimeout(refreshDebounce);
    refreshDebounce = null;
  }
  if (dirtyTimer) {
    clearTimeout(dirtyTimer);
    dirtyTimer = null;
  }
  dirtyTopics = new Set();
  if (pendingEventsTimer) {
    clearTimeout(pendingEventsTimer);
    pendingEventsTimer = null;
  }
  pendingEvents = [];
}

let dirtyTopics = new Set<string>();
let dirtyTimer: ReturnType<typeof setTimeout> | null = null;

function mergeEventBuffers(existing: EventRecord[], incoming: EventRecord[]): EventRecord[] {
  const map = new Map<number, EventRecord>();
  for (const ev of existing) {
    const n = Number(ev.seq);
    if (Number.isFinite(n)) map.set(n, ev);
  }
  for (const ev of incoming) {
    const n = Number(ev.seq);
    if (Number.isFinite(n)) map.set(n, ev);
  }
  return Array.from(map.values())
    .sort((a, b) => Number(b.seq) - Number(a.seq))
    .slice(0, EVENT_BUFFER_LIMIT);
}

let pendingEvents: EventRecord[] = [];
let pendingEventsTimer: ReturnType<typeof setTimeout> | null = null;

// SSE events are queued and merged into the capped newest-first buffer at most
// every 60ms so a backfill burst does not trigger a render per event.
function pushEventToBuffer(ev: EventRecord): void {
  if (!Number.isFinite(Number(ev.seq))) return;
  pendingEvents.push(ev);
  if (pendingEvents.length > EVENT_BUFFER_LIMIT) pendingEvents = pendingEvents.slice(-EVENT_BUFFER_LIMIT);
  if (pendingEventsTimer) return;
  pendingEventsTimer = setTimeout(() => {
    pendingEventsTimer = null;
    const batch = pendingEvents;
    pendingEvents = [];
    if (!batch.length) return;
    if (!useAppStore.getState().sessionActive) return;
    useAppStore.setState((s) => ({ events: mergeEventBuffers(s.events, batch) }));
  }, 60);
}

function markDirtyTopic(topic: string): void {
  dirtyTopics.add(topic || 'unknown');
  if (dirtyTimer) clearTimeout(dirtyTimer);
  dirtyTimer = setTimeout(() => {
    dirtyTimer = null;
    void flushDirtyTopics();
  }, 120);
}

async function flushDirtyTopics(): Promise<void> {
  const topics = Array.from(dirtyTopics);
  dirtyTopics = new Set();
  const state = useAppStore.getState();
  if (!topics.length || !state.sessionActive) return;
  const calls: Promise<void>[] = [];
  const run = (fn: () => Promise<void>) => calls.push(Promise.resolve(fn()).catch(() => undefined));
  let full = false;
  for (const topic of topics) {
    const prefix = topic.split('.')[0];
    switch (prefix) {
      case 'task':
        run(state.loadTasks);
        if (state.inspector?.kind === 'task') state.bumpTaskDetail();
        break;
      case 'session':
        run(state.loadSessions);
        run(state.loadWorldGraph);
        break;
      case 'lease':
        run(state.loadLeases);
        break;
      case 'approval':
        run(state.loadApprovals);
        run(state.loadTasks);
        break;
      case 'envelope':
        run(state.loadEnvelopes);
        break;
      case 'listener':
        run(state.loadListeners);
        break;
      case 'profile':
        run(state.loadProfiles);
        run(state.loadRollouts);
        break;
      case 'world':
      case 'analyzer':
        run(state.loadWorldGraph);
        break;
      case 'footprint':
        run(state.loadFootprints);
        break;
      case 'policy':
        run(state.loadPolicy);
        break;
      case 'project':
        run(state.loadProjects);
        break;
      case 'team':
        break;
      case 'edge':
        run(state.loadEdges);
        break;
      case 'payload':
        run(state.loadPayloads);
        run(state.loadBuilds);
        break;
      case 'artifact':
        break;
      default:
        full = true;
    }
  }
  if (full) await state.refreshLive();
  else await Promise.allSettled(calls);
}

function handleEventStreamChunk(chunk: string): void {
  const dataLines: string[] = [];
  let idSeq = 0;
  for (const line of chunk.split('\n')) {
    if (line.startsWith(':')) continue;
    if (line.startsWith('id:')) {
      const seq = Number(line.slice(3).trim());
      if (Number.isFinite(seq)) idSeq = seq;
    } else if (line.startsWith('data:')) {
      dataLines.push(line.slice(5).trimStart());
    }
  }
  if (!dataLines.length) return;
  let raw: Record<string, unknown> | null = null;
  try {
    const parsed = JSON.parse(dataLines.join('\n'));
    if (parsed && typeof parsed === 'object') raw = parsed as Record<string, unknown>;
  } catch {
    return;
  }
  const seq = Number(raw?.seq ?? idSeq);
  const current = useAppStore.getState().lastEventSeq;
  if (Number.isFinite(seq) && seq > current) useAppStore.setState({ lastEventSeq: seq });
  if (!raw) {
    markDirtyTopic('unknown');
    return;
  }
  const topic = String(raw.topic || '');
  if (topic) {
    pushEventToBuffer({
      seq: String(raw.seq ?? idSeq),
      eventId: raw.eventId ? String(raw.eventId) : undefined,
      topic,
      aggregateType: raw.aggregateType ? String(raw.aggregateType) : undefined,
      aggregateId: raw.aggregateId ? String(raw.aggregateId) : undefined,
      traceId: raw.traceId ? String(raw.traceId) : undefined,
      occurredAt: raw.occurredAt ? String(raw.occurredAt) : undefined,
      payloadJson: raw.payloadJson ? String(raw.payloadJson) : undefined,
    });
  }
  markDirtyTopic(topic || 'unknown');
}

async function readEventStream(body: ReadableStream<Uint8Array>): Promise<void> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    let boundary = buffer.indexOf('\n\n');
    while (boundary >= 0) {
      handleEventStreamChunk(buffer.slice(0, boundary));
      buffer = buffer.slice(boundary + 2);
      boundary = buffer.indexOf('\n\n');
    }
  }
}

async function startEventStream(): Promise<void> {
  const state = useAppStore.getState();
  if (streamAbort || !state.sessionActive) return;
  const controller = new AbortController();
  streamAbort = controller;
  const headers: Record<string, string> = { Accept: 'text/event-stream' };
  const token = getAuthToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  try {
    const resp = await fetch(`/api/web/events/stream?since=${Number(state.lastEventSeq) || 0}`, {
      headers,
      signal: controller.signal,
      cache: 'no-store',
    });
    if (!resp.ok || !resp.body) throw new Error(`HTTP ${resp.status}`);
    const reconnected = useAppStore.getState().streamFailures > 0;
    useAppStore.setState({ streamOpen: true, streamFailures: 0 });
    if (reconnected) void useAppStore.getState().refreshLive();
    await readEventStream(resp.body);
  } catch {
    // Abort and network errors both fall through to the reconnect timer.
  } finally {
    if (streamAbort === controller) streamAbort = null;
    useAppStore.setState({ streamOpen: false });
  }
  if (!useAppStore.getState().sessionActive || controller.signal.aborted) return;
  const failures = useAppStore.getState().streamFailures + 1;
  useAppStore.setState({ streamFailures: failures });
  const delay = Math.min(15000, 1000 * 2 ** Math.min(failures, 4));
  streamRetry = setTimeout(() => {
    streamRetry = null;
    void startEventStream();
  }, delay);
}

function startLiveUpdates(): void {
  void startEventStream();
  if (liveInterval) return;
  liveInterval = setInterval(() => {
    const state = useAppStore.getState();
    if (state.sessionActive && !state.streamOpen && document.visibilityState === 'visible') {
      void state.refreshLive();
    }
  }, 5000);
}

export async function createTaskAndWait(opts: {
  sessionId: string;
  capabilityId: string;
  params?: Record<string, unknown>;
  force?: boolean;
  timeoutMs?: number;
}): Promise<Task> {
  const store = useAppStore.getState();
  let current = await store.submitTask({
    sessionId: opts.sessionId,
    capabilityId: opts.capabilityId,
    params: opts.params,
    force: opts.force,
  });
  const deadline = Date.now() + (opts.timeoutMs ?? 60000);
  for (;;) {
    if (current.state === 'TASK_STATE_COMMITTED') return current;
    if (current.state === 'TASK_STATE_PENDING_APPROVAL') {
      throw new Error(`任务 ${current.taskId} 需要人工审批，请到「治理」页处理`);
    }
    if (isTerminalTask(current.state)) {
      throw new Error(`任务未完成：${labelFor(current.state)}${current.errorDetail ? ' · ' + current.errorDetail : ''}`);
    }
    if (Date.now() > deadline) throw new Error(`任务等待超时（${current.taskId}）`);
    await sleep(400);
    const resp = await rpc<{ task: Task }>('GetTask', { task_id: current.taskId });
    current = resp.task;
  }
}

const emptyFileState: FileState = { sessionId: '', path: '.', entries: [], busy: false, status: '', statusError: false };

function fileStateOf(fileStates: Record<string, FileState>, sessionId: string): FileState {
  return fileStates[sessionId] || { ...emptyFileState, sessionId };
}

function patchFileState(
  fileStates: Record<string, FileState>,
  sessionId: string,
  patch: Partial<FileState>,
): Record<string, FileState> {
  return { ...fileStates, [sessionId]: { ...fileStateOf(fileStates, sessionId), ...patch } };
}

export const useAppStore = create<AppState>()((set, get) => ({
  token: '',
  operator: '',
  role: '',
  authMode: '',
  sessionActive: false,
  booting: true,
  loginError: '',
  streamOpen: false,
  streamFailures: 0,
  theme: readStoredTheme(),
  maskMode: false,
  serverInfoOpen: false,
  paletteOpen: false,
  layout: readStoredLayout(),
  workbenchOpen: false,
  workbenchTab: '',

  view: 'sessions',
  listenerTab: 'listeners',
  infraTab: 'edges',
  governanceTab: 'approvals',
  vaultTab: 'artifact',
  vrfFilter: '',
  selectedSessionId: '',
  workspaceTab: 'console',
  sessionTabs: [],
  splitSessionId: '',
  workspaceTabBySession: {},
  sessionSearch: '',
  sessionOnlineOnly: false,
  buildListenerId: '',
  profileListenerFilter: '',

  sessions: [],
  projects: [],
  listeners: [],
  leases: [],
  capabilities: [],
  approvals: [],
  approvalsIncludeDecided: false,
  envelopes: [],
  payloads: [],
  builds: [],
  buildInfo: { enabled: false, reason: '' },
  edges: [],
  footprints: [],
  events: [],
  tasks: [],
  graph: {},
  certs: [],
  profiles: [],
  rollouts: [],
  policy: {},
  serverInfo: null,
  serverKeyStatus: null,
  lastEventSeq: 0,

  toasts: [],
  confirmState: null,
  promptState: null,
  inspector: null,
  lastInspector: null,
  taskDetailTick: 0,
  runCapability: null,
  diagnosticsDialog: null,
  leaseDialog: null,
  preview: null,
  hashDialog: null,
  lastDiagnostics: null,
  lastDiagnosticsQuery: null,
  fileStates: {},
  consoleBySession: {},
  vaultArtifactId: '',
  vaultArtifact: null,
  vaultArtifactError: '',

  // --- auth -----------------------------------------------------------------

  init: async () => {
    const savedToken = (() => {
      try {
        return sessionStorage.getItem('cs_token') || '';
      } catch {
        return '';
      }
    })();
    const savedOperator = (() => {
      try {
        return sessionStorage.getItem('cs_operator') || '';
      } catch {
        return '';
      }
    })();
    if (savedToken) {
      setAuthToken(savedToken);
      set({ token: savedToken, operator: savedOperator, authMode: 'token' });
      try {
        const sess = await webSession();
        if (sess.authenticated) {
          set({
            role: String(sess.role || ''),
            operator: String(sess.name || savedOperator || '操作员'),
          });
        }
      } catch {
        // The session probe is best-effort; enterApp validates the token.
      }
      try {
        await get().enterApp();
      } catch {
        setAuthToken('');
        clearSessionStorage();
        set({ token: '', operator: '', role: '', authMode: '', sessionActive: false });
      }
      set({ booting: false });
      return;
    }
    try {
      const sess = await webSession();
      if (sess.authenticated) {
        set({
          authMode: sess.mode === 'mtls' ? 'mtls' : 'token',
          operator: String(sess.name || sess.role || '操作员'),
          role: String(sess.role || ''),
        });
        await get().enterApp();
      }
    } catch {
      // not signed in via certificate; fall back to token login
    }
    set({ booting: false });
  },

  login: async (token, name) => {
    set({ loginError: '' });
    try {
      const resp = await rpc<{ accessToken: string }>('Login', { token, client_name: name || 'web-operator' });
      let opName = name || '操作员';
      let role = '';
      setAuthToken(resp.accessToken);
      try {
        const sess = await webSession();
        if (sess.authenticated) {
          role = String(sess.role || '');
          opName = String(sess.name || opName);
        }
      } catch {
        // fall back to the client-supplied display name
      }
      try {
        sessionStorage.setItem('cs_token', resp.accessToken);
        sessionStorage.setItem('cs_operator', opName);
      } catch {
        // ignore storage errors
      }
      set({ token: resp.accessToken, operator: opName, role, authMode: 'token' });
      await get().enterApp();
    } catch (err) {
      set({ loginError: errorMessage(err) || '登录失败' });
    }
  },

  logout: () => {
    stopStream();
    setAuthToken('');
    clearSessionStorage();
    document.documentElement.dataset.mask = '';
    set({
      token: '',
      operator: '',
      role: '',
      authMode: '',
      sessionActive: false,
      streamOpen: false,
      streamFailures: 0,
      serverInfo: null,
      serverKeyStatus: null,
      sessions: [],
      projects: [],
      listeners: [],
      leases: [],
      capabilities: [],
      approvals: [],
      envelopes: [],
      payloads: [],
      builds: [],
      buildInfo: { enabled: false, reason: '' },
      edges: [],
      footprints: [],
      events: [],
      tasks: [],
      graph: {},
      certs: [],
      profiles: [],
      rollouts: [],
      policy: {},
      selectedSessionId: '',
      sessionTabs: [],
      splitSessionId: '',
      workspaceTabBySession: {},
      workspaceTab: 'console',
      vrfFilter: '',
      lastEventSeq: 0,
      toasts: [],
      confirmState: null,
      promptState: null,
      inspector: null,
      lastInspector: null,
      workbenchOpen: false,
      workbenchTab: '',
      maskMode: false,
      layout: { ...get().layout, workbenchMaximized: false },
      runCapability: null,
      diagnosticsDialog: null,
      leaseDialog: null,
      preview: null,
      hashDialog: null,
      lastDiagnostics: null,
      lastDiagnosticsQuery: null,
      fileStates: {},
      consoleBySession: {},
      vaultArtifactId: '',
      vaultArtifact: null,
      vaultArtifactError: '',
      paletteOpen: false,
      serverInfoOpen: false,
      view: 'sessions',
    });
  },

  enterApp: async () => {
    set({ sessionActive: true });
    await get().refreshAll();
    if (!get().sessionActive) return;
    let seq = get().lastEventSeq;
    for (const ev of get().events) {
      const n = Number(ev.seq);
      if (Number.isFinite(n) && n > seq) seq = n;
    }
    set({ lastEventSeq: seq });
    startLiveUpdates();
    sessionReadyHook?.();
  },

  toggleTheme: () => {
    const next: Theme = get().theme === 'dark' ? 'light' : 'dark';
    applyThemeToDOM(next);
    try {
      localStorage.setItem(THEME_KEY, next);
    } catch {
      // ignore
    }
    set({ theme: next });
  },

  toggleMaskMode: () => {
    const next = !get().maskMode;
    document.documentElement.dataset.mask = next ? 'on' : '';
    set({ maskMode: next });
    get().toast(next ? '屏幕脱敏已开启（Ctrl+Shift+M 关闭）' : '屏幕脱敏已关闭', 'info');
  },

  // --- navigation -----------------------------------------------------------

  setView: (view) => set({ view }),
  setListenerTab: (listenerTab) => set({ listenerTab }),
  setInfraTab: (infraTab) => set({ infraTab }),
  setGovernanceTab: (governanceTab) => set({ governanceTab }),
  setVaultTab: (vaultTab) => set({ vaultTab }),
  setWorkspaceTab: (workspaceTab, sessionId) => {
    const s = get();
    const sid = sessionId || s.selectedSessionId;
    const workspaceTabBySession = sid ? { ...s.workspaceTabBySession, [sid]: workspaceTab } : s.workspaceTabBySession;
    if (!sid || sid === s.selectedSessionId) set({ workspaceTab, workspaceTabBySession });
    else set({ workspaceTabBySession });
  },
  setWorkbenchTab: (workbenchTab) => {
    if (workbenchTab !== 'events' && workbenchTab !== 'tasks') {
      get().openSessionTab(workbenchTab);
      return;
    }
    if (get().sessionTabs.length === 0) {
      get().toast('请先点击一个具体会话后再查看任务队列或事件流', 'info');
      return;
    }
    set({ workbenchOpen: true, workbenchTab });
  },
  openWorkbenchPage: (kind) => {
    const s = get();
    if (s.sessionTabs.length > 0) {
      set({ view: 'sessions', workbenchOpen: true, workbenchTab: kind });
      return;
    }
    const first = s.sessions.find((x) => x.state === 'ONLINE') || s.sessions[0];
    if (first) {
      s.openSessionTab(first.sessionId);
      set({ view: 'sessions', workbenchOpen: true, workbenchTab: kind });
      return;
    }
    set({ view: 'sessions' });
    s.toast('当前暂无会话；上线后点击具体会话即可展开任务队列与事件流', 'info');
  },
  closeWorkbench: () => {
    set({ workbenchOpen: false, layout: { ...get().layout, workbenchMaximized: false } });
  },
  setVrfFilter: async (vrf) => {
    set({ vrfFilter: vrf });
    try {
      await get().loadWorldGraph();
    } catch (err) {
      get().toast(`图谱刷新失败：${errorMessage(err)}`, 'error');
    }
  },
  selectSession: (sessionId) => {
    get().openSessionTab(sessionId);
  },
  openSessionTab: (sessionId, tab) => {
    const s = get();
    const sid = String(sessionId || '').trim();
    if (!sid) return;
    let sessionTabs = s.sessionTabs;
    if (!sessionTabs.includes(sid)) sessionTabs = [...sessionTabs, sid];
    const workspaceTabBySession = tab ? { ...s.workspaceTabBySession, [sid]: tab } : s.workspaceTabBySession;
    let splitSessionId = s.splitSessionId;
    if (splitSessionId === sid) {
      // Selecting the side-by-side partner swaps the two panes.
      splitSessionId =
        s.selectedSessionId && s.selectedSessionId !== sid && sessionTabs.includes(s.selectedSessionId)
          ? s.selectedSessionId
          : '';
    }
    set({
      sessionTabs,
      workspaceTabBySession,
      splitSessionId,
      selectedSessionId: sid,
      workbenchOpen: true,
      workbenchTab: sid,
      workspaceTab: workspaceTabBySession[sid] || 'console',
    });
  },
  closeSessionTab: (sessionId) => {
    const s = get();
    const idx = s.sessionTabs.indexOf(sessionId);
    if (idx < 0) return;
    const sessionTabs = s.sessionTabs.filter((id) => id !== sessionId);
    const workspaceTabBySession = { ...s.workspaceTabBySession };
    delete workspaceTabBySession[sessionId];
    let selectedSessionId = s.selectedSessionId;
    let workspaceTab = s.workspaceTab;
    let splitSessionId = s.splitSessionId;
    let workbenchTab = s.workbenchTab;
    if (splitSessionId === sessionId) splitSessionId = '';
    if (selectedSessionId === sessionId) {
      selectedSessionId = sessionTabs[Math.min(idx, sessionTabs.length - 1)] || '';
      workspaceTab = selectedSessionId ? workspaceTabBySession[selectedSessionId] || 'console' : 'console';
      if (selectedSessionId && selectedSessionId === splitSessionId) splitSessionId = '';
    }
    const stillOpen = sessionTabs.length > 0;
    if (!stillOpen) {
      workbenchTab = '';
    } else if (workbenchTab === sessionId) {
      workbenchTab = selectedSessionId;
    }
    set({
      sessionTabs,
      workspaceTabBySession,
      selectedSessionId,
      workspaceTab,
      splitSessionId,
      workbenchTab,
      workbenchOpen: stillOpen ? s.workbenchOpen : false,
      layout: stillOpen ? s.layout : { ...s.layout, workbenchMaximized: false },
    });
  },
  closeOtherSessionTabs: (sessionId) => {
    const s = get();
    if (!s.sessionTabs.includes(sessionId)) return;
    const tab = s.workspaceTabBySession[sessionId] || 'console';
    set({
      sessionTabs: [sessionId],
      workspaceTabBySession: { [sessionId]: tab },
      selectedSessionId: sessionId,
      workbenchTab: sessionId,
      workspaceTab: tab,
      splitSessionId: '',
    });
  },
  openSessionSplit: (sessionId) => {
    const sid = String(sessionId || '').trim();
    if (!sid) return;
    if (!get().sessionTabs.includes(sid)) get().openSessionTab(sid);
    const s = get();
    if (s.selectedSessionId && s.selectedSessionId !== sid) {
      set({ splitSessionId: sid, workbenchTab: s.selectedSessionId });
      return;
    }
    const partner = s.sessionTabs.find((id) => id !== sid) || '';
    if (!partner) {
      s.toast('打开至少两个会话标签后可并排显示', 'info');
      return;
    }
    set({ splitSessionId: partner, workbenchTab: s.selectedSessionId });
  },
  toggleSplit: () => {
    const s = get();
    if (s.splitSessionId) {
      set({ splitSessionId: '' });
      return;
    }
    const partner = s.sessionTabs.find((id) => id !== s.selectedSessionId) || '';
    if (!partner) {
      s.toast('打开至少两个会话标签后可并排显示', 'info');
      return;
    }
    set({ splitSessionId: partner, workbenchTab: s.selectedSessionId || partner });
  },
  setSplitSession: (sessionId) => {
    const s = get();
    const sid = String(sessionId || '').trim();
    if (!sid) {
      set({ splitSessionId: '' });
      return;
    }
    if (sid === s.selectedSessionId || !s.sessionTabs.includes(sid)) return;
    set({ splitSessionId: sid });
  },
  setSessionSearch: (sessionSearch) => set({ sessionSearch }),
  setSessionOnlineOnly: (sessionOnlineOnly) => set({ sessionOnlineOnly }),
  setBuildListenerId: (buildListenerId) => set({ buildListenerId }),
  setProfileListenerFilter: async (listenerId) => {
    set({ profileListenerFilter: listenerId });
    try {
      await Promise.all([get().loadProfiles(listenerId), get().loadRollouts(listenerId)]);
    } catch (err) {
      get().toast(`加载 Profile 失败：${errorMessage(err)}`, 'error');
    }
  },
  setApprovalsIncludeDecided: async (value) => {
    set({ approvalsIncludeDecided: value });
    try {
      await get().loadApprovals();
    } catch (err) {
      get().toast(`加载审批失败：${errorMessage(err)}`, 'error');
    }
  },
  setPaletteOpen: (paletteOpen) => set({ paletteOpen }),
  setServerInfoOpen: (serverInfoOpen) => set({ serverInfoOpen }),
  setLayout: (patch) => {
    const next = clampLayout({ ...get().layout, ...patch });
    set({ layout: next });
    persistLayout(next);
  },
  toggleWorkbenchMaximized: () => {
    const s = get();
    if (s.view !== 'sessions') {
      set({ view: 'sessions' });
      return;
    }
    if (!s.workbenchOpen) {
      if (s.sessionTabs.length > 0) {
        set({ workbenchOpen: true, workbenchTab: s.selectedSessionId || s.sessionTabs[0] });
      }
      return;
    }
    s.setLayout({ workbenchMaximized: !s.layout.workbenchMaximized });
  },

  // --- loaders --------------------------------------------------------------

  refreshAll: async () => {
    const loaders: (() => Promise<void>)[] = [
      get().loadListeners,
      get().loadProjects,
      get().loadSessions,
      get().loadLeases,
      get().loadCapabilities,
      get().loadApprovals,
      get().loadEnvelopes,
      get().loadPayloads,
      get().loadBuilds,
      get().loadBuildInfo,
      get().loadEdges,
      get().loadFootprints,
      get().loadEvents,
      get().loadTasks,
      get().loadWorldGraph,
      get().loadPolicy,
      get().loadCerts,
      () => get().loadProfiles(),
      () => get().loadRollouts(),
      get().loadServerInfo,
      get().loadServerKeyStatus,
    ];
    const results = await Promise.allSettled(loaders.map((fn) => fn()));
    const errors = results.filter((r): r is PromiseRejectedResult => r.status === 'rejected').map((r) => r.reason);
    if (errors.some((e) => isUnauthenticated(e))) {
      get().logout();
      return;
    }
    if (errors.length) get().toast(`部分数据加载失败：${errorMessage(errors[0])}`, 'error');
  },

  refreshLive: async () => {
    if (pollBusy || !get().sessionActive) return;
    pollBusy = true;
    try {
      const results = await Promise.allSettled([
        get().loadSessions(),
        get().loadLeases(),
        get().loadListeners(),
        get().loadTasks(),
        get().loadApprovals(),
        get().loadEnvelopes(),
      ]);
      if (results.some((r) => r.status === 'rejected' && isUnauthenticated(r.reason))) {
        get().logout();
      }
    } finally {
      pollBusy = false;
    }
  },

  loadProjects: async () => {
    const resp = await rpc<{ projects?: Project[] }>('ListProjects', {});
    if (!get().sessionActive) return;
    set({ projects: resp.projects || [] });
  },

  loadListeners: async () => {
    const resp = await rpc<{ listeners?: Listener[] }>('ListListeners', {});
    if (!get().sessionActive) return;
    set({ listeners: resp.listeners || [] });
  },

  loadSessions: async () => {
    const resp = await rpc<{ sessions?: SessionSummary[] }>('ListSessions', {});
    if (!get().sessionActive) return;
    const sessions = resp.sessions || [];
    const ids = new Set(sessions.map((s) => s.sessionId));
    const cur = get();
    const sessionTabs = cur.sessionTabs.filter((id) => ids.has(id));
    let workspaceTabBySession = cur.workspaceTabBySession;
    if (Object.keys(workspaceTabBySession).some((k) => !ids.has(k))) {
      workspaceTabBySession = Object.fromEntries(Object.entries(workspaceTabBySession).filter(([k]) => ids.has(k)));
    }
    let selected = cur.selectedSessionId;
    if (selected && !ids.has(selected)) {
      selected = sessionTabs[0] || '';
    }
    let split = cur.splitSessionId;
    if (split && (!ids.has(split) || split === selected || !sessionTabs.includes(split))) split = '';
    const workbenchOpen = sessionTabs.length > 0 ? cur.workbenchOpen : false;
    const workbenchTab =
      sessionTabs.length === 0
        ? ''
        : cur.workbenchTab === 'events' || cur.workbenchTab === 'tasks'
          ? cur.workbenchTab
          : ids.has(cur.workbenchTab)
            ? cur.workbenchTab
            : selected || sessionTabs[0];
    const workspaceTab = selected ? workspaceTabBySession[selected] || 'console' : cur.workspaceTab;
    set({
      sessions,
      sessionTabs,
      workspaceTabBySession,
      selectedSessionId: selected,
      splitSessionId: split,
      workspaceTab,
      workbenchOpen,
      workbenchTab,
    });
  },

  loadLeases: async () => {
    const resp = await rpc<{ leases?: SessionLease[] }>('ListLeases', {});
    if (!get().sessionActive) return;
    set({ leases: resp.leases || [] });
  },

  loadCapabilities: async () => {
    const resp = await rpc<{ capabilities?: CapabilityInfo[] }>('ListCapabilities', {});
    if (!get().sessionActive) return;
    set({ capabilities: resp.capabilities || [] });
  },

  loadApprovals: async () => {
    const include = get().approvalsIncludeDecided;
    const resp = await rpc<{ approvals?: Approval[] }>('ListApprovals', { include_decided: include });
    if (!get().sessionActive) return;
    set({ approvals: resp.approvals || [] });
  },

  loadEnvelopes: async () => {
    const resp = await rpc<{ envelopes?: TacticalEnvelope[] }>('ListEnvelopes', {});
    if (!get().sessionActive) return;
    set({ envelopes: resp.envelopes || [] });
  },

  loadPayloads: async () => {
    const resp = await rpc<{ payloads?: PayloadRecord[] }>('ListPayloads', {});
    if (!get().sessionActive) return;
    set({ payloads: resp.payloads || [] });
  },

  loadBuilds: async () => {
    const resp = await webApi<{ builds?: WebBuild[] }>('/api/web/builds');
    if (!get().sessionActive) return;
    set({ builds: resp.builds || [] });
  },

  loadBuildInfo: async () => {
    const resp = await webApi<WebBuildInfo>('/api/web/build/info');
    if (!get().sessionActive) return;
    set({ buildInfo: resp || { enabled: false, reason: '' } });
  },

  loadEdges: async () => {
    const resp = await rpc<{ nodes?: EdgeNode[] }>('ListEdgeNodes', {});
    if (!get().sessionActive) return;
    set({ edges: resp.nodes || [] });
  },

  loadFootprints: async () => {
    const resp = await rpc<{ footprints?: FootprintRecord[] }>('ListFootprints', { pending_only: true });
    if (!get().sessionActive) return;
    set({ footprints: resp.footprints || [] });
  },

  loadEvents: async () => {
    // ListEvents pages forward from since_seq (ascending); walk ahead of the
    // last seen sequence and keep the newest events in the capped buffer.
    let since = Number(get().lastEventSeq) || 0;
    const pageSize = 200;
    for (let page = 0; page < 5; page += 1) {
      const resp = await rpc<{ events?: EventRecord[] }>('ListEvents', { since_seq: since, limit: pageSize });
      if (!get().sessionActive) return;
      const rows = resp.events || [];
      if (!rows.length) break;
      let maxSeq = since;
      for (const ev of rows) {
        const n = Number(ev.seq);
        if (Number.isFinite(n) && n > maxSeq) maxSeq = n;
      }
      set((s) => ({
        events: mergeEventBuffers(s.events, rows),
        lastEventSeq: Math.max(s.lastEventSeq, maxSeq),
      }));
      since = maxSeq;
      if (rows.length < pageSize) break;
    }
  },

  loadTasks: async () => {
    // Server caps ListTasks at 200 (larger limits fall back to 50).
    const resp = await rpc<{ tasks?: Task[] }>('ListTasks', { limit: 200 });
    if (!get().sessionActive) return;
    set({ tasks: resp.tasks || [] });
  },

  loadPolicy: async () => {
    const resp = await rpc<PolicyRulesResponse>('ListPolicyRules', {});
    if (!get().sessionActive) return;
    set({ policy: resp || {} });
  },

  loadWorldGraph: async () => {
    const vrf = get().vrfFilter;
    const resp = await rpc<WorldGraph>('GetWorldGraph', vrf ? { vrf_id: vrf } : {});
    if (!get().sessionActive) return;
    set({ graph: resp || {} });
  },

  loadCerts: async () => {
    const resp = await rpc<{ certificates?: CertificateRecord[] }>('ListCertificates', {});
    if (!get().sessionActive) return;
    set({ certs: resp.certificates || [] });
  },

  loadProfiles: async (listenerId) => {
    const filter = listenerId !== undefined ? listenerId : get().profileListenerFilter;
    const resp = await rpc<{ profiles?: ShapingProfile[] }>(
      'ListShapingProfiles',
      filter ? { listener_id: filter } : {},
    );
    if (!get().sessionActive) return;
    set({ profiles: resp.profiles || [] });
  },

  loadRollouts: async (listenerId) => {
    const filter = listenerId !== undefined ? listenerId : get().profileListenerFilter;
    const resp = await rpc<{ rollouts?: ShapingRollout[] }>(
      'ListShapingRollouts',
      filter ? { listener_id: filter } : {},
    );
    if (!get().sessionActive) return;
    set({ rollouts: resp.rollouts || [] });
  },

  loadServerInfo: async () => {
    try {
      const resp = await rpc<ServerInfo>('GetServerInfo', {});
      if (!get().sessionActive) return;
      set({ serverInfo: resp || null });
    } catch {
      // server info is optional; do not surface as a load failure
    }
  },

  loadServerKeyStatus: async () => {
    try {
      const resp = await rpc<ServerKeyStatusResponse>('GetServerKeyStatus', {});
      if (!get().sessionActive) return;
      set({ serverKeyStatus: resp || null });
    } catch {
      // optional on older builds without key ring
    }
  },

  // --- UI feedback ----------------------------------------------------------

  toast: (message, kind = 'info') => {
    const id = ++toastSeq;
    set((s) => ({ toasts: [...s.toasts.slice(-4), { id, message, kind }] }));
    setTimeout(() => get().dismissToast(id), kind === 'error' ? 6500 : 4200);
  },

  dismissToast: (id) => set((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) })),

  confirm: (opts) =>
    new Promise<boolean>((resolve) => {
      set({ confirmState: { ...opts, resolve } });
    }),

  respondConfirm: (ok) => {
    const current = get().confirmState;
    set({ confirmState: null });
    current?.resolve(ok);
  },

  prompt: (opts) =>
    new Promise<PromptValues | null>((resolve) => {
      set({ promptState: { ...opts, resolve } });
    }),

  respondPrompt: (values) => {
    const current = get().promptState;
    set({ promptState: null });
    current?.resolve(values);
  },

  copy: async (text, okMessage = '已复制') => {
    const ok = await copyText(String(text ?? ''), okMessage);
    get().toast(ok ? okMessage : '复制失败', ok ? 'ok' : 'error');
  },

  // --- overlays -------------------------------------------------------------

  openTaskDetail: (taskId, watch = true) => {
    const id = String(taskId || '').trim();
    if (!id) return;
    const target: InspectorTarget = { kind: 'task', taskId: id, watch };
    set({ inspector: target, lastInspector: target });
  },
  closeTaskDetail: () => set({ inspector: null }),
  bumpTaskDetail: () => set((s) => ({ taskDetailTick: s.taskDetailTick + 1 })),
  openEntity: (entityId) => {
    const id = String(entityId || '').trim();
    if (!id) return;
    const target: InspectorTarget = { kind: 'entity', entityId: id };
    set({ inspector: target, lastInspector: target });
  },
  selectEntity: (entityId) => {
    const id = String(entityId || '').trim();
    if (id) {
      get().openEntity(id);
      return;
    }
    if (get().inspector?.kind === 'entity') set({ inspector: null });
  },
  closeInspector: () => set({ inspector: null }),
  toggleInspector: () => {
    const s = get();
    if (s.inspector) {
      set({ inspector: null });
      return;
    }
    if (s.lastInspector) set({ inspector: s.lastInspector });
  },

  openRunCapability: (capabilityId = '', initialParams = null, sessionId) => {
    const sid = sessionId || get().selectedSessionId;
    if (!sid) {
      get().toast('请先选择会话', 'error');
      return;
    }
    set({ runCapability: { sessionId: sid, capabilityId, initialParams } });
  },
  closeRunCapability: () => set({ runCapability: null }),

  openDiagnostics: (prefill = {}) => {
    const selected = get().selectedSessionId;
    set({
      diagnosticsDialog: {
        trace_id: prefill.trace_id || '',
        task_id: prefill.task_id || '',
        session_id: prefill.session_id !== undefined ? prefill.session_id : prefill.trace_id || prefill.task_id ? '' : selected,
      },
    });
  },
  closeDiagnostics: () => set({ diagnosticsDialog: null }),

  runDiagnostics: async (query) => {
    const clean: DiagnosticsQuery = {
      trace_id: String(query.trace_id || '').trim(),
      task_id: String(query.task_id || '').trim(),
      session_id: String(query.session_id || '').trim(),
    };
    if (!clean.trace_id && !clean.task_id && !clean.session_id) {
      get().toast('请至少填写 trace / task / session 之一', 'error');
      return null;
    }
    try {
      const resp = await rpc<DiagnosticsResponse>('GetDiagnostics', { ...clean });
      if (!get().sessionActive) return null;
      set({ lastDiagnostics: resp, lastDiagnosticsQuery: clean });
      return resp;
    } catch (err) {
      get().toast(`诊断失败：${errorMessage(err)}`, 'error');
      return null;
    }
  },

  openLeaseDialog: (mode, sessionId, defaultLockMode = 'LEASE_MODE_EXCLUSIVE_MUTATE') => {
    const sid = sessionId || get().selectedSessionId;
    if (mode === 'acquire' && !sid) {
      get().toast('请先选择会话', 'error');
      return;
    }
    set({ leaseDialog: { mode, sessionId: sid, defaultLockMode } });
  },
  closeLeaseDialog: () => set({ leaseDialog: null }),

  openPreview: (preview) => set({ preview }),
  closeHashDialog: () => set({ hashDialog: null }),

  // --- domain actions -------------------------------------------------------

  submitTask: async (input) => {
    if (!input.sessionId) throw new Error('未选择会话');
    if (!input.capabilityId) throw new Error('未选择能力');
    const lease = findActiveLease(get().leases, input.sessionId);
    let fencing = 0;
    if (lease) {
      const token = leaseTokenForActor(lease, get().operator);
      if (!token) {
        throw new Error(
          `会话被${labelFor(lease.lockMode)}租约占用（持有者 ${lease.holderId || '未知'}）；请先独占接管或释放租约`,
        );
      }
      fencing = Number(token) || 0;
    }
    const resp = await rpc<{ task: Task }>('CreateTask', {
      session_id: input.sessionId,
      capability_id: input.capabilityId,
      params_json: toBase64Utf8(JSON.stringify(input.params || {})),
      idempotency_key: randId(),
      trace_id: randId(),
      force: !!input.force,
      envelope_id: input.envelopeId || '',
      fencing_token: String(fencing),
    });
    return resp.task;
  },

  fetchTaskResult: async (taskId) => webApi<TaskResultResponse>(`/api/web/tasks/${encodeURIComponent(taskId)}/result`),

  runQuickCapability: async (sessionId, capabilityId, params = {}) => {
    if (!sessionId) {
      get().toast('请先选择会话', 'error');
      return;
    }
    try {
      const task = await get().submitTask({ sessionId, capabilityId, params });
      get().toast(`已提交 ${capabilityId}`, 'ok');
      void get().loadTasks().catch(() => {});
      if (task.state === 'TASK_STATE_PENDING_APPROVAL') {
        set({ view: 'governance', governanceTab: 'approvals' });
        get().toast('该能力需要人工审批，已前往治理页', 'info');
        void get().loadApprovals().catch(() => {});
        return;
      }
      get().openTaskDetail(task.taskId, !isTerminalTask(task.state));
    } catch (err) {
      get().toast(`提交失败：${errorMessage(err)}`, 'error');
    }
  },

  cancelTask: async (taskId) => {
    const values = await get().prompt({
      title: '取消任务',
      message: `确认取消任务 ${taskId}？已派发的任务会向植入体下发取消请求。`,
      confirmLabel: '请求取消',
      danger: true,
      fields: [
        {
          name: 'reason',
          label: '取消原因',
          type: 'text',
          value: 'operator cancelled from web workbench',
          required: false,
        },
      ],
    });
    if (!values) return;
    try {
      const resp = await rpc<{ task: Task }>('CancelTask', {
        task_id: taskId,
        reason: String(values.reason || 'operator cancelled from web workbench'),
      });
      get().toast(`任务状态：${labelFor(resp.task.state)}`, 'ok');
      await get().loadTasks();
      get().bumpTaskDetail();
    } catch (err) {
      get().toast(`取消失败：${errorMessage(err)}`, 'error');
    }
  },

  cancelSessionTasks: async (sessionId, cascade) => {
    const ok = await get().confirm({
      title: cascade ? '级联取消任务' : '取消会话任务',
      message: `确认${cascade ? '级联取消该会话及全部 P2P 后代的活动任务' : '取消该会话的活动任务'}？`,
      confirmLabel: '取消任务',
      danger: true,
    });
    if (!ok) return;
    try {
      const resp = await rpc<{ tasks?: Task[] }>('CancelSessionTasks', {
        session_id: sessionId,
        reason: 'operator cancelled from web workbench',
        cascade: !!cascade,
      });
      get().toast(`已请求取消 ${resp.tasks ? resp.tasks.length : 0} 个任务`, 'ok');
      await get().loadTasks();
      await get().loadSessions();
    } catch (err) {
      get().toast(`取消失败：${errorMessage(err)}`, 'error');
    }
  },

  closeSession: async (sessionId) => {
    const ok = await get().confirm({
      title: '关闭会话',
      message: `确认关闭会话 ${sessionId}？该操作会终止会话并释放其租约。`,
      confirmLabel: '关闭会话',
      danger: true,
    });
    if (!ok) return;
    try {
      await rpc('CloseSession', { session_id: sessionId });
      get().toast('会话已关闭', 'ok');
      await get().loadSessions();
      await get().loadLeases();
    } catch (err) {
      get().toast(`关闭失败：${errorMessage(err)}`, 'error');
    }
  },

  revokeImplantForSession: async (session) => {
    if (!session.implantUuid) {
      get().toast('该会话缺少植入体标识', 'error');
      return;
    }
    const ok = await get().confirm({
      title: '吊销植入体',
      message: `确认吊销植入体 ${session.implantUuid}？这会立即断开该植入体的全部会话，且无法恢复。`,
      confirmLabel: '吊销植入体',
      danger: true,
    });
    if (!ok) return;
    try {
      await rpc('RevokeImplant', { implant_uuid: session.implantUuid });
      get().toast('植入体已吊销', 'ok');
      await get().loadSessions();
      await get().loadLeases();
    } catch (err) {
      get().toast(`吊销失败：${errorMessage(err)}`, 'error');
    }
  },

  setSessionHeartbeatPolicy: async (sessionId, policy) => {
    try {
      await rpc('SetSessionHeartbeatPolicy', {
        session_id: sessionId,
        sleep_sec: policy.sleepSec,
        jitter_pct: policy.jitterPct,
        work_window: policy.workWindow,
        long_tail_pct: policy.longTailPct ?? 0,
      });
      await get().loadSessions();
      get().toast(
        policy.sleepSec > 0
          ? `心跳策略已下发：休眠 ${policy.sleepSec}s · 抖动 ${policy.jitterPct}%${
              policy.longTailPct ? ` · 长尾 +${policy.longTailPct}%` : ''
            }`
          : '心跳策略已清除，植入体将恢复编译期配置',
        'ok',
      );
      return true;
    } catch (err) {
      get().toast(`心跳策略设置失败：${errorMessage(err)}`, 'error');
      return false;
    }
  },

  setSessionTrafficPolicy: async (sessionId, policy) => {
    try {
      await rpc('SetSessionTrafficPolicy', {
        session_id: sessionId,
        blob_kbps: policy.blobKbps,
        tasks_per_min: policy.tasksPerMin,
      });
      await get().loadSessions();
      const cleared = policy.blobKbps === 0 && policy.tasksPerMin === 0;
      get().toast(
        cleared
          ? '速率策略已清除，植入体将恢复不限速'
          : `速率策略已下发：Blob/OOB 上限 ${policy.blobKbps || '不限'} KiB/s · 任务启动上限 ${
              policy.tasksPerMin || '不限'
            } 次/分`,
        'ok',
      );
      return true;
    } catch (err) {
      get().toast(`速率策略设置失败：${errorMessage(err)}`, 'error');
      return false;
    }
  },

  acquireLease: async (input) => {
    try {
      await rpc('AcquireLease', {
        session_id: input.sessionId,
        lock_mode: input.lockMode,
        ttl_seconds: input.ttlSeconds,
        phase: input.phase,
      });
      await get().loadLeases();
      get().toast(`已申请租约：${labelFor(input.lockMode)}`, 'ok');
      set({ leaseDialog: null });
    } catch (err) {
      get().toast(`接管失败：${errorMessage(err)}`, 'error');
    }
  },

  renewLease: async (sessionId, ttlSeconds) => {
    const lease = findActiveLease(get().leases, sessionId);
    if (!lease) {
      get().toast('该会话没有活动租约', 'error');
      return;
    }
    const token = leaseTokenForActor(lease, get().operator);
    if (!token) {
      get().toast('当前操作员不是该租约持有者，无法续期', 'error');
      return;
    }
    let ttl = ttlSeconds;
    if (ttl === undefined) {
      const values = await get().prompt({
        title: '续期租约',
        message: `会话 ${sessionId} · ${labelFor(lease.lockMode)} · 当前令牌 ${token}`,
        confirmLabel: '续期',
        fields: [
          { name: 'ttl_seconds', label: '新增有效期（秒）', type: 'number', value: 600, min: 10, max: 86400, required: true },
        ],
      });
      if (!values) return;
      ttl = Number(values.ttl_seconds) || 600;
    }
    try {
      const resp = await rpc<{ lease?: SessionLease }>('RenewLease', {
        session_id: sessionId,
        fencing_token: String(token),
        ttl_seconds: ttl,
      });
      await get().loadLeases();
      get().toast(`租约已续期，令牌 ${resp.lease?.fencingToken ?? token}`, 'ok');
    } catch (err) {
      get().toast(`续期失败：${errorMessage(err)}`, 'error');
    }
  },

  releaseLease: async (sessionId) => {
    const lease = findActiveLease(get().leases, sessionId);
    if (!lease) {
      get().toast('该会话没有活动租约', 'error');
      return;
    }
    const token = leaseTokenForActor(lease, get().operator);
    if (!token) {
      get().toast('当前操作员不是该租约持有者，无法释放', 'error');
      return;
    }
    const ok = await get().confirm({
      title: '释放租约',
      message: `确认释放会话 ${sessionId} 的${labelFor(lease.lockMode)}租约（令牌 ${token}）？`,
      confirmLabel: '释放',
      danger: true,
    });
    if (!ok) return;
    try {
      await rpc('ReleaseLease', { session_id: sessionId, fencing_token: String(token) });
      await get().loadLeases();
      get().toast('租约已释放', 'ok');
    } catch (err) {
      get().toast(`释放失败：${errorMessage(err)}`, 'error');
    }
  },

  downloadBuild: async (build) => {
    const fallback = build.goos === 'windows' && !/\.exe$/i.test(build.name) ? `${build.name}.exe` : build.name;
    try {
      await downloadAuthenticated(`/api/web/builds/${encodeURIComponent(build.buildId)}/download`, fallback || 'payload.bin');
    } catch (err) {
      get().toast(`下载失败：${errorMessage(err)}`, 'error');
    }
  },

  runFootprintCleanup: async (footprint) => {
    if (!footprint.sessionId || !footprint.cleanupCapabilityId) {
      get().toast('足迹缺少会话或清理能力信息', 'error');
      return;
    }
    const parsed = parseMaybeJson(footprint.cleanupParamsJson);
    const params = parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : {};
    try {
      const task = await get().submitTask({
        sessionId: footprint.sessionId,
        capabilityId: footprint.cleanupCapabilityId,
        params,
        force: true,
      });
      get().toast(`清理任务已创建：${labelFor(task.state)}`, 'ok');
      await get().loadTasks();
      if (task.state === 'TASK_STATE_PENDING_APPROVAL') {
        set({ view: 'governance', governanceTab: 'approvals' });
        return;
      }
      get().openTaskDetail(task.taskId, !isTerminalTask(task.state));
    } catch (err) {
      get().toast(`清理任务创建失败：${errorMessage(err)}`, 'error');
    }
  },

  openArtifact: async (artifactId) => {
    set({ view: 'vault', vaultTab: 'artifact', vaultArtifactId: artifactId });
    await get().fetchArtifact(artifactId);
  },

  fetchArtifact: async (artifactId) => {
    const id = String(artifactId || '').trim();
    if (!id) {
      set({ vaultArtifactError: '请输入产物 ID' });
      return;
    }
    try {
      const resp = await rpc<{ artifactId?: string; mimeType?: string; sizeBytes?: string | number; data?: string }>(
        'GetArtifact',
        { artifact_id: id },
      );
      const bytes = fromBase64Bytes(resp.data);
      const previousMode = get().vaultArtifact?.mode || 'text';
      set({
        vaultArtifactId: id,
        vaultArtifact: {
          id,
          raw: bytes,
          mime: resp.mimeType || '',
          size: Number(resp.sizeBytes || bytes.length),
          mode: looksBinary(bytes) && previousMode === 'text' ? 'hex' : previousMode,
        },
        vaultArtifactError: '',
      });
    } catch (err) {
      set({ vaultArtifact: null, vaultArtifactError: errorMessage(err) });
    }
  },

  toggleArtifactMode: () => {
    const current = get().vaultArtifact;
    if (!current) {
      get().toast('请先获取产物', 'error');
      return;
    }
    set({ vaultArtifact: { ...current, mode: current.mode === 'hex' ? 'text' : 'hex' } });
  },

  downloadArtifact: () => {
    const current = get().vaultArtifact;
    if (!current) {
      get().toast('请先获取产物', 'error');
      return;
    }
    const name = `${(current.id || 'artifact').slice(0, 16)}.bin`;
    const blob = new Blob([current.raw as unknown as BlobPart], { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = name;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  },

  decideApproval: async (taskId, approve) => {
    const values = await get().prompt({
      title: approve ? '批准任务' : '驳回任务',
      message: `任务 ${taskId}。${approve ? '批准后任务将进入排队/派发流程。' : '驳回后任务不会派发。'}`,
      confirmLabel: approve ? '批准' : '驳回',
      danger: !approve,
      fields: [
        {
          name: 'reason',
          label: '原因',
          type: 'textarea',
          value: approve ? '通过 Web 批准' : '通过 Web 驳回',
          required: true,
        },
      ],
    });
    if (!values) return;
    try {
      const resp = await rpc<{ task: Task }>('DecideApproval', {
        task_id: taskId,
        approve,
        reason: String(values.reason || (approve ? '通过 Web 批准' : '通过 Web 驳回')),
      });
      get().toast(`任务 ${taskId} → ${labelFor(resp.task.state)}`, 'ok');
      await Promise.all([get().loadApprovals(), get().loadTasks()]);
      get().bumpTaskDetail();
    } catch (err) {
      get().toast(errorMessage(err), 'error');
    }
  },

  revokeEnvelope: async (envelopeId) => {
    const values = await get().prompt({
      title: '撤销战术包络',
      message: `确认撤销包络 ${envelopeId}？撤销后该包络不再覆盖高噪声/审批要求。`,
      confirmLabel: '撤销',
      danger: true,
      fields: [{ name: 'reason', label: '撤销原因', type: 'text', value: '通过 Web 撤销', required: true }],
    });
    if (!values) return;
    try {
      await rpc('RevokeEnvelope', { envelope_id: envelopeId, reason: String(values.reason || '通过 Web 撤销') });
      await get().loadEnvelopes();
      get().toast('包络已撤销', 'ok');
    } catch (err) {
      get().toast(errorMessage(err), 'error');
    }
  },

  // --- console --------------------------------------------------------------

  consoleAppend: (sessionId, entry) => {
    const id = ++consoleSeq;
    set((s) => {
      const list = s.consoleBySession[sessionId] || [];
      const next = [...list, { ...entry, id }].slice(-500);
      return { consoleBySession: { ...s.consoleBySession, [sessionId]: next } };
    });
  },

  consoleClear: (sessionId) => {
    set((s) => ({ consoleBySession: { ...s.consoleBySession, [sessionId]: [] } }));
  },

  // --- files ----------------------------------------------------------------
  // File-browser state is kept per session (`fileStates[sessionId]`) so the
  // side-by-side split can browse two sessions at once and switching tabs
  // keeps each session's directory.

  browseFiles: async (sessionId, path) => {
    const state = get();
    const session = state.sessions.find((s) => s.sessionId === sessionId);
    if (!session) {
      get().toast('请先选择会话', 'error');
      return;
    }
    if (fileStateOf(state.fileStates, sessionId).busy) {
      get().toast('文件任务正在进行中', 'info');
      return;
    }
    const target = String(path || '.').trim() || '.';
    set((s) => ({
      fileStates: patchFileState(s.fileStates, sessionId, { busy: true, status: `正在读取 ${target} …`, statusError: false }),
    }));
    try {
      const task = await createTaskAndWait({
        sessionId,
        capabilityId: 'linux.ls',
        params: { path: target },
        timeoutMs: 30000,
      });
      const resp = await get().fetchTaskResult(task.taskId);
      const result = (resp.result || {}) as { path?: string; entries?: FileEntry[]; truncated?: boolean };
      const resolvedPath = result.path || target;
      const entries = sortFileEntries(result.entries || []);
      set((s) => ({
        fileStates: patchFileState(s.fileStates, sessionId, {
          sessionId,
          path: resolvedPath,
          entries,
          busy: false,
          status: `${resolvedPath} · ${entries.length} 项${result.truncated ? '（结果已截断）' : ''}`,
          statusError: false,
        }),
      }));
    } catch (err) {
      set((s) => ({
        fileStates: patchFileState(s.fileStates, sessionId, {
          busy: false,
          status: `读取目录失败：${errorMessage(err)}`,
          statusError: true,
        }),
      }));
    }
  },

  previewRemoteFile: async (sessionId, remotePath, name) => {
    const state = get();
    if (fileStateOf(state.fileStates, sessionId).busy) {
      get().toast('文件任务正在进行中', 'info');
      return;
    }
    set((s) => ({
      fileStates: patchFileState(s.fileStates, sessionId, {
        busy: true,
        status: `读取预览：${remotePath} …`,
        statusError: false,
      }),
    }));
    try {
      const task = await createTaskAndWait({
        sessionId,
        capabilityId: 'linux.cat',
        params: { path: remotePath, max_bytes: 65536 },
        timeoutMs: 60000,
      });
      const resp = await get().fetchTaskResult(task.taskId);
      const result = (resp.result || {}) as { data?: string; size?: number | string; path?: string; truncated?: boolean };
      const bytes = fromBase64Bytes(result.data);
      const totalSize = Number(result.size || bytes.length);
      set((s) => ({
        preview: {
          sessionId,
          remotePath,
          name,
          path: result.path || remotePath,
          bytes,
          totalSize,
          truncated: !!result.truncated || bytes.length < totalSize,
          mode: looksBinary(bytes) ? 'hex' : 'text',
        },
        fileStates: patchFileState(s.fileStates, sessionId, { busy: false, status: `预览：${remotePath}`, statusError: false }),
      }));
    } catch (err) {
      set((s) => ({
        fileStates: patchFileState(s.fileStates, sessionId, {
          busy: false,
          status: `预览失败：${errorMessage(err)}`,
          statusError: true,
        }),
      }));
      get().toast(`预览失败：${errorMessage(err)}`, 'error');
    }
  },

  downloadRemoteFile: async (sessionId, remotePath, name, size) => {
    const state = get();
    if (fileStateOf(state.fileStates, sessionId).busy) {
      get().toast('文件任务正在进行中', 'info');
      return;
    }
    const chunkSize = 256 * 1024;
    const maxBytes = 64 * 1024 * 1024;
    const declaredSize = Number(size) || 0;
    if (declaredSize > maxBytes) {
      set((s) => ({
        fileStates: patchFileState(s.fileStates, sessionId, {
          status: `文件过大（${formatBytesLocal(declaredSize)}），当前 Web 下载上限 ${formatBytesLocal(maxBytes)}`,
          statusError: true,
        }),
      }));
      return;
    }
    set((s) => ({
      fileStates: patchFileState(s.fileStates, sessionId, {
        busy: true,
        status: `准备下载 ${name} …`,
        statusError: false,
      }),
    }));
    try {
      let total = declaredSize;
      let offset = 0;
      let chunks = Math.max(1, Math.ceil(total / chunkSize));
      const parts: Uint8Array[] = [];
      for (let i = 0; i < chunks; i += 1) {
        set((s) => ({
          fileStates: patchFileState(s.fileStates, sessionId, {
            status: `下载 ${name}：${formatBytesLocal(offset)} / ${formatBytesLocal(total)}`,
          }),
        }));
        const task = await createTaskAndWait({
          sessionId,
          capabilityId: 'linux.cat',
          params: { path: remotePath, offset, max_bytes: chunkSize },
          timeoutMs: 120000,
        });
        const resp = await get().fetchTaskResult(task.taskId);
        const result = (resp.result || {}) as { data?: string; size?: number | string };
        const data = fromBase64Bytes(result.data);
        total = Number(result.size) || total;
        chunks = Math.max(1, Math.ceil(total / chunkSize));
        if (data.length) parts.push(data);
        offset += data.length;
        if (!data.length && offset < total) throw new Error('目标返回空分片，文件可能已发生变化');
      }
      const blob = new Blob(parts as unknown as BlobPart[], { type: 'application/octet-stream' });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = name;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
      set((s) => ({
        fileStates: patchFileState(s.fileStates, sessionId, {
          busy: false,
          status: `下载完成：${name}（${formatBytesLocal(blob.size)}）`,
          statusError: false,
        }),
      }));
    } catch (err) {
      set((s) => ({
        fileStates: patchFileState(s.fileStates, sessionId, {
          busy: false,
          status: `下载失败：${errorMessage(err)}`,
          statusError: true,
        }),
      }));
    }
  },

  deleteRemoteFile: async (sessionId, remotePath) => {
    const state = get();
    if (fileStateOf(state.fileStates, sessionId).busy) {
      get().toast('文件任务正在进行中', 'info');
      return;
    }
    const ok = await get().confirm({
      title: '删除远端文件',
      message: `确认删除 ${remotePath}？\n\n该操作会使用人工 --force 并登记清理足迹。`,
      confirmLabel: '删除',
      danger: true,
    });
    if (!ok) return;
    set((s) => ({
      fileStates: patchFileState(s.fileStates, sessionId, {
        busy: true,
        status: `正在删除 ${remotePath} …`,
        statusError: false,
      }),
    }));
    let deleted = false;
    try {
      await createTaskAndWait({
        sessionId,
        capabilityId: 'linux.rm',
        params: { path: remotePath },
        force: true,
        timeoutMs: 60000,
      });
      deleted = true;
      set((s) => ({
        fileStates: patchFileState(s.fileStates, sessionId, {
          busy: false,
          status: `已删除：${remotePath}`,
          statusError: false,
        }),
      }));
    } catch (err) {
      set((s) => ({
        fileStates: patchFileState(s.fileStates, sessionId, {
          busy: false,
          status: `删除失败：${errorMessage(err)}`,
          statusError: true,
        }),
      }));
    }
    if (deleted) {
      const currentPath = fileStateOf(get().fileStates, sessionId).path || '.';
      await get().browseFiles(sessionId, currentPath);
      void get().loadFootprints().catch(() => {});
      void get().loadTasks().catch(() => {});
    }
  },

  uploadFileToDir: async (sessionId, file) => {
    const state = get();
    if (fileStateOf(state.fileStates, sessionId).busy) {
      get().toast('文件任务正在进行中', 'info');
      return;
    }
    const maxBytes = 32 * 1024 * 1024;
    if (file.size > maxBytes) {
      set((s) => ({
        fileStates: patchFileState(s.fileStates, sessionId, {
          status: `文件过大（${formatBytesLocal(file.size)}），当前 Web 上传上限 ${formatBytesLocal(maxBytes)}`,
          statusError: true,
        }),
      }));
      return;
    }
    const basePath = fileStateOf(state.fileStates, sessionId).path || '.';
    const remotePath = joinPathLocal(basePath, file.name);
    const ok = await get().confirm({
      title: '上传文件',
      message: `上传 ${file.name} 到 ${remotePath}？\n\n上传属于高噪写操作，将使用人工 --force 直接写入并生成清理足迹。`,
      confirmLabel: '上传',
    });
    if (!ok) return;
    set((s) => ({
      fileStates: patchFileState(s.fileStates, sessionId, {
        busy: true,
        status: `准备上传 ${file.name} …`,
        statusError: false,
      }),
    }));
    const chunkSize = 128 * 1024;
    const totalChunks = Math.max(1, Math.ceil(file.size / chunkSize));
    let uploaded = false;
    try {
      for (let i = 0; i < totalChunks; i += 1) {
        const offset = i * chunkSize;
        const buffer = await file.slice(offset, Math.min(file.size, offset + chunkSize)).arrayBuffer();
        set((s) => ({
          fileStates: patchFileState(s.fileStates, sessionId, {
            status: `上传 ${file.name}：${formatBytesLocal(Math.min(file.size, offset + chunkSize))} / ${formatBytesLocal(file.size)}`,
          }),
        }));
        await createTaskAndWait({
          sessionId,
          capabilityId: 'linux.upload_chunk',
          params: {
            path: remotePath,
            offset,
            data_base64: base64FromBytes(new Uint8Array(buffer)),
            truncate: offset === 0,
          },
          force: true,
          timeoutMs: 120000,
        });
      }
      uploaded = true;
      set((s) => ({
        fileStates: patchFileState(s.fileStates, sessionId, {
          busy: false,
          status: `上传完成：${remotePath}`,
          statusError: false,
        }),
      }));
    } catch (err) {
      set((s) => ({
        fileStates: patchFileState(s.fileStates, sessionId, {
          busy: false,
          status: `上传失败：${errorMessage(err)}`,
          statusError: true,
        }),
      }));
    }
    if (uploaded) {
      await get().browseFiles(sessionId, basePath);
      void get().loadFootprints().catch(() => {});
    }
  },

  hashRemoteFile: async (sessionId, remotePath) => {
    const state = get();
    if (fileStateOf(state.fileStates, sessionId).busy) {
      get().toast('文件任务正在进行中', 'info');
      return;
    }
    set((s) => ({
      fileStates: patchFileState(s.fileStates, sessionId, {
        busy: true,
        status: `计算 SHA-256：${remotePath} …`,
        statusError: false,
      }),
    }));
    try {
      const task = await createTaskAndWait({
        sessionId,
        capabilityId: 'linux.hash',
        params: { path: remotePath },
        timeoutMs: 120000,
      });
      const resp = await get().fetchTaskResult(task.taskId);
      const result = (resp.result || {}) as { path?: string; sizeBytes?: number | string; sha256?: string };
      set((s) => ({
        hashDialog: {
          path: result.path || remotePath,
          sizeBytes: Number(result.sizeBytes || 0),
          sha256: String(result.sha256 || ''),
        },
        fileStates: patchFileState(s.fileStates, sessionId, {
          busy: false,
          status: `SHA-256 计算完成：${remotePath}`,
          statusError: false,
        }),
      }));
    } catch (err) {
      set((s) => ({
        fileStates: patchFileState(s.fileStates, sessionId, {
          busy: false,
          status: `哈希失败：${errorMessage(err)}`,
          statusError: true,
        }),
      }));
      get().toast(`哈希失败：${errorMessage(err)}`, 'error');
    }
  },
}));

// Small local helpers avoiding extra imports in the store's hot paths.
function formatBytesLocal(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / 1024 / 1024).toFixed(1)} MiB`;
}

function base64FromBytes(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

function joinPathLocal(base: string, name: string): string {
  const b = String(base || '.').trim() || '.';
  if (b === '.') return name;
  const windows = b.includes('\\') || /^[A-Za-z]:/.test(b);
  const sep = windows ? '\\' : '/';
  if (/^[A-Za-z]:$/.test(b)) return b + sep + name;
  if (b.endsWith('\\') || b.endsWith('/')) return b + name;
  return b + sep + name;
}

export function selectedSessionOf(state: AppState): SessionSummary | null {
  return state.sessions.find((s) => s.sessionId === state.selectedSessionId) || null;
}

export function sessionHostOf(sessions: SessionSummary[], sessionId: string | undefined): string {
  if (!sessionId) return '-';
  const s = sessions.find((x) => x.sessionId === sessionId);
  return s ? s.hostname || sessionId.slice(-8) : sessionId.slice(-8);
}

export function findSessionByRef(sessions: SessionSummary[], ref: string): SessionSummary | null {
  const value = String(ref || '').trim().toLowerCase();
  if (!value) return null;
  const exact = sessions.find((s) => s.sessionId.toLowerCase() === value);
  if (exact) return exact;
  const host = sessions.find((s) => String(s.hostname || '').toLowerCase() === value);
  if (host) return host;
  const matches = sessions.filter(
    (s) =>
      s.sessionId.toLowerCase().startsWith(value) ||
      String(s.hostname || '').toLowerCase().includes(value),
  );
  if (matches.length === 1) return matches[0];
  if (matches.length > 1) throw new Error(`匹配到 ${matches.length} 个会话，请输入更完整的会话 ID 或主机名`);
  return null;
}

export function newConsoleHistory(): string[] {
  const stored = loadStoredJSON<string[]>('cs_console_history', []);
  return Array.isArray(stored) ? stored.filter((x) => typeof x === 'string') : [];
}

export function saveConsoleHistory(history: string[]): void {
  storeJSON('cs_console_history', history.slice(-200));
}
