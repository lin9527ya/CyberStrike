import { setSessionReadyHook, useAppStore } from './store';
import type {
  AppState,
  GovernanceTab,
  InfraTab,
  InspectorTarget,
  ListenerTab,
  VaultTab,
  ViewKey,
  WorkbenchTab,
  WorkspaceTab,
} from './store';

/**
 * Hash-based routing for the 7-view CS/vshell workbench.
 *
 *   #/sessions/<sessionId>/<console|files|tasks|overview>?split=<id2>&wb=events|tasks
 *   #/world
 *   #/listeners/<listeners|profiles>
 *   #/payloads
 *   #/governance/<approvals|envelopes|leases|policy|access|ratelimits|arsenal|modules>
 *   #/vault/<artifact|lineage|capabilities|credentials|footprints>
 *   #/infra/<edges|certs|diagnostics|flows|ops>
 *   ?inspect=task:<id> | ?inspect=entity:<id>
 *
 * Legacy routes (#/tasks, #/events, #/events/footprints, #/infra/profiles) are
 * transparently redirected to their new canonical homes.
 */

export interface Route {
  view: ViewKey;
  listenerTab: ListenerTab;
  infraTab: InfraTab;
  governanceTab: GovernanceTab;
  vaultTab: VaultTab;
  workspaceTab: WorkspaceTab;
  workbenchTab: WorkbenchTab;
  sessionId: string;
  splitSessionId: string;
  inspector: InspectorTarget | null;
}

export interface RouteSource {
  view: ViewKey;
  selectedSessionId: string;
  splitSessionId: string;
  workspaceTab: WorkspaceTab;
  workbenchTab: WorkbenchTab;
  listenerTab: ListenerTab;
  infraTab: InfraTab;
  governanceTab: GovernanceTab;
  vaultTab: VaultTab;
  inspector: InspectorTarget | null;
}

const VIEWS: readonly ViewKey[] = ['sessions', 'world', 'listeners', 'payloads', 'governance', 'vault', 'infra'];
const WORKSPACE_TABS: readonly WorkspaceTab[] = ['console', 'terminal', 'files', 'tasks', 'overview', 'jobs'];
const LISTENER_TABS: readonly ListenerTab[] = ['listeners', 'profiles'];
const INFRA_TABS: readonly InfraTab[] = ['edges', 'certs', 'diagnostics', 'flows', 'ops'];
const GOVERNANCE_TABS: readonly GovernanceTab[] = ['approvals', 'envelopes', 'leases', 'policy', 'access', 'ratelimits', 'arsenal', 'modules'];
const VAULT_TABS: readonly VaultTab[] = ['artifact', 'lineage', 'capabilities', 'credentials', 'footprints'];

const DEFAULT_ROUTE: Route = {
  view: 'sessions',
  listenerTab: 'listeners',
  infraTab: 'edges',
  governanceTab: 'approvals',
  vaultTab: 'artifact',
  workspaceTab: 'console',
  workbenchTab: '',
  sessionId: '',
  splitSessionId: '',
  inspector: null,
};

function pick<T extends string>(value: string | undefined, allowed: readonly T[], fallback: T): T {
  return value && (allowed as readonly string[]).includes(value) ? (value as T) : fallback;
}

function safeDecode(part: string): string {
  try {
    return decodeURIComponent(part);
  } catch {
    return part;
  }
}

export function parseHash(hash: string): Route {
  const route: Route = { ...DEFAULT_ROUTE };
  const raw = String(hash || '')
    .replace(/^#/, '')
    .replace(/^\//, '');
  const [pathPart, queryPart = ''] = raw.split('?');
  const segments = pathPart.split('/').filter(Boolean).map(safeDecode);
  const head = segments[0];

  // Legacy route compatibility
  if (head === 'tasks') {
    route.view = 'sessions';
    route.workbenchTab = 'tasks';
  } else if (head === 'events') {
    if (segments[1] === 'footprints') {
      route.view = 'vault';
      route.vaultTab = 'footprints';
    } else {
      route.view = 'sessions';
      route.workbenchTab = 'events';
    }
  } else if (head === 'infra' && segments[1] === 'profiles') {
    route.view = 'listeners';
    route.listenerTab = 'profiles';
  } else {
    route.view = pick(head, VIEWS, 'sessions');
    switch (route.view) {
      case 'sessions':
        route.sessionId = segments[1] || '';
        route.workspaceTab = pick(segments[2], WORKSPACE_TABS, 'console');
        if (route.sessionId) route.workbenchTab = route.sessionId;
        break;
      case 'listeners':
        route.listenerTab = pick(segments[1], LISTENER_TABS, 'listeners');
        break;
      case 'infra':
        route.infraTab = pick(segments[1], INFRA_TABS, 'edges');
        break;
      case 'governance':
        route.governanceTab = pick(segments[1], GOVERNANCE_TABS, 'approvals');
        break;
      case 'vault':
        route.vaultTab = pick(segments[1], VAULT_TABS, 'artifact');
        break;
      default:
        break;
    }
  }

  const params = new URLSearchParams(queryPart);
  if (route.view === 'sessions') {
    route.splitSessionId = params.get('split') || '';
    const wb = params.get('wb');
    if (wb === 'events' || wb === 'tasks') route.workbenchTab = wb;
  }
  const inspect = params.get('inspect') || '';
  if (inspect) {
    const colon = inspect.indexOf(':');
    const kind = colon >= 0 ? inspect.slice(0, colon) : '';
    const id = safeDecode(colon >= 0 ? inspect.slice(colon + 1) : inspect);
    if (id && kind === 'task') route.inspector = { kind: 'task', taskId: id, watch: true };
    else if (id && kind === 'entity') route.inspector = { kind: 'entity', entityId: id };
  }
  return route;
}

export function formatRoute(s: RouteSource): string {
  let path = '';
  switch (s.view) {
    case 'sessions':
      path = s.selectedSessionId
        ? `/sessions/${encodeURIComponent(s.selectedSessionId)}/${s.workspaceTab}`
        : '/sessions';
      break;
    case 'listeners':
      path = `/listeners/${s.listenerTab}`;
      break;
    case 'infra':
      path = `/infra/${s.infraTab}`;
      break;
    case 'governance':
      path = `/governance/${s.governanceTab}`;
      break;
    case 'vault':
      path = `/vault/${s.vaultTab}`;
      break;
    default:
      path = `/${s.view}`;
  }
  const params: string[] = [];
  if (s.view === 'sessions') {
    if (s.selectedSessionId && s.splitSessionId && s.splitSessionId !== s.selectedSessionId) {
      params.push(`split=${encodeURIComponent(s.splitSessionId)}`);
    }
    if (s.workbenchTab === 'events' || s.workbenchTab === 'tasks') {
      params.push(`wb=${s.workbenchTab}`);
    }
  }
  if (s.inspector) {
    const id = s.inspector.kind === 'task' ? s.inspector.taskId : s.inspector.entityId;
    params.push(`inspect=${s.inspector.kind}:${encodeURIComponent(id)}`);
  }
  return params.length ? `${path}?${params.join('&')}` : path;
}

let started = false;
let ready = false;
let applying = false;

function applyRoute(route: Route): void {
  const state = useAppStore.getState();
  applying = true;
  try {
    const patch: Partial<AppState> = {
      view: route.view,
      listenerTab: route.listenerTab,
      infraTab: route.infraTab,
      governanceTab: route.governanceTab,
      vaultTab: route.vaultTab,
    };
    if (route.view === 'sessions') {
      patch.workspaceTab = route.workspaceTab;
      let tabs = state.sessionTabs;
      const sid =
        route.sessionId && state.sessions.some((s) => s.sessionId === route.sessionId) ? route.sessionId : '';
      if (sid) {
        patch.selectedSessionId = sid;
        patch.workspaceTabBySession = { ...state.workspaceTabBySession, [sid]: route.workspaceTab };
        if (!tabs.includes(sid)) tabs = [...tabs, sid];
        const split =
          route.splitSessionId &&
          route.splitSessionId !== sid &&
          state.sessions.some((s) => s.sessionId === route.splitSessionId)
            ? route.splitSessionId
            : '';
        if (split && !tabs.includes(split)) tabs = [...tabs, split];
        patch.splitSessionId = split;
        patch.workbenchOpen = true;
        patch.workbenchTab = route.workbenchTab === 'events' || route.workbenchTab === 'tasks' ? route.workbenchTab : sid;
      } else {
        patch.splitSessionId = '';
        patch.workbenchOpen = false;
        patch.workbenchTab = '';
      }
      patch.sessionTabs = tabs;
    }
    if (route.inspector) {
      patch.inspector = route.inspector;
      patch.lastInspector = route.inspector;
    } else {
      patch.inspector = null;
    }
    useAppStore.setState(patch);
  } finally {
    applying = false;
  }
}

function syncRoute(): void {
  if (!ready || applying) return;
  const state = useAppStore.getState();
  if (!state.sessionActive) return;
  const want = '#' + formatRoute(state);
  if (window.location.hash !== want) window.history.pushState(null, '', want);
}

function handleLocation(): void {
  if (!ready) return;
  if (!useAppStore.getState().sessionActive) return;
  applyRoute(parseHash(window.location.hash));
}

export function startRouter(): void {
  if (started) return;
  started = true;
  setSessionReadyHook(() => applyInitialRoute());
  window.addEventListener('popstate', handleLocation);
  window.addEventListener('hashchange', handleLocation);
  useAppStore.subscribe((state, prev) => {
    if (!ready || applying || !state.sessionActive) return;
    if (
      state.view === prev.view &&
      state.listenerTab === prev.listenerTab &&
      state.infraTab === prev.infraTab &&
      state.governanceTab === prev.governanceTab &&
      state.vaultTab === prev.vaultTab &&
      state.workspaceTab === prev.workspaceTab &&
      state.workbenchTab === prev.workbenchTab &&
      state.selectedSessionId === prev.selectedSessionId &&
      state.splitSessionId === prev.splitSessionId &&
      state.inspector === prev.inspector
    ) {
      return;
    }
    syncRoute();
  });
}

/** Apply the hash left in the URL once the operator session is live. */
export function applyInitialRoute(): void {
  if (!useAppStore.getState().sessionActive) return;
  applyRoute(parseHash(window.location.hash));
  ready = true;
  const normalized = '#' + formatRoute(useAppStore.getState());
  if (window.location.hash !== normalized) window.history.replaceState(null, '', normalized);
}
