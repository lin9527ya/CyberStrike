import type { GraphNode, SessionSummary } from '../api/types';
import { parseMaybeJson } from './format';
import { labelFor } from './labels';

/** Human label for a graph node (entity type + best-known name). */
export function graphNodeLabel(n: GraphNode): string {
  const props = graphNodeProps(n);
  const name = props.hostname || props.name || props.username || props.address || props.path || props.label || '';
  const base = labelFor(n.entityType || '');
  return name ? `${base}·${String(name)}` : base;
}

export function graphNodeProps(n: GraphNode): Record<string, unknown> {
  const parsed = parseMaybeJson(n.propsJson);
  return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : {};
}

/** Find the live session a graph node refers to (session entity or host entity). */
export function sessionForGraphNode(n: GraphNode, sessions: SessionSummary[]): SessionSummary | null {
  const props = graphNodeProps(n);
  const type = String(n.entityType || '').toLowerCase();
  const sid = String(props.sessionId || props.session_id || (type.includes('session') ? n.entityId : ''));
  return (
    sessions.find((s) => s.sessionId === sid) ||
    sessions.find((s) => s.sessionId === n.entityId) ||
    sessions.find((s) => !!s.hostEntityId && s.hostEntityId === n.entityId) ||
    null
  );
}
