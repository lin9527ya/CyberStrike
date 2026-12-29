import type { GraphNode, SessionSummary } from '../api/types';
import { parseMaybeJson } from './format';
import { labelFor } from './labels';

type Props = Record<string, unknown>;

function asRecord(v: unknown): Props {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Props) : {};
}

function str(v: unknown): string {
  if (v === null || v === undefined) return '';
  if (typeof v === 'string') return v.trim();
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  return '';
}

function pick(...vals: unknown[]): string {
  for (const v of vals) {
    const s = str(v);
    if (s) return s;
  }
  return '';
}

/** Normalize nested protobuf Entity body and flat legacy props into one record. */
function entityBody(props: Props): Props {
  const bodyKeys = [
    'network_namespace',
    'networkNamespace',
    'host',
    'endpoint',
    'session',
    'identity',
    'secret',
    'process',
    'security_control',
    'securityControl',
    'footprint',
    'artifact',
    'group',
    'business_asset',
    'businessAsset',
    'deception_signal',
    'deceptionSignal',
  ];
  for (const k of bodyKeys) {
    const nested = asRecord(props[k]);
    if (Object.keys(nested).length > 0) return nested;
  }
  return props;
}

function endpointLabel(body: Props): string {
  const ip = pick(body.ip, body.address, body.endpoint, body.hostname, body.name);
  const port = pick(body.port);
  if (ip && port) return `${ip}:${port}`;
  return ip;
}

/** Human label for a graph node (entity type + best-known name). */
export function graphNodeLabel(n: GraphNode): string {
  const props = graphNodeProps(n);
  const body = entityBody(props);
  const host = asRecord(props.host);
  const session = asRecord(props.session);
  const identity = asRecord(props.identity);
  const process = asRecord(props.process);
  const securityControl = asRecord(props.security_control || props.securityControl);
  const secret = asRecord(props.secret);
  const artifact = asRecord(props.artifact);
  const group = asRecord(props.group);
  const businessAsset = asRecord(props.business_asset || props.businessAsset);
  const footprint = asRecord(props.footprint);
  const deception = asRecord(props.deception_signal || props.deceptionSignal);
  const endpoint = asRecord(props.endpoint);

  const name = pick(
    body.hostname,
    host.hostname,
    identity.name,
    identity.username,
    process.name,
    securityControl.product,
    endpointLabel(endpoint),
    body.ip,
    group.name,
    businessAsset.name,
    session.session_id,
    session.sessionId,
    artifact.summary,
    artifact.name,
    artifact.artifact_id,
    artifact.artifactID,
    secret.vault_ref,
    secret.vaultRef,
    secret.name,
    footprint.kind,
    footprint.footprint_id,
    deception.signal_id,
    props.hostname,
    props.name,
    props.username,
    props.address,
    props.path,
    props.label,
  );
  const base = labelFor(n.entityType || '');
  return name ? `${base}·${name}` : base;
}

export function graphNodeProps(n: GraphNode): Props {
  const parsed = parseMaybeJson(n.propsJson);
  return asRecord(parsed);
}

/** Find the live session a graph node refers to (session entity or host entity). */
export function sessionForGraphNode(n: GraphNode, sessions: SessionSummary[]): SessionSummary | null {
  const props = graphNodeProps(n);
  const body = entityBody(props);
  const session = asRecord(props.session || body);
  const host = asRecord(props.host || body);
  const type = String(n.entityType || '').toLowerCase();
  const sid = pick(
    session.session_id,
    session.sessionId,
    props.session_id,
    props.sessionId,
    type.includes('session') ? n.entityId : '',
  );
  const hostId = pick(
    session.host_entity_id,
    session.hostEntityId,
    props.host_entity_id,
    props.hostEntityId,
    host.entity_id,
    host.entityId,
  );
  return (
    sessions.find((s) => s.sessionId === sid) ||
    sessions.find((s) => s.sessionId === n.entityId) ||
    sessions.find((s) => !!s.hostEntityId && (s.hostEntityId === n.entityId || s.hostEntityId === hostId)) ||
    null
  );
}
