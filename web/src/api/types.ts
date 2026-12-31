// JSON shapes exchanged with the Connect-compatible unary endpoint and the
// operator Web API. Field names follow protojson (lowerCamelCase); 64-bit
// integers arrive as strings and timestamps as RFC 3339 strings.

export interface Project {
  projectId: string;
  name?: string;
  description?: string;
  color?: string;
  status?: string;
  implicit?: boolean;
  teamId?: string;
  createdBy?: string;
  createdAt?: string | number;
  updatedAt?: string | number;
}

export interface Listener {
  listenerId: string;
  name: string;
  kind?: string;
  url: string;
  vrfId: string;
  allowedCidrs?: string[];
  status?: string;
  preferOob?: boolean;
  createdAt?: string;
}

export interface SessionSummary {
  sessionId: string;
  implantUuid?: string;
  listenerId?: string;
  vrfId?: string;
  hostEntityId?: string;
  hostname?: string;
  username?: string;
  osBuild?: string;
  arch?: string;
  ips?: string[];
  state?: string;
  sleepSec?: number;
  jitterPct?: number;
  lastSeenAt?: string;
  createdAt?: string;
  parentSessionId?: string;
  heartbeatPolicy?: { sleepSec?: number; jitterPct?: number; workWindow?: string; longTailPct?: number };
  heartbeatPolicyGeneration?: number;
  keyEpoch?: number;
  trafficPolicy?: TrafficPolicy;
  trafficPolicyGeneration?: number;
}

export interface TrafficPolicy {
  blobKbps?: number;
  tasksPerMin?: number;
}

export interface TargetRateLock {
  lockKey: string;
  activeHolderId?: string;
  windowStartAt?: string | number;
  windowReqCount?: number;
  maxReqPerWindow?: number;
  expiresAt?: string | number;
  windowSeconds?: number;
}

export interface PolicyAlternative {
  capabilityId?: string;
  version?: string;
  noiseTier?: number;
  edrRating?: string;
  why?: string;
}

export interface PolicyVerdict {
  verdict?: string;
  matchedRuleId?: string;
  track?: string;
  policyVersion?: string;
  roeVersion?: string;
  reason?: string;
  evidenceJson?: string;
  suggestedAlternatives?: PolicyAlternative[];
  humanForceAllowed?: boolean;
  canEscalateToHitl?: boolean;
}

export interface Task {
  taskId: string;
  idempotencyKey?: string;
  sessionId?: string;
  targetEntityId?: string;
  actor?: { actorId?: string; kind?: string };
  actorPriority?: number;
  fencingToken?: string | number;
  capabilityId?: string;
  capabilityVersion?: string;
  deliverySemantics?: string;
  params?: string;
  paramsType?: string;
  state?: string;
  errorCode?: string;
  errorDetail?: string;
  resultArtifactId?: string;
  deadline?: string;
  version?: string | number;
  createdAt?: string;
  updatedAt?: string;
  traceId?: string;
  approvalId?: string;
  envelopeId?: string;
  resultPayload?: string;
  resultPayloadType?: string;
  policyVerdict?: PolicyVerdict;
}

export interface TaskTransition {
  transitionId?: string;
  taskId?: string;
  fromState?: string;
  toState?: string;
  reason?: string;
  actorId?: string;
  traceId?: string;
  occurredAt?: string;
}

export interface CapabilityInfo {
  id: string;
  version?: string;
  summary?: string;
  paramsSchemaJson?: string;
  noiseTier?: number;
  delivery?: string;
  manifestJson?: string;
}

export interface EventRecord {
  seq: string;
  eventId?: string;
  topic?: string;
  aggregateType?: string;
  aggregateId?: string;
  traceId?: string;
  occurredAt?: string;
  payloadJson?: string;
}

export interface PayloadRecord {
  payloadId: string;
  implantUuid?: string;
  listenerId?: string;
  name?: string;
  sha256?: string;
  buildSpecJson?: string;
  killDate?: string;
  createdAt?: string;
  version?: number;
  parentPayloadId?: string;
  origin?: string;
  sizeBytes?: string | number;
}

export interface FootprintRecord {
  footprintId: string;
  sessionId?: string;
  hostEntityId?: string;
  taskId?: string;
  kind?: string;
  target?: string;
  cleanupCapabilityId?: string;
  cleanupParamsJson?: string;
  status?: string;
  createdAt?: string;
  cleanedAt?: string;
}

export interface Approval {
  approvalId?: string;
  taskId: string;
  sessionId?: string;
  capabilityId?: string;
  state?: string;
  requestedBy?: string;
  requestedAt?: string;
  decidedBy?: string;
  decidedAt?: string;
  reason?: string;
}

export interface TacticalEnvelope {
  envelopeId: string;
  issuedBy?: string;
  vrfId?: string;
  targetEntityIds?: string[];
  targetCidrs?: string[];
  capabilityIds?: string[];
  intentTags?: string[];
  maxNoiseTier?: number;
  riskBudget?: number;
  riskSpent?: number;
  roeVersion?: string;
  policyVersion?: string;
  status?: string;
  reason?: string;
  issuedAt?: string;
  expiresAt?: string;
}

export interface LeaseHolder {
  holderId?: string;
  holderPriority?: number;
  fencingToken?: string | number;
  leasePhase?: string;
  holderKind?: string;
  expiresAt?: string;
  updatedAt?: string;
  boundTaskId?: string;
}

export interface SessionLease {
  sessionId: string;
  lockMode?: string;
  holderId?: string;
  holderPriority?: number;
  fencingToken?: string | number;
  leasePhase?: string;
  boundTaskId?: string;
  expiresAt?: string;
  updatedAt?: string;
  holderKind?: string;
  holders?: LeaseHolder[];
}

export interface EdgeNode {
  edgeId: string;
  name?: string;
  host?: string;
  status?: string;
  certSerial?: string;
  certNotAfter?: string;
  createdAt?: string;
  revokedAt?: string;
  lastSeenAt?: string;
  telemetryJson?: string;
}

export interface ShapingProfile {
  profileId: string;
  listenerId?: string;
  version?: number;
  specJson?: string;
  gateKey?: string;
  updatedAt?: string;
  active?: boolean;
}

export interface ShapingRollout {
  rolloutId: string;
  listenerId?: string;
  profileId?: string;
  version?: number;
  step?: string;
  status?: string;
  canarySessionIds?: string[];
  succeededSessionIds?: string[];
  probeFailures?: number;
  maxFailures?: number;
  probeTimeoutSec?: number;
  drainTimeoutSec?: number;
  lastError?: string;
  reason?: string;
  baselineRefs?: string[];
  operatorId?: string;
  traceId?: string;
  createdAt?: string;
  updatedAt?: string;
  deadlineAt?: string;
  completedAt?: string;
  drainUntil?: string;
  drained?: boolean;
}

export interface CertificateRecord {
  serial: string;
  domain?: string;
  role?: string;
  commonName?: string;
  expiresAt?: string;
  revokedAt?: string;
  createdAt?: string;
}

export interface PolicyRuleInfo {
  id?: string;
  track?: string;
  priority?: number;
  action?: string;
  when?: string;
  reason?: string;
}

export interface PolicyRulesResponse {
  policyVersion?: string;
  policyHash?: string;
  roeVersion?: string;
  rules?: PolicyRuleInfo[];
}

export interface GraphNode {
  entityId: string;
  entityType?: string;
  vrfId?: string;
  epoch?: string | number;
  status?: string;
  roeScope?: string;
  deceptionScore?: number;
  stateDirty?: boolean;
  propsJson?: string;
  versionSeq?: string | number;
}

export interface GraphEdge {
  edgeId?: string;
  srcEntityId: string;
  dstEntityId: string;
  edgeType?: string;
  verification?: string;
  propsJson?: string;
  versionSeq?: string | number;
}

export interface WorldGraph {
  nodes?: GraphNode[];
  edges?: GraphEdge[];
  worldVersion?: string | number;
}

export interface WorldPathNode {
  entityId?: string;
  entityType?: string;
  vrfId?: string;
  deceptionScore?: number;
  stateDirty?: boolean;
}

export interface WorldPath {
  nodes?: WorldPathNode[];
  edgeTypes?: string[];
  hops?: number;
  opsecCost?: number;
}

export interface QueryAttackPathsResponse {
  vrfId?: string;
  worldVersion?: string | number;
  algorithm?: string;
  paths?: WorldPath[];
}

export interface WorldFrontierNode {
  entityId?: string;
  entityType?: string;
  vrfId?: string;
  deceptionScore?: number;
  stateDirty?: boolean;
  outgoingEdges?: number;
  incomingEdges?: number;
}

export interface QueryUnexploredFrontierResponse {
  vrfId?: string;
  worldVersion?: string | number;
  frontier?: WorldFrontierNode[];
}

export interface TraceResponse {
  traceId?: string;
  tasks?: Task[];
  transitions?: TaskTransition[];
  events?: EventRecord[];
}

export interface DiagnosticFinding {
  layer?: string;
  status?: string;
  detail?: string;
  evidence?: Record<string, string>;
}

export interface DiagnosticEvent {
  seq: string;
  topic?: string;
  aggregateType?: string;
  aggregateId?: string;
  traceId?: string;
  occurredAtMs?: string | number;
  payloadJson?: string;
}

export interface DiagnosticAudit {
  auditId?: string;
  traceId?: string;
  actorKind?: string;
  actorId?: string;
  action?: string;
  targetType?: string;
  targetId?: string;
  detailJson?: string;
  createdAtMs?: string | number;
}

export interface DiagnosticsResponse {
  generatedAt?: string;
  query?: string;
  probableLayer?: string;
  summary?: string;
  findings?: DiagnosticFinding[];
  tasks?: Task[];
  transitions?: TaskTransition[];
  events?: DiagnosticEvent[];
  audit?: DiagnosticAudit[];
  leases?: SessionLease[];
  footprints?: FootprintRecord[];
  sessions?: SessionSummary[];
}

export interface ServerInfo {
  serverId?: string;
  serverPublicKey?: string;
  version?: string;
  serverTime?: string;
  envelopeEncrypted?: boolean;
  edgeBackhaulAddr?: string;
  adminMtlsAddr?: string;
}

export interface WebBuildInfo {
  enabled: boolean;
  reason?: string;
  goos?: string[];
  goarch?: string[];
  timeoutSeconds?: number;
}

export interface WebBuild {
  buildId: string;
  payloadId?: string;
  implantUuid?: string;
  listenerId?: string;
  name: string;
  goos?: string;
  goarch?: string;
  ghost?: boolean;
  sha256?: string;
  sizeBytes?: number;
  createdAt?: string;
  downloadUrl?: string;
}

export interface ArtifactResponse {
  artifactId?: string;
  mimeType?: string;
  sizeBytes?: string | number;
  data?: string;
}

export interface TaskResultResponse {
  taskId?: string;
  type?: string;
  result?: unknown;
}

export interface CredentialsResponse {
  certificatePem?: string;
  privateKeyPem?: string;
  caPem?: string;
}

export interface EdgeCreateResponse extends CredentialsResponse {
  node?: EdgeNode;
  backhaulAddr?: string;
}

export interface IssueCertResponse extends CredentialsResponse {
  serial?: string;
  expiresAt?: string;
}

export interface WebSessionResponse {
  authenticated?: boolean;
  mode?: string;
  name?: string;
  role?: string;
  serial?: string;
  projects?: string[];
}

export interface OperatorAccount {
  operatorId: string;
  name: string;
  role: string;
  projects?: string[];
  status?: string;
  createdBy?: string;
  createdAt?: string | number;
  updatedAt?: string | number;
}

export interface Team {
  teamId: string;
  name: string;
  description?: string;
  status?: string;
  createdBy?: string;
  createdAt?: string | number;
  updatedAt?: string | number;
  memberCount?: number;
  projectCount?: number;
  callerRole?: string;
}

export interface TeamMember {
  teamId: string;
  operatorId: string;
  operatorName?: string;
  teamRole: string;
  addedBy?: string;
  addedAt?: string | number;
}

export interface TeamInvite {
  inviteId: string;
  teamId: string;
  operatorId: string;
  operatorName?: string;
  teamRole: string;
  expiresAt?: string | number;
  createdBy?: string;
  createdAt?: string | number;
  acceptedAt?: string | number;
  revokedAt?: string | number;
}

export interface ServerKeySlotInfo {
  epoch?: number;
  publicKey?: string;
  status?: string;
  announcedAt?: string;
  retireAfter?: string;
}

export interface ServerKeyStatusResponse {
  slots?: ServerKeySlotInfo[];
  sessionsCurrent?: number;
  sessionsPrevious?: number;
  coldRootConfigured?: boolean;
}

export interface EndpointCandidate {
  uri: string;
  transport?: string;
  priority: number;
}
