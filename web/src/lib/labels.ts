export const TERMINAL_TASK_RE =
  /TASK_STATE_(COMMITTED|REJECTED|CANCELLED|INVALIDATED|EXPIRED|FAILED|UNCERTAIN|COMPLETED_AFTER_CANCEL)/;

export type Tone = 'neutral' | 'ok' | 'warn' | 'bad' | 'accent';

const ZH_LABELS: Record<string, string> = {
  // session / lease / generic lifecycle
  ONLINE: '在线',
  SUSPENDED_OFFLINE: '离线挂起',
  CLOSED: '已关闭',
  // task states
  CREATED: '已创建',
  POLICY_EVAL: '策略评估',
  PENDING_APPROVAL: '待审批',
  QUEUED: '排队中',
  DISPATCHED: '已派发',
  RUNNING: '执行中',
  RESULT_RECEIVED: '已收到结果',
  NORMALIZED: '已归一化',
  COMMITTED: '已完成',
  REJECTED_POLICY: '策略拒绝',
  REJECTED_HUMAN: '人工驳回',
  INVALIDATED_STALE: '已失效',
  CANCELLED_LOCAL: '本地取消',
  EXPIRED_TTL: '已过期',
  PROBING_TARGET: '探测目标状态',
  UNCERTAIN_MANUAL_CHECK: '待人工确认',
  CANCEL_REQUESTED: '取消请求中',
  CANCELLED_ON_TARGET: '目标已取消',
  COMPLETED_AFTER_CANCEL: '取消后完成',
  FAILED: '失败',
  CANCELLED_PREEMPTED: '被抢占取消',
  UNCERTAIN_SESSION_LOST: '会话失联（结果未知）',
  // policy
  UNSPECIFIED: '未指定',
  ALLOW: '允许',
  DENY: '拒绝',
  ALLOW_WITH_WARNING: '允许（警告）',
  REQUIRE_HITL: '需人工审批',
  HARD_DENY: '硬拒绝',
  DENY_WITH_ALTERNATIVE: '拒绝并提供替代',
  CONTRACT: '契约检查',
  ROE: 'RoE 硬约束',
  OPSEC: 'OPSEC 风险',
  VELOCITY: '速率限制',
  AT_MOST_ONCE: '至多一次',
  AT_LEAST_ONCE: '至少一次',
  HUMAN: '人类',
  AI_AGENT: 'AI 代理',
  SERVICE: '服务',
  // RoE / deception
  IN_SCOPE: '范围内',
  OUT_OF_SCOPE: '范围外',
  DO_NOT_TOUCH: '禁止触碰',
  // leases
  FREE: '空闲',
  SHARED_READ: '共享读',
  EXCLUSIVE_MUTATE: '独占写',
  IDLE: '空闲',
  THINKING: '思考中',
  AWAITING_TASK: '等待任务',
  HUMAN_CLAIM: '人工接管',
  // teams / accounts
  owner: '所有者',
  admin: '管理员',
  member: '成员',
  DISABLED: '已禁用',
  ARCHIVED: '已归档',
  PENDING_INVITE: '待接受',
  // approvals / envelopes / footprints
  ACTIVE: '生效中',
  PENDING: '待处理',
  APPROVED: '已批准',
  REJECTED: '已驳回',
  INVALIDATED: '已失效',
  CANCELLED: '已取消',
  REVOKED: '已撤销',
  EXPIRED: '已过期',
  PENDING_CLEANUP: '待清理',
  CLEANED: '已清理',
  // entities
  ENTITY_STATUS_ACTIVE: '活跃',
  ENTITY_STATUS_SUPERSEDED_BY_MERGE: '已合并替代',
  ENTITY_STATUS_SUPERSEDED_BY_SPLIT: '已拆分替代',
  HOST: '主机',
  SESSION: '会话',
  IDENTITY: '身份',
  ENDPOINT: '端点',
  PROCESS: '进程',
  SECRET: '凭据',
  ARTIFACT: '产物',
  FOOTPRINT: '足迹',
  GROUP: '分组',
  NETWORK_NAMESPACE: '网络命名空间',
  BUSINESS_ASSET: '业务资产',
  SECURITY_CONTROL: '安全控制',
  DECEPTION_SIGNAL: '诱捕信号',
  // graph edges
  EXPOSES: '暴露端点',
  CONTROLS: '控制',
  RUNS_ON: '运行于',
  MEMBER_OF: '归属',
  HOSTS_APP: '承载应用',
  P2P_CHILD_OF: 'P2P 父子',
  EVIDENCED_BY: '证据支撑',
  CAN_REACH: '可达',
  VALID_ACCESS: '有效凭据',
  PRIV_ESCALATION_EDGE: '提权路径',
  NOT_SAME_AS: '非同一实体',
  MAY_BE_SAME_AS: '疑似同位',
  // diagnostics
  OK: '正常',
  WARN: '警告',
  INFO: '提示',
  BLOCKED: '阻断',
};

export function labelFor(value: unknown): string {
  const raw = String(value ?? '').trim();
  if (!raw) return '-';
  if (ZH_LABELS[raw]) return ZH_LABELS[raw];
  const short = raw
    .replace(/^TASK_STATE_/, '')
    .replace(/^SESSION_STATE_/, '')
    .replace(/^LEASE_MODE_/, '')
    .replace(/^LEASE_PHASE_/, '')
    .replace(/^POLICY_VERDICT_KIND_/, '')
    .replace(/^POLICY_TRACK_/, '')
    .replace(/^DELIVERY_SEMANTICS_/, '')
    .replace(/^ACTOR_KIND_/, '')
    .replace(/^ENTITY_TYPE_/, '')
    .replace(/^ENTITY_STATUS_/, '')
    .replace(/^EDGE_TYPE_/, '');
  return ZH_LABELS[short] || raw;
}

export function stateTone(value: unknown): Tone {
  const v = String(value || '').toUpperCase();
  if (
    v.includes('REJECT') ||
    v.includes('HARD_DENY') ||
    v.includes('DENY') ||
    v.includes('CANCEL') ||
    v.includes('INVALID') ||
    v.includes('UNCERTAIN') ||
    v.includes('FAILED') ||
    v.includes('REVOKED') ||
    v === 'BLOCKED' ||
    v === 'CLOSED'
  ) {
    return 'bad';
  }
  if (
    v.includes('PENDING') ||
    v.includes('HITL') ||
    v.includes('REQUIRE') ||
    v.includes('WARN') ||
    v.includes('SUSPENDED') ||
    v.includes('SUPERSEDED') ||
    v.includes('OFFLINE')
  ) {
    return 'warn';
  }
  if (
    v.includes('COMMIT') ||
    v.includes('ALLOW') ||
    v.includes('ONLINE') ||
    v.includes('ACTIVE') ||
    v.includes('APPROVED') ||
    v.includes('CLEANED') ||
    v === 'OK' ||
    v.includes('EXCLUSIVE') ||
    v.includes('SHARED')
  ) {
    return 'ok';
  }
  if (v.includes('RUNNING') || v.includes('DISPATCHED') || v.includes('QUEUED') || v.includes('THINKING')) {
    return 'accent';
  }
  return 'neutral';
}

export type TaskStateGroup = 'active' | 'pending' | 'done' | 'failed';

export function taskStateGroup(stateName: string | undefined): TaskStateGroup {
  const s = String(stateName || '');
  if (s === 'TASK_STATE_PENDING_APPROVAL') return 'pending';
  if (TERMINAL_TASK_RE.test(s)) return /TASK_STATE_COMMITTED/.test(s) ? 'done' : 'failed';
  return 'active';
}

export function isTerminalTask(stateName: string | undefined): boolean {
  return TERMINAL_TASK_RE.test(stateName || '');
}

const resultTypeLabels: Record<string, string> = {
  'cyberstrike.v1.WhoamiResult': '身份',
  'cyberstrike.v1.HostnameResult': '主机名',
  'cyberstrike.v1.ProcessListResult': '进程列表',
  'cyberstrike.v1.DirectoryListingResult': '目录列表',
  'cyberstrike.v1.FileContentResult': '文件内容',
  'cyberstrike.v1.FileUploadResult': '文件上传',
  'cyberstrike.v1.FileDeleteResult': '文件删除',
  'cyberstrike.v1.FileStatResult': '文件属性',
  'cyberstrike.v1.BofResult': 'BOF 输出',
  'cyberstrike.v1.P2PListenResult': 'P2P 监听',
  'cyberstrike.v1.NetstatResult': '网络连接',
  'cyberstrike.v1.LocalUsersResult': '本地账户',
  'cyberstrike.v1.EnvResult': '环境变量',
  'cyberstrike.v1.SysInfoResult': '系统信息',
  'cyberstrike.v1.FileHashResult': '文件哈希',
  'cyberstrike.v1.ExecResult': '进程执行',
  'google.protobuf.Struct': '结构化结果',
};

export function resultTypeLabel(type: string | undefined): string {
  const t = String(type || '');
  return resultTypeLabels[t] || t || '结果';
}
