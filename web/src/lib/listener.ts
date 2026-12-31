export interface ListenerProtocolMeta {
  value: string;
  label: string;
  short: string;
  kind: string;
  /** True when Teamserver itself binds the advertised socket for this scheme. */
  local: boolean;
  hint: string;
}

export const LISTENER_PROTOCOLS: readonly ListenerProtocolMeta[] = [
  {
    value: 'http',
    label: 'HTTP',
    short: 'HTTP',
    kind: 'HTTP',
    local: true,
    hint: '明文 HTTP 直连；Teamserver 绑定该端口并同时提供 /v1/handshake、/v1/poll、/v1/ws 与 DoH 路由。',
  },
  {
    value: 'https',
    label: 'HTTPS',
    short: 'HTTPS',
    kind: 'HTTPS',
    local: false,
    hint: 'HTTPS 上线地址；TLS 由边缘网关或反向代理终结，Teamserver 不直接绑定端口。',
  },
  {
    value: 'ws',
    label: 'WebSocket（WS）',
    short: 'WS',
    kind: 'WS',
    local: true,
    hint: 'WebSocket 明文直连（/v1/ws）；Teamserver 会绑定该端口。',
  },
  {
    value: 'wss',
    label: 'WebSocket TLS（WSS）',
    short: 'WSS',
    kind: 'WSS',
    local: false,
    hint: 'WebSocket over TLS（/v1/ws）；TLS 由边缘网关或反向代理终结。',
  },
  {
    value: 'tcp',
    label: 'TCP',
    short: 'TCP',
    kind: 'TCP',
    local: true,
    hint: '长度前缀原始 TCP 载体；Teamserver 会动态绑定该 TCP 端口，无需额外 --implant-tcp-addr。',
  },
  {
    value: 'dns',
    label: 'DNS 隧道（TXT）',
    short: 'DNS',
    kind: 'DNS',
    local: true,
    hint: 'DNS TXT 隧道（UDP + TCP 同端口），地址可带域名后缀，如 127.0.0.1:5353/t.example.com；Teamserver 动态绑定 UDP/TCP。',
  },
  {
    value: 'doh+http',
    label: 'DoH（明文 HTTP）',
    short: 'DoH+HTTP',
    kind: 'DOH+HTTP',
    local: true,
    hint: 'RFC 8484 DoH（/dns-query）明文实验/无 TLS 环境；Teamserver 绑定该端口。',
  },
  {
    value: 'doh',
    label: 'DoH（HTTPS / 边缘终结）',
    short: 'DoH',
    kind: 'DOH',
    local: false,
    hint: 'RFC 8484 DoH over TLS（/dns-query）；TLS 由边缘网关或反向代理终结。',
  },
];

const KIND_ALIASES: Record<string, string> = {
  'DOH+HTTP': 'doh+http',
  DOH: 'doh',
  DOHS: 'doh',
};

export function normalizeListenerProtocol(value?: string): string {
  const v = (value || '').trim().toLowerCase();
  if (v === 'dohs') return 'doh';
  if (LISTENER_PROTOCOLS.some((p) => p.value === v)) return v;
  const byKind = KIND_ALIASES[v.toUpperCase()];
  if (byKind) return byKind;
  return 'http';
}

export function listenerProtocolMeta(value?: string): ListenerProtocolMeta {
  const key = normalizeListenerProtocol(value);
  return LISTENER_PROTOCOLS.find((p) => p.value === key) || LISTENER_PROTOCOLS[0];
}

export function extractListenerScheme(value: string): string {
  const m = /^([a-z][a-z0-9+.-]*):\/\//i.exec((value || '').trim());
  return m ? m[1].toLowerCase() : '';
}

export function splitListenerURL(raw?: string): { protocol: string; address: string } {
  const trimmed = (raw || '').trim();
  const m = /^([a-z][a-z0-9+.-]*):\/\/(.*)$/i.exec(trimmed);
  if (!m) return { protocol: 'http', address: trimmed };
  const scheme = m[1].toLowerCase();
  if (LISTENER_PROTOCOLS.some((p) => p.value === scheme)) {
    return { protocol: scheme, address: m[2] };
  }
  if (scheme === 'dohs') {
    return { protocol: 'doh', address: m[2] };
  }
  return { protocol: 'http', address: trimmed };
}

export function joinListenerURL(protocol: string, address: string): string {
  return `${protocol}://${address.trim().replace(/^\/+/, '')}`;
}

export function listenerProtocolOf(listener: { kind?: string; url?: string }): ListenerProtocolMeta {
  const scheme = extractListenerScheme(listener.url || '');
  if (scheme) {
    if (scheme === 'dohs') return listenerProtocolMeta('doh');
    if (LISTENER_PROTOCOLS.some((p) => p.value === scheme)) return listenerProtocolMeta(scheme);
  }
  const kind = (listener.kind || '').trim().toUpperCase();
  if (kind) {
    if (LISTENER_PROTOCOLS.some((p) => p.kind === kind)) return listenerProtocolMeta(kind);
    if (KIND_ALIASES[kind]) return listenerProtocolMeta(KIND_ALIASES[kind]);
  }
  return listenerProtocolMeta('http');
}
