import { saveBlob } from '../lib/format';

export class ApiError extends Error {
  code: string;
  status: number;

  constructor(message: string, code: string, status: number) {
    super(message);
    this.name = 'ApiError';
    this.code = code;
    this.status = status;
  }
}

let authToken = '';

export function setAuthToken(token: string): void {
  authToken = token;
}

export function getAuthToken(): string {
  return authToken;
}

async function readJSON(resp: Response): Promise<Record<string, any>> {
  const text = await resp.text();
  if (!text) return {};
  try {
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === 'object' ? parsed : { message: text };
  } catch {
    return { message: text };
  }
}

export async function rpc<T = Record<string, any>>(
  method: string,
  body: Record<string, unknown> = {},
): Promise<T> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (authToken) headers.Authorization = `Bearer ${authToken}`;
  let resp: Response;
  try {
    resp = await fetch(`/cyberstrike.v1.ControlService/${method}`, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
    });
  } catch (err) {
    throw new ApiError(`网络错误：${(err as Error).message}`, 'network', 0);
  }
  const payload = await readJSON(resp);
  if (!resp.ok) {
    throw new ApiError(
      String(payload.message || payload.error || `HTTP ${resp.status}`),
      String(payload.code || resp.status),
      resp.status,
    );
  }
  return payload as T;
}

export async function webApi<T = Record<string, any>>(
  path: string,
  opts: { method?: string; body?: unknown; headers?: Record<string, string> } = {},
): Promise<T> {
  const headers: Record<string, string> = { ...(opts.headers || {}) };
  if (authToken) headers.Authorization = `Bearer ${authToken}`;
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
  let resp: Response;
  try {
    resp = await fetch(path, {
      method: opts.method ?? 'GET',
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
  } catch (err) {
    throw new ApiError(`网络错误：${(err as Error).message}`, 'network', 0);
  }
  const payload = await readJSON(resp);
  if (!resp.ok) {
    throw new ApiError(
      String(payload.error || payload.message || `HTTP ${resp.status}`),
      String(payload.code || resp.status),
      resp.status,
    );
  }
  return payload as T;
}

export function isUnauthenticated(err: unknown): boolean {
  const e = err as Partial<ApiError> | null | undefined;
  return !!e && (e.status === 401 || e.code === 'unauthenticated');
}

export async function downloadAuthenticated(path: string, fallbackFilename: string): Promise<void> {
  const headers: Record<string, string> = {};
  if (authToken) headers.Authorization = `Bearer ${authToken}`;
  let resp: Response;
  try {
    resp = await fetch(path, { headers });
  } catch (err) {
    throw new ApiError(`下载失败：${(err as Error).message}`, 'network', 0);
  }
  if (!resp.ok) {
    const payload = await readJSON(resp);
    throw new ApiError(String(payload.error || `HTTP ${resp.status}`), String(payload.code || resp.status), resp.status);
  }
  const blob = await resp.blob();
  let filename = fallbackFilename;
  const disposition = resp.headers.get('Content-Disposition') || '';
  const match = /filename="([^"]+)"/.exec(disposition);
  if (match) filename = match[1];
  saveBlob(blob, filename);
}

export async function webSession(): Promise<Record<string, any>> {
  const headers: Record<string, string> = {};
  if (authToken) headers.Authorization = `Bearer ${authToken}`;
  const resp = await fetch('/api/web/session', { headers });
  return readJSON(resp);
}
