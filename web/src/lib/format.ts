import type { SessionLease } from '../api/types';

export const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

export function randId(): string {
  if (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function') {
    return crypto.randomUUID();
  }
  return `${Date.now()}-${Math.random().toString(16).slice(2)}`;
}

export function toBase64Utf8(value: string): string {
  const bytes = new TextEncoder().encode(String(value));
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

export function fromBase64Bytes(value: string | undefined | null): Uint8Array {
  const binary = atob(value || '');
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function fromBase64Utf8(value: string | undefined | null): string {
  if (!value) return '';
  try {
    return new TextDecoder('utf-8', { fatal: false }).decode(fromBase64Bytes(value));
  } catch {
    return String(value);
  }
}

export function saveBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

export function fmtTime(ts: string | number | undefined | null): string {
  if (!ts) return '-';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  return d.toLocaleString('zh-CN', { hour12: false });
}

export function fmtAgo(ts: string | number | undefined | null): string {
  if (!ts) return '-';
  const d = new Date(ts);
  if (Number.isNaN(d.getTime())) return String(ts);
  const diff = Date.now() - d.getTime();
  if (diff < 0) return fmtTime(ts);
  if (diff < 60000) return `${Math.max(1, Math.round(diff / 1000))} 秒前`;
  if (diff < 3600000) return `${Math.round(diff / 60000)} 分钟前`;
  if (diff < 86400000) return `${Math.round(diff / 3600000)} 小时前`;
  return `${Math.round(diff / 86400000)} 天前`;
}

export function fmtBytes(n: number | string | undefined | null): string {
  const value = Number(n || 0);
  if (!Number.isFinite(value)) return '0 B';
  if (value < 1024) return `${value} B`;
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`;
  if (value < 1024 * 1024 * 1024) return `${(value / 1024 / 1024).toFixed(1)} MiB`;
  return `${(value / 1024 / 1024 / 1024).toFixed(2)} GiB`;
}

export function shortId(id: string | undefined | null, n = 8): string {
  const s = String(id || '');
  return s.length > n ? `${s.slice(0, n)}…` : s;
}

export async function copyText(text: string, okMessage = '已复制'): Promise<boolean> {
  const value = String(text ?? '');
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(value);
      return true;
    }
  } catch {
    // fall through to execCommand
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = value;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    ta.remove();
    return ok;
  } catch {
    return false;
  }
}

// Kept for callers that only need the success label.
export function copyLabelMessage(message = '已复制'): string {
  return message;
}

export function loadStoredJSON<T>(key: string, fallback: T): T {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return fallback;
    const value = JSON.parse(raw) as T;
    return value === null || value === undefined ? fallback : value;
  } catch {
    return fallback;
  }
}

export function storeJSON(key: string, value: unknown): void {
  try {
    localStorage.setItem(key, JSON.stringify(value));
  } catch {
    // storage unavailable (private mode); ignore
  }
}

export function bytesToHexDump(bytes: Uint8Array, limit = 4096): string {
  const out: string[] = [];
  const end = Math.min(bytes.length, limit);
  for (let i = 0; i < end; i += 16) {
    const chunk = bytes.subarray(i, Math.min(end, i + 16));
    const hex = Array.from(chunk, (b) => b.toString(16).padStart(2, '0')).join(' ').padEnd(47, ' ');
    const ascii = Array.from(chunk, (b) => (b >= 32 && b < 127 ? String.fromCharCode(b) : '.')).join('');
    out.push(`${i.toString(16).padStart(8, '0')}  ${hex}  ${ascii}`);
  }
  if (bytes.length > limit) out.push(`… (${bytes.length - limit} 字节未显示)`);
  return out.join('\n');
}

export function looksBinary(bytes: Uint8Array): boolean {
  const n = Math.min(bytes.length, 512);
  if (n === 0) return false;
  let control = 0;
  for (let i = 0; i < n; i += 1) {
    const b = bytes[i];
    if (b === 0) return true;
    if (b < 9 || (b > 13 && b < 32)) control += 1;
  }
  return control / n > 0.1;
}

export function parseMaybeJson(text: string | undefined | null): unknown {
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

export function prettyMaybeJson(text: string | undefined | null): string {
  try {
    return JSON.stringify(JSON.parse(String(text ?? '')), null, 2);
  } catch {
    return String(text ?? '');
  }
}

export function localDateTimeValue(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

export function joinRemotePath(base: string, name: string): string {
  const b = String(base || '.').trim() || '.';
  if (b === '.') return name;
  const windows = b.includes('\\') || /^[A-Za-z]:/.test(b);
  const sep = windows ? '\\' : '/';
  if (/^[A-Za-z]:$/.test(b)) return b + sep + name;
  if (b.endsWith('\\') || b.endsWith('/')) return b + name;
  return b + sep + name;
}

export function parentRemotePath(value: string): string {
  const p = String(value || '.').trim() || '.';
  if (p === '.' || p === '/' || /^[A-Za-z]:[\\/]?$/.test(p)) return p === '.' ? '.' : p;
  const trimmed = p.replace(/[\\/]+$/, '');
  const idx = Math.max(trimmed.lastIndexOf('\\'), trimmed.lastIndexOf('/'));
  if (idx < 0) return '.';
  if (idx === 0) return '/';
  const parent = trimmed.slice(0, idx);
  if (/^[A-Za-z]:$/.test(parent)) return parent + (p.includes('\\') ? '\\' : '/');
  return parent || '.';
}

export interface PathCrumb {
  label: string;
  path: string;
}

export function fileBreadcrumbParts(p: string): PathCrumb[] {
  const raw = String(p || '.').trim() || '.';
  if (raw === '.') return [{ label: '.', path: '.' }];
  if (/^[A-Za-z]:[\\/]?$/.test(raw)) {
    const drive = raw.replace(/\//g, '\\');
    return [{ label: drive, path: drive }];
  }
  const windows = raw.includes('\\') || /^[A-Za-z]:/.test(raw);
  if (windows) {
    const norm = raw.replace(/\//g, '\\');
    const driveMatch = /^([A-Za-z]:)\\?/.exec(norm);
    if (driveMatch) {
      const out: PathCrumb[] = [{ label: `${driveMatch[1]}\\`, path: `${driveMatch[1]}\\` }];
      let cur = `${driveMatch[1]}\\`;
      for (const seg of norm.slice(driveMatch[0].length).split('\\').filter(Boolean)) {
        cur = cur.endsWith('\\') ? cur + seg : `${cur}\\${seg}`;
        out.push({ label: seg, path: cur });
      }
      return out;
    }
    const out: PathCrumb[] = [{ label: '\\', path: '\\' }];
    let cur = '\\';
    for (const seg of norm.split('\\').filter(Boolean)) {
      cur = cur.endsWith('\\') ? cur + seg : `${cur}\\${seg}`;
      out.push({ label: seg, path: cur });
    }
    return out;
  }
  const absolute = raw.startsWith('/');
  const out: PathCrumb[] = absolute ? [{ label: '/', path: '/' }] : [{ label: '.', path: '.' }];
  let cur = absolute ? '/' : '.';
  for (const seg of raw.split('/').filter(Boolean)) {
    if (cur === '.') cur = seg;
    else if (cur === '/') cur = `/${seg}`;
    else cur = `${cur}/${seg}`;
    out.push({ label: seg, path: cur });
  }
  return out;
}

export function leaseTokenForActor(lease: SessionLease | null | undefined, operator: string): string {
  if (!lease) return '';
  if (lease.lockMode === 'LEASE_MODE_EXCLUSIVE_MUTATE' && lease.holderId === operator) {
    return String(lease.fencingToken ?? '');
  }
  if (lease.lockMode === 'LEASE_MODE_SHARED_READ') {
    const holder = (lease.holders || []).find((h) => h.holderId === operator);
    if (holder) return String(holder.fencingToken ?? '');
  }
  return '';
}

export function findActiveLease(leases: SessionLease[], sessionId: string): SessionLease | null {
  return leases.find((l) => l.sessionId === sessionId && l.lockMode && l.lockMode !== 'LEASE_MODE_FREE') || null;
}
