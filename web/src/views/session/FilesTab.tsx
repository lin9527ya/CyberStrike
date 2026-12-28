import { useEffect, useMemo, useRef, useState } from 'react';
import type { SessionSummary } from '../../api/types';
import {
  IconChevronLeft,
  IconChevronRight,
  IconDownload,
  IconFile,
  IconFolder,
  IconHash,
  IconRefresh,
  IconSearch,
  IconTrash,
  IconUpload,
} from '../../components/Icon';
import { DataTable, EmptyState } from '../../components/ui';
import { fileBreadcrumbParts, fmtBytes, fmtTime, joinRemotePath, parentRemotePath } from '../../lib/format';
import { useAppStore, type FileEntry } from '../../store';

const EMPTY_ENTRIES: FileEntry[] = [];

export function FilesTab({ session }: { session: SessionSummary }) {
  const fileState = useAppStore((s) => s.fileState);
  const [filter, setFilter] = useState('');
  const [sort, setSort] = useState<'name' | 'size' | 'time'>('name');
  const [pathInput, setPathInput] = useState('.');
  const uploadRef = useRef<HTMLInputElement | null>(null);

  const isCurrent = fileState.sessionId === session.sessionId;
  const entries = isCurrent ? fileState.entries : EMPTY_ENTRIES;
  const currentPath = isCurrent ? fileState.path : '.';
  const busy = fileState.busy;

  useEffect(() => {
    const st = useAppStore.getState().fileState;
    if (st.busy) return;
    if (st.sessionId !== session.sessionId) {
      void useAppStore.getState().browseFiles(session.sessionId, '.');
    }
  }, [session.sessionId]);

  useEffect(() => {
    setPathInput(currentPath || '.');
  }, [currentPath, isCurrent]);

  const visible = useMemo(() => {
    const q = filter.trim().toLowerCase();
    const list = entries.filter((e) => !q || String(e.name || '').toLowerCase().includes(q));
    return list.slice().sort((a, b) => {
      if (!!a.isDir !== !!b.isDir) return a.isDir ? -1 : 1;
      if (sort === 'size') {
        const diff = Number(b.size || 0) - Number(a.size || 0);
        return diff !== 0 ? diff : String(a.name).localeCompare(String(b.name));
      }
      if (sort === 'time') {
        const ta = new Date(a.modifiedAt || 0).getTime() || 0;
        const tb = new Date(b.modifiedAt || 0).getTime() || 0;
        return tb !== ta ? tb - ta : String(a.name).localeCompare(String(b.name));
      }
      return String(a.name).localeCompare(String(b.name));
    });
  }, [entries, filter, sort]);

  const crumbs = useMemo(() => fileBreadcrumbParts(currentPath || '.'), [currentPath]);
  const store = useAppStore.getState();

  const browse = (path: string) => {
    void useAppStore.getState().browseFiles(session.sessionId, path);
  };

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex-none space-y-2.5 border-b border-line px-4 py-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex min-w-0 flex-1 items-center gap-0.5 overflow-x-auto text-[12.5px]" id="file-breadcrumb">
            {crumbs.map((part, i) => {
              const last = i === crumbs.length - 1;
              return (
                <span key={`${part.path}-${i}`} className="inline-flex flex-none items-center">
                  {i > 0 ? <IconChevronRight size={12} className="mx-0.5 text-muted" /> : null}
                  {last ? (
                    <span className="font-medium text-text">{part.label}</span>
                  ) : (
                    <button
                      type="button"
                      className="rounded px-1 py-0.5 text-muted hover:bg-hover hover:text-text"
                      onClick={() => browse(part.path)}
                    >
                      {part.label}
                    </button>
                  )}
                </span>
              );
            })}
          </div>
          <div className="flex flex-none items-center gap-1.5">
            <button
              type="button"
              className="btn btn-sm"
              title="返回上一级"
              disabled={busy}
              onClick={() => browse(parentRemotePath(currentPath || '.'))}
            >
              <IconChevronLeft size={13} />
              上一级
            </button>
            <button type="button" className="btn btn-sm" disabled={busy} onClick={() => browse(currentPath || '.')}>
              <IconRefresh size={13} />
              刷新
            </button>
            <button type="button" className="btn btn-sm" disabled={busy} onClick={() => uploadRef.current?.click()}>
              <IconUpload size={13} />
              上传
            </button>
            <input
              ref={uploadRef}
              id="file-upload"
              type="file"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files && e.target.files[0];
                e.target.value = '';
                if (file) void useAppStore.getState().uploadFileToDir(session.sessionId, file);
              }}
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <form
            className="flex min-w-0 flex-1 items-center gap-1.5"
            onSubmit={(e) => {
              e.preventDefault();
              browse(pathInput || '.');
            }}
          >
            <input
              id="file-path"
              className="input !h-8 min-w-[160px] flex-1 font-mono !text-[12px]"
              value={pathInput}
              onChange={(e) => setPathInput(e.target.value)}
              placeholder="远端路径，例如 /etc 或 C:\Windows"
            />
            <button type="submit" className="btn btn-sm" disabled={busy}>
              前往
            </button>
          </form>
          <div className="relative">
            <IconSearch size={13} className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-muted" />
            <input
              id="file-filter"
              className="input !h-8 !w-40 !pl-7 !text-[12px]"
              placeholder="过滤文件"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            />
          </div>
          <select
            id="file-sort"
            className="select !h-8 !w-auto !py-1 !text-[12px]"
            value={sort}
            onChange={(e) => setSort(e.target.value as 'name' | 'size' | 'time')}
          >
            <option value="name">按名称</option>
            <option value="size">按大小</option>
            <option value="time">按时间</option>
          </select>
        </div>

        <div className={`min-h-[18px] text-[12px] ${fileState.statusError ? 'text-bad' : 'text-muted'}`}>
          {busy ? (
            <span className="inline-flex items-center gap-1.5">
              <span className="h-3 w-3 animate-spin rounded-full border border-line border-t-accent" />
              {fileState.status || '处理中…'}
            </span>
          ) : (
            fileState.status || `${currentPath} · ${entries.length} 项`
          )}
        </div>
      </div>

      <div className="min-h-0 flex-1 overflow-auto px-4 py-3">
        {!isCurrent && !busy && entries.length === 0 && fileState.status ? (
          <EmptyState title="正在切换会话文件视图" hint={fileState.status} />
        ) : (
          <div className="card overflow-hidden">
            <DataTable<FileEntry>
              columns={[
                {
                  label: '名称',
                  render: (e) => (
                    <button
                      type="button"
                      className="flex min-w-0 items-center gap-2 text-left hover:text-accent disabled:cursor-default"
                      disabled={busy}
                      onClick={() => {
                        if (e.isDir) browse(joinRemotePath(currentPath || '.', e.name));
                        else void store.previewRemoteFile(session.sessionId, joinRemotePath(currentPath || '.', e.name), e.name);
                      }}
                    >
                      {e.isDir ? (
                        <IconFolder size={15} className="flex-none text-accent" />
                      ) : (
                        <IconFile size={15} className="flex-none text-muted" />
                      )}
                      <span className="truncate">{e.name}</span>
                    </button>
                  ),
                },
                { label: '大小', render: (e) => <span className="font-mono text-[12px] text-muted">{e.isDir ? '—' : fmtBytes(Number(e.size) || 0)}</span> },
                { label: '修改时间', render: (e) => <span className="text-[12px] text-muted">{fmtTime(e.modifiedAt)}</span> },
                {
                  label: '操作',
                  headerClassName: 'text-right',
                  className: 'text-right',
                  render: (e) => {
                    const remotePath = joinRemotePath(currentPath || '.', e.name);
                    return e.isDir ? (
                      <div className="flex justify-end">
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy}
                          onClick={() => browse(remotePath)}
                        >
                          打开
                        </button>
                      </div>
                    ) : (
                      <div className="flex justify-end gap-1">
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy}
                          onClick={() => void store.previewRemoteFile(session.sessionId, remotePath, e.name)}
                        >
                          预览
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy}
                          title="下载完整文件"
                          onClick={() => void store.downloadRemoteFile(session.sessionId, remotePath, e.name, Number(e.size) || 0)}
                        >
                          <IconDownload size={13} />
                          下载
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy}
                          title="计算 SHA-256"
                          onClick={() => void store.hashRemoteFile(session.sessionId, remotePath)}
                        >
                          <IconHash size={13} />
                          哈希
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          disabled={busy}
                          onClick={() => void store.deleteRemoteFile(session.sessionId, remotePath)}
                        >
                          <IconTrash size={13} />
                          删除
                        </button>
                      </div>
                    );
                  },
                },
              ]}
              rows={visible}
              rowKey={(e) => e.name}
              empty={
                busy ? (
                  '正在读取目录…'
                ) : entries.length === 0 ? (
                  <EmptyState
                    title="目录为空"
                    hint="点击「刷新」重新读取当前目录；也可以在上方输入路径后按「前往」。"
                  />
                ) : (
                  '当前过滤条件下没有文件'
                )
              }
            />
          </div>
        )}
      </div>
    </div>
  );
}
