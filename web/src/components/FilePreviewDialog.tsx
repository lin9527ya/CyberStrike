import { bytesToHexDump } from '../lib/format';
import { useAppStore } from '../store';
import { CopyButton, Modal } from './ui';

export function FilePreviewDialog() {
  const preview = useAppStore((s) => s.preview);
  const close = () => useAppStore.getState().openPreview(null);
  if (!preview) return null;
  const hex = preview.mode === 'hex';
  const body = hex
    ? bytesToHexDump(preview.bytes, 4096)
    : new TextDecoder('utf-8', { fatal: false }).decode(preview.bytes).slice(0, 20000);
  const meta = `${preview.path} · 文件大小 ${formatSize(preview.totalSize)} · 已读取 ${formatSize(preview.bytes.length)}${
    preview.truncated ? '（预览截断，可下载完整文件）' : ''
  } · ${hex ? '十六进制视图' : '文本视图'}`;

  const toggleMode = () => {
    useAppStore.getState().openPreview({ ...preview, mode: hex ? 'text' : 'hex' });
  };
  const download = () => {
    close();
    void useAppStore.getState().downloadRemoteFile(preview.sessionId, preview.remotePath, preview.name, preview.totalSize);
  };
  const hash = () => {
    close();
    void useAppStore.getState().hashRemoteFile(preview.sessionId, preview.remotePath);
  };

  return (
    <Modal
      title="文件预览"
      subtitle={preview.path}
      onClose={close}
      size="xl"
      footer={
        <>
          <button type="button" className="btn btn-sm" onClick={toggleMode}>
            切换文本/十六进制
          </button>
          <button type="button" className="btn btn-sm" onClick={download}>
            下载完整文件
          </button>
          <button type="button" className="btn btn-sm" onClick={hash}>
            计算 SHA-256
          </button>
          <CopyButton text={preview.path} label="复制路径" />
          <div className="flex-1" />
          <button type="button" className="btn" onClick={close}>
            关闭
          </button>
        </>
      }
    >
      <div className="space-y-2">
        <div className="text-xs text-muted">{meta}</div>
        <pre className="code-pre max-h-[60vh]">{body || '没有可预览的数据'}</pre>
      </div>
    </Modal>
  );
}

function formatSize(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / 1024 / 1024).toFixed(1)} MiB`;
}
