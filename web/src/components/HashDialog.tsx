import { fmtBytes } from '../lib/format';
import { useAppStore } from '../store';
import { CopyButton, KeyValue, Modal } from './ui';

export function HashDialog() {
  const hash = useAppStore((s) => s.hashDialog);
  const close = () => useAppStore.getState().closeHashDialog();
  if (!hash) return null;
  return (
    <Modal
      title="文件 SHA-256"
      subtitle={hash.path}
      onClose={close}
      footer={
        <>
          <CopyButton text={hash.sha256} label="复制 SHA-256" />
          <button type="button" className="btn" onClick={close}>
            关闭
          </button>
        </>
      }
    >
      <KeyValue
        items={[
          ['路径', hash.path],
          ['大小', fmtBytes(hash.sizeBytes)],
          ['SHA-256', <code className="break-all font-mono text-[12px]">{hash.sha256}</code>],
        ]}
      />
    </Modal>
  );
}
