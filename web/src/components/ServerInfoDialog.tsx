import { fmtTime } from '../lib/format';
import { useAppStore } from '../store';
import { KeyValue, Modal } from './ui';

export function ServerInfoDialog() {
  const open = useAppStore((s) => s.serverInfoOpen);
  const info = useAppStore((s) => s.serverInfo);
  const close = () => useAppStore.getState().setServerInfoOpen(false);
  if (!open) return null;
  return (
    <Modal
      title="服务器信息"
      subtitle={info ? `Server ID ${info.serverId || '-'}` : undefined}
      onClose={close}
      footer={
        <button type="button" className="btn" onClick={close}>
          关闭
        </button>
      }
    >
      {info ? (
        <KeyValue
          items={[
            ['版本', info.version || '-'],
            ['Server ID', <code className="break-all font-mono text-[12px]">{info.serverId || '-'}</code>],
            ['信封加密', info.envelopeEncrypted ? '已启用' : '未启用'],
            ['mTLS 管理端', <code className="font-mono text-[12px]">{info.adminMtlsAddr || '-'}</code>],
            ['边缘回源', <code className="font-mono text-[12px]">{info.edgeBackhaulAddr || '-'}</code>],
            ['服务器时间', fmtTime(info.serverTime)],
          ]}
        />
      ) : (
        <div className="text-[12.5px] text-muted">服务器信息尚未加载。</div>
      )}
    </Modal>
  );
}
