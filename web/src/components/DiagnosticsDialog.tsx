import { useAppStore } from '../store';
import { DiagnosticsPanel } from './DiagnosticsPanel';
import { Modal } from './ui';

export function DiagnosticsDialog() {
  const query = useAppStore((s) => s.diagnosticsDialog);
  const close = useAppStore((s) => s.closeDiagnostics);
  if (!query) return null;
  return (
    <Modal
      title="诊断中心"
      subtitle="按 trace / task / session 聚合控制面、任务、租约、事件与审计证据"
      onClose={close}
      size="xl"
      footer={
        <button type="button" className="btn" onClick={close}>
          关闭
        </button>
      }
    >
      <DiagnosticsPanel initialQuery={query} autoRun />
    </Modal>
  );
}
