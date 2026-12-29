import { shortId } from '../lib/format';
import { graphNodeLabel, graphNodeProps, sessionForGraphNode } from '../lib/graph';
import { labelFor } from '../lib/labels';
import { useAppStore } from '../store';
import { Badge, CopyButton, KeyValue, StateBadge } from './ui';

/** Right-inspector body for a world-model entity selected on the graph. */
export function EntityInspector({ entityId }: { entityId: string }) {
  const graph = useAppStore((s) => s.graph);
  const sessions = useAppStore((s) => s.sessions);
  const allNodes = graph.nodes || [];
  const allEdges = graph.edges || [];
  const node = allNodes.find((n) => n.entityId === entityId) || null;

  if (!node) {
    return (
      <div className="p-4 text-[12.5px] leading-5 text-muted">
        实体 <code className="break-all font-mono text-[11.5px]">{entityId}</code>{' '}
        不在当前世界模型图谱中（可能已切换 VRF 过滤，或该实体已变更）。
      </div>
    );
  }

  const nodeById = new Map(allNodes.map((n) => [n.entityId, n]));
  const props = graphNodeProps(node);
  const related = allEdges.filter((e) => e.srcEntityId === node.entityId || e.dstEntityId === node.entityId);
  const session = sessionForGraphNode(node, sessions);

  return (
    <div className="space-y-3.5 p-4">
      <div>
        <div className="font-medium">{graphNodeLabel(node)}</div>
        <div className="mt-0.5 flex items-center gap-1">
          <code className="break-all font-mono text-[11px] text-muted">{node.entityId}</code>
          <CopyButton text={node.entityId} title="复制实体 ID" />
        </div>
      </div>

      <KeyValue
        className="!grid-cols-[70px_1fr] !gap-x-2 !gap-y-1.5 !text-[12px]"
        items={[
          ['类型', labelFor(node.entityType || '')],
          ['VRF', node.vrfId || '-'],
          ['状态', node.status || '-'],
          ['RoE', node.roeScope ? <StateBadge value={node.roeScope} /> : '-'],
          ['诱骗分', String(node.deceptionScore ?? 0)],
          ['脏状态', node.stateDirty ? <Badge tone="warn">StateDirty</Badge> : '否'],
          ['版本', String(node.versionSeq ?? '-')],
        ]}
      />

      {Object.keys(props).length ? (
        <div>
          <div className="mb-1 text-[11.5px] font-semibold text-muted">属性（目标侧观测文本，仅作数据展示）</div>
          <pre className="code-pre max-h-56 !p-2 !text-[11px]">{JSON.stringify(props, null, 2)}</pre>
        </div>
      ) : null}

      <div>
        <div className="mb-1 text-[11.5px] font-semibold text-muted">关系（{related.length}）</div>
        {related.length === 0 ? (
          <span className="text-[12px] text-muted">无</span>
        ) : (
          <div className="space-y-1">
            {related.slice(0, 60).map((e, i) => {
              const outgoing = e.srcEntityId === node.entityId;
              const otherId = outgoing ? e.dstEntityId : e.srcEntityId;
              const other = nodeById.get(otherId);
              return (
                <div key={e.edgeId || i} className="flex items-center gap-1.5 text-[11.5px]">
                  <span className="flex-none text-muted">
                    {labelFor(e.edgeType || '')} {outgoing ? '→' : '←'}
                  </span>
                  <button
                    type="button"
                    className="min-w-0 truncate text-left font-mono text-accent hover:underline"
                    title={otherId}
                    onClick={() => useAppStore.getState().openEntity(otherId)}
                  >
                    {other ? graphNodeLabel(other) : shortId(otherId, 16)}
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {session ? (
        <div className="flex flex-wrap gap-1.5">
          <button
            type="button"
            className="btn btn-primary btn-sm"
            onClick={() => {
              const store = useAppStore.getState();
              store.setView('sessions');
              store.openSessionTab(session.sessionId, 'console');
            }}
          >
            打开会话控制台
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              const store = useAppStore.getState();
              store.setView('sessions');
              store.openSessionTab(session.sessionId, 'files');
            }}
          >
            文件浏览
          </button>
        </div>
      ) : null}
    </div>
  );
}
