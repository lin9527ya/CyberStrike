import { useState } from 'react';
import { rpc } from '../api/client';
import type { GraphNode } from '../api/types';
import { shortId } from '../lib/format';
import { graphNodeLabel, graphNodeProps, sessionForGraphNode } from '../lib/graph';
import { labelFor } from '../lib/labels';
import { useAppStore } from '../store';
import { Badge, CopyButton, KeyValue, StateBadge } from './ui';

function isSupersededNode(node: GraphNode): boolean {
  return String(node.status || '').toUpperCase().includes('SUPERSEDED');
}

function defaultAnchorType(node: GraphNode): string {
  const t = String(node.entityType || '').toUpperCase();
  if (t.includes('IDENTITY')) return 'username';
  if (t.includes('ENDPOINT')) return 'ip';
  if (t.includes('SECURITY_CONTROL')) return 'product';
  if (t.includes('HOST')) return 'hostname';
  return 'manual';
}

/** Right-inspector body for a world-model entity selected on the graph. */
export function EntityInspector({ entityId }: { entityId: string }) {
  const graph = useAppStore((s) => s.graph);
  const sessions = useAppStore((s) => s.sessions);
  const [busy, setBusy] = useState<'' | 'merge' | 'split'>('');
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
  const superseded = isSupersededNode(node);
  const activePeers = allNodes.filter(
    (n) => n.entityId !== node.entityId && !isSupersededNode(n) && (!node.vrfId || n.vrfId === node.vrfId),
  );

  const mergeInto = async () => {
    const store = useAppStore.getState();
    if (activePeers.length === 0) {
      store.toast('当前 VRF 没有其他可合并的活跃实体', 'info');
      return;
    }
    const values = await store.prompt({
      title: '合并实体',
      subtitle: `${graphNodeLabel(node)} → 目标实体`,
      message:
        `合并后源实体标记为 SUPERSEDED_BY_MERGE，出入边改挂到目标实体，源/目标 epoch 递增，` +
        `引用它们的待审批任务会在同一事务内失效。\n\n源实体：${node.entityId}（VRF ${node.vrfId || '-'}）`,
      confirmLabel: '执行合并',
      danger: true,
      wide: true,
      fields: [
        {
          name: 'target',
          label: '目标实体',
          type: 'select',
          required: true,
          value: activePeers[0].entityId,
          options: activePeers.map((p) => ({
            value: p.entityId,
            label: `${graphNodeLabel(p)} · ${shortId(p.entityId, 12)}`,
          })),
        },
        {
          name: 'reason',
          label: '原因（可选）',
          type: 'text',
          placeholder: '例如：同一主机重复发现',
          hint: '写入审计与 outbox，最多 512 字节',
        },
      ],
    });
    if (!values) return;
    const targetID = String(values.target || '').trim();
    if (!targetID) return;
    setBusy('merge');
    try {
      const resp = await rpc<{ sourceEpoch?: string | number; targetEpoch?: string | number; invalidatedApprovals?: number }>(
        'MergeEntities',
        {
          source_entity_id: node.entityId,
          target_entity_id: targetID,
          reason: String(values.reason || '').trim(),
        },
      );
      store.toast(
        `已合并到 ${shortId(targetID, 12)}；epoch ${resp.sourceEpoch ?? '?'}/${resp.targetEpoch ?? '?'}，失效审批 ${
          resp.invalidatedApprovals ?? 0
        }`,
        'ok',
      );
      await store.loadWorldGraph();
      store.openEntity(targetID);
    } catch (err) {
      store.toast(`合并失败：${(err as Error).message}`, 'error');
    } finally {
      setBusy('');
    }
  };

  const splitEntity = async () => {
    const store = useAppStore.getState();
    const values = await store.prompt({
      title: '拆分实体',
      subtitle: `从 ${graphNodeLabel(node)} 创建新实体`,
      message:
        `拆分将使用新锚点创建独立规范实体，源实体标记为 SUPERSEDED_BY_SPLIT、epoch 递增，` +
        `引用源实体的待审批任务会在同一事务内失效。\n\n源实体：${node.entityId}（VRF ${node.vrfId || '-'}）`,
      confirmLabel: '执行拆分',
      danger: true,
      wide: true,
      fields: [
        {
          name: 'entityType',
          label: '新实体类型',
          type: 'select',
          required: true,
          value: 'ENTITY_TYPE_HOST',
          options: [
            { value: 'ENTITY_TYPE_HOST', label: '主机（HOST）' },
            { value: 'ENTITY_TYPE_IDENTITY', label: '身份（IDENTITY）' },
            { value: 'ENTITY_TYPE_ENDPOINT', label: '端点（ENDPOINT）' },
            { value: 'ENTITY_TYPE_SECURITY_CONTROL', label: '安全控制（SECURITY_CONTROL）' },
          ],
        },
        {
          name: 'anchorType',
          label: '新锚点类型',
          type: 'text',
          required: true,
          value: defaultAnchorType(node),
          placeholder: 'hostname / username / ip / manual',
          hint: '锚点类型与锚点值组合必须尚未映射到任何实体',
        },
        {
          name: 'anchorValue',
          label: '新锚点值',
          type: 'text',
          required: true,
          placeholder: '新实体唯一标识值',
        },
        {
          name: 'reason',
          label: '原因（可选）',
          type: 'text',
          placeholder: '例如：误合并拆分',
          hint: '写入审计与 outbox，最多 512 字节',
        },
      ],
    });
    if (!values) return;
    const anchorType = String(values.anchorType || '').trim();
    const anchorValue = String(values.anchorValue || '').trim();
    if (!anchorType || !anchorValue) return;
    setBusy('split');
    try {
      const resp = await rpc<{ newEntityId?: string; sourceEpoch?: string | number; invalidatedApprovals?: number }>(
        'SplitEntity',
        {
          source_entity_id: node.entityId,
          new_anchor_type: anchorType,
          new_anchor_value: anchorValue,
          new_entity_type: String(values.entityType || 'ENTITY_TYPE_HOST'),
          reason: String(values.reason || '').trim(),
        },
      );
      store.toast(
        `已拆分为新实体 ${shortId(resp.newEntityId || '', 12)}；源 epoch ${resp.sourceEpoch ?? '?'}，失效审批 ${
          resp.invalidatedApprovals ?? 0
        }`,
        'ok',
      );
      await store.loadWorldGraph();
      if (resp.newEntityId) store.openEntity(resp.newEntityId);
    } catch (err) {
      store.toast(`拆分失败：${(err as Error).message}`, 'error');
    } finally {
      setBusy('');
    }
  };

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
          ['状态', <StateBadge key="status" value={node.status || 'ENTITY_STATUS_ACTIVE'} />],
          ['RoE', node.roeScope ? <StateBadge key="roe" value={node.roeScope} /> : '-'],
          ['诱骗分', String(node.deceptionScore ?? 0)],
          ['脏状态', node.stateDirty ? <Badge tone="warn">StateDirty</Badge> : '否'],
          ['版本', String(node.versionSeq ?? '-')],
        ]}
      />

      {superseded ? (
        <div className="rounded-md border border-warn/40 bg-warn-soft px-3 py-2 text-[12px] leading-5 text-warn">
          该实体已被替代（{labelFor(node.status || '')}），保留用于审计追溯；默认不再参与攻击路径与未探索前沿计算。
        </div>
      ) : (
        <div className="flex flex-wrap gap-1.5">
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy !== '' || activePeers.length === 0}
            title={activePeers.length === 0 ? '当前 VRF 没有其他活跃实体可合并' : '将本实体合并到目标实体'}
            onClick={() => void mergeInto()}
          >
            {busy === 'merge' ? '合并中…' : '合并到…'}
          </button>
          <button
            type="button"
            className="btn btn-sm"
            disabled={busy !== ''}
            title="用新锚点拆出独立实体"
            onClick={() => void splitEntity()}
          >
            {busy === 'split' ? '拆分中…' : '拆分为新实体…'}
          </button>
        </div>
      )}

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
