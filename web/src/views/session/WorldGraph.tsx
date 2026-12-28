import { useEffect, useMemo, useRef, useState, type PointerEvent as ReactPointerEvent } from 'react';
import type { GraphEdge, GraphNode } from '../../api/types';
import { IconRefresh } from '../../components/Icon';
import { Badge, CopyButton, EmptyState, KeyValue, StateBadge } from '../../components/ui';
import { parseMaybeJson, shortId } from '../../lib/format';
import { labelFor } from '../../lib/labels';
import { useAppStore } from '../../store';

const GW = 660;
const GH = 380;

interface Pt {
  x: number;
  y: number;
}

function hashString(text: string): number {
  let h = 2166136261;
  const s = String(text || '');
  for (let i = 0; i < s.length; i += 1) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function hashPos(id: string): Pt {
  const h = hashString(id);
  const angle = ((h % 360) / 180) * Math.PI;
  const r = 70 + ((h >>> 9) % 120);
  return { x: GW / 2 + Math.cos(angle) * r, y: GH / 2 + Math.sin(angle) * r };
}

function nodeLabel(n: GraphNode): string {
  const parsed = parseMaybeJson(n.propsJson);
  const p = parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : {};
  const name = p.hostname || p.name || p.username || p.address || p.path || p.label || '';
  const base = labelFor(n.entityType || '');
  return name ? `${base}·${String(name)}` : base;
}

function runForceLayout(pos: Record<string, Pt>, nodes: GraphNode[], edges: GraphEdge[]): void {
  const n = nodes.length;
  if (n < 2) return;
  const idx = new Map(nodes.map((nd, i) => [nd.entityId, i]));
  const fx = new Float64Array(n);
  const fy = new Float64Array(n);
  for (let iter = 0; iter < 120; iter += 1) {
    fx.fill(0);
    fy.fill(0);
    for (let i = 0; i < n; i += 1) {
      const a = pos[nodes[i].entityId];
      if (!a) continue;
      for (let j = i + 1; j < n; j += 1) {
        const b = pos[nodes[j].entityId];
        if (!b) continue;
        let dx = a.x - b.x;
        let dy = a.y - b.y;
        let d2 = dx * dx + dy * dy;
        if (d2 < 1) {
          const h = hashString(`${nodes[i].entityId}:${nodes[j].entityId}`);
          dx = ((h % 100) / 100 - 0.5) * 2;
          dy = (((h >>> 8) % 100) / 100 - 0.5) * 2;
          d2 = dx * dx + dy * dy || 1;
        }
        const dist = Math.sqrt(d2);
        const f = Math.min(26, 2200 / d2) / dist;
        const ux = dx / dist;
        const uy = dy / dist;
        fx[i] += ux * f * 12;
        fy[i] += uy * f * 12;
        fx[j] -= ux * f * 12;
        fy[j] -= uy * f * 12;
      }
      fx[i] += (GW / 2 - a.x) * 0.015;
      fy[i] += (GH / 2 - a.y) * 0.015;
    }
    for (const e of edges) {
      const si = idx.get(e.srcEntityId);
      const di = idx.get(e.dstEntityId);
      if (si === undefined || di === undefined) continue;
      const a = pos[nodes[si].entityId];
      const b = pos[nodes[di].entityId];
      if (!a || !b) continue;
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const dist = Math.sqrt(dx * dx + dy * dy) || 0.01;
      const f = (dist - 78) * 0.022;
      const ux = dx / dist;
      const uy = dy / dist;
      fx[si] += ux * f;
      fy[si] += uy * f;
      fx[di] -= ux * f;
      fy[di] -= uy * f;
    }
    for (let i = 0; i < n; i += 1) {
      const nd = pos[nodes[i].entityId];
      if (!nd) continue;
      nd.x = Math.max(24, Math.min(GW - 24, nd.x + Math.max(-16, Math.min(16, fx[i]))));
      nd.y = Math.max(24, Math.min(GH - 24, nd.y + Math.max(-16, Math.min(16, fy[i]))));
    }
  }
}

export function WorldGraph() {
  const graph = useAppStore((s) => s.graph);
  const sessions = useAppStore((s) => s.sessions);
  const [typeFilter, setTypeFilter] = useState('');
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState('');
  const [pos, setPos] = useState<Record<string, Pt>>({});
  const [view, setView] = useState({ x: 0, y: 0, scale: 1 });
  const posRef = useRef<Record<string, Pt>>({});
  const viewRef = useRef(view);
  viewRef.current = view;
  const svgRef = useRef<SVGSVGElement | null>(null);
  const interactionRef = useRef<{
    mode: 'drag' | 'pan';
    id?: string;
    startSvg: Pt;
    startClient: Pt;
    orig: Pt;
    origView: { x: number; y: number; scale: number };
    moved: boolean;
  } | null>(null);

  const allNodes = useMemo(() => graph.nodes || [], [graph]);
  const allEdges = useMemo(() => graph.edges || [], [graph]);

  const types = useMemo(
    () => Array.from(new Set(allNodes.map((n) => n.entityType).filter(Boolean) as string[])).sort(),
    [allNodes],
  );

  const visibleNodes = useMemo(() => {
    const q = query.trim().toLowerCase();
    return allNodes
      .filter((n) => {
        if (typeFilter && String(n.entityType || '') !== typeFilter) return false;
        if (!q) return true;
        return `${n.entityId} ${n.entityType} ${n.propsJson || ''} ${nodeLabel(n)}`.toLowerCase().includes(q);
      })
      .slice(0, 160);
  }, [allNodes, typeFilter, query]);

  const visibleEdges = useMemo(() => {
    const ids = new Set(visibleNodes.map((n) => n.entityId));
    return allEdges.filter((e) => ids.has(e.srcEntityId) && ids.has(e.dstEntityId));
  }, [allEdges, visibleNodes]);

  const nodeKey = visibleNodes.map((n) => n.entityId).join('|');
  const edgeKey = visibleEdges.map((e) => `${e.srcEntityId}>${e.dstEntityId}`).join('|');

  const applyPos = (next: Record<string, Pt>) => {
    posRef.current = next;
    setPos(next);
  };

  useEffect(() => {
    const next = { ...posRef.current };
    let fresh = false;
    for (const n of visibleNodes) {
      if (!next[n.entityId]) {
        next[n.entityId] = hashPos(n.entityId);
        fresh = true;
      }
    }
    if (fresh) {
      runForceLayout(next, visibleNodes, visibleEdges);
      applyPos(next);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [nodeKey, edgeKey]);

  useEffect(() => {
    const svg = svgRef.current;
    if (!svg) return;
    const onWheel = (ev: WheelEvent) => {
      ev.preventDefault();
      const ctm = svg.getScreenCTM();
      if (!ctm) return;
      const pt = svg.createSVGPoint();
      pt.x = ev.clientX;
      pt.y = ev.clientY;
      const anchor = pt.matrixTransform(ctm.inverse());
      const v = viewRef.current;
      const factor = ev.deltaY < 0 ? 1.12 : 1 / 1.12;
      const nextScale = Math.max(0.3, Math.min(3.5, v.scale * factor));
      const gx = (anchor.x - v.x) / v.scale;
      const gy = (anchor.y - v.y) / v.scale;
      const next = { scale: nextScale, x: anchor.x - gx * nextScale, y: anchor.y - gy * nextScale };
      viewRef.current = next;
      setView(next);
    };
    svg.addEventListener('wheel', onWheel, { passive: false });
    return () => svg.removeEventListener('wheel', onWheel);
  }, []);

  const toSvgPoint = (clientX: number, clientY: number): Pt => {
    const svg = svgRef.current;
    if (!svg) return { x: 0, y: 0 };
    const ctm = svg.getScreenCTM();
    if (!ctm) return { x: 0, y: 0 };
    const pt = svg.createSVGPoint();
    pt.x = clientX;
    pt.y = clientY;
    const p = pt.matrixTransform(ctm.inverse());
    return { x: p.x, y: p.y };
  };

  const onPointerDown = (e: ReactPointerEvent<SVGSVGElement>) => {
    if (e.button !== 0) return;
    const target = e.target as Element | null;
    const nodeEl = target && target.closest ? target.closest('[data-entity-id]') : null;
    const startSvg = toSvgPoint(e.clientX, e.clientY);
    if (nodeEl) {
      const id = nodeEl.getAttribute('data-entity-id') || '';
      const orig = posRef.current[id];
      if (!orig) return;
      interactionRef.current = {
        mode: 'drag',
        id,
        startSvg,
        startClient: { x: e.clientX, y: e.clientY },
        orig,
        origView: viewRef.current,
        moved: false,
      };
    } else {
      interactionRef.current = {
        mode: 'pan',
        startSvg,
        startClient: { x: e.clientX, y: e.clientY },
        orig: { x: 0, y: 0 },
        origView: viewRef.current,
        moved: false,
      };
    }
    try {
      e.currentTarget.setPointerCapture(e.pointerId);
    } catch {
      // ignore
    }
    e.preventDefault();
  };

  const onPointerMove = (e: ReactPointerEvent<SVGSVGElement>) => {
    const it = interactionRef.current;
    if (!it) return;
    if (it.mode === 'drag' && it.id) {
      const cur = toSvgPoint(e.clientX, e.clientY);
      if (Math.abs(cur.x - it.startSvg.x) + Math.abs(cur.y - it.startSvg.y) > 1.5) it.moved = true;
      const scale = it.origView.scale || 1;
      const nx = Math.max(16, Math.min(GW - 16, it.orig.x + (cur.x - it.startSvg.x) / scale));
      const ny = Math.max(16, Math.min(GH - 16, it.orig.y + (cur.y - it.startSvg.y) / scale));
      applyPos({ ...posRef.current, [it.id]: { x: nx, y: ny } });
    } else {
      const dx = e.clientX - it.startClient.x;
      const dy = e.clientY - it.startClient.y;
      if (Math.abs(dx) + Math.abs(dy) > 3) it.moved = true;
      const cur = toSvgPoint(e.clientX, e.clientY);
      const next = {
        scale: it.origView.scale,
        x: it.origView.x + (cur.x - it.startSvg.x),
        y: it.origView.y + (cur.y - it.startSvg.y),
      };
      viewRef.current = next;
      setView(next);
    }
  };

  const onPointerUp = (e: ReactPointerEvent<SVGSVGElement>) => {
    const it = interactionRef.current;
    interactionRef.current = null;
    try {
      e.currentTarget.releasePointerCapture(e.pointerId);
    } catch {
      // ignore
    }
    if (!it) return;
    if (it.mode === 'drag' && it.id && !it.moved) {
      setSelected((prev) => (prev === it.id ? '' : it.id || ''));
    } else if (it.mode === 'pan' && !it.moved) {
      setSelected('');
    }
  };

  const fit = () => {
    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    for (const n of visibleNodes) {
      const p = posRef.current[n.entityId];
      if (!p) continue;
      minX = Math.min(minX, p.x);
      maxX = Math.max(maxX, p.x);
      minY = Math.min(minY, p.y);
      maxY = Math.max(maxY, p.y);
    }
    if (!Number.isFinite(minX)) {
      setView({ x: 0, y: 0, scale: 1 });
      return;
    }
    const w = Math.max(40, maxX - minX);
    const h = Math.max(40, maxY - minY);
    const scale = Math.max(0.35, Math.min(2, Math.min((GW - 60) / w, (GH - 60) / h)));
    setView({
      scale,
      x: (GW - w * scale) / 2 - minX * scale,
      y: (GH - h * scale) / 2 - minY * scale,
    });
  };

  const resetLayout = () => {
    const next: Record<string, Pt> = {};
    for (const n of visibleNodes) next[n.entityId] = hashPos(n.entityId);
    runForceLayout(next, visibleNodes, visibleEdges);
    applyPos(next);
    setSelected('');
    setView({ x: 0, y: 0, scale: 1 });
  };

  const selectedNode = visibleNodes.find((n) => n.entityId === selected) || null;
  const relatedEdges = selectedNode
    ? allEdges.filter((e) => e.srcEntityId === selectedNode.entityId || e.dstEntityId === selectedNode.entityId)
    : [];
  const neighbors = new Set<string>();
  if (selected) {
    neighbors.add(selected);
    for (const e of visibleEdges) {
      if (e.srcEntityId === selected) neighbors.add(e.dstEntityId);
      if (e.dstEntityId === selected) neighbors.add(e.srcEntityId);
    }
  }

  const sessionForNode = (n: GraphNode) => {
    const props = (parseMaybeJson(n.propsJson) || {}) as Record<string, unknown>;
    const type = String(n.entityType || '').toLowerCase();
    const sid = String(props.sessionId || props.session_id || (type.includes('session') ? n.entityId : ''));
    return (
      sessions.find((s) => s.sessionId === sid) ||
      sessions.find((s) => s.sessionId === n.entityId) ||
      sessions.find((s) => !!s.hostEntityId && s.hostEntityId === n.entityId) ||
      null
    );
  };

  const typeCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const n of allNodes) {
      const k = n.entityType || 'UNKNOWN';
      counts[k] = (counts[k] || 0) + 1;
    }
    return counts;
  }, [allNodes]);

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <input
          className="input !h-8 !w-48 !text-[12px]"
          placeholder="搜索节点 ID / 属性"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <select
          className="select !h-8 !w-auto !py-1 !text-[12px]"
          value={typeFilter}
          onChange={(e) => setTypeFilter(e.target.value)}
        >
          <option value="">全部类型</option>
          {types.map((t) => (
            <option key={t} value={t}>
              {labelFor(t)}
            </option>
          ))}
        </select>
        <button type="button" className="btn btn-sm" onClick={resetLayout}>
          重置布局
        </button>
        <button type="button" className="btn btn-sm" onClick={fit}>
          适配窗口
        </button>
        <button
          type="button"
          className="btn btn-sm"
          title="刷新图谱"
          onClick={() => void useAppStore.getState().loadWorldGraph().catch((err) => useAppStore.getState().toast(`图谱刷新失败：${(err as Error).message}`, 'error'))}
        >
          <IconRefresh size={13} />
          刷新
        </button>
        <span className="text-[11.5px] text-muted">
          版本 {String(graph.worldVersion ?? 0)} · {allNodes.length} 节点 / {allEdges.length} 边 · 显示 {visibleNodes.length}
        </span>
      </div>

      {allNodes.length === 0 ? (
        <EmptyState
          title="世界模型为空"
          hint="会话注册、主机发现与观测会投影为世界模型节点和关系；也可以切换顶部 VRF 过滤查看。"
        />
      ) : (
        <div className="grid items-start gap-3 lg:grid-cols-[minmax(0,1fr)_250px]">
          <div className="overflow-hidden rounded-lg border border-line-soft bg-bg">
            {visibleNodes.length === 0 ? (
              <div className="flex h-[380px] items-center justify-center text-[12.5px] text-muted">当前过滤条件下没有节点</div>
            ) : (
              <svg
                ref={svgRef}
                viewBox={`0 0 ${GW} ${GH}`}
                className="h-[380px] w-full cursor-grab touch-none select-none active:cursor-grabbing"
                onPointerDown={onPointerDown}
                onPointerMove={onPointerMove}
                onPointerUp={onPointerUp}
                onPointerCancel={onPointerUp}
                aria-label="世界模型图谱"
              >
                <g transform={`translate(${view.x.toFixed(2)} ${view.y.toFixed(2)}) scale(${view.scale.toFixed(3)})`}>
                  {visibleEdges.map((e, i) => {
                    const a = pos[e.srcEntityId];
                    const b = pos[e.dstEntityId];
                    if (!a || !b) return null;
                    const hi = !!selected && (e.srcEntityId === selected || e.dstEntityId === selected);
                    return (
                      <g key={e.edgeId || i}>
                        <line
                          x1={a.x}
                          y1={a.y}
                          x2={b.x}
                          y2={b.y}
                          style={{ stroke: hi ? 'var(--accent)' : 'var(--line)' }}
                          strokeWidth={hi ? 1.4 : 1}
                        />
                        {hi ? (
                          <text
                            x={(a.x + b.x) / 2 + 3}
                            y={(a.y + b.y) / 2 - 3}
                            fontSize={9}
                            style={{ fill: 'var(--muted)' }}
                          >
                            {labelFor(e.edgeType || '')}
                          </text>
                        ) : null}
                      </g>
                    );
                  })}
                  {visibleNodes.map((n) => {
                    const p = pos[n.entityId];
                    if (!p) return null;
                    const isHost = String(n.entityType || '').toLowerCase().includes('host');
                    const isSelected = selected === n.entityId;
                    const dim = !!selected && !neighbors.has(n.entityId);
                    return (
                      <g
                        key={n.entityId}
                        data-entity-id={n.entityId}
                        transform={`translate(${p.x.toFixed(1)} ${p.y.toFixed(1)})`}
                        opacity={dim ? 0.3 : 1}
                        style={{ cursor: 'pointer' }}
                      >
                        <circle
                          r={isHost ? 9 : 6.5}
                          style={{
                            fill: isSelected ? 'var(--accent)' : isHost ? 'var(--panel-2)' : 'var(--panel)',
                            stroke: isSelected || isHost ? 'var(--accent)' : 'var(--line)',
                          }}
                          strokeWidth={isSelected ? 2 : 1.3}
                        />
                        <text x={12} y={3.5} fontSize={10.5} style={{ fill: isSelected ? 'var(--text)' : 'var(--muted)' }}>
                          {nodeLabel(n).slice(0, 24)}
                        </text>
                      </g>
                    );
                  })}
                </g>
              </svg>
            )}
          </div>

          <div className="rounded-lg border border-line-soft bg-panel-2 p-3 text-[12.5px]">
            {!selectedNode ? (
              <div className="space-y-2">
                <div className="text-[12px] font-semibold text-muted">图谱图例</div>
                <div className="flex flex-wrap gap-1.5">
                  {Object.entries(typeCounts).length === 0 ? (
                    <span className="text-muted">暂无节点</span>
                  ) : (
                    Object.entries(typeCounts).map(([k, v]) => (
                      <Badge key={k}>
                        {labelFor(k)} {v}
                      </Badge>
                    ))
                  )}
                </div>
                <p className="text-[11.5px] leading-5 text-muted">
                  单击节点查看详情并高亮邻居；拖动节点调整位置；拖动空白平移；滚轮缩放；单击空白取消选择。
                </p>
              </div>
            ) : (
              <div className="space-y-2.5">
                <div>
                  <div className="font-medium">{labelFor(selectedNode.entityType || '')}</div>
                  <div className="mt-0.5 break-all font-mono text-[11px] text-muted">{selectedNode.entityId}</div>
                </div>
                <KeyValue
                  className="!grid-cols-[70px_1fr] !gap-x-2 !gap-y-1.5 !text-[12px]"
                  items={[
                    ['VRF', selectedNode.vrfId || '-'],
                    ['状态', selectedNode.status || '-'],
                    ['RoE', selectedNode.roeScope ? <StateBadge value={selectedNode.roeScope} /> : '-'],
                    ['诱骗分', String(selectedNode.deceptionScore ?? 0)],
                    ['脏状态', selectedNode.stateDirty ? '是' : '否'],
                    ['版本', String(selectedNode.versionSeq ?? '-')],
                  ]}
                />
                {(() => {
                  const props = parseMaybeJson(selectedNode.propsJson);
                  if (!props || typeof props !== 'object') return null;
                  return (
                    <div>
                      <div className="mb-1 text-[11.5px] font-semibold text-muted">属性</div>
                      <pre className="code-pre max-h-36 !p-2 !text-[11px]">{JSON.stringify(props, null, 2)}</pre>
                    </div>
                  );
                })()}
                <div>
                  <div className="mb-1 text-[11.5px] font-semibold text-muted">关系（{relatedEdges.length}）</div>
                  <div className="space-y-1">
                    {relatedEdges.slice(0, 12).map((e, i) => {
                      const other = e.srcEntityId === selectedNode.entityId ? e.dstEntityId : e.srcEntityId;
                      return (
                        <div key={e.edgeId || i} className="flex items-center gap-1 text-[11.5px]">
                          <span className="text-muted">{labelFor(e.edgeType || '')} →</span>
                          <button
                            type="button"
                            className="truncate font-mono text-accent hover:underline"
                            onClick={() => setSelected(other)}
                          >
                            {shortId(other, 14)}
                          </button>
                        </div>
                      );
                    })}
                    {relatedEdges.length === 0 ? <span className="text-muted">无</span> : null}
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <CopyButton text={selectedNode.entityId} label="复制 ID" />
                  {(() => {
                    const s = sessionForNode(selectedNode);
                    if (!s) return null;
                    return (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => {
                          useAppStore.getState().setView('sessions');
                          useAppStore.getState().selectSession(s.sessionId);
                        }}
                      >
                        打开会话
                      </button>
                    );
                  })()}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
