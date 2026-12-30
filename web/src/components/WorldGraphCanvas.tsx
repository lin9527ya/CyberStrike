import { useEffect, useRef, useState, type PointerEvent as ReactPointerEvent } from 'react';
import type { GraphEdge, GraphNode } from '../api/types';
import { graphNodeLabel } from '../lib/graph';
import { labelFor } from '../lib/labels';
import { cx } from './ui';

interface Pt {
  x: number;
  y: number;
}

interface CanvasSize {
  w: number;
  h: number;
}

const MIN_W = 360;
const MIN_H = 260;
const MIN_SCALE = 0.3;
const MAX_SCALE = 3.5;
const DEFAULT_SIZE: CanvasSize = { w: 660, h: 380 };

function hashString(text: string): number {
  let h = 2166136261;
  const s = String(text || '');
  for (let i = 0; i < s.length; i += 1) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function hashPos(id: string, w: number, h: number): Pt {
  const hsh = hashString(id);
  const angle = ((hsh % 360) / 180) * Math.PI;
  const base = Math.min(w, h);
  const r = base * 0.16 + (((hsh >>> 9) % 100) / 100) * base * 0.22;
  return { x: w / 2 + Math.cos(angle) * r, y: h / 2 + Math.sin(angle) * r };
}

function clampPt(p: Pt, w: number, h: number): Pt {
  return { x: Math.max(20, Math.min(w - 20, p.x)), y: Math.max(20, Math.min(h - 20, p.y)) };
}

function runForceLayout(
  pos: Record<string, Pt>,
  nodes: GraphNode[],
  edges: GraphEdge[],
  w: number,
  h: number,
): void {
  const n = nodes.length;
  if (n < 2) return;
  // Fruchterman-Reingold: ideal spacing follows the canvas area and node count.
  const ideal = Math.max(40, Math.min(220, Math.sqrt((w * h) / n) * 0.34));
  const idx = new Map(nodes.map((nd, i) => [nd.entityId, i]));
  const dxs = new Float64Array(n);
  const dys = new Float64Array(n);
  const cx = w / 2;
  const cy = h / 2;
  const iterations = n > 120 ? 120 : 200;
  let temp = ideal * 1.4;
  for (let iter = 0; iter < iterations; iter += 1) {
    dxs.fill(0);
    dys.fill(0);
    for (let i = 0; i < n; i += 1) {
      const a = pos[nodes[i].entityId];
      if (!a) continue;
      for (let j = i + 1; j < n; j += 1) {
        const b = pos[nodes[j].entityId];
        if (!b) continue;
        let dx = a.x - b.x;
        let dy = a.y - b.y;
        let d2 = dx * dx + dy * dy;
        if (d2 < 0.01) {
          const hsh = hashString(`${nodes[i].entityId}:${nodes[j].entityId}`);
          dx = ((hsh % 100) / 100 - 0.5) * 2;
          dy = (((hsh >>> 8) % 100) / 100 - 0.5) * 2;
          d2 = dx * dx + dy * dy || 1;
        }
        const dist = Math.sqrt(d2);
        // Repulsion k^2 / d.
        const f = (ideal * ideal) / dist;
        dxs[i] += (dx / dist) * f;
        dys[i] += (dy / dist) * f;
        dxs[j] -= (dx / dist) * f;
        dys[j] -= (dy / dist) * f;
      }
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
      // Attraction d^2 / k.
      const f = (dist * dist) / ideal;
      dxs[si] += (dx / dist) * f;
      dys[si] += (dy / dist) * f;
      dxs[di] -= (dx / dist) * f;
      dys[di] -= (dy / dist) * f;
    }
    for (let i = 0; i < n; i += 1) {
      const nd = pos[nodes[i].entityId];
      if (!nd) continue;
      // Weak gravity keeps disconnected components near the canvas centre.
      dxs[i] += (cx - nd.x) * 0.008;
      dys[i] += (cy - nd.y) * 0.008;
      const len = Math.sqrt(dxs[i] * dxs[i] + dys[i] * dys[i]) || 1;
      const step = Math.min(len, temp);
      const next = clampPt(
        { x: nd.x + (dxs[i] / len) * step, y: nd.y + (dys[i] / len) * step },
        w,
        h,
      );
      nd.x = next.x;
      nd.y = next.y;
    }
    temp = Math.max(ideal * 0.04, temp * 0.965);
  }
  // Isolated entities are pushed to the frame corners by pure repulsion; lay
  // them out on a tidy ring around the connected component instead.
  const linked = new Set<string>();
  for (const e of edges) {
    linked.add(e.srcEntityId);
    linked.add(e.dstEntityId);
  }
  const isolated = nodes.filter((nd) => !linked.has(nd.entityId));
  if (isolated.length === 0) return;
  let sx = 0;
  let sy = 0;
  let cnt = 0;
  for (const nd of nodes) {
    if (!linked.has(nd.entityId)) continue;
    const p = pos[nd.entityId];
    if (!p) continue;
    sx += p.x;
    sy += p.y;
    cnt += 1;
  }
  const ax = cnt > 0 ? sx / cnt : cx;
  const ay = cnt > 0 ? sy / cnt : cy;
  const ring =
    cnt === 0
      ? Math.max(Math.min(w, h) * 0.3, Math.min(Math.min(w, h) * 0.45, (isolated.length * ideal * 0.55) / Math.PI))
      : ideal * 1.35;
  const base = ((hashString(isolated.map((nd) => nd.entityId).join(',')) % 360) / 180) * Math.PI;
  isolated.forEach((nd, i) => {
    const ang = base + (i * 2 * Math.PI) / isolated.length;
    pos[nd.entityId] = clampPt({ x: ax + Math.cos(ang) * ring, y: ay + Math.sin(ang) * ring }, w, h);
  });
}

/**
 * SVG force-layout graph used by the world view. The canvas follows its
 * container size (ResizeObserver) and keeps pan / zoom / node drag semantics
 * from the original embedded graph.
 */
export function WorldGraphCanvas({
  nodes,
  edges,
  selectedId,
  onSelect,
  fitTick = 0,
  resetTick = 0,
  highlightNodeIds = [],
  highlightEdgeKeys = [],
  className,
}: {
  nodes: GraphNode[];
  edges: GraphEdge[];
  selectedId: string;
  onSelect: (entityId: string) => void;
  fitTick?: number;
  resetTick?: number;
  highlightNodeIds?: string[];
  highlightEdgeKeys?: string[];
  className?: string;
}) {
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [size, setSize] = useState<CanvasSize>(DEFAULT_SIZE);
  const [measured, setMeasured] = useState(false);
  const sizeRef = useRef(size);
  sizeRef.current = size;
  const laidOutSizeRef = useRef<CanvasSize | null>(null);
  const [pos, setPos] = useState<Record<string, Pt>>({});
  const posRef = useRef<Record<string, Pt>>({});
  const [view, setView] = useState({ x: 0, y: 0, scale: 1 });
  const viewRef = useRef(view);
  viewRef.current = view;
  const interactionRef = useRef<{
    mode: 'drag' | 'pan';
    id?: string;
    startSvg: Pt;
    startClient: Pt;
    orig: Pt;
    origView: { x: number; y: number; scale: number };
    moved: boolean;
  } | null>(null);

  const applyPos = (next: Record<string, Pt>) => {
    posRef.current = next;
    setPos(next);
  };

  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const update = () => {
      const rect = el.getBoundingClientRect();
      const w = Math.max(MIN_W, Math.round(rect.width));
      const h = Math.max(MIN_H, Math.round(rect.height));
      setSize((prev) => (prev.w === w && prev.h === h ? prev : { w, h }));
      if (w > 0 && h > 0) setMeasured(true);
    };
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const nodeKey = nodes.map((n) => n.entityId).join('|');
  const edgeKey = edges.map((e) => `${e.srcEntityId}>${e.dstEntityId}`).join('|');

  // `measured` gates the first layout until ResizeObserver reports the real
  // container size, so the force layout spreads across the actual canvas.
  useEffect(() => {
    if (!measured) return;
    const s = sizeRef.current;
    const next = { ...posRef.current };
    let fresh = false;
    for (const n of nodes) {
      if (!next[n.entityId]) {
        next[n.entityId] = hashPos(n.entityId, s.w, s.h);
        fresh = true;
      }
    }
    if (fresh) {
      runForceLayout(next, nodes, edges, s.w, s.h);
      applyPos(next);
      laidOutSizeRef.current = s;
      fit();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [nodeKey, edgeKey, measured]);

  // Re-centre existing nodes when the canvas changes size after a layout, then
  // clamp. `laidOutSizeRef` records the size the current positions belong to,
  // so the first measured size (before any layout ran) is not treated as a
  // resize of a default-size layout.
  useEffect(() => {
    const laid = laidOutSizeRef.current;
    if (!laid) return;
    laidOutSizeRef.current = size;
    const dx = (size.w - laid.w) / 2;
    const dy = (size.h - laid.h) / 2;
    if (!dx && !dy) return;
    const next = { ...posRef.current };
    let changed = false;
    for (const n of nodes) {
      const p = next[n.entityId];
      if (!p) continue;
      const c = clampPt({ x: p.x + dx, y: p.y + dy }, size.w, size.h);
      if (c.x !== p.x || c.y !== p.y) {
        next[n.entityId] = c;
        changed = true;
      }
    }
    if (changed) applyPos(next);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [size.w, size.h]);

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
      const nextScale = Math.max(MIN_SCALE, Math.min(MAX_SCALE, v.scale * factor));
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
      const s = sizeRef.current;
      const scale = it.origView.scale || 1;
      const next = clampPt(
        { x: it.orig.x + (cur.x - it.startSvg.x) / scale, y: it.orig.y + (cur.y - it.startSvg.y) / scale },
        s.w,
        s.h,
      );
      applyPos({ ...posRef.current, [it.id]: next });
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
      onSelect(selectedId === it.id ? '' : it.id);
    } else if (it.mode === 'pan' && !it.moved) {
      onSelect('');
    }
  };

  const fit = () => {
    const s = sizeRef.current;
    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    for (const n of nodes) {
      const p = posRef.current[n.entityId];
      if (!p) continue;
      minX = Math.min(minX, p.x);
      maxX = Math.max(maxX, p.x);
      minY = Math.min(minY, p.y);
      maxY = Math.max(maxY, p.y);
    }
    if (!Number.isFinite(minX)) {
      viewRef.current = { x: 0, y: 0, scale: 1 };
      setView(viewRef.current);
      return;
    }
    const bw = Math.max(40, maxX - minX);
    const bh = Math.max(40, maxY - minY);
    const scale = Math.max(0.35, Math.min(1.8, Math.min((s.w - 60) / bw, (s.h - 60) / bh)));
    const next = {
      scale,
      x: (s.w - bw * scale) / 2 - minX * scale,
      y: (s.h - bh * scale) / 2 - minY * scale,
    };
    viewRef.current = next;
    setView(next);
  };

  useEffect(() => {
    if (fitTick > 0) fit();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fitTick]);

  useEffect(() => {
    if (resetTick <= 0) return;
    const s = sizeRef.current;
    const next: Record<string, Pt> = {};
    for (const n of nodes) next[n.entityId] = hashPos(n.entityId, s.w, s.h);
    runForceLayout(next, nodes, edges, s.w, s.h);
    applyPos(next);
    laidOutSizeRef.current = s;
    fit();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [resetTick]);

  const neighbors = new Set<string>();
  if (selectedId) {
    neighbors.add(selectedId);
    for (const e of edges) {
      if (e.srcEntityId === selectedId) neighbors.add(e.dstEntityId);
      if (e.dstEntityId === selectedId) neighbors.add(e.srcEntityId);
    }
  }
  const pathNodes = new Set(highlightNodeIds.filter(Boolean));
  const pathEdges = new Set(highlightEdgeKeys.filter(Boolean));
  const hasPathHighlight = pathNodes.size > 0;

  return (
    <div
      ref={wrapRef}
      className={cx('relative h-full w-full overflow-hidden rounded-lg border border-line-soft bg-bg', className)}
    >
      {nodes.length === 0 ? (
        <div className="flex h-full items-center justify-center text-[12.5px] text-muted">当前过滤条件下没有节点</div>
      ) : (
        <svg
          ref={svgRef}
          viewBox={`0 0 ${size.w} ${size.h}`}
          className="h-full w-full cursor-grab touch-none select-none active:cursor-grabbing"
          onPointerDown={onPointerDown}
          onPointerMove={onPointerMove}
          onPointerUp={onPointerUp}
          onPointerCancel={onPointerUp}
          aria-label="世界模型图谱"
        >
          <g transform={`translate(${view.x.toFixed(2)} ${view.y.toFixed(2)}) scale(${view.scale.toFixed(3)})`}>
            {edges.map((e, i) => {
              const a = pos[e.srcEntityId];
              const b = pos[e.dstEntityId];
              if (!a || !b) return null;
              const pathHi = pathEdges.has(`${e.srcEntityId}>${e.dstEntityId}`);
              const selectedHi = !!selectedId && (e.srcEntityId === selectedId || e.dstEntityId === selectedId);
              const hi = pathHi || selectedHi;
              const edgeDim = hasPathHighlight && !pathHi && !selectedHi;
              return (
                <g key={e.edgeId || i} opacity={edgeDim ? 0.22 : 1}>
                  <line
                    x1={a.x}
                    y1={a.y}
                    x2={b.x}
                    y2={b.y}
                    style={{ stroke: hi ? 'var(--accent)' : 'var(--line)' }}
                    strokeWidth={pathHi ? 2.5 : hi ? 1.4 : 1}
                  />
                  {hi ? (
                    <text x={(a.x + b.x) / 2 + 3} y={(a.y + b.y) / 2 - 3} fontSize={9} style={{ fill: pathHi ? 'var(--accent)' : 'var(--muted)' }}>
                      {labelFor(e.edgeType || '')}
                    </text>
                  ) : null}
                </g>
              );
            })}
            {nodes.map((n) => {
              const p = pos[n.entityId];
              if (!p) return null;
              const isHost = String(n.entityType || '').toLowerCase().includes('host');
              const isSelected = selectedId === n.entityId;
              const isPathNode = pathNodes.has(n.entityId);
              const superseded = String(n.status || '').toUpperCase().includes('SUPERSEDED');
              const dim =
                (!!selectedId && !neighbors.has(n.entityId) && !isPathNode) ||
                (hasPathHighlight && !isPathNode && !isSelected);
              const suspect = n.stateDirty || (n.deceptionScore ?? 0) > 0;
              return (
                <g
                  key={n.entityId}
                  data-entity-id={n.entityId}
                  transform={`translate(${p.x.toFixed(1)} ${p.y.toFixed(1)})`}
                  opacity={dim ? 0.26 : superseded && !isPathNode ? 0.58 : 1}
                  style={{ cursor: 'pointer' }}
                >
                  {isPathNode ? (
                    <circle r={(isHost ? 9 : 6.5) + 4.5} fill="none" style={{ stroke: 'var(--accent)' }} strokeOpacity={0.4} strokeWidth={1.4} />
                  ) : null}
                  <circle
                    r={isHost ? 9 : 6.5}
                    style={{
                      fill: isSelected || isPathNode ? 'var(--accent)' : isHost ? 'var(--panel-2)' : 'var(--panel)',
                      stroke:
                        isPathNode || isSelected
                          ? 'var(--accent)'
                          : superseded
                            ? 'var(--warn)'
                            : suspect
                              ? 'var(--warn)'
                              : isHost
                                ? 'var(--accent)'
                                : 'var(--line)',
                      strokeDasharray: superseded && !isPathNode ? '3 2' : undefined,
                    }}
                    strokeWidth={isSelected || isPathNode ? 2.2 : 1.3}
                  />
                  <text x={12} y={3.5} fontSize={10.5} style={{ fill: isSelected || isPathNode ? 'var(--text)' : 'var(--muted)' }}>
                    {graphNodeLabel(n).slice(0, 24)}
                  </text>
                </g>
              );
            })}
          </g>
        </svg>
      )}
    </div>
  );
}
