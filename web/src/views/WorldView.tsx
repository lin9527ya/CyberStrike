import { Fragment, useEffect, useMemo, useState } from 'react';
import { rpc } from '../api/client';
import type {
  QueryAttackPathsResponse,
  QueryUnexploredFrontierResponse,
  WorldFrontierNode,
} from '../api/types';
import { IconRefresh } from '../components/Icon';
import { Page, PageBody, PageHeader, SearchInput, Toolbar } from '../components/page';
import { WorldGraphCanvas } from '../components/WorldGraphCanvas';
import { Badge, EmptyState, SectionCard } from '../components/ui';
import { shortId } from '../lib/format';
import { graphNodeLabel } from '../lib/graph';
import { labelFor } from '../lib/labels';
import { useAppStore } from '../store';

const MAX_NODES = 300;

function isSuperseded(node: { status?: string }): boolean {
  return String(node.status || '').toUpperCase().includes('SUPERSEDED');
}

export function WorldView() {
  const graph = useAppStore((s) => s.graph);
  const sessions = useAppStore((s) => s.sessions);
  const selectedSessionId = useAppStore((s) => s.selectedSessionId);
  const inspector = useAppStore((s) => s.inspector);
  const vrfFilter = useAppStore((s) => s.vrfFilter);
  const [query, setQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState('');
  const [hideSuperseded, setHideSuperseded] = useState(false);
  const [fitTick, setFitTick] = useState(0);
  const [resetTick, setResetTick] = useState(0);
  const [refreshing, setRefreshing] = useState(false);

  const [pathVrf, setPathVrf] = useState('');
  const [fromId, setFromId] = useState('');
  const [toId, setToId] = useState('');
  const [maxHops, setMaxHops] = useState('4');
  const [maxPaths, setMaxPaths] = useState('5');
  const [pathsResp, setPathsResp] = useState<QueryAttackPathsResponse | null>(null);
  const [activePath, setActivePath] = useState(0);
  const [pathBusy, setPathBusy] = useState(false);
  const [pathError, setPathError] = useState('');
  const [frontier, setFrontier] = useState<WorldFrontierNode[]>([]);
  const [frontierBusy, setFrontierBusy] = useState(false);
  const [frontierError, setFrontierError] = useState('');
  const [frontierTick, setFrontierTick] = useState(0);

  const allNodes = useMemo(() => graph.nodes || [], [graph]);
  const allEdges = useMemo(() => graph.edges || [], [graph]);
  const nodeById = useMemo(() => new Map(allNodes.map((n) => [n.entityId, n])), [allNodes]);

  useEffect(() => {
    if (!allNodes.length) void useAppStore.getState().loadWorldGraph().catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const types = useMemo(
    () => Array.from(new Set(allNodes.map((n) => n.entityType).filter(Boolean) as string[])).sort(),
    [allNodes],
  );
  const vrfs = useMemo(
    () => Array.from(new Set(allNodes.map((n) => n.vrfId).filter(Boolean) as string[])).sort(),
    [allNodes],
  );

  useEffect(() => {
    if (vrfFilter) {
      setPathVrf(vrfFilter);
      return;
    }
    if (pathVrf && vrfs.includes(pathVrf)) return;
    setPathVrf(vrfs[0] || '');
  }, [vrfFilter, vrfs, pathVrf]);

  useEffect(() => {
    setFromId('');
    setToId('');
    setPathsResp(null);
    setActivePath(0);
    setPathError('');
    setFrontier([]);
    setFrontierError('');
  }, [pathVrf]);

  useEffect(() => {
    // Graph mutations renumber the world version; stale paths are cleared so
    // superseded entities are never highlighted.
    setPathsResp(null);
    setActivePath(0);
  }, [graph.worldVersion]);

  useEffect(() => {
    if (!pathVrf) {
      setFrontier([]);
      return;
    }
    let cancelled = false;
    setFrontierBusy(true);
    setFrontierError('');
    rpc<QueryUnexploredFrontierResponse>('QueryUnexploredFrontier', {
      vrf_id: pathVrf,
      limit: 25,
      max_deception_score: 60,
    })
      .then((resp) => {
        if (!cancelled) setFrontier(resp.frontier || []);
      })
      .catch((err) => {
        if (!cancelled) {
          setFrontierError((err as Error).message || String(err));
          setFrontier([]);
        }
      })
      .finally(() => {
        if (!cancelled) setFrontierBusy(false);
      });
    return () => {
      cancelled = true;
    };
  }, [pathVrf, graph.worldVersion, frontierTick]);

  const paths = pathsResp?.paths || [];
  const activePathData = paths[activePath] || null;
  const highlightNodeIds = useMemo(
    () => (activePathData?.nodes || []).map((n) => n.entityId || '').filter(Boolean),
    [activePathData],
  );
  const highlightEdgeKeys = useMemo(() => {
    const keys: string[] = [];
    for (let i = 1; i < highlightNodeIds.length; i += 1) {
      keys.push(`${highlightNodeIds[i - 1]}>${highlightNodeIds[i]}`);
    }
    return keys;
  }, [highlightNodeIds]);

  const visibleNodes = useMemo(() => {
    const q = query.trim().toLowerCase();
    const filtered = allNodes.filter((n) => {
      if (hideSuperseded && isSuperseded(n)) return false;
      if (typeFilter && String(n.entityType || '') !== typeFilter) return false;
      if (!q) return true;
      return `${n.entityId} ${n.entityType} ${n.propsJson || ''} ${graphNodeLabel(n)}`.toLowerCase().includes(q);
    });
    const base = filtered.slice(0, MAX_NODES);
    if (highlightNodeIds.length) {
      const have = new Set(base.map((n) => n.entityId));
      for (const id of highlightNodeIds) {
        if (have.has(id)) continue;
        const extra = allNodes.find((n) => n.entityId === id);
        if (extra) base.push(extra);
      }
    }
    return base;
  }, [allNodes, typeFilter, query, hideSuperseded, highlightNodeIds]);

  const visibleEdges = useMemo(() => {
    const ids = new Set(visibleNodes.map((n) => n.entityId));
    return allEdges.filter((e) => ids.has(e.srcEntityId) && ids.has(e.dstEntityId));
  }, [allEdges, visibleNodes]);

  const typeCounts = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const n of allNodes) {
      const k = n.entityType || 'UNKNOWN';
      counts[k] = (counts[k] || 0) + 1;
    }
    return counts;
  }, [allNodes]);

  const pathCandidates = useMemo(
    () =>
      allNodes
        .filter((n) => n.vrfId === pathVrf && !isSuperseded(n))
        .sort((a, b) => graphNodeLabel(a).localeCompare(graphNodeLabel(b))),
    [allNodes, pathVrf],
  );

  const selectedEntityId = inspector?.kind === 'entity' ? inspector.entityId : '';
  const selectedNode = selectedEntityId ? nodeById.get(selectedEntityId) || null : null;

  const nodeLabel = (id?: string) => {
    if (!id) return '-';
    const n = nodeById.get(id);
    return n ? graphNodeLabel(n) : shortId(id, 16);
  };

  const locateSession = () => {
    const s = sessions.find((x) => x.sessionId === selectedSessionId);
    if (!s) {
      useAppStore.getState().toast('请先在会话页选择一个会话', 'info');
      return;
    }
    const target =
      (s.hostEntityId && allNodes.find((n) => n.entityId === s.hostEntityId)) ||
      allNodes.find((n) => n.entityId === s.sessionId) ||
      null;
    if (!target) {
      useAppStore.getState().toast('当前会话尚未投影到当前 VRF 的世界模型图谱中', 'info');
      return;
    }
    useAppStore.getState().selectEntity(target.entityId);
    setFitTick((t) => t + 1);
  };

  const refresh = async () => {
    setRefreshing(true);
    try {
      await useAppStore.getState().loadWorldGraph();
    } catch (err) {
      useAppStore.getState().toast(`图谱刷新失败：${(err as Error).message}`, 'error');
    } finally {
      setRefreshing(false);
    }
  };

  const runPaths = async () => {
    if (!pathVrf) {
      setPathError('请选择 VRF');
      return;
    }
    setPathBusy(true);
    setPathError('');
    try {
      const hops = Math.max(1, Math.min(8, Number(maxHops) || 4));
      const count = Math.max(1, Math.min(10, Number(maxPaths) || 5));
      const resp = await rpc<QueryAttackPathsResponse>('QueryAttackPaths', {
        vrf_id: pathVrf,
        from_entity_id: fromId,
        to_entity_id: toId,
        max_hops: hops,
        max_paths: count,
      });
      setPathsResp(resp);
      setActivePath(0);
      const n = resp.paths?.length || 0;
      useAppStore.getState().toast(n > 0 ? `找到 ${n} 条候选攻击路径` : '未找到符合条件的攻击路径', n > 0 ? 'ok' : 'info');
    } catch (err) {
      setPathError((err as Error).message || String(err));
    } finally {
      setPathBusy(false);
    }
  };

  const clearPaths = () => {
    setFromId('');
    setToId('');
    setPathsResp(null);
    setActivePath(0);
    setPathError('');
  };

  return (
    <Page>
      <PageHeader
        title="拓扑"
        subtitle={`世界模型图谱 · ${allNodes.length} 节点 / ${allEdges.length} 边 · 实体治理与确定性攻击路径`}
        actions={
          <button
            type="button"
            className="icon-btn"
            title="刷新图谱"
            aria-label="刷新图谱"
            onClick={() => void refresh()}
          >
            <IconRefresh size={15} className={refreshing ? 'animate-spin' : ''} />
          </button>
        }
      />
      <PageBody className="!flex !min-h-0 !flex-col !overflow-hidden !p-3">
        <Toolbar className="!flex-none">
          <SearchInput className="w-52" value={query} onChange={setQuery} placeholder="搜索节点 ID / 属性 / 名称" />
          <select
            className="select !h-8 !w-auto !py-1 !text-[12px]"
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            aria-label="实体类型"
          >
            <option value="">全部类型（{allNodes.length}）</option>
            {types.map((t) => (
              <option key={t} value={t}>
                {labelFor(t)}（{typeCounts[t] || 0}）
              </option>
            ))}
          </select>
          <label className="flex items-center gap-1.5 text-[11.5px] text-muted">
            <input
              type="checkbox"
              checked={hideSuperseded}
              onChange={(e) => setHideSuperseded(e.target.checked)}
            />
            隐藏已替代
          </label>
          <button type="button" className="btn btn-sm" title="选中并聚焦当前选中会话对应的实体" onClick={locateSession}>
            定位当前会话
          </button>
          <button type="button" className="btn btn-sm" onClick={() => setFitTick((t) => t + 1)}>
            适配窗口
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => {
              setResetTick((t) => t + 1);
              useAppStore.getState().selectEntity('');
            }}
          >
            重置布局
          </button>
          <span className="text-[11.5px] text-muted">
            显示 {visibleNodes.length} / {allNodes.length} 节点
          </span>
          <div className="ml-auto flex flex-wrap items-center gap-1.5">
            {Object.entries(typeCounts).slice(0, 8).map(([k, v]) => (
              <Badge key={k}>
                {labelFor(k)} {v}
              </Badge>
            ))}
          </div>
        </Toolbar>
        <div className="mt-3 grid min-h-0 flex-1 gap-3 overflow-auto lg:grid-cols-[minmax(0,1fr)_340px] lg:overflow-hidden">
          <div className="flex min-h-[420px] min-w-0 flex-col">
            {selectedNode ? (
              <div className="mb-2 flex flex-wrap items-center gap-2 rounded-md border border-line bg-panel px-2.5 py-1.5 text-[11.5px]">
                <span className="min-w-0 truncate">
                  已选：<strong>{graphNodeLabel(selectedNode)}</strong>
                </span>
                <Badge>{labelFor(selectedNode.entityType || '')}</Badge>
                {isSuperseded(selectedNode) ? (
                  <Badge tone="warn">{labelFor(selectedNode.status || '')}</Badge>
                ) : (
                  <>
                    <button type="button" className="btn btn-xs" onClick={() => setFromId(selectedNode.entityId)}>
                      设为路径起点
                    </button>
                    <button type="button" className="btn btn-xs" onClick={() => setToId(selectedNode.entityId)}>
                      设为路径终点
                    </button>
                  </>
                )}
                <button
                  type="button"
                  className="btn btn-xs"
                  onClick={() => useAppStore.getState().openEntity(selectedNode.entityId)}
                >
                  检视
                </button>
                <span className="ml-auto font-mono text-[10.5px] text-muted">{shortId(selectedNode.entityId, 12)}</span>
              </div>
            ) : null}
            <div className="min-h-[380px] flex-1">
              {allNodes.length === 0 ? (
                <EmptyState
                  title="世界模型为空"
                  hint="会话注册、主机发现与观测会投影为世界模型节点和关系；也可以切换顶部 VRF 过滤查看。"
                />
              ) : (
                <WorldGraphCanvas
                  nodes={visibleNodes}
                  edges={visibleEdges}
                  selectedId={selectedEntityId}
                  onSelect={(id) => useAppStore.getState().selectEntity(id)}
                  fitTick={fitTick}
                  resetTick={resetTick}
                  highlightNodeIds={highlightNodeIds}
                  highlightEdgeKeys={highlightEdgeKeys}
                />
              )}
            </div>
          </div>
          <aside className="flex min-h-0 flex-col gap-3 overflow-auto pr-0.5">
            <SectionCard title="攻击路径规划" bodyClassName="space-y-2.5 p-3">
              <div className="grid grid-cols-2 gap-2">
                <label className="block">
                  <span className="label">VRF</span>
                  <select
                    className="select !h-8 !py-0.5 !text-[12px]"
                    value={pathVrf}
                    disabled={!!vrfFilter}
                    onChange={(e) => setPathVrf(e.target.value)}
                  >
                    {vrfs.length === 0 ? <option value="">无 VRF</option> : null}
                    {vrfs.map((v) => (
                      <option key={v} value={v}>
                        {v}
                      </option>
                    ))}
                  </select>
                </label>
                <div>
                  <span className="label">最大跳数 / 路径数</span>
                  <div className="flex gap-1.5">
                    <input
                      className="input !h-8 !px-2 !py-0.5 !text-[12px]"
                      type="number"
                      min={1}
                      max={8}
                      value={maxHops}
                      title="最大跳数（1-8）"
                      onChange={(e) => setMaxHops(e.target.value)}
                    />
                    <input
                      className="input !h-8 !px-2 !py-0.5 !text-[12px]"
                      type="number"
                      min={1}
                      max={10}
                      value={maxPaths}
                      title="最大路径数（1-10）"
                      onChange={(e) => setMaxPaths(e.target.value)}
                    />
                  </div>
                </div>
              </div>
              <label className="block">
                <span className="label">起点（留空自动：SESSION / IDENTITY）</span>
                <select
                  className="select !h-8 !py-0.5 !text-[12px]"
                  value={fromId}
                  onChange={(e) => setFromId(e.target.value)}
                >
                  <option value="">自动选择</option>
                  {pathCandidates.map((n) => (
                    <option key={n.entityId} value={n.entityId}>
                      {graphNodeLabel(n)} · {shortId(n.entityId, 10)}
                    </option>
                  ))}
                </select>
              </label>
              <label className="block">
                <span className="label">终点（留空自动：SECRET / 特权 IDENTITY）</span>
                <select
                  className="select !h-8 !py-0.5 !text-[12px]"
                  value={toId}
                  onChange={(e) => setToId(e.target.value)}
                >
                  <option value="">自动选择</option>
                  {pathCandidates.map((n) => (
                    <option key={n.entityId} value={n.entityId}>
                      {graphNodeLabel(n)} · {shortId(n.entityId, 10)}
                    </option>
                  ))}
                </select>
              </label>
              <div className="flex gap-1.5">
                <button
                  type="button"
                  className="btn btn-primary btn-sm flex-1"
                  disabled={pathBusy || !pathVrf}
                  onClick={() => void runPaths()}
                >
                  {pathBusy ? '计算中…' : '查询攻击路径'}
                </button>
                <button type="button" className="btn btn-sm" onClick={clearPaths}>
                  清空
                </button>
              </div>
              {pathError ? <div className="whitespace-pre-wrap text-[11.5px] text-bad">{pathError}</div> : null}
              {pathsResp ? (
                <div className="space-y-1.5">
                  <div className="text-[11px] text-muted">
                    算法 {pathsResp.algorithm || '-'} · 世界版本 {String(pathsResp.worldVersion ?? '-')} · {paths.length} 条
                  </div>
                  {paths.length === 0 ? (
                    <div className="rounded border border-line bg-panel-2 px-2 py-1.5 text-[11.5px] text-muted">
                      当前条件下没有可达路径（已排除替代实体、高诱骗节点与环路）。
                    </div>
                  ) : (
                    paths.map((path, idx) => (
                      <div
                        key={idx}
                        role="button"
                        tabIndex={0}
                        className={`w-full cursor-pointer rounded-md border p-2 text-left transition-colors ${
                          activePath === idx ? 'border-accent bg-accent-soft' : 'border-line bg-panel hover:bg-hover'
                        }`}
                        title="点击在图谱中高亮此路径"
                        onClick={() => setActivePath(idx)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            setActivePath(idx);
                          }
                        }}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[12px] font-semibold">
                            路径 #{idx + 1} · {path.hops ?? 0} 跳
                          </span>
                          <Badge tone="accent">OPSEC {Number(path.opsecCost ?? 0).toFixed(2)}</Badge>
                        </div>
                        <div className="mt-1.5 flex flex-wrap items-center gap-1 text-[11px]">
                          {(path.nodes || []).map((n, ni) => (
                            <Fragment key={`${n.entityId || 'node'}-${ni}`}>
                              {ni > 0 ? (
                                <span className="text-muted">—{labelFor(path.edgeTypes?.[ni - 1] || '')}→</span>
                              ) : null}
                              <button
                                type="button"
                                className="rounded bg-panel-2 px-1.5 py-0.5 font-mono text-[10.5px] text-accent hover:underline"
                                title={n.entityId}
                                onClick={(e) => {
                                  e.stopPropagation();
                                  if (n.entityId) useAppStore.getState().selectEntity(n.entityId);
                                }}
                              >
                                {n.entityId ? nodeLabel(n.entityId) : '?'}
                              </button>
                            </Fragment>
                          ))}
                        </div>
                      </div>
                    ))
                  )}
                </div>
              ) : null}
            </SectionCard>
            <SectionCard
              title={`未探索前沿${frontier.length ? `（${frontier.length}）` : ''}`}
              actions={
                <button
                  type="button"
                  className="icon-btn !h-6 !w-6"
                  title="刷新前沿"
                  aria-label="刷新前沿"
                  onClick={() => setFrontierTick((t) => t + 1)}
                >
                  <IconRefresh size={13} className={frontierBusy ? 'animate-spin' : ''} />
                </button>
              }
              bodyClassName="max-h-[320px] overflow-auto p-2"
            >
              {frontierError ? (
                <div className="whitespace-pre-wrap px-1 py-1 text-[11.5px] text-bad">{frontierError}</div>
              ) : null}
              {frontier.length === 0 ? (
                <div className="px-1 py-2 text-[11.5px] text-muted">
                  {frontierBusy ? '加载前沿候选…' : '当前 VRF 没有低诱骗前沿候选。'}
                </div>
              ) : (
                <div className="space-y-1">
                  {frontier.map((item, idx) => (
                    <button
                      key={item.entityId || idx}
                      type="button"
                      className="flex w-full items-center gap-2 rounded-md border border-transparent px-1.5 py-1 text-left hover:border-line hover:bg-hover"
                      onClick={() => item.entityId && useAppStore.getState().selectEntity(item.entityId)}
                      title={item.entityId}
                    >
                      <div className="min-w-0 flex-1">
                        <div className="truncate text-[12px]">{nodeLabel(item.entityId)}</div>
                        <div className="text-[10.5px] text-muted">
                          {labelFor(item.entityType || '')} · 诱骗 {item.deceptionScore ?? 0} · 出 {item.outgoingEdges ?? 0} / 入{' '}
                          {item.incomingEdges ?? 0}
                        </div>
                      </div>
                      {item.stateDirty ? <Badge tone="warn">StateDirty</Badge> : null}
                    </button>
                  ))}
                </div>
              )}
            </SectionCard>
          </aside>
        </div>
      </PageBody>
    </Page>
  );
}
