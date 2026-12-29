import { useEffect, useMemo, useState } from 'react';
import { IconRefresh } from '../components/Icon';
import { Page, PageBody, PageHeader, SearchInput, Toolbar } from '../components/page';
import { WorldGraphCanvas } from '../components/WorldGraphCanvas';
import { Badge, EmptyState } from '../components/ui';
import { graphNodeLabel } from '../lib/graph';
import { labelFor } from '../lib/labels';
import { useAppStore } from '../store';

const MAX_NODES = 300;

export function WorldView() {
  const graph = useAppStore((s) => s.graph);
  const sessions = useAppStore((s) => s.sessions);
  const selectedSessionId = useAppStore((s) => s.selectedSessionId);
  const inspector = useAppStore((s) => s.inspector);
  const [query, setQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState('');
  const [fitTick, setFitTick] = useState(0);
  const [resetTick, setResetTick] = useState(0);
  const [refreshing, setRefreshing] = useState(false);

  const allNodes = useMemo(() => graph.nodes || [], [graph]);
  const allEdges = useMemo(() => graph.edges || [], [graph]);

  useEffect(() => {
    if (!allNodes.length) void useAppStore.getState().loadWorldGraph().catch(() => {});
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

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
        return `${n.entityId} ${n.entityType} ${n.propsJson || ''} ${graphNodeLabel(n)}`.toLowerCase().includes(q);
      })
      .slice(0, MAX_NODES);
  }, [allNodes, typeFilter, query]);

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

  const selectedEntityId = inspector?.kind === 'entity' ? inspector.entityId : '';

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

  return (
    <Page>
      <PageHeader
        title="态势"
        subtitle={`世界模型图谱 · 实体与关系 · ${allNodes.length} 节点 / ${allEdges.length} 边`}
        actions={
          <button
            type="button"
            className="icon-btn"
            title="刷新图谱"
            aria-label="刷新图谱"
            onClick={() => void refresh()}
          >
            <IconRefresh size={16} className={refreshing ? 'animate-spin' : ''} />
          </button>
        }
      />
      <PageBody className="!flex !min-h-0 !flex-col !overflow-hidden !pb-6 !pt-3">
        <Toolbar className="!flex-none">
          <SearchInput className="w-56" value={query} onChange={setQuery} placeholder="搜索节点 ID / 属性 / 名称" />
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
            {Object.entries(typeCounts).map(([k, v]) => (
              <Badge key={k}>
                {labelFor(k)} {v}
              </Badge>
            ))}
          </div>
        </Toolbar>
        <div className="mt-3 min-h-[420px] flex-1">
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
            />
          )}
        </div>
      </PageBody>
    </Page>
  );
}
