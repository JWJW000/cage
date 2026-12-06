import {
  memo,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type PointerEvent as ReactPointerEvent,
} from "react";
import { ESCAPE_PRIORITY, useEscapeLayer } from "../ui/escapeStack";
import {
  Crosshair,
  FolderOpen,
  Maximize2,
  Minimize2,
  Minus,
  Plus,
  Search,
  X,
} from "lucide-react";
import { SegmentedControl } from "../ui/SegmentedControl";
import type {
  GraphEdge,
  GraphNode,
  MemoryFact,
  MemorySourceItem,
  ProjectMemoryDetail,
} from "../../types";

type GraphLayoutMode = "flow" | "radial";
type GraphScope = "all" | "issues" | "architecture" | "fixable";

interface Props {
  detail: ProjectMemoryDetail;
  selectedFactId: string | null;
  onSelectFact: (factId: string) => void;
  onOpenPath: (path: string) => void;
  onJumpConflicts?: () => void;
}

interface NodeBox {
  x: number;
  y: number;
  w: number;
  h: number;
  angle?: number;
}

const CAT_SHORT: Record<string, { label: string; color: string }> = {
  constraint: { label: "红线", color: "var(--coral)" },
  architecture: { label: "架构", color: "var(--accent)" },
  decision: { label: "决策", color: "var(--indigo)" },
  gotcha: { label: "踩坑", color: "var(--amber)" },
  command: { label: "命令", color: "var(--ink-secondary)" },
};

const STATUS_LABEL: Record<string, string> = {
  verified: "已验证",
  stale: "疑似过期",
  hallucinated: "疑似幻觉",
  conflict: "文档冲突",
  unverified: "待核验",
};

function statusColor(status: string): string {
  switch (status) {
    case "hallucinated":
      return "var(--coral)";
    case "conflict":
      return "var(--coral)";
    case "stale":
      return "var(--amber)";
    case "verified":
      return "var(--emerald)";
    default:
      return "var(--ink-tertiary)";
  }
}

function nodeBorderColor(node: GraphNode, isSelected: boolean): string {
  if (isSelected) return "var(--accent)";
  if (node.kind === "project") return "var(--accent-border)";
  if (node.kind === "code" && node.category === "rename_target") return "var(--accent-border)";
  if (node.kind === "code" && node.category === "god_node") {
    return node.status === "stale" ? "var(--amber-border)" : "var(--indigo-border)";
  }
  if (node.status === "hallucinated" || node.status === "conflict") return "var(--coral-border)";
  if (node.status === "stale") return "var(--amber-border)";
  if (node.kind === "code" && node.status === "verified") return "var(--emerald-border)";
  return "var(--border-default)";
}

function nodeFillColor(node: GraphNode, isSelected: boolean): string {
  if (isSelected) return "var(--row-selected)";
  if (node.kind === "project") return "var(--accent-soft)";
  if (node.kind === "code" && node.category === "rename_target") return "var(--accent-soft)";
  if (node.kind === "code" && node.category === "god_node") {
    return node.status === "stale" ? "var(--amber-soft)" : "var(--indigo-soft)";
  }
  if (node.status === "hallucinated" || node.status === "conflict") return "var(--coral-soft)";
  if (node.status === "stale") return "var(--amber-soft)";
  if (node.kind === "group") return "var(--bg-surface)";
  return "var(--bg-elevated)";
}

function sanitizeSvgId(id: string): string {
  return id.replace(/[^a-zA-Z0-9_-]/g, "_");
}

function resolveVerticalCollisions(
  items: { id: string; desiredY: number; h: number }[],
  minY: number,
  gap: number
): Map<string, number> {
  const sorted = [...items].sort((a, b) => a.desiredY - b.desiredY);
  const out = new Map<string, number>();
  let cursor = minY;
  for (const it of sorted) {
    const y = Math.max(it.desiredY, cursor);
    out.set(it.id, y);
    cursor = y + it.h + gap;
  }
  return out;
}

interface EdgeAdjacency {
  incoming: Map<string, { from: string; idx: number }[]>;
  outgoing: Map<string, { to: string; idx: number }[]>;
  conflicts: Map<string, { peer: string; idx: number }[]>;
}

function buildEdgeAdjacency(edges: GraphEdge[]): EdgeAdjacency {
  const incoming = new Map<string, { from: string; idx: number }[]>();
  const outgoing = new Map<string, { to: string; idx: number }[]>();
  const conflicts = new Map<string, { peer: string; idx: number }[]>();
  const push = <T,>(map: Map<string, T[]>, key: string, item: T) => {
    const arr = map.get(key);
    if (arr) arr.push(item);
    else map.set(key, [item]);
  };
  edges.forEach((e, idx) => {
    if (e.kind === "conflict") {
      push(conflicts, e.from, { peer: e.to, idx });
      push(conflicts, e.to, { peer: e.from, idx });
    } else {
      push(incoming, e.to, { from: e.from, idx });
      push(outgoing, e.from, { to: e.to, idx });
    }
  });
  return { incoming, outgoing, conflicts };
}

function computeMultiHopLineage(startId: string, adj: EdgeAdjacency): {
  nodeIds: Set<string>;
  edgeIndices: Set<number>;
} {
  const nodeIds = new Set<string>([startId]);
  const edgeIndices = new Set<number>();

  const upQueue = [startId];
  const upVisited = new Set<string>([startId]);
  let upHead = 0;
  while (upHead < upQueue.length) {
    const cur = upQueue[upHead++];
    for (const { from, idx } of adj.incoming.get(cur) ?? []) {
      edgeIndices.add(idx);
      nodeIds.add(from);
      if (!upVisited.has(from)) {
        upVisited.add(from);
        upQueue.push(from);
      }
    }
  }

  const downQueue = [startId];
  const downVisited = new Set<string>([startId]);
  const conflictPeers: string[] = [];
  let downHead = 0;
  while (downHead < downQueue.length) {
    const cur = downQueue[downHead++];
    for (const { peer, idx } of adj.conflicts.get(cur) ?? []) {
      edgeIndices.add(idx);
      nodeIds.add(peer);
      if (!downVisited.has(peer)) {
        downVisited.add(peer);
        downQueue.push(peer);
        conflictPeers.push(peer);
      }
    }
    for (const { to, idx } of adj.outgoing.get(cur) ?? []) {
      edgeIndices.add(idx);
      nodeIds.add(to);
      if (!downVisited.has(to)) {
        downVisited.add(to);
        downQueue.push(to);
      }
    }
  }

  for (const peer of conflictPeers) {
    const q = [peer];
    const vis = new Set<string>([peer]);
    let head = 0;
    while (head < q.length) {
      const cur = q[head++];
      for (const { from, idx } of adj.incoming.get(cur) ?? []) {
        edgeIndices.add(idx);
        nodeIds.add(from);
        if (!vis.has(from)) {
          vis.add(from);
          q.push(from);
        }
      }
    }
  }

  return { nodeIds, edgeIndices };
}

export const MemoryGraphCanvas = memo(function MemoryGraphCanvas({
  detail,
  selectedFactId,
  onSelectFact,
  onOpenPath,
  onJumpConflicts,
}: Props) {
  const [layout, setLayout] = useState<GraphLayoutMode>("flow");
  const [scope, setScope] = useState<GraphScope>("all");
  const [search, setSearch] = useState("");
  const [hoverId, setHoverId] = useState<string | null>(null);
  const [focusNodeId, setFocusNodeId] = useState<string | null>(null);
  const [fullscreen, setFullscreen] = useState(false);

  // Camera transform in SVG coordinates
  const [cam, setCam] = useState({ scale: 0.9, tx: 16, ty: 16 });
  const [panning, setPanning] = useState(false);
  const dragRef = useRef<{
    startX: number;
    startY: number;
    origTx: number;
    origTy: number;
    moved: boolean;
  } | null>(null);
  const stageRef = useRef<HTMLDivElement | null>(null);
  const [stageSize, setStageSize] = useState({ w: 860, h: 520 });

  // Build quick lookup tables from live detail
  const factMap = useMemo(() => {
    const m = new Map<string, MemoryFact>();
    for (const f of detail.facts) m.set(f.id, f);
    return m;
  }, [detail.facts]);

  const sourceMap = useMemo(() => {
    const m = new Map<string, MemorySourceItem>();
    for (const s of detail.sources) m.set(s.id, s);
    return m;
  }, [detail.sources]);

  // Synchronize graph node statuses with live detail.facts (critical when mutations happen in demo mode)
  const liveGraph = useMemo(() => {
    const rawNodes = detail.graph.nodes;
    const rawEdges = detail.graph.edges;

    const syncedNodes: GraphNode[] = rawNodes
      .filter((n) => {
        if (n.kind === "fact") {
          const f = factMap.get(n.ref_id ?? n.id);
          return !f || !f.dismissed;
        }
        return true;
      })
      .map((n) => {
        if (n.kind === "fact") {
          const f = factMap.get(n.ref_id ?? n.id);
          if (f) {
            return {
              ...n,
              label: f.title,
              status: f.status,
              category: f.category,
              fixable: Boolean(f.suggested_fix),
              pinned: f.pinned,
              subtitle: f.line_number
                ? `${f.source_label} · 第 ${f.line_number} 行`
                : f.source_label,
            };
          }
        }
        return n;
      });

    const liveIds = new Set(syncedNodes.map((n) => n.id));
    const syncedEdges = rawEdges.filter((e) => liveIds.has(e.from) && liveIds.has(e.to));
    return { nodes: syncedNodes, edges: syncedEdges };
  }, [detail.graph, factMap]);

  // Compute scope counts for crisp filter pills
  const scopeCounts = useMemo(() => {
    const facts = liveGraph.nodes.filter((n) => n.kind === "fact");
    return {
      all: facts.length,
      issues: facts.filter(
        (n) => n.status === "hallucinated" || n.status === "conflict" || n.status === "stale"
      ).length,
      architecture: facts.filter(
        (n) => n.category === "constraint" || n.category === "architecture"
      ).length,
      fixable: facts.filter((n) => Boolean(n.fixable)).length,
    };
  }, [liveGraph.nodes]);

  // Apply scope + search filtering while preserving complete upstream/downstream chains
  const filteredGraph = useMemo(() => {
    const q = search.trim().toLowerCase();
    const { nodes, edges } = liveGraph;

    if (scope === "all" && !q) {
      return { nodes, edges, matchedIds: null as Set<string> | null };
    }

    const seedIds = new Set<string>();
    const matchedIds = new Set<string>();

    for (const n of nodes) {
      if (scope !== "all" && n.kind === "fact") {
        const passScope =
          scope === "issues"
            ? n.status === "hallucinated" || n.status === "conflict" || n.status === "stale"
            : scope === "architecture"
            ? n.category === "constraint" || n.category === "architecture"
            : Boolean(n.fixable);
        if (!passScope) continue;
      }

      if (q) {
        const hay = `${n.label} ${n.subtitle ?? ""} ${n.ref_id ?? ""}`.toLowerCase();
        if (hay.includes(q)) {
          seedIds.add(n.id);
          matchedIds.add(n.id);
        }
      } else if (n.kind === "fact") {
        seedIds.add(n.id);
      }
    }

    const liveAdj = buildEdgeAdjacency(edges);
    const keepIds = new Set<string>();
    for (const sid of seedIds) {
      const lin = computeMultiHopLineage(sid, liveAdj);
      for (const id of lin.nodeIds) keepIds.add(id);
    }

    if (keepIds.size > 0 && nodes.some((n) => n.id === "root")) {
      keepIds.add("root");
    }

    return {
      nodes: nodes.filter((n) => keepIds.has(n.id)),
      edges: edges.filter((e) => keepIds.has(e.from) && keepIds.has(e.to)),
      matchedIds: q ? matchedIds : null,
    };
  }, [liveGraph, scope, search]);

  // Compute node geometry for either 4-Column Architecture Trace ("flow") or Orbital Knowledge Map ("radial")
  const geometry = useMemo(() => {
    const { nodes, edges } = filteredGraph;
    const pos = new Map<string, NodeBox>();

    const rootNode = nodes.find((n) => n.kind === "project");
    const groupNodes = nodes.filter((n) => n.kind === "group");
    const sourceNodes = nodes.filter((n) => n.kind === "source");
    const factNodes = nodes.filter((n) => n.kind === "fact");
    const codeNodes = nodes.filter((n) => n.kind === "code");

    if (nodes.length === 0) {
      return {
        pos,
        bounds: { minX: 0, minY: 0, maxX: 860, maxY: 420 },
        columns: [] as { x: number; w: number; title: string; count: number }[],
        radii: [] as number[],
      };
    }

    if (layout === "flow") {
      const hasGroups = groupNodes.length > 0;
      const hasCode = codeNodes.length > 0;
      const hasConflicts = edges.some((e) => e.kind === "conflict");
      const hasRenameHints = edges.some((e) => e.kind === "rename_hint");

      const topY = 50;
      const col1X = 18;
      const col1W = hasGroups ? 136 : 148;
      const col2X = col1X + col1W + 44;
      const col2W = 210;
      const col3X = col2X + col2W + 46;
      const col3W = 286;
      const col4X = col3X + col3W + (hasConflicts ? 88 : 54);
      const col4W = 232;

      // Order sources by group order so Column 1 -> Column 2 edges stay clean and non-crossing
      const groupOrderMap = new Map<string, number>();
      groupNodes.forEach((g, i) => groupOrderMap.set(g.id, i));
      const srcParentMap = new Map<string, string>();
      edges.forEach((e) => {
        if (e.kind === "contains") srcParentMap.set(e.to, e.from);
      });

      const orderedSources = [...sourceNodes].sort((a, b) => {
        const ga = groupOrderMap.get(srcParentMap.get(a.id) ?? "") ?? 99;
        const gb = groupOrderMap.get(srcParentMap.get(b.id) ?? "") ?? 99;
        return ga - gb || a.label.localeCompare(b.label);
      });

      // Order facts by their parent source so Column 2 -> Column 3 edges stay nearly parallel!
      const factParentMap = new Map<string, string>();
      edges.forEach((e) => {
        if (e.kind === "extracts") factParentMap.set(e.to, e.from);
      });
      const sourceOrderMap = new Map<string, number>();
      orderedSources.forEach((s, i) => sourceOrderMap.set(s.id, i));

      const statusRank = (st: string) =>
        st === "hallucinated" ? 0 : st === "conflict" ? 1 : st === "stale" ? 2 : 3;

      const orderedFacts = [...factNodes].sort((a, b) => {
        const sa = sourceOrderMap.get(factParentMap.get(a.id) ?? "") ?? 999;
        const sb = sourceOrderMap.get(factParentMap.get(b.id) ?? "") ?? 999;
        return sa - sb || statusRank(a.status) - statusRank(b.status);
      });

      // Place Column 3 (Facts) first as the vertical spine
      const factH = 54;
      const factGap = 10;
      let curFactY = topY;
      let prevSrcId = "";
      orderedFacts.forEach((f, i) => {
        const sid = factParentMap.get(f.id) ?? "";
        if (i > 0 && sid !== prevSrcId) curFactY += 8;
        pos.set(f.id, { x: col3X, y: curFactY, w: col3W, h: factH });
        curFactY += factH + factGap;
        prevSrcId = sid;
      });

      // Place Column 2 (Sources) aligned to centroid of their extracted facts
      const srcH = 50;
      const srcDesired = orderedSources.map((s, idx) => {
        const childYs = orderedFacts
          .filter((f) => factParentMap.get(f.id) === s.id)
          .map((f) => {
            const b = pos.get(f.id)!;
            return b.y + b.h / 2;
          });
        const center =
          childYs.length > 0
            ? childYs.reduce((a, b) => a + b, 0) / childYs.length - srcH / 2
            : topY + idx * (srcH + 14);
        return { id: s.id, desiredY: center, h: srcH };
      });
      const srcYMap = resolveVerticalCollisions(srcDesired, topY, 12);
      orderedSources.forEach((s) => {
        pos.set(s.id, { x: col2X, y: srcYMap.get(s.id) ?? topY, w: col2W, h: srcH });
      });

      // Place Column 1 (Groups or Root) aligned to centroid of their child sources
      const col1H = 48;
      if (hasGroups) {
        const grpDesired = groupNodes.map((g, idx) => {
          const childYs = orderedSources
            .filter((s) => srcParentMap.get(s.id) === g.id)
            .map((s) => {
              const b = pos.get(s.id)!;
              return b.y + b.h / 2;
            });
          const center =
            childYs.length > 0
              ? childYs.reduce((a, b) => a + b, 0) / childYs.length - col1H / 2
              : topY + idx * (col1H + 16);
          return { id: g.id, desiredY: center, h: col1H };
        });
        const grpYMap = resolveVerticalCollisions(grpDesired, topY, 16);
        groupNodes.forEach((g) => {
          pos.set(g.id, { x: col1X, y: grpYMap.get(g.id) ?? topY, w: col1W, h: col1H });
        });
      } else if (rootNode) {
        const allSrcYs = orderedSources.map((s) => pos.get(s.id)!.y + srcH / 2);
        const mid =
          allSrcYs.length > 0
            ? allSrcYs.reduce((a, b) => a + b, 0) / allSrcYs.length - col1H / 2
            : topY + 60;
        pos.set(rootNode.id, { x: col1X, y: Math.max(topY, mid), w: col1W, h: col1H });
      }

      // Place Column 4 (Code Anchors) aligned to centroid of referencing facts (or source ghost path for rename targets)
      if (hasCode) {
        const codeH = 48;
        const codeDesired = codeNodes.map((cn, idx) => {
          const incomingYs: number[] = [];
          edges.forEach((e) => {
            if (e.to === cn.id && (e.kind === "references" || e.kind === "broken_ref")) {
              const fb = pos.get(e.from);
              if (fb) incomingYs.push(fb.y + fb.h / 2);
            }
          });
          // For rename targets, anchor right below their ghost predecessor
          if (incomingYs.length === 0) {
            edges.forEach((e) => {
              if (e.to === cn.id && e.kind === "rename_hint") {
                edges.forEach((e2) => {
                  if (e2.to === e.from) {
                    const fb = pos.get(e2.from);
                    if (fb) incomingYs.push(fb.y + fb.h / 2 + 58);
                  }
                });
              }
            });
          }
          const center =
            incomingYs.length > 0
              ? incomingYs.reduce((a, b) => a + b, 0) / incomingYs.length - codeH / 2
              : topY + idx * (codeH + 14);
          return { id: cn.id, desiredY: center, h: codeH };
        });
        const codeYMap = resolveVerticalCollisions(codeDesired, topY, 12);
        codeNodes.forEach((cn) => {
          pos.set(cn.id, { x: col4X, y: codeYMap.get(cn.id) ?? topY, w: col4W, h: codeH });
        });
      }

      let maxY = 340;
      pos.forEach((b) => {
        maxY = Math.max(maxY, b.y + b.h + 28);
      });
      const maxX = hasCode ? col4X + col4W + (hasRenameHints ? 84 : 24) : col3X + col3W + 52;

      const columns = [
        {
          x: col1X,
          w: col1W,
          title: hasGroups ? "来源分组" : "项目根锚点",
          count: hasGroups ? groupNodes.length : 1,
        },
        { x: col2X, w: col2W, title: "记忆文档", count: orderedSources.length },
        { x: col3X, w: col3W, title: "关键记忆", count: orderedFacts.length },
        ...(hasCode
          ? [{ x: col4X, w: col4W, title: "代码真实锚点", count: codeNodes.length }]
          : []),
      ];

      return {
        pos,
        bounds: { minX: 0, minY: 0, maxX, maxY },
        columns,
        radii: [] as number[],
      };
    }

    // Layout 2: Elliptical Orbital Knowledge Map ("radial") — wider X axis prevents horizontal card collisions
    const factParentMap = new Map<string, string>();
    edges.forEach((e) => {
      if (e.kind === "extracts") factParentMap.set(e.to, e.from);
    });

    const rxScale = 1.48;
    const ryScale = 0.94;
    const rSrc = Math.max(150, Math.min(230, sourceNodes.length * 26));
    const rFact = rSrc + Math.max(162, Math.min(340, factNodes.length * 16));
    const rCode =
      codeNodes.length > 0 ? rFact + Math.max(162, Math.min(260, codeNodes.length * 16)) : rFact;

    if (rootNode) {
      pos.set(rootNode.id, { x: -78, y: -26, w: 156, h: 52 });
    }

    // Partition 2*PI among sources proportional to their fact count (min weight 1)
    const srcWeights = sourceNodes.map((s) =>
      Math.max(1, factNodes.filter((f) => factParentMap.get(f.id) === s.id).length)
    );
    const totalWeight = srcWeights.reduce((a, b) => a + b, 0) || 1;
    let angleCursor = -Math.PI / 2;

    sourceNodes.forEach((s, idx) => {
      const span = (srcWeights[idx] / totalWeight) * Math.PI * 2;
      const midAngle = angleCursor + span / 2;
      const sw = 170;
      const sh = 40;
      pos.set(s.id, {
        x: Math.cos(midAngle) * rSrc * rxScale - sw / 2,
        y: Math.sin(midAngle) * rSrc * ryScale - sh / 2,
        w: sw,
        h: sh,
        angle: midAngle,
      });

      const myFacts = factNodes.filter((f) => factParentMap.get(f.id) === s.id);
      myFacts.forEach((f, fi) => {
        const frac = (fi + 0.5) / Math.max(1, myFacts.length);
        const fAngle = angleCursor + span * (0.12 + 0.76 * frac);
        const fw = 204;
        const fh = 42;
        pos.set(f.id, {
          x: Math.cos(fAngle) * rFact * rxScale - fw / 2,
          y: Math.sin(fAngle) * rFact * ryScale - fh / 2,
          w: fw,
          h: fh,
          angle: fAngle,
        });
      });

      angleCursor += span;
    });

    // Place Code Anchors on outer orbit near mean angle of referencing facts, de-overlapped angularly
    const codeAngles = codeNodes.map((cn, idx) => {
      const angs: number[] = [];
      edges.forEach((e) => {
        if (e.to === cn.id && (e.kind === "references" || e.kind === "broken_ref")) {
          const fb = pos.get(e.from);
          if (fb?.angle !== undefined) angs.push(fb.angle);
        }
      });
      if (angs.length === 0) {
        // Place rename targets right next to their ghost source code node
        edges.forEach((e) => {
          if (e.to === cn.id && e.kind === "rename_hint") {
            edges.forEach((e2) => {
              if (e2.to === e.from) {
                const fb = pos.get(e2.from);
                if (fb?.angle !== undefined) angs.push(fb.angle + 0.34);
              }
            });
          }
        });
      }
      let targetAng = (idx / Math.max(1, codeNodes.length)) * Math.PI * 2 - Math.PI / 2;
      if (angs.length > 0) {
        const sx = angs.reduce((acc, a) => acc + Math.cos(a), 0);
        const sy = angs.reduce((acc, a) => acc + Math.sin(a), 0);
        targetAng = Math.atan2(sy, sx);
      }
      return { node: cn, angle: targetAng };
    });

    codeAngles.sort((a, b) => a.angle - b.angle);
    const minAngStep = Math.min(0.36, (Math.PI * 2) / Math.max(codeAngles.length, 1));
    for (let i = 1; i < codeAngles.length; i++) {
      if (codeAngles[i].angle - codeAngles[i - 1].angle < minAngStep) {
        codeAngles[i].angle = codeAngles[i - 1].angle + minAngStep;
      }
    }

    codeAngles.forEach(({ node: cn, angle }) => {
      const cw = 196;
      const ch = 40;
      pos.set(cn.id, {
        x: Math.cos(angle) * rCode * rxScale - cw / 2,
        y: Math.sin(angle) * rCode * ryScale - ch / 2,
        w: cw,
        h: ch,
        angle,
      });
    });

    let minX = -260;
    let minY = -220;
    let maxX = 260;
    let maxY = 220;
    pos.forEach((b) => {
      minX = Math.min(minX, b.x - 24);
      minY = Math.min(minY, b.y - 24);
      maxX = Math.max(maxX, b.x + b.w + 24);
      maxY = Math.max(maxY, b.y + b.h + 24);
    });

    return {
      pos,
      bounds: { minX, minY, maxX, maxY },
      columns: [] as { x: number; w: number; title: string; count: number }[],
      radii: codeNodes.length > 0 ? [rSrc, rFact, rCode] : [rSrc, rFact],
    };
  }, [filteredGraph, layout]);

  // Measure container size with ResizeObserver for crisp auto-fit
  useEffect(() => {
    const el = stageRef.current;
    if (!el) return;
    const update = () => {
      const rect = el.getBoundingClientRect();
      if (rect.width > 0 && rect.height > 0) {
        setStageSize({ w: rect.width, h: rect.height });
      }
    };
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => ro.disconnect();
  }, [fullscreen]);

  const fitToView = useCallback(() => {
    const { minX, minY, maxX, maxY } = geometry.bounds;
    const gw = Math.max(1, maxX - minX);
    const gh = Math.max(1, maxY - minY);
    const pad = 20;
    const availW = Math.max(180, stageSize.w - pad * 2);
    const availH = Math.max(180, stageSize.h - pad * 2);
    const fitScale = Math.min(availW / gw, availH / gh, 1.08);
    const minReadable = layout === "flow" && gh > gw * 1.35 ? Math.min(availW / gw, 0.62) : 0.24;
    const clamped = Math.max(minReadable, Math.min(1.08, fitScale));
    const tx = (stageSize.w - gw * clamped) / 2 - minX * clamped;
    const ty =
      gh * clamped > availH
        ? pad - minY * clamped
        : (stageSize.h - gh * clamped) / 2 - minY * clamped;
    setCam({ scale: clamped, tx, ty });
  }, [geometry.bounds, layout, stageSize.h, stageSize.w]);

  useEffect(() => {
    setHoverId(null);
    setFocusNodeId(null);
    setSearch("");
  }, [detail.summary.id]);

  useEffect(() => {
    if (scope === "fixable" && scopeCounts.fixable === 0) {
      setScope("all");
    }
  }, [scope, scopeCounts.fixable]);

  useEffect(() => {
    fitToView();
  }, [fitToView, detail.summary.id, layout, scope, fullscreen]);

  useEscapeLayer(fullscreen || Boolean(focusNodeId), ESCAPE_PRIORITY.FULLSCREEN, () => {
    if (fullscreen) setFullscreen(false);
    else setFocusNodeId(null);
  });

  const zoomBy = useCallback(
    (factor: number, cx = stageSize.w / 2, cy = stageSize.h / 2) => {
      setCam((prev) => {
        const nextScale = Math.max(0.32, Math.min(2.2, prev.scale * factor));
        const ratio = nextScale / prev.scale;
        return {
          scale: nextScale,
          tx: cx - (cx - prev.tx) * ratio,
          ty: cy - (cy - prev.ty) * ratio,
        };
      });
    },
    [stageSize.h, stageSize.w]
  );

  useEffect(() => {
    const el = stageRef.current;
    if (!el) return;
    const onNativeWheel = (e: WheelEvent) => {
      if (!fullscreen && !e.ctrlKey && !e.metaKey) {
        return;
      }
      e.preventDefault();
      const rect = el.getBoundingClientRect();
      const cx = e.clientX - rect.left;
      const cy = e.clientY - rect.top;
      const factor = e.deltaY < 0 ? 1.12 : 0.89;
      zoomBy(factor, cx, cy);
    };
    el.addEventListener("wheel", onNativeWheel, { passive: false });
    return () => el.removeEventListener("wheel", onNativeWheel);
  }, [fullscreen, zoomBy]);

  const handlePointerDown = (e: ReactPointerEvent<HTMLDivElement>) => {
    if ((e.target as HTMLElement).closest("button, input, .mg-node-hit, .mg-edge-hit")) return;
    e.currentTarget.setPointerCapture(e.pointerId);
    setPanning(true);
    dragRef.current = {
      startX: e.clientX,
      startY: e.clientY,
      origTx: cam.tx,
      origTy: cam.ty,
      moved: false,
    };
  };

  const handlePointerMove = (e: ReactPointerEvent<HTMLDivElement>) => {
    const drag = dragRef.current;
    if (!drag) return;
    const dx = e.clientX - drag.startX;
    const dy = e.clientY - drag.startY;
    const { origTx, origTy } = drag;
    if (Math.abs(dx) > 3 || Math.abs(dy) > 3) drag.moved = true;
    setCam((prev) => ({
      ...prev,
      tx: origTx + dx,
      ty: origTy + dy,
    }));
  };

  const handlePointerUp = () => {
    if (dragRef.current && !dragRef.current.moved) {
      setFocusNodeId(null);
    }
    dragRef.current = null;
    setPanning(false);
  };

  const edgeAdjacency = useMemo(
    () => buildEdgeAdjacency(filteredGraph.edges),
    [filteredGraph.edges]
  );

  const activeId = hoverId ?? focusNodeId ?? selectedFactId;
  const lineage = useMemo(() => {
    if (!activeId) return null;
    return computeMultiHopLineage(activeId, edgeAdjacency);
  }, [activeId, edgeAdjacency]);

  const hoveredNode = useMemo(
    () => (hoverId ? filteredGraph.nodes.find((n) => n.id === hoverId) ?? null : null),
    [filteredGraph.nodes, hoverId]
  );

  const focusedNode = useMemo(
    () => (focusNodeId ? filteredGraph.nodes.find((n) => n.id === focusNodeId) ?? null : null),
    [filteredGraph.nodes, focusNodeId]
  );

  const handleNodeClick = (node: GraphNode) => {
    if (node.kind === "fact") {
      setFocusNodeId(null);
      if (fullscreen) setFullscreen(false);
      onSelectFact(node.ref_id ?? node.id);
    } else if (node.kind === "source" || node.kind === "code" || node.kind === "group") {
      setFocusNodeId((prev) => (prev === node.id ? null : node.id));
    }
  };

  const handleOpenFocusedAsset = () => {
    if (!focusedNode) return;
    if (focusedNode.kind === "source") {
      const src = sourceMap.get(focusedNode.ref_id ?? focusedNode.id);
      if (src) onOpenPath(src.path);
    } else if (focusedNode.kind === "code" && focusedNode.ref_id && focusedNode.category !== "toolchain") {
      const base = detail.summary.path.replace(/\/$/, "");
      onOpenPath(`${base}/${focusedNode.ref_id}`);
    }
  };

  const focusedRelatedFactId = useMemo<string | null>(() => {
    if (!focusedNode) return null;
    if (focusedNode.kind === "source") {
      const f = detail.facts.find(
        (x) => !x.dismissed && x.source_id === (focusedNode.ref_id ?? focusedNode.id)
      );
      return f?.id ?? null;
    }
    if (focusedNode.kind === "code") {
      const direct = filteredGraph.edges.find(
        (e) => e.to === focusedNode.id && (e.kind === "broken_ref" || e.kind === "references")
      );
      if (direct) return direct.from;
      const rename = filteredGraph.edges.find(
        (e) => e.to === focusedNode.id && e.kind === "rename_hint"
      );
      if (rename) {
        const upstream = filteredGraph.edges.find(
          (e) => e.to === rename.from && (e.kind === "broken_ref" || e.kind === "references")
        );
        if (upstream) return upstream.from;
      }
    }
    return null;
  }, [detail.facts, filteredGraph.edges, focusedNode]);

  const handleInspectFirstRelatedFact = () => {
    if (!focusedRelatedFactId) return;
    if (fullscreen) setFullscreen(false);
    onSelectFact(focusedRelatedFactId);
  };

  // Summary counts for legend strip
  const visibleCounts = useMemo(() => {
    const nodes = filteredGraph.nodes;
    return {
      sources: nodes.filter((n) => n.kind === "source").length,
      facts: nodes.filter((n) => n.kind === "fact").length,
      codes: nodes.filter((n) => n.kind === "code").length,
      conflicts: filteredGraph.edges.filter((e) => e.kind === "conflict").length,
    };
  }, [filteredGraph]);

  // Visible nodes for current layout (in flow mode we hide root when groups exist; in radial mode we hide groups)
  const renderNodes = useMemo(() => {
    const hasGroups = filteredGraph.nodes.some((n) => n.kind === "group");
    return filteredGraph.nodes.filter((n) => {
      if (layout === "flow" && hasGroups && n.kind === "project") return false;
      if (layout === "radial" && n.kind === "group") return false;
      return geometry.pos.has(n.id);
    });
  }, [filteredGraph.nodes, geometry.pos, layout]);

  // Edges adapted for current layout (in radial mode root connects directly to sources)
  const renderEdges = useMemo(() => {
    const out: { edge: GraphEdge; origIdx: number }[] = [];
    if (layout === "flow") {
      filteredGraph.edges.forEach((e, idx) => {
        if (geometry.pos.has(e.from) && geometry.pos.has(e.to)) {
          out.push({ edge: e, origIdx: idx });
        }
      });
      return out;
    }
    filteredGraph.edges.forEach((e, idx) => {
      if (e.kind === "contains" && e.from.startsWith("group:")) {
        if (geometry.pos.has("root") && geometry.pos.has(e.to)) {
          out.push({ edge: { ...e, from: "root" }, origIdx: idx });
        }
        return;
      }
      if (geometry.pos.has(e.from) && geometry.pos.has(e.to)) {
        out.push({ edge: e, origIdx: idx });
      }
    });
    return out;
  }, [filteredGraph.edges, geometry.pos, layout]);

  const conflictIndexMap = useMemo(() => {
    const m = new Map<string, number>();
    let idx = 0;
    filteredGraph.edges.forEach((e) => {
      if (e.kind === "conflict") {
        m.set(`${e.from}::${e.to}`, idx++);
      }
    });
    return m;
  }, [filteredGraph.edges]);

  const hoveredFact =
    hoveredNode?.kind === "fact" ? factMap.get(hoveredNode.ref_id ?? hoveredNode.id) : null;

  return (
    <div className={`mg-workbench ${fullscreen ? "fullscreen" : ""}`}>
      {/* Top Toolbar */}
      <div className="mg-toolbar">
        <div className="mg-toolbar-group">
          <SegmentedControl<GraphLayoutMode>
            value={layout}
            onChange={setLayout}
            options={[
              { value: "flow", label: "溯源拓扑" },
              { value: "radial", label: "全景星图" },
            ]}
          />
          <div style={{ display: "flex", gap: 4, flexWrap: "wrap" }}>
            {(
              [
                ["all", `全部 · ${scopeCounts.all}`],
                ["issues", `问题链路 · ${scopeCounts.issues}`],
                ["architecture", `红线与架构 · ${scopeCounts.architecture}`],
                ...(scopeCounts.fixable > 0
                  ? ([["fixable", `可修复 · ${scopeCounts.fixable}`]] as [GraphScope, string][])
                  : []),
              ] as [GraphScope, string][]
            ).map(([val, label]) => (
              <button
                key={val}
                className={`btn sm ${scope === val ? "primary" : "ghost"}`}
                onClick={() => {
                  setFocusNodeId(null);
                  setScope(val);
                }}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="mg-toolbar-group">
          <div style={{ position: "relative", display: "flex", alignItems: "center" }}>
            <Search
              size={12}
              className="muted"
              style={{ position: "absolute", left: 8, pointerEvents: "none" }}
            />
            <input
              className="mac-input"
              style={{ width: 175, paddingLeft: 26, paddingRight: search ? 24 : 8, height: 26, fontSize: 12 }}
              placeholder="搜索节点或路径..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
            {search && (
              <button
                className="icon-btn"
                style={{ position: "absolute", right: 2, width: 20, height: 20 }}
                onClick={() => setSearch("")}
              >
                <X size={11} />
              </button>
            )}
          </div>
          <button
            className="btn sm"
            onClick={() => setFullscreen((v) => !v)}
            title={fullscreen ? "退出全屏" : "全屏展开图谱"}
          >
            {fullscreen ? <Minimize2 size={12} /> : <Maximize2 size={12} />}
            {fullscreen ? "退出全屏" : "全屏"}
          </button>
        </div>
      </div>

      {/* Interactive SVG Stage */}
      <div
        ref={stageRef}
        className={`mg-canvas-stage ${panning ? "panning" : ""}`}
        onPointerDown={handlePointerDown}
        onPointerMove={handlePointerMove}
        onPointerUp={handlePointerUp}
        onPointerCancel={handlePointerUp}
      >
        {/* Top-Right Zoom & Fit HUD */}
        <div className="mg-hud-top-right">
          <button className="icon-btn" title="缩小" onClick={() => zoomBy(0.84)}>
            <Minus size={12} />
          </button>
          <span className="mono muted" style={{ fontSize: 11, minWidth: 38, textAlign: "center" }}>
            {Math.round(cam.scale * 100)}%
          </span>
          <button className="icon-btn" title="放大" onClick={() => zoomBy(1.18)}>
            <Plus size={12} />
          </button>
          <button className="icon-btn" title="适配画布" onClick={fitToView}>
            <Crosshair size={12} />
          </button>
        </div>

        {/* Top-Left Focused Source / Code Banner */}
        {focusedNode && (
          <div className="mg-hud-focus">
            <span
              className="dot"
              style={{ background: statusColor(focusedNode.status), flexShrink: 0 }}
            />
            <span className="truncate" style={{ fontWeight: 600 }}>
              {focusedNode.label}
            </span>
            {focusedNode.subtitle && (
              <span className="muted mono truncate" style={{ fontSize: 10.5 }}>
                {focusedNode.subtitle}
              </span>
            )}
            {(focusedNode.kind === "source" ||
              (focusedNode.kind === "code" &&
                focusedNode.status !== "hallucinated" &&
                focusedNode.category !== "toolchain")) && (
              <button className="btn sm" style={{ flexShrink: 0 }} onClick={handleOpenFocusedAsset}>
                <FolderOpen size={11} /> 打开
              </button>
            )}
            {focusedRelatedFactId && (
              <button
                className="btn ghost sm"
                style={{ flexShrink: 0 }}
                onClick={handleInspectFirstRelatedFact}
              >
                查记忆
              </button>
            )}
            <button
              className="icon-btn"
              style={{ flexShrink: 0 }}
              onClick={() => setFocusNodeId(null)}
            >
              <X size={11} />
            </button>
          </div>
        )}

        {/* Bottom-Left Rich Hover Card */}
        {hoveredNode && (
          <div className="mg-hud-hover">
            <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
              <span
                className="dot"
                style={{ background: statusColor(hoveredNode.status), flexShrink: 0 }}
              />
              <strong style={{ fontSize: 12, lineHeight: 1.35 }}>{hoveredNode.label}</strong>
            </div>
            {hoveredFact ? (
              <>
                <div className="secondary" style={{ fontSize: 11.5, lineHeight: 1.45 }}>
                  {hoveredFact.evidence}
                </div>
                <div className="muted mono" style={{ fontSize: 10.5 }}>
                  {hoveredFact.source_label}
                  {hoveredFact.line_number ? ` · 第 ${hoveredFact.line_number} 行` : ""} ·{" "}
                  {STATUS_LABEL[hoveredFact.status] ?? hoveredFact.status}
                </div>
              </>
            ) : (
              hoveredNode.subtitle && (
                <div className="muted mono" style={{ fontSize: 11 }}>
                  {hoveredNode.subtitle}
                </div>
              )
            )}
          </div>
        )}

        {renderNodes.length === 0 ? (
          <div
            className="muted"
            style={{
              height: "100%",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              fontSize: 12.5,
            }}
          >
            当前筛选条件下没有匹配的图谱节点
          </div>
        ) : (
          <svg width="100%" height="100%" style={{ display: "block" }}>
            <defs>
              <marker
                id="mg-arrow-ref"
                viewBox="0 0 8 8"
                refX="7"
                refY="4"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 7 4 L 0 7 z" fill="var(--emerald)" />
              </marker>
              <marker
                id="mg-arrow-broken"
                viewBox="0 0 8 8"
                refX="7"
                refY="4"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 7 4 L 0 7 z" fill="var(--coral)" />
              </marker>
              <marker
                id="mg-arrow-rename"
                viewBox="0 0 8 8"
                refX="7"
                refY="4"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 7 4 L 0 7 z" fill="var(--accent)" />
              </marker>

              {renderNodes.map((node) => {
                const box = geometry.pos.get(node.id);
                if (!box) return null;
                return (
                  <clipPath key={`clip-${node.id}`} id={`mg-c-${sanitizeSvgId(node.id)}`}>
                    <rect x={box.x + 12} y={box.y} width={Math.max(24, box.w - 20)} height={box.h} />
                  </clipPath>
                );
              })}
            </defs>

            <g transform={`translate(${cam.tx}, ${cam.ty}) scale(${cam.scale})`}>
              {/* Flow Mode Column Headers & Subtle Lane Guides */}
              {layout === "flow" &&
                geometry.columns.map((col, ci) => (
                  <g key={col.title}>
                    {ci > 0 && (
                      <line
                        x1={col.x - 32}
                        y1={14}
                        x2={col.x - 32}
                        y2={geometry.bounds.maxY - 12}
                        stroke="var(--hairline)"
                        strokeDasharray="3 5"
                      />
                    )}
                    <text
                      x={col.x + 4}
                      y={28}
                      fill="var(--ink-secondary)"
                      fontSize="11.5"
                      fontWeight="600"
                    >
                      {col.title} · {col.count}
                    </text>
                  </g>
                ))}

              {/* Radial Mode Subtle Elliptical Orbit Rings */}
              {layout === "radial" && (
                <g opacity={0.48}>
                  {geometry.radii.map((r) => (
                    <ellipse
                      key={r}
                      cx={0}
                      cy={0}
                      rx={r * 1.48}
                      ry={r * 0.94}
                      fill="none"
                      stroke="var(--hairline)"
                      strokeDasharray="4 6"
                    />
                  ))}
                </g>
              )}

              {/* Edges */}
              {renderEdges.map(({ edge: e, origIdx }, idx) => {
                const a = geometry.pos.get(e.from);
                const b = geometry.pos.get(e.to);
                if (!a || !b) return null;

                const isLit =
                  !lineage ||
                  (lineage.nodeIds.has(e.from) && lineage.nodeIds.has(e.to)) ||
                  lineage.edgeIndices.has(origIdx);
                const opacity = isLit ? (lineage ? 0.95 : 0.72) : 0.1;

                if (e.kind === "conflict") {
                  if (layout === "flow") {
                    const x1 = a.x + a.w;
                    const y1 = a.y + a.h / 2;
                    const x2 = b.x + b.w;
                    const y2 = b.y + b.h / 2;
                    const cIdx = conflictIndexMap.get(`${e.from}::${e.to}`) ?? 0;
                    const bulge = 46 + cIdx * 24;
                    const cx = Math.max(x1, x2) + bulge;
                    const midY = (y1 + y2) / 2;
                    const labelX = Math.max(x1, x2) + bulge * 0.72;
                    return (
                      <g
                        key={`edge-${idx}`}
                        className="mg-edge-hit"
                        opacity={opacity}
                        style={{ transition: "opacity 140ms ease", cursor: onJumpConflicts ? "pointer" : "default" }}
                        onClick={() => {
                          if (fullscreen) setFullscreen(false);
                          onJumpConflicts?.();
                        }}
                      >
                        <path
                          d={`M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`}
                          fill="none"
                          stroke="var(--coral)"
                          strokeWidth={2.2}
                          strokeDasharray="5 3"
                        />
                        {e.label && (
                          <g transform={`translate(${labelX - 38}, ${midY - 10})`}>
                            <rect
                              width={76}
                              height={20}
                              rx={10}
                              fill="var(--bg-popover)"
                              stroke="var(--coral-border)"
                            />
                            <text
                              x={38}
                              y={13.5}
                              textAnchor="middle"
                              fill="var(--coral)"
                              fontSize="9.5"
                              fontWeight="600"
                            >
                              {e.label.slice(0, 7)}
                            </text>
                          </g>
                        )}
                      </g>
                    );
                  } else {
                    const x1 = a.x + a.w / 2;
                    const y1 = a.y + a.h / 2;
                    const x2 = b.x + b.w / 2;
                    const y2 = b.y + b.h / 2;
                    const mx = (x1 + x2) * 0.28;
                    const my = (y1 + y2) * 0.28;
                    return (
                      <g
                        key={`edge-${idx}`}
                        className="mg-edge-hit"
                        opacity={opacity}
                        style={{ cursor: onJumpConflicts ? "pointer" : "default" }}
                        onClick={() => {
                          if (fullscreen) setFullscreen(false);
                          onJumpConflicts?.();
                        }}
                      >
                        <path
                          d={`M ${x1} ${y1} Q ${mx} ${my}, ${x2} ${y2}`}
                          fill="none"
                          stroke="var(--coral)"
                          strokeWidth={2.2}
                          strokeDasharray="5 3"
                        />
                        {e.label && (
                          <text
                            x={mx}
                            y={my - 4}
                            textAnchor="middle"
                            fill="var(--coral)"
                            fontSize="10"
                            fontWeight="600"
                          >
                            {e.label}
                          </text>
                        )}
                      </g>
                    );
                  }
                }

                if (e.kind === "rename_hint") {
                  if (layout === "radial") {
                    const x1 = a.x + a.w / 2;
                    const y1 = a.y + a.h / 2;
                    const x2 = b.x + b.w / 2;
                    const y2 = b.y + b.h / 2;
                    const mx = (x1 + x2) / 2;
                    const my = (y1 + y2) / 2;
                    const cx = mx * 1.16;
                    const cy = my * 1.16;
                    return (
                      <g key={`edge-${idx}`} opacity={opacity} style={{ transition: "opacity 140ms ease" }}>
                        <path
                          d={`M ${x1} ${y1} Q ${cx} ${cy}, ${x2} ${y2}`}
                          fill="none"
                          stroke="var(--accent)"
                          strokeWidth={1.8}
                          strokeDasharray="3 3"
                          markerEnd="url(#mg-arrow-rename)"
                        />
                      </g>
                    );
                  }
                  const x1 = a.x + a.w;
                  const y1 = a.y + a.h / 2;
                  const x2 = b.x + b.w;
                  const y2 = b.y + b.h / 2;
                  const cx = Math.max(x1, x2) + 46;
                  const midY = (y1 + y2) / 2;
                  return (
                    <g key={`edge-${idx}`} opacity={opacity} style={{ transition: "opacity 140ms ease" }}>
                      <path
                        d={`M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2 + 2} ${y2}`}
                        fill="none"
                        stroke="var(--accent)"
                        strokeWidth={1.8}
                        strokeDasharray="2 3"
                        markerEnd="url(#mg-arrow-rename)"
                      />
                      <text
                        x={cx - 8}
                        y={midY + 3}
                        fill="var(--accent)"
                        fontSize="9.5"
                        fontWeight="600"
                      >
                        迁移建议
                      </text>
                    </g>
                  );
                }

                if (e.kind === "imports") {
                  let impD = "";
                  if (layout === "flow") {
                    const x1 = a.x + a.w;
                    const y1 = a.y + a.h / 2;
                    const x2 = b.x + b.w;
                    const y2 = b.y + b.h / 2;
                    const cx = Math.max(x1, x2) + 42;
                    impD = `M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`;
                  } else {
                    const x1 = a.x + a.w / 2;
                    const y1 = a.y + a.h / 2;
                    const x2 = b.x + b.w / 2;
                    const y2 = b.y + b.h / 2;
                    const mx = (x1 + x2) / 2;
                    const my = (y1 + y2) / 2;
                    impD = `M ${x1} ${y1} Q ${mx * 1.1} ${my * 1.1}, ${x2} ${y2}`;
                  }
                  return (
                    <path
                      key={`edge-${idx}`}
                      d={impD}
                      fill="none"
                      stroke="var(--indigo)"
                      strokeWidth={isLit && lineage ? 2 : 1.5}
                      opacity={opacity}
                      style={{ transition: "opacity 140ms ease" }}
                    />
                  );
                }

                // Standard directional edge
                let pathD = "";
                if (layout === "flow") {
                  const x1 = a.x + a.w;
                  const y1 = a.y + a.h / 2;
                  const x2 = b.x;
                  const y2 = b.y + b.h / 2;
                  const midX = (x1 + x2) / 2;
                  pathD = `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`;
                } else {
                  const x1 = a.x + a.w / 2;
                  const y1 = a.y + a.h / 2;
                  const x2 = b.x + b.w / 2;
                  const y2 = b.y + b.h / 2;
                  const mx = (x1 + x2) / 2;
                  const my = (y1 + y2) / 2;
                  pathD = `M ${x1} ${y1} Q ${mx * 0.92} ${my * 0.92}, ${x2} ${y2}`;
                }

                const isBroken = e.kind === "broken_ref";
                const isRef = e.kind === "references";
                const isCommunity = e.kind === "community_member";
                const stroke = isBroken
                  ? "var(--coral)"
                  : isRef
                  ? "var(--emerald)"
                  : isCommunity
                  ? "var(--indigo)"
                  : "var(--border-strong)";

                return (
                  <path
                    key={`edge-${idx}`}
                    d={pathD}
                    fill="none"
                    stroke={stroke}
                    strokeWidth={isLit && lineage ? 2 : isBroken ? 1.6 : 1.25}
                    strokeDasharray={isBroken || isRef || isCommunity ? "4 3" : undefined}
                    markerEnd={
                      layout === "flow"
                        ? isBroken
                          ? "url(#mg-arrow-broken)"
                          : isRef
                          ? "url(#mg-arrow-ref)"
                          : undefined
                        : undefined
                    }
                    opacity={opacity}
                    style={{ transition: "opacity 140ms ease" }}
                  />
                );
              })}

              {/* Nodes */}
              {renderNodes.map((node) => {
                const box = geometry.pos.get(node.id);
                if (!box) return null;

                const isSelected =
                  selectedFactId === node.id ||
                  selectedFactId === node.ref_id ||
                  focusNodeId === node.id;
                const isSearchHit = Boolean(filteredGraph.matchedIds?.has(node.id));
                const isDimmed = Boolean(lineage && !lineage.nodeIds.has(node.id));

                const fill = nodeFillColor(node, isSelected);
                const border = isSearchHit ? "var(--accent)" : nodeBorderColor(node, isSelected);
                const accentCol =
                  node.kind === "project" || node.category === "rename_target"
                    ? "var(--accent)"
                    : statusColor(node.status);
                const clipId = `url(#mg-c-${sanitizeSvgId(node.id)})`;

                const catMeta = node.kind === "fact" ? CAT_SHORT[node.category] : null;
                const isGhostCode = node.kind === "code" && node.status === "hallucinated";

                return (
                  <g
                    key={node.id}
                    className="mg-node-hit"
                    style={{
                      cursor: node.kind === "project" ? "default" : "pointer",
                      opacity: isDimmed ? 0.24 : 1,
                      transition: "opacity 140ms ease",
                    }}
                    onMouseEnter={() => setHoverId(node.id)}
                    onMouseLeave={() => setHoverId((cur) => (cur === node.id ? null : cur))}
                    onClick={(ev) => {
                      ev.stopPropagation();
                      handleNodeClick(node);
                    }}
                  >
                    <rect
                      x={box.x}
                      y={box.y}
                      width={box.w}
                      height={box.h}
                      rx={node.kind === "project" ? 12 : 9}
                      fill={fill}
                      stroke={border}
                      strokeWidth={isSelected || isSearchHit ? 1.8 : 1}
                      strokeDasharray={isGhostCode ? "4 3" : undefined}
                    />

                    {/* Left Semantic Accent Bar */}
                    <rect
                      x={box.x + 1}
                      y={box.y + 7}
                      width={3}
                      height={Math.max(10, box.h - 14)}
                      rx={1.5}
                      fill={accentCol}
                    />

                    {/* Fact Card Layout (Two-Tier Structured Card) */}
                    {node.kind === "fact" ? (
                      <>
                        {/* Top metadata strip */}
                        <circle cx={box.x + 16} cy={box.y + 15} r={3.5} fill={accentCol} />
                        {catMeta && (
                          <text
                            x={box.x + 25}
                            y={box.y + 18.5}
                            fill={catMeta.color}
                            fontSize="9.5"
                            fontWeight="600"
                          >
                            {catMeta.label}
                          </text>
                        )}
                        {node.fixable && (
                          <g transform={`translate(${box.x + box.w - 46}, ${box.y + 7})`}>
                            <rect
                              width={38}
                              height={15}
                              rx={7.5}
                              fill="var(--emerald-soft)"
                              stroke="var(--emerald-border)"
                              strokeWidth={0.8}
                            />
                            <text
                              x={19}
                              y={10.5}
                              textAnchor="middle"
                              fill="var(--emerald)"
                              fontSize="8.5"
                              fontWeight="600"
                            >
                              可修复
                            </text>
                          </g>
                        )}
                        {!node.fixable && node.pinned && (
                          <g transform={`translate(${box.x + box.w - 46}, ${box.y + 7})`}>
                            <rect
                              width={38}
                              height={15}
                              rx={7.5}
                              fill="var(--accent-soft)"
                              stroke="var(--accent-border)"
                              strokeWidth={0.8}
                            />
                            <text
                              x={19}
                              y={10.5}
                              textAnchor="middle"
                              fill="var(--accent)"
                              fontSize="8.5"
                              fontWeight="600"
                            >
                              已锁定
                            </text>
                          </g>
                        )}
                        {/* Fact Title */}
                        <text
                          x={box.x + 14}
                          y={box.y + (box.h >= 50 ? 39 : 34)}
                          fill="var(--ink-primary)"
                          fontSize="11.5"
                          fontWeight="500"
                          clipPath={clipId}
                        >
                          {node.label}
                        </text>
                      </>
                    ) : (
                      /* Project / Group / Source / Code Two-Line Card */
                      <>
                        <text
                          x={box.x + 14}
                          y={box.y + (node.subtitle ? 20 : box.h / 2 + 4)}
                          fill={isGhostCode ? "var(--coral)" : "var(--ink-primary)"}
                          fontSize={node.kind === "project" ? "13" : "11.5"}
                          fontWeight={node.kind === "project" || node.kind === "group" ? "700" : "600"}
                          fontFamily={node.kind === "code" ? "var(--font-mono)" : "var(--font-sans)"}
                          clipPath={clipId}
                        >
                          {node.label}
                        </text>
                        {node.subtitle && (
                          <text
                            x={box.x + 14}
                            y={box.y + box.h - 10}
                            fill="var(--ink-tertiary)"
                            fontSize="10"
                            fontFamily={node.kind === "code" ? "var(--font-mono)" : "var(--font-sans)"}
                            clipPath={clipId}
                          >
                            {node.subtitle}
                          </text>
                        )}
                      </>
                    )}
                  </g>
                );
              })}
            </g>
          </svg>
        )}
      </div>

      {/* Bottom Legend & Counts Strip */}
      <div className="mg-legend-bar">
        <div className="mg-legend-items">
          <span className="mg-legend-chip">
            <span className="dot emerald" /> 已验证
          </span>
          <span className="mg-legend-chip">
            <span className="dot" style={{ background: "var(--indigo)" }} /> 核心枢纽
          </span>
          <span className="mg-legend-chip">
            <span className="dot amber" /> 疑似过期
          </span>
          <span className="mg-legend-chip">
            <span className="dot coral" /> 幻觉/冲突
          </span>
          <span className="mg-legend-chip">
            <span className="mg-edge-swatch ref" /> 代码引用
          </span>
          <span className="mg-legend-chip">
            <span className="mg-edge-swatch broken" /> 失效路径
          </span>
          <span className="mg-legend-chip">
            <span className="mg-edge-swatch conflict" /> 跨文档冲突
          </span>
        </div>
        <div className="mono muted">
          来源 {visibleCounts.sources} · 记忆 {visibleCounts.facts} · 代码锚点 {visibleCounts.codes}
          {detail.architecture?.confidence_summary
            ? ` · 确定 ${detail.architecture.confidence_summary.extracted} · 推断 ${detail.architecture.confidence_summary.inferred}`
            : ""}
          {visibleCounts.conflicts > 0 ? ` · 冲突 ${visibleCounts.conflicts}` : ""}
        </div>
      </div>
    </div>
  );
});
