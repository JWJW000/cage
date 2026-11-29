import { memo, useState } from "react";
import type { GraphNode, MemoryGraph } from "../../types";

interface Props {
  graph: MemoryGraph;
  selectedId: string | null;
  onSelectNode: (node: GraphNode) => void;
}

function statusColor(status: string): string {
  switch (status) {
    case "hallucinated":
      return "var(--coral)";
    case "conflict":
    case "stale":
      return "var(--amber)";
    case "verified":
      return "var(--emerald)";
    default:
      return "var(--ink-tertiary)";
  }
}

function statusBg(status: string): string {
  switch (status) {
    case "hallucinated":
      return "var(--coral-soft)";
    case "conflict":
    case "stale":
      return "var(--amber-soft)";
    case "verified":
      return "var(--emerald-soft)";
    default:
      return "var(--bg-elevated)";
  }
}

export const MemoryGraphCanvas = memo(function MemoryGraphCanvas({ graph, selectedId, onSelectNode }: Props) {
  const [hoverId, setHoverId] = useState<string | null>(null);

  const rootNode = graph.nodes.find((n) => n.kind === "project");
  const sourceNodes = graph.nodes.filter((n) => n.kind === "source");
  const factNodes = graph.nodes.filter((n) => n.kind === "fact");

  if (!rootNode || (sourceNodes.length === 0 && factNodes.length === 0)) {
    return (
      <div className="muted" style={{ padding: "40px 16px", textAlign: "center" }}>
        当前项目暂无可绘制的记忆图谱节点
      </div>
    );
  }

  const W = 860;
  const topPad = 48;
  const botPad = 24;
  const maxRows = Math.max(sourceNodes.length, factNodes.length, 4);
  const H = Math.max(360, topPad + botPad + maxRows * 48);
  const usableH = H - topPad - botPad;

  const pos = new Map<string, { x: number; y: number; w: number; h: number }>();

  // Column 1: Project Root
  const rootW = 154;
  const rootH = 44;
  pos.set(rootNode.id, { x: 20, y: topPad + usableH / 2 - rootH / 2, w: rootW, h: rootH });

  // Column 2: Memory Sources
  const srcW = 200;
  const srcH = 34;
  const srcStep = sourceNodes.length > 1 ? (usableH - srcH) / (sourceNodes.length - 1) : 0;
  sourceNodes.forEach((n, idx) => {
    const y = sourceNodes.length === 1 ? topPad + usableH / 2 - srcH / 2 : topPad + idx * srcStep;
    pos.set(n.id, { x: 244, y, w: srcW, h: srcH });
  });

  // Column 3: Key Memory Facts
  const factW = 310;
  const factH = 34;
  const factStep = factNodes.length > 1 ? (usableH - factH) / (factNodes.length - 1) : 0;
  factNodes.forEach((n, idx) => {
    const y = factNodes.length === 1 ? topPad + usableH / 2 - factH / 2 : topPad + idx * factStep;
    pos.set(n.id, { x: 526, y, w: factW, h: factH });
  });

  const activeId = hoverId ?? selectedId;
  const connectedIds = new Set<string>();
  if (activeId) {
    connectedIds.add(activeId);
    graph.edges.forEach((e) => {
      if (e.from === activeId || e.to === activeId) {
        connectedIds.add(e.from);
        connectedIds.add(e.to);
      }
    });
  }

  return (
    <div style={{ width: "100%", overflowX: "auto" }}>
      <svg
        viewBox={`0 0 ${W} ${H}`}
        style={{ width: "100%", minWidth: 680, height: "auto", display: "block" }}
      >
        <defs>
          {graph.nodes.map((node) => {
            const box = pos.get(node.id);
            if (!box) return null;
            return (
              <clipPath key={`clip-${node.id}`} id={`mg-clip-${node.id.replace(/[^a-zA-Z0-9_-]/g, "_")}`}>
                <rect x={box.x + 22} y={box.y} width={Math.max(20, box.w - 30)} height={box.h} />
              </clipPath>
            );
          })}
        </defs>

        {/* Column Headers */}
        <text x={24} y={16} fill="var(--ink-tertiary)" fontSize="11" fontWeight="600">
          真实仓库锚点
        </text>
        <text x={248} y={16} fill="var(--ink-tertiary)" fontSize="11" fontWeight="600">
          记忆来源 ({sourceNodes.length})
        </text>
        <text x={530} y={16} fill="var(--ink-tertiary)" fontSize="11" fontWeight="600">
          核心关键记忆 ({factNodes.length}) · 点击右侧排查
        </text>

        {/* Edges */}
        {graph.edges.map((e, idx) => {
          const a = pos.get(e.from);
          const b = pos.get(e.to);
          if (!a || !b) return null;

          const isConflict = e.kind === "conflict";
          const isLit = !activeId || (connectedIds.has(e.from) && connectedIds.has(e.to));

          if (isConflict) {
            const x1 = a.x + a.w;
            const y1 = a.y + a.h / 2;
            const x2 = b.x + b.w;
            const y2 = b.y + b.h / 2;
            const cx = Math.min(W - 6, Math.max(x1, x2) + 22);
            return (
              <path
                key={`edge-${idx}`}
                d={`M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}`}
                fill="none"
                stroke="var(--coral)"
                strokeWidth={2}
                strokeDasharray="4 3"
                opacity={isLit ? 0.9 : 0.18}
              />
            );
          }

          const x1 = a.x + a.w;
          const y1 = a.y + a.h / 2;
          const x2 = b.x;
          const y2 = b.y + b.h / 2;
          const midX = (x1 + x2) / 2;
          const targetNode = graph.nodes.find((n) => n.id === e.to);
          const stroke =
            targetNode && (targetNode.status === "hallucinated" || targetNode.status === "conflict")
              ? statusColor(targetNode.status)
              : "var(--border-strong)";

          return (
            <path
              key={`edge-${idx}`}
              d={`M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`}
              fill="none"
              stroke={stroke}
              strokeWidth={isLit && activeId ? 1.8 : 1.2}
              opacity={isLit ? 0.78 : 0.14}
              style={{ transition: "opacity 140ms ease" }}
            />
          );
        })}

        {/* Nodes */}
        {graph.nodes.map((node) => {
          const box = pos.get(node.id);
          if (!box) return null;
          const isSelected = selectedId === node.id || selectedId === node.ref_id;
          const isDimmed = Boolean(activeId && !connectedIds.has(node.id));
          const dotColor = node.kind === "project" ? "var(--accent)" : statusColor(node.status);
          const fill =
            node.kind === "project"
              ? "var(--accent-soft)"
              : isSelected
              ? "var(--row-selected)"
              : node.status === "hallucinated" || node.status === "conflict"
              ? statusBg(node.status)
              : "var(--bg-elevated)";
          const border =
            node.kind === "project"
              ? "var(--accent-border)"
              : isSelected
              ? "var(--accent)"
              : node.status === "hallucinated"
              ? "var(--coral-border)"
              : node.status === "conflict" || node.status === "stale"
              ? "var(--amber-border)"
              : "var(--border-default)";

          return (
            <g
              key={node.id}
              style={{
                cursor: node.kind === "project" ? "default" : "pointer",
                opacity: isDimmed ? 0.3 : 1,
                transition: "opacity 140ms ease",
              }}
              onMouseEnter={() => setHoverId(node.id)}
              onMouseLeave={() => setHoverId(null)}
              onClick={() => {
                if (node.kind !== "project") onSelectNode(node);
              }}
            >
              <title>{node.label}</title>
              <rect
                x={box.x}
                y={box.y}
                width={box.w}
                height={box.h}
                rx={node.kind === "project" ? 10 : 8}
                fill={fill}
                stroke={border}
                strokeWidth={isSelected ? 1.6 : 1}
              />
              <circle cx={box.x + 14} cy={box.y + box.h / 2} r={4} fill={dotColor} />
              <text
                x={box.x + 25}
                y={box.y + box.h / 2 + 4}
                fill="var(--ink-primary)"
                fontSize={node.kind === "project" ? "12.5" : "11.5"}
                fontWeight={node.kind === "project" ? "700" : "500"}
                clipPath={`url(#mg-clip-${node.id.replace(/[^a-zA-Z0-9_-]/g, "_")})`}
              >
                {node.label}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
});
