import { useMemo } from 'react';

const TYPE_ORDER = ['AGENT', 'TOOL', 'SERVICE', 'RESOURCE'];

const NODE_W = 152;
const NODE_H = 44;
const COL_GAP = 88;
const ROW_GAP = 26;
const PAD_X = 36;
const PAD_Y = 36;

export default function GraphCanvas({
  graph,
  preservedSet = new Set(),
  edgeFilter = 'ALL',
  selectedNodeId = null,
  onSelectNode = null,
}) {
  const layout = useMemo(() => {
    const nodes = graph?.nodes || [];
    const columns = { AGENT: [], TOOL: [], SERVICE: [], RESOURCE: [] };
    for (const node of nodes) {
      const bucket = columns[node.node_type] ? node.node_type : 'RESOURCE';
      columns[bucket].push(node);
    }
    const activeTypes = TYPE_ORDER.filter((t) => columns[t].length > 0);
    const maxRows = Math.max(1, ...activeTypes.map((t) => columns[t].length));
    const height = PAD_Y * 2 + maxRows * NODE_H + Math.max(0, maxRows - 1) * ROW_GAP;
    const width = PAD_X * 2 + Math.max(1, activeTypes.length) * NODE_W + Math.max(0, activeTypes.length - 1) * COL_GAP;

    const positioned = new Map();
    activeTypes.forEach((type, colIdx) => {
      const list = columns[type];
      const colHeight = list.length * NODE_H + Math.max(0, list.length - 1) * ROW_GAP;
      const startY = (height - colHeight) / 2;
      const x = PAD_X + colIdx * (NODE_W + COL_GAP);
      list.forEach((node, rowIdx) => {
        const y = startY + rowIdx * (NODE_H + ROW_GAP);
        positioned.set(node.node_id, { ...node, x, y, cx: x + NODE_W / 2, cy: y + NODE_H / 2 });
      });
    });

    return { width, height, positioned, activeTypes };
  }, [graph]);

  const edges = useMemo(() => {
    const raw = graph?.edges || [];
    return raw.filter((e) => {
      if (edgeFilter === 'CONFIGURED') return e.edge_kind === 'CONFIGURED_RELATIONSHIP';
      if (edgeFilter === 'POTENTIAL') return e.edge_kind === 'POTENTIAL_ATTACK_PATH_EDGE';
      return true;
    });
  }, [graph, edgeFilter]);

  if (!graph || !graph.nodes?.length) {
    return (
      <div className="flex h-64 items-center justify-center border border-[#232730] bg-[#0E1015] font-mono text-[11px] text-[#5F6673]">
        NO GRAPH DATA
      </div>
    );
  }

  return (
    <div className="border border-[#232730] bg-[#0E1015]">
      <div className="overflow-x-auto">
        <svg
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          className="block w-full min-w-[760px]"
          style={{ height: Math.max(360, Math.min(540, layout.height)) }}
        >
          <defs>
            <marker id="arrow-cfg" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 7 4 L 0 7 z" fill="#475569" />
            </marker>
            <marker id="arrow-pot" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M 0 1 L 7 4 L 0 7 z" fill="#E05A5A" />
            </marker>
          </defs>

          {layout.activeTypes.map((type, idx) => {
            const x = PAD_X + idx * (NODE_W + COL_GAP) + NODE_W / 2;
            return (
              <text
                key={type}
                x={x}
                y={18}
                textAnchor="middle"
                fill="#5F6673"
                fontSize="10"
                fontFamily="JetBrains Mono, monospace"
              >
                {type}
              </text>
            );
          })}

          {edges.map((edge) => {
            const src = layout.positioned.get(edge.source_id);
            const dst = layout.positioned.get(edge.target_id);
            if (!src || !dst) return null;
            const isPotential = edge.edge_kind === 'POTENTIAL_ATTACK_PATH_EDGE';
            const sameCol = Math.abs(src.x - dst.x) < 1;

            let d;
            if (sameCol) {
              const offsetX = src.x + NODE_W + 26;
              d = `M ${src.x + NODE_W} ${src.cy} C ${offsetX} ${src.cy}, ${offsetX} ${dst.cy}, ${dst.x + NODE_W} ${dst.cy}`;
            } else {
              const forward = dst.x > src.x;
              const x1 = forward ? src.x + NODE_W : src.x;
              const x2 = forward ? dst.x : dst.x + NODE_W;
              const y1 = src.cy + (isPotential ? 5 : -3);
              const y2 = dst.cy + (isPotential ? 5 : -3);
              const mx = (x1 + x2) / 2;
              d = `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`;
            }

            return (
              <path
                key={edge.edge_id}
                d={d}
                fill="none"
                stroke={isPotential ? '#E05A5A' : '#475569'}
                strokeWidth={isPotential ? 1.8 : 1.2}
                strokeDasharray={isPotential ? '5 4' : undefined}
                strokeOpacity={isPotential ? 0.9 : 0.7}
                markerEnd={isPotential ? 'url(#arrow-pot)' : 'url(#arrow-cfg)'}
              />
            );
          })}

          {Array.from(layout.positioned.values()).map((node) => {
            const isSelected = selectedNodeId === node.node_id;
            const isPrimary = Boolean(node.is_primary_source);
            const isPreserved = preservedSet.has(node.node_id);
            const stroke = isSelected
              ? '#E6E8EE'
              : isPrimary
                ? '#E05A5A'
                : isPreserved
                  ? '#34B37E'
                  : '#232730';
            const fill = isPrimary ? '#2A1518' : isSelected ? '#1A1E28' : '#151820';

            return (
              <g
                key={node.node_id}
                transform={`translate(${node.x}, ${node.y})`}
                onClick={() => onSelectNode && onSelectNode(node)}
                style={{ cursor: onSelectNode ? 'pointer' : 'default' }}
              >
                <rect width={NODE_W} height={NODE_H} fill={fill} stroke={stroke} strokeWidth={isSelected || isPrimary ? 1.5 : 1} />
                <text x={10} y={18} fill="#E6E8EE" fontSize="11" fontWeight="500" fontFamily="Inter, sans-serif">
                  {(node.name || node.node_id).slice(0, 19)}
                </text>
                <text x={10} y={33} fill={isPrimary ? '#E05A5A' : isPreserved ? '#34B37E' : '#8A919E'} fontSize="9.5" fontFamily="JetBrains Mono, monospace">
                  {node.node_id.slice(0, 20)}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#232730] bg-[#151820] px-3.5 py-2 text-[11px] text-[#8A919E]">
        <div className="flex flex-wrap items-center gap-4 font-mono text-[10px]">
          <span className="flex items-center gap-1.5">
            <span className="inline-block h-[2px] w-4 bg-[#475569]" />
            CONFIGURED
          </span>
          <span className="flex items-center gap-1.5">
            <span className="inline-block h-[2px] w-4 border-t-2 border-dashed border-[#E05A5A]" />
            POTENTIAL PATH
          </span>
          <span className="flex items-center gap-1.5">
            <span className="inline-block h-2.5 w-2.5 border border-[#E05A5A] bg-[#2A1518]" />
            PRIMARY SOURCE
          </span>
          <span className="flex items-center gap-1.5">
            <span className="inline-block h-2.5 w-2.5 border border-[#34B37E] bg-[#151820]" />
            PRESERVED
          </span>
        </div>
        <span className="text-[11px] text-[#5F6673]">{graph.edge_semantics_note}</span>
      </div>
    </div>
  );
}
