import { useMemo, useState } from 'react';
import GraphCanvas from '../components/GraphCanvas';
import MetricCard from '../components/MetricCard';
import StatusBadge from '../components/StatusBadge';
import { useWorkspace } from '../context/WorkspaceContext';

export default function PropagationGraph() {
  const { activeResult } = useWorkspace();
  const [edgeFilter, setEdgeFilter] = useState('ALL');
  const [selectedNode, setSelectedNode] = useState(null);

  const preservedNodes = useMemo(() => {
    return activeResult?.containment?.preserved_healthy_nodes || activeResult?.preserved_healthy_nodes || [];
  }, [activeResult]);

  const preservedSet = useMemo(() => new Set(preservedNodes), [preservedNodes]);

  if (!activeResult) {
    return (
      <div className="border border-[#232730] bg-[#151820] px-4 py-8 text-center font-mono text-[11px] text-[#5F6673]">
        Run a scenario in Scenario Lab to inspect topology and potential propagation paths.
      </div>
    );
  }

  const graph = activeResult.graph;
  const blast = activeResult.blast_radius;
  const paths = activeResult.propagation_paths || [];

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <MetricCard
          label="Configured Edges"
          value={graph?.configured_edges_count ?? 0}
          sublabel={`${graph?.nodes_count ?? 0} graph nodes`}
        />
        <MetricCard
          label="Potential Path Edges"
          value={graph?.potential_path_edges_count ?? 0}
          sublabel={`${activeResult.propagation_paths_count ?? 0} analytical path(s)`}
          tone={(graph?.potential_path_edges_count ?? 0) > 0 ? 'crit' : 'ok'}
        />
        <MetricCard
          label="Blast-Radius Nodes"
          value={blast?.affected_count ?? 0}
          sublabel={`${Number(blast?.graph_coverage_pct || 0).toFixed(1)}% graph coverage`}
          tone={(blast?.affected_count ?? 0) > 0 ? 'warn' : 'ok'}
        />
        <MetricCard
          label="Preserved Healthy"
          value={preservedNodes.length}
          sublabel="unaffected components"
          tone="ok"
        />
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 border border-[#232730] bg-[#151820] px-4 py-2">
        <div className="text-[12px] font-semibold text-[#E6E8EE]">
          Directed Topology & Reachability ({activeResult.scenario_id})
        </div>
        <div className="flex items-center gap-1">
          {['ALL', 'CONFIGURED', 'POTENTIAL'].map((mode) => (
            <button
              key={mode}
              type="button"
              onClick={() => setEdgeFilter(mode)}
              className={`border px-2 py-0.5 font-mono text-[10px] ${
                edgeFilter === mode
                  ? 'border-[#475569] bg-[#1A1E28] text-[#E6E8EE]'
                  : 'border-[#232730] bg-[#0E1015] text-[#8A919E] hover:text-[#E6E8EE]'
              }`}
            >
              {mode}
            </button>
          ))}
        </div>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[1fr_290px]">
        <GraphCanvas
          graph={graph}
          preservedSet={preservedSet}
          edgeFilter={edgeFilter}
          selectedNodeId={selectedNode?.node_id || null}
          onSelectNode={setSelectedNode}
        />

        <div className="space-y-3">
          <div className="border border-[#232730] bg-[#151820] p-3.5">
            <div className="border-b border-[#232730] pb-2 text-[11px] font-semibold tracking-wide text-[#8A919E] uppercase">
              Node Inspector
            </div>
            {selectedNode ? (
              <div className="mt-2.5 space-y-1.5 font-mono text-[11px]">
                <div className="text-[#E6E8EE]">{selectedNode.name}</div>
                <div className="text-[#8A919E]">id: {selectedNode.node_id}</div>
                <div className="text-[#8A919E]">type: {selectedNode.node_type}</div>
                <div className="text-[#8A919E]">sensitivity: {selectedNode.sensitivity ?? 0}</div>
                <div className="pt-1 flex flex-wrap gap-1.5">
                  <StatusBadge value={selectedNode.status} />
                  {selectedNode.is_primary_source ? <StatusBadge value="CRITICAL" label="PRIMARY SOURCE" /> : null}
                  {preservedSet.has(selectedNode.node_id) ? <StatusBadge value="PRESERVED" /> : null}
                </div>
              </div>
            ) : (
              <div className="mt-2.5 font-mono text-[11px] text-[#5F6673]">Click any node to inspect metadata.</div>
            )}
          </div>

          <div className="border border-[#232730] bg-[#151820] p-3.5">
            <div className="border-b border-[#232730] pb-2 text-[11px] font-semibold tracking-wide text-[#8A919E] uppercase">
              Impacted Sensitive Targets
            </div>
            <div className="mt-2 flex flex-wrap gap-1">
              {(blast?.sensitive_targets || []).length ? (
                blast.sensitive_targets.map((id) => (
                  <span key={id} className="border border-[#522429] bg-[#2A1518] px-1.5 py-0.5 font-mono text-[10px] text-[#E05A5A]">
                    {id}
                  </span>
                ))
              ) : (
                <span className="font-mono text-[11px] text-[#5F6673]">None</span>
              )}
            </div>
          </div>

          <div className="border border-[#232730] bg-[#151820] p-3.5">
            <div className="border-b border-[#232730] pb-2 text-[11px] font-semibold tracking-wide text-[#8A919E] uppercase">
              Preserved Healthy Nodes
            </div>
            <div className="mt-2 flex flex-wrap gap-1">
              {preservedNodes.length ? (
                preservedNodes.map((id) => (
                  <span key={id} className="border border-[#1E4736] bg-[#10241C] px-1.5 py-0.5 font-mono text-[10px] text-[#34B37E]">
                    {id}
                  </span>
                ))
              ) : (
                <span className="font-mono text-[11px] text-[#5F6673]">None reported</span>
              )}
            </div>
          </div>
        </div>
      </div>

      {paths.length ? (
        <div className="border border-[#232730] bg-[#151820]">
          <div className="border-b border-[#232730] px-4 py-2.5 text-[12px] font-semibold text-[#E6E8EE]">
            Potential Propagation Paths (Analytical Only)
          </div>
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className="border-b border-[#232730] bg-[#0E1015] text-[10px] font-medium tracking-wide text-[#8A919E] uppercase">
                  <th className="px-4 py-2">Path ID</th>
                  <th className="px-4 py-2">Source -&gt; Target</th>
                  <th className="px-4 py-2">Hops</th>
                  <th className="px-4 py-2">Nodes</th>
                  <th className="px-4 py-2 text-right">Risk</th>
                </tr>
              </thead>
              <tbody>
                {paths.map((p) => (
                  <tr key={p.path_id} className="border-b border-[#232730] last:border-b-0 hover:bg-[#1A1E28]">
                    <td className="px-4 py-2 font-mono text-[11px] text-[#8A919E]">{p.path_id}</td>
                    <td className="px-4 py-2 font-mono text-[11px] text-[#E6E8EE]">
                      {p.source_id} -&gt; {p.target_id}
                    </td>
                    <td className="px-4 py-2 font-mono text-[11px] num-tabular text-[#8A919E]">{p.hops}</td>
                    <td className="px-4 py-2 font-mono text-[10px] text-[#8A919E]">{(p.nodes || []).join(' -> ')}</td>
                    <td className="px-4 py-2 text-right font-mono text-[11px] num-tabular text-[#E05A5A]">
                      {p.risk_score !== null && p.risk_score !== undefined ? Number(p.risk_score).toFixed(1) : '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      ) : null}
    </div>
  );
}
