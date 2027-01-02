import DecisionForm from '../components/DecisionForm';
import MetricCard from '../components/MetricCard';
import StatusBadge from '../components/StatusBadge';
import { useWorkspace } from '../context/WorkspaceContext';

export default function ApprovalQueue() {
  const { activeResult, decisions, decisionsError, recordDecision, apiKey } = useWorkspace();
  const containment = activeResult?.containment || null;
  const recommendations = containment?.recommendations || [];
  const preserved = containment?.preserved_healthy_nodes || activeResult?.preserved_healthy_nodes || [];

  return (
    <div className="space-y-4">
      {containment ? (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <MetricCard label="Primary Action" value={containment.primary_action || 'NONE'} tone="warn" />
            <MetricCard label="Plan Status" value={containment.status || 'PROPOSED'} />
            <MetricCard
              label="Risk Reduction"
              value={Number(containment.projected_risk_reduction || 0).toFixed(1)}
              tone="ok"
            />
            <MetricCard
              label="Exposure Reduction"
              value={`${Number(containment.projected_exposure_reduction_pct || 0).toFixed(1)}%`}
              tone="ok"
            />
          </div>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-[1fr_380px]">
            <div className="border border-[#232730] bg-[#151820]">
              <div className="flex items-center justify-between border-b border-[#232730] px-4 py-2.5">
                <div className="text-[12px] font-semibold text-[#E6E8EE]">
                  Selective Containment Recommendations ({activeResult.scenario_id})
                </div>
                <span className="font-mono text-[10px] text-[#8A919E]">{recommendations.length} action(s)</span>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left">
                  <thead>
                    <tr className="border-b border-[#232730] bg-[#0E1015] text-[10px] font-medium tracking-wide text-[#8A919E] uppercase">
                      <th className="px-4 py-2">Action</th>
                      <th className="px-4 py-2">Target</th>
                      <th className="px-4 py-2">Scope</th>
                      <th className="px-4 py-2">Reason</th>
                    </tr>
                  </thead>
                  <tbody>
                    {recommendations.map((rec, idx) => (
                      <tr key={`${rec.target_id}-${idx}`} className="border-b border-[#232730] last:border-b-0 hover:bg-[#1A1E28]">
                        <td className="px-4 py-2 font-mono text-[11px] text-[#D99B26]">{rec.action_type}</td>
                        <td className="px-4 py-2 font-mono text-[11px] text-[#E6E8EE]">{rec.target_id}</td>
                        <td className="px-4 py-2 font-mono text-[10px] text-[#8A919E]">{rec.scope_level}</td>
                        <td className="px-4 py-2 text-[12px] text-[#8A919E]">{rec.reason}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {preserved.length ? (
                <div className="flex flex-wrap items-center gap-1.5 border-t border-[#232730] bg-[#0E1015] px-4 py-2.5">
                  <span className="mr-1 text-[10px] font-medium tracking-wide text-[#8A919E] uppercase">
                    Preserved:
                  </span>
                  {preserved.map((node) => (
                    <span key={node} className="border border-[#1E4736] bg-[#10241C] px-1.5 py-0.5 font-mono text-[10px] text-[#34B37E]">
                      {node}
                    </span>
                  ))}
                </div>
              ) : null}
            </div>

            <DecisionForm
              scenarioId={activeResult.scenario_id}
              containment={containment}
              disabled={!apiKey}
              onSubmit={recordDecision}
            />
          </div>
        </>
      ) : (
        <div className="border border-[#232730] bg-[#151820] px-4 py-4 font-mono text-[11px] text-[#8A919E]">
          {activeResult
            ? `No containment plan proposed for ${activeResult.scenario_id}.`
            : 'Run an attack scenario in Scenario Lab to review and approve containment recommendations.'}
        </div>
      )}

      <div className="border border-[#232730] bg-[#151820]">
        <div className="flex items-center justify-between border-b border-[#232730] px-4 py-2.5">
          <div className="text-[12px] font-semibold text-[#E6E8EE]">Persisted Decision History (SQLite)</div>
          <span className="font-mono text-[10px] text-[#8A919E]">{decisions.length} record(s)</span>
        </div>

        {decisionsError ? (
          <div className="px-4 py-3 font-mono text-[11px] text-[#D99B26]">{decisionsError}</div>
        ) : decisions.length === 0 ? (
          <div className="px-4 py-4 font-mono text-[11px] text-[#5F6673]">No persisted decisions recorded yet.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className="border-b border-[#232730] bg-[#0E1015] text-[10px] font-medium tracking-wide text-[#8A919E] uppercase">
                  <th className="px-4 py-2">Status</th>
                  <th className="px-4 py-2">Scenario</th>
                  <th className="px-4 py-2">Action Summary</th>
                  <th className="px-4 py-2">Decided By</th>
                  <th className="px-4 py-2">Decided At (UTC)</th>
                  <th className="px-4 py-2">Note</th>
                  <th className="px-4 py-2 text-right">Executed</th>
                </tr>
              </thead>
              <tbody>
                {decisions.map((d) => (
                  <tr key={d.decision_id} className="border-b border-[#232730] last:border-b-0 hover:bg-[#1A1E28]">
                    <td className="px-4 py-2">
                      <StatusBadge value={d.approval_status} />
                    </td>
                    <td className="px-4 py-2 font-mono text-[11px] text-[#E6E8EE]">{d.scenario_id}</td>
                    <td className="max-w-[280px] truncate px-4 py-2 font-mono text-[11px] text-[#8A919E]">
                      {d.action_summary}
                    </td>
                    <td className="px-4 py-2 font-mono text-[10px] text-[#8A919E]">{d.decided_by}</td>
                    <td className="px-4 py-2 font-mono text-[10px] num-tabular text-[#8A919E]">{d.decided_at}</td>
                    <td className="max-w-[220px] truncate px-4 py-2 text-[12px] text-[#8A919E]">
                      {d.note || '—'}
                    </td>
                    <td className="px-4 py-2 text-right font-mono text-[10px] text-[#34B37E]">
                      {String(d.is_executed)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
