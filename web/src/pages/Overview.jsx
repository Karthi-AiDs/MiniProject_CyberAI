import MetricCard from '../components/MetricCard';
import StatusBadge from '../components/StatusBadge';
import { useWorkspace } from '../context/WorkspaceContext';

export default function Overview({ onNavigate }) {
  const {
    health,
    healthError,
    scenarios,
    scenariosError,
    activeResult,
    decisions,
    apiKey,
    executeScenario,
  } = useWorkspace();

  const isHealthy = health?.status === 'healthy';

  return (
    <div className="space-y-4">
      <div className="border border-[#4C3A1B] bg-[#261E11] px-4 py-2.5 text-[12px] text-[#D99B26]">
        <span className="font-semibold">Advisory-Only Safety Invariant:</span>{' '}
        All containment plans strictly enforce <span className="font-mono">requires_approval=True</span> and{' '}
        <span className="font-mono">is_executed=False</span> at both the API and SQLite{' '}
        <span className="font-mono">CHECK</span> constraint layers. Simulation runs are isolated in-memory (
        <span className="font-mono">persisted_to_db=False</span>).
      </div>

      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <MetricCard
          label="Backend Status"
          value={isHealthy ? 'HEALTHY' : 'OFFLINE'}
          sublabel={healthError || `${health?.service || 'CyberSentinel'} v${health?.version || '—'}`}
          tone={isHealthy ? 'ok' : 'crit'}
        />
        <MetricCard
          label="SQLite Schema"
          value={health?.schema_version ? `v${health.schema_version}` : '—'}
          sublabel="CHECK constraints active"
          tone="neutral"
        />
        <MetricCard
          label="Active Risk Score"
          value={activeResult ? Number(activeResult.risk_score || 0).toFixed(1) : '—'}
          sublabel={activeResult ? `${activeResult.scenario_id} · ${activeResult.risk_level || 'NONE'}` : 'No scenario run'}
          tone={
            activeResult?.risk_level === 'CRITICAL' || activeResult?.risk_level === 'HIGH'
              ? 'crit'
              : activeResult?.risk_level === 'MEDIUM'
                ? 'warn'
                : 'neutral'
          }
        />
        <MetricCard
          label="Persisted Decisions"
          value={apiKey ? String(decisions.length) : '—'}
          sublabel={apiKey ? 'containment_approval_decisions' : 'Operator key required'}
          tone="neutral"
        />
      </div>

      <div className="border border-[#232730] bg-[#151820]">
        <div className="flex items-center justify-between border-b border-[#232730] px-4 py-2.5">
          <div className="text-[12px] font-semibold text-[#E6E8EE]">Canonical Scenario Catalog</div>
          <span className="font-mono text-[10px] text-[#8A919E]">{scenarios.length} registered</span>
        </div>

        {scenariosError ? (
          <div className="px-4 py-3 font-mono text-[11px] text-[#D99B26]">{scenariosError}</div>
        ) : scenarios.length === 0 ? (
          <div className="px-4 py-4 font-mono text-[11px] text-[#5F6673]">No scenarios loaded.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className="border-b border-[#232730] bg-[#0E1015] text-[10px] font-medium tracking-wide text-[#8A919E] uppercase">
                  <th className="px-4 py-2">Scenario ID</th>
                  <th className="px-4 py-2">Title</th>
                  <th className="px-4 py-2">Type</th>
                  <th className="px-4 py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {scenarios.map((s) => (
                  <tr key={s.scenario_id} className="border-b border-[#232730] last:border-b-0 hover:bg-[#1A1E28]">
                    <td className="px-4 py-2 font-mono text-[11px] text-[#E6E8EE]">{s.scenario_id}</td>
                    <td className="px-4 py-2 text-[12px] text-[#8A919E]">{s.title}</td>
                    <td className="px-4 py-2">
                      <StatusBadge value={s.is_attack ? 'ATTACK' : 'BENIGN'} />
                    </td>
                    <td className="px-4 py-2 text-right">
                      <button
                        type="button"
                        onClick={async () => {
                          await executeScenario(s.scenario_id);
                          onNavigate('scenario-lab');
                        }}
                        className="border border-[#232730] bg-[#0E1015] px-2 py-0.5 font-mono text-[10px] text-[#E6E8EE] hover:bg-[#232730]"
                      >
                        Run
                      </button>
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
