import { Play } from 'lucide-react';
import MetricCard from '../components/MetricCard';
import StatusBadge from '../components/StatusBadge';
import { useWorkspace } from '../context/WorkspaceContext';

function formatRisk(data) {
  if (!data) return '—';
  const score = Number(data.risk_score || 0).toFixed(1);
  return `${score} (${data.risk_level || 'NONE'})`;
}

function blastCount(data) {
  return Number(data?.blast_radius?.affected_count || 0);
}

export default function ScenarioLab() {
  const {
    scenarios,
    scenariosError,
    selectedScenarioId,
    setSelectedScenarioId,
    baselineResult,
    activeResult,
    runningScenario,
    runError,
    executeScenario,
  } = useWorkspace();

  const selectedMeta = scenarios.find((s) => s.scenario_id === selectedScenarioId);
  const rulesCount = (data) => (data?.triggered_rule_ids || []).length;

  const comparisonRows =
    baselineResult && activeResult
      ? [
          {
            metric: 'Total Events',
            base: baselineResult.events_count ?? 0,
            sel: activeResult.events_count ?? 0,
            delta: (activeResult.events_count ?? 0) - (baselineResult.events_count ?? 0),
          },
          {
            metric: 'Denied Actions',
            base: baselineResult.denied_actions_count ?? 0,
            sel: activeResult.denied_actions_count ?? 0,
            delta: (activeResult.denied_actions_count ?? 0) - (baselineResult.denied_actions_count ?? 0),
          },
          {
            metric: 'Detection Signals',
            base: baselineResult.signals_count ?? 0,
            sel: activeResult.signals_count ?? 0,
            delta: (activeResult.signals_count ?? 0) - (baselineResult.signals_count ?? 0),
          },
          {
            metric: 'Triggered Rules Count',
            base: rulesCount(baselineResult),
            sel: rulesCount(activeResult),
            delta: rulesCount(activeResult) - rulesCount(baselineResult),
          },
          {
            metric: 'Risk Score / Level',
            base: formatRisk(baselineResult),
            sel: formatRisk(activeResult),
            delta: `${(Number(activeResult.risk_score || 0) - Number(baselineResult.risk_score || 0)).toFixed(1)}`,
          },
          {
            metric: 'Reachable / Blast-Radius Nodes',
            base: blastCount(baselineResult),
            sel: blastCount(activeResult),
            delta: blastCount(activeResult) - blastCount(baselineResult),
          },
        ]
      : [];

  return (
    <div className="space-y-4">
      <div className="border border-[#232730] bg-[#151820] p-4">
        <div className="flex flex-wrap items-end gap-3">
          <div className="min-w-[260px] flex-1">
            <label className="mb-1 block text-[10px] font-medium tracking-wide text-[#8A919E] uppercase">
              Canonical Scenario
            </label>
            <select
              value={selectedScenarioId}
              onChange={(e) => setSelectedScenarioId(e.target.value)}
              className="w-full border border-[#232730] bg-[#0E1015] px-2.5 py-1.5 font-mono text-[12px] text-[#E6E8EE] outline-none focus:border-[#475569]"
            >
              {scenarios.map((s) => (
                <option key={s.scenario_id} value={s.scenario_id}>
                  {s.scenario_id} — {s.title} ({s.is_attack ? 'ATTACK' : 'BENIGN'})
                </option>
              ))}
            </select>
          </div>
          <button
            type="button"
            disabled={runningScenario || !scenarios.length}
            onClick={() => executeScenario(selectedScenarioId)}
            className="inline-flex items-center gap-1.5 border border-[#232730] bg-[#1A1E28] px-3.5 py-1.5 text-[12px] font-medium text-[#E6E8EE] hover:bg-[#232730] disabled:opacity-40"
          >
            <Play className="h-3.5 w-3.5" strokeWidth={1.6} />
            {runningScenario ? 'Running...' : 'Run Scenario'}
          </button>
        </div>

        {selectedMeta ? (
          <p className="mt-2.5 text-[12px] text-[#8A919E]">{selectedMeta.description}</p>
        ) : null}
        {scenariosError ? (
          <div className="mt-2 font-mono text-[11px] text-[#D99B26]">{scenariosError}</div>
        ) : null}
        {runError ? (
          <div className="mt-2 border border-[#522429] bg-[#2A1518] px-2.5 py-1.5 font-mono text-[11px] text-[#E05A5A]">
            {runError}
          </div>
        ) : null}
      </div>

      {activeResult ? (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
            <MetricCard label="Total Events" value={activeResult.events_count ?? 0} />
            <MetricCard
              label="Denied Actions"
              value={activeResult.denied_actions_count ?? 0}
              tone={activeResult.denied_actions_count > 0 ? 'crit' : 'ok'}
            />
            <MetricCard
              label="Detection Signals"
              value={activeResult.signals_count ?? 0}
              tone={activeResult.signals_count > 0 ? 'warn' : 'ok'}
            />
            <MetricCard
              label="Primary Source"
              value={activeResult.primary_source_id || 'none'}
              sublabel={`${activeResult.threat_sources_count || 0} threat source(s)`}
            />
            <MetricCard
              label="Triggered Rules"
              value={rulesCount(activeResult)}
              sublabel={(activeResult.triggered_rule_ids || []).join(', ') || 'none'}
              tone={rulesCount(activeResult) > 0 ? 'crit' : 'ok'}
            />
          </div>

          <div className="border border-[#232730] bg-[#151820]">
            <div className="flex items-center justify-between border-b border-[#232730] px-4 py-2.5">
              <div className="text-[12px] font-semibold text-[#E6E8EE]">
                Benign Baseline vs. Selected Attack
              </div>
              <StatusBadge value={activeResult.suspicious_behavior_detected ? 'FLAGGED' : 'NORMAL'} />
            </div>
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left">
                <thead>
                  <tr className="border-b border-[#232730] bg-[#0E1015] text-[10px] font-medium tracking-wide text-[#8A919E] uppercase">
                    <th className="px-4 py-2">Metric</th>
                    <th className="px-4 py-2">Benign Baseline (NORMAL_OPERATION)</th>
                    <th className="px-4 py-2">Selected ({activeResult.scenario_id})</th>
                    <th className="px-4 py-2 text-right">Delta</th>
                  </tr>
                </thead>
                <tbody>
                  {comparisonRows.map((row) => {
                    const numDelta = Number(row.delta);
                    const deltaTone =
                      numDelta > 0 ? 'text-[#E05A5A]' : numDelta < 0 ? 'text-[#34B37E]' : 'text-[#8A919E]';
                    return (
                      <tr key={row.metric} className="border-b border-[#232730] last:border-b-0 hover:bg-[#1A1E28]">
                        <td className="px-4 py-2 text-[12px] text-[#E6E8EE]">{row.metric}</td>
                        <td className="px-4 py-2 font-mono text-[11px] num-tabular text-[#8A919E]">{row.base}</td>
                        <td className="px-4 py-2 font-mono text-[11px] num-tabular text-[#E6E8EE]">{row.sel}</td>
                        <td className={`px-4 py-2 text-right font-mono text-[11px] num-tabular ${deltaTone}`}>
                          {typeof row.delta === 'number' && row.delta > 0 ? `+${row.delta}` : row.delta}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          <div className="border border-[#232730] bg-[#151820]">
            <div className="flex items-center justify-between border-b border-[#232730] px-4 py-2.5">
              <div className="text-[12px] font-semibold text-[#E6E8EE]">Key Evidence</div>
              <span className="font-mono text-[10px] text-[#8A919E]">
                {(activeResult.key_evidence || []).length} item(s)
              </span>
            </div>
            {(activeResult.key_evidence || []).length === 0 ? (
              <div className="px-4 py-4 font-mono text-[11px] text-[#5F6673]">No signals or denials recorded.</div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left">
                  <thead>
                    <tr className="border-b border-[#232730] bg-[#0E1015] text-[10px] font-medium tracking-wide text-[#8A919E] uppercase">
                      <th className="px-4 py-2">Kind</th>
                      <th className="px-4 py-2">Rule</th>
                      <th className="px-4 py-2">Severity</th>
                      <th className="px-4 py-2">Source -&gt; Target</th>
                      <th className="px-4 py-2">Description</th>
                    </tr>
                  </thead>
                  <tbody>
                    {activeResult.key_evidence.map((ev, idx) => (
                      <tr key={`${ev.rule_id}-${idx}`} className="border-b border-[#232730] last:border-b-0 hover:bg-[#1A1E28]">
                        <td className="px-4 py-2">
                          <StatusBadge value={ev.kind} />
                        </td>
                        <td className="px-4 py-2 font-mono text-[11px] text-[#E6E8EE]">{ev.rule_id}</td>
                        <td className="px-4 py-2">
                          <StatusBadge value={ev.severity || 'NONE'} />
                        </td>
                        <td className="px-4 py-2 font-mono text-[11px] text-[#8A919E]">
                          {ev.source_id || '—'} -&gt; {ev.target_id || '—'}
                        </td>
                        <td className="px-4 py-2 text-[12px] text-[#8A919E]">{ev.description}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      ) : (
        <div className="border border-[#232730] bg-[#151820] px-4 py-8 text-center font-mono text-[11px] text-[#5F6673]">
          Select a canonical scenario and click Run Scenario to inspect baseline vs. attack telemetry.
        </div>
      )}
    </div>
  );
}
