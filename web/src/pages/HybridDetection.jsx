import MetricCard from '../components/MetricCard';
import StatusBadge from '../components/StatusBadge';
import { ANOMALY_RULE, DETERMINISTIC_RULES } from '../constants/rules';
import { useWorkspace } from '../context/WorkspaceContext';

export default function HybridDetection() {
  const { activeResult } = useWorkspace();

  if (!activeResult) {
    return (
      <div className="border border-[#232730] bg-[#151820] px-4 py-8 text-center font-mono text-[11px] text-[#5F6673]">
        Run a scenario in Scenario Lab to inspect deterministic rules and IsolationForest anomaly scoring.
      </div>
    );
  }

  const hitSet = new Set(activeResult.triggered_rule_ids || []);
  const anomaly = activeResult.anomaly || {
    detector: 'IsolationForest',
    flagged: false,
    anomaly_score: 0,
    flagged_events_count: 0,
    feature_deviations: [],
    signals: [],
  };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <MetricCard
          label="Deterministic Hits"
          value={`${hitSet.size} / ${DETERMINISTIC_RULES.length}`}
          sublabel="DET-001 to DET-009"
          tone={hitSet.size > 0 ? 'crit' : 'ok'}
        />
        <MetricCard
          label="Anomaly Score"
          value={Number(anomaly.anomaly_score || 0).toFixed(2)}
          sublabel={`${ANOMALY_RULE.id} · ${anomaly.detector}`}
          tone={anomaly.flagged ? 'warn' : 'ok'}
        />
        <MetricCard
          label="Flagged Events"
          value={anomaly.flagged_events_count ?? 0}
          sublabel="offline baseline comparison"
          tone={anomaly.flagged_events_count > 0 ? 'warn' : 'ok'}
        />
        <MetricCard
          label="Anomaly Status"
          value={anomaly.flagged ? 'FLAGGED' : 'NORMAL'}
          sublabel="advisory signal only"
          tone={anomaly.flagged ? 'warn' : 'ok'}
        />
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <div className="border border-[#232730] bg-[#151820]">
          <div className="flex items-center justify-between border-b border-[#232730] px-4 py-2.5">
            <div className="text-[12px] font-semibold text-[#E6E8EE]">Deterministic Rule Engine</div>
            <span className="font-mono text-[10px] text-[#8A919E]">DET-001..DET-009</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className="border-b border-[#232730] bg-[#0E1015] text-[10px] font-medium tracking-wide text-[#8A919E] uppercase">
                  <th className="px-4 py-2">Rule ID</th>
                  <th className="px-4 py-2">Category</th>
                  <th className="px-4 py-2">Class</th>
                  <th className="px-4 py-2 text-right">Status</th>
                </tr>
              </thead>
              <tbody>
                {DETERMINISTIC_RULES.map((rule) => {
                  const isHit = hitSet.has(rule.id);
                  return (
                    <tr key={rule.id} className="border-b border-[#232730] last:border-b-0 hover:bg-[#1A1E28]">
                      <td className="px-4 py-2 font-mono text-[11px] text-[#E6E8EE]">{rule.id}</td>
                      <td className="px-4 py-2 font-mono text-[10px] text-[#8A919E]">{rule.category}</td>
                      <td className="px-4 py-2 text-[11px] text-[#8A919E]">{rule.ruleClass}</td>
                      <td className="px-4 py-2 text-right">
                        <StatusBadge value={isHit ? 'HIT' : 'CLEAR'} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        <div className="space-y-4">
          <div className="border border-[#232730] bg-[#151820] p-4">
            <div className="flex items-center justify-between border-b border-[#232730] pb-2.5">
              <div>
                <div className="text-[12px] font-semibold text-[#E6E8EE]">
                  Offline Behavioral Anomaly ({ANOMALY_RULE.id})
                </div>
                <div className="mt-0.5 font-mono text-[10px] text-[#8A919E]">
                  {anomaly.detector} · random_state=42 · canonical benign baseline
                </div>
              </div>
              <StatusBadge value={anomaly.flagged ? 'FLAGGED' : 'NORMAL'} />
            </div>

            <div className="mt-3">
              <div className="mb-1.5 text-[10px] font-medium tracking-wide text-[#8A919E] uppercase">
                Explainable Feature Deviations
              </div>
              {(anomaly.feature_deviations || []).length ? (
                <ul className="space-y-1.5">
                  {anomaly.feature_deviations.map((dev) => (
                    <li
                      key={dev}
                      className="border border-[#4C3A1B] bg-[#261E11] px-2.5 py-1.5 font-mono text-[11px] text-[#D99B26]"
                    >
                      {dev}
                    </li>
                  ))}
                </ul>
              ) : (
                <div className="border border-[#1E4736] bg-[#10241C] px-2.5 py-2 font-mono text-[11px] text-[#34B37E]">
                  No feature deviations outside canonical benign baseline bounds.
                </div>
              )}
            </div>
          </div>

          <div className="border border-[#232730] bg-[#151820]">
            <div className="flex items-center justify-between border-b border-[#232730] px-4 py-2.5">
              <div className="text-[12px] font-semibold text-[#E6E8EE]">Advisory DET-ANOMALY Signals</div>
              <span className="font-mono text-[10px] text-[#8A919E]">{(anomaly.signals || []).length}</span>
            </div>
            {(anomaly.signals || []).length ? (
              <div className="divide-y divide-[#232730]">
                {anomaly.signals.map((sig, idx) => (
                  <div key={`${sig.source_id}-${sig.target_id}-${idx}`} className="px-4 py-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] text-[#E6E8EE]">
                        {sig.source_id || '—'} -&gt; {sig.target_id || '—'}
                      </span>
                      <StatusBadge value={sig.severity || 'MEDIUM'} />
                    </div>
                    <div className="mt-1 font-mono text-[10px] text-[#8A919E]">{sig.description}</div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="px-4 py-4 font-mono text-[11px] text-[#5F6673]">No anomaly signals emitted.</div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
