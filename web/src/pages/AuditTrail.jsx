import { Fragment, useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import StatusBadge from '../components/StatusBadge';
import { useWorkspace } from '../context/WorkspaceContext';

export default function AuditTrail() {
  const { decisions, decisionsError, auditRecords, auditError } = useWorkspace();
  const [tab, setTab] = useState('DECISIONS');
  const [query, setQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [expandedId, setExpandedId] = useState(null);

  const filteredDecisions = useMemo(() => {
    const q = query.trim().toLowerCase();
    return decisions.filter((d) => {
      if (statusFilter !== 'ALL' && d.approval_status !== statusFilter) return false;
      if (!q) return true;
      return [d.decision_id, d.scenario_id, d.plan_id, d.decided_by, d.action_summary, d.note]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(q));
    });
  }, [decisions, query, statusFilter]);

  const filteredAudit = useMemo(() => {
    const q = query.trim().toLowerCase();
    return auditRecords.filter((r) => {
      if (!q) return true;
      return [r.audit_id, r.actor_id, r.action, r.entity_type, r.entity_id]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(q));
    });
  }, [auditRecords, query]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 border border-[#232730] bg-[#151820] p-3">
        <div className="flex items-center gap-1">
          {[
            { id: 'DECISIONS', label: `Approval Decisions (${decisions.length})` },
            { id: 'SYSTEM', label: `System Audit Log (${auditRecords.length})` },
          ].map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setTab(item.id)}
              className={`border px-2.5 py-1 text-[11px] font-medium ${
                tab === item.id
                  ? 'border-[#475569] bg-[#1A1E28] text-[#E6E8EE]'
                  : 'border-[#232730] bg-[#0E1015] text-[#8A919E] hover:text-[#E6E8EE]'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {tab === 'DECISIONS' ? (
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="border border-[#232730] bg-[#0E1015] px-2 py-1 font-mono text-[11px] text-[#E6E8EE] outline-none"
            >
              <option value="ALL">ALL</option>
              <option value="APPROVED">APPROVED</option>
              <option value="REJECTED">REJECTED</option>
              <option value="PENDING">PENDING</option>
            </select>
          ) : null}
          <div className="relative">
            <Search className="pointer-events-none absolute top-1/2 left-2 h-3.5 w-3.5 -translate-y-1/2 text-[#5F6673]" />
            <input
              type="text"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search actor, scenario, note..."
              className="w-64 border border-[#232730] bg-[#0E1015] py-1 pr-2.5 pl-7 font-mono text-[11px] text-[#E6E8EE] outline-none focus:border-[#475569]"
            />
          </div>
        </div>
      </div>

      {tab === 'DECISIONS' ? (
        <div className="border border-[#232730] bg-[#151820]">
          {decisionsError ? (
            <div className="px-4 py-3 font-mono text-[11px] text-[#D99B26]">{decisionsError}</div>
          ) : filteredDecisions.length === 0 ? (
            <div className="px-4 py-6 text-center font-mono text-[11px] text-[#5F6673]">
              No matching approval decisions.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left">
                <thead>
                  <tr className="border-b border-[#232730] bg-[#0E1015] text-[10px] font-medium tracking-wide text-[#8A919E] uppercase">
                    <th className="px-4 py-2">Status</th>
                    <th className="px-4 py-2">Actor (decided_by)</th>
                    <th className="px-4 py-2">Scenario ID</th>
                    <th className="px-4 py-2">UTC Timestamp</th>
                    <th className="px-4 py-2">Note</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredDecisions.map((d) => (
                    <tr key={d.decision_id} className="border-b border-[#232730] last:border-b-0 hover:bg-[#1A1E28]">
                      <td className="px-4 py-2">
                        <StatusBadge value={d.approval_status} />
                      </td>
                      <td className="px-4 py-2 font-mono text-[11px] text-[#E6E8EE]">{d.decided_by}</td>
                      <td className="px-4 py-2 font-mono text-[11px] text-[#8A919E]">{d.scenario_id}</td>
                      <td className="px-4 py-2 font-mono text-[10px] num-tabular text-[#8A919E]">{d.decided_at}</td>
                      <td className="px-4 py-2 text-[12px] text-[#8A919E]">{d.note || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      ) : (
        <div className="border border-[#232730] bg-[#151820]">
          {auditError ? (
            <div className="px-4 py-3 font-mono text-[11px] text-[#D99B26]">{auditError}</div>
          ) : filteredAudit.length === 0 ? (
            <div className="px-4 py-6 text-center font-mono text-[11px] text-[#5F6673]">
              No matching audit records.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left">
                <thead>
                  <tr className="border-b border-[#232730] bg-[#0E1015] text-[10px] font-medium tracking-wide text-[#8A919E] uppercase">
                    <th className="px-4 py-2">Action</th>
                    <th className="px-4 py-2">Actor</th>
                    <th className="px-4 py-2">Entity</th>
                    <th className="px-4 py-2">UTC Timestamp</th>
                    <th className="px-4 py-2 text-right">Details</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredAudit.map((r) => {
                    const isOpen = expandedId === r.audit_id;
                    return (
                      <Fragment key={r.audit_id}>
                        <tr className="border-b border-[#232730] hover:bg-[#1A1E28]">
                          <td className="px-4 py-2 font-mono text-[11px] text-[#E6E8EE]">{r.action}</td>
                          <td className="px-4 py-2 font-mono text-[10px] text-[#8A919E]">{r.actor_id}</td>
                          <td className="px-4 py-2 font-mono text-[10px] text-[#8A919E]">
                            {r.entity_type}:{r.entity_id}
                          </td>
                          <td className="px-4 py-2 font-mono text-[10px] num-tabular text-[#8A919E]">{r.timestamp}</td>
                          <td className="px-4 py-2 text-right">
                            <button
                              type="button"
                              onClick={() => setExpandedId(isOpen ? null : r.audit_id)}
                              className="border border-[#232730] bg-[#0E1015] px-2 py-0.5 font-mono text-[10px] text-[#8A919E] hover:text-[#E6E8EE]"
                            >
                              {isOpen ? 'Hide' : 'Inspect'}
                            </button>
                          </td>
                        </tr>
                        {isOpen ? (
                          <tr key={`${r.audit_id}-detail`} className="border-b border-[#232730] bg-[#0E1015]">
                            <td colSpan={5} className="px-4 py-2.5">
                              <pre className="overflow-x-auto font-mono text-[10px] text-[#8A919E]">
                                {JSON.stringify({ before: r.before, after: r.after, metadata: r.metadata }, null, 2)}
                              </pre>
                            </td>
                          </tr>
                        ) : null}
                      </Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
