import { useState } from 'react';
import { Check, X } from 'lucide-react';

export default function DecisionForm({ scenarioId, containment, disabled = false, onSubmit }) {
  const [note, setNote] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [feedback, setFeedback] = useState(null);

  const actionSummary = (
    `${containment?.primary_action || 'CONTAINMENT'}: ` +
    `${containment?.summary || containment?.source_id || scenarioId}`
  ).slice(0, 500);

  const handleDecision = async (decision) => {
    setSubmitting(true);
    setFeedback(null);
    try {
      const saved = await onSubmit({
        scenario_id: scenarioId,
        plan_id: containment?.plan_id || null,
        action_summary: actionSummary,
        decision,
        note: note.trim(),
      });
      setFeedback({
        ok: true,
        message: `Recorded ${saved.approval_status} (${saved.decision_id}) · is_executed=${String(saved.is_executed)}`,
      });
      setNote('');
    } catch (err) {
      setFeedback({
        ok: false,
        message: `${err.status ? `HTTP ${err.status}: ` : ''}${err.message}`,
      });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="border border-[#232730] bg-[#151820] p-4">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#232730] pb-2.5">
        <div className="text-[12px] font-semibold text-[#E6E8EE]">Operator Decision</div>
        <div className="font-mono text-[10px] text-[#8A919E]">
          plan_id={containment?.plan_id || 'none'} · source={containment?.source_id || 'n/a'}
        </div>
      </div>

      <div className="mt-3 border border-[#4C3A1B] bg-[#261E11] px-3 py-2 text-[11px] text-[#D99B26]">
        Persisted to SQLite with an atomic audit record. <span className="font-mono">requires_approval=True</span> and{' '}
        <span className="font-mono">is_executed=False</span> remain strictly enforced.
      </div>

      <div className="mt-3">
        <label className="mb-1 block text-[10px] font-medium tracking-wide text-[#8A919E] uppercase">
          Action Summary
        </label>
        <div className="border border-[#232730] bg-[#0E1015] px-2.5 py-1.5 font-mono text-[11px] text-[#E6E8EE]">
          {actionSummary}
        </div>
      </div>

      <div className="mt-3">
        <label className="mb-1 block text-[10px] font-medium tracking-wide text-[#8A919E] uppercase">
          Decision Note (Optional)
        </label>
        <textarea
          rows={2}
          value={note}
          onChange={(e) => setNote(e.target.value)}
          placeholder="Document operator rationale for the audit record"
          className="w-full border border-[#232730] bg-[#0E1015] px-2.5 py-1.5 font-mono text-[11px] text-[#E6E8EE] outline-none focus:border-[#475569]"
        />
      </div>

      <div className="mt-3 flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={disabled || submitting}
          onClick={() => handleDecision('APPROVED')}
          className="inline-flex items-center gap-1.5 border border-[#1E4736] bg-[#10241C] px-3 py-1.5 text-[12px] font-medium text-[#34B37E] hover:bg-[#173629] disabled:opacity-40"
        >
          <Check className="h-3.5 w-3.5" strokeWidth={1.8} />
          Approve Plan
        </button>
        <button
          type="button"
          disabled={disabled || submitting}
          onClick={() => handleDecision('REJECTED')}
          className="inline-flex items-center gap-1.5 border border-[#522429] bg-[#2A1518] px-3 py-1.5 text-[12px] font-medium text-[#E05A5A] hover:bg-[#3A1C20] disabled:opacity-40"
        >
          <X className="h-3.5 w-3.5" strokeWidth={1.8} />
          Reject Plan
        </button>
      </div>

      {feedback ? (
        <div
          className={`mt-3 border px-2.5 py-1.5 font-mono text-[11px] ${
            feedback.ok
              ? 'border-[#1E4736] bg-[#10241C] text-[#34B37E]'
              : 'border-[#522429] bg-[#2A1518] text-[#E05A5A]'
          }`}
        >
          {feedback.message}
        </div>
      ) : null}
    </div>
  );
}
