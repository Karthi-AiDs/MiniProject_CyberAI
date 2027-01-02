const TONE_MAP = {
  CRITICAL: 'bg-[#2A1518] text-[#E05A5A] border-[#522429]',
  HIGH: 'bg-[#2A1518] text-[#E05A5A] border-[#522429]',
  BLOCKED: 'bg-[#2A1518] text-[#E05A5A] border-[#522429]',
  DENY: 'bg-[#2A1518] text-[#E05A5A] border-[#522429]',
  DENIED_ACTION: 'bg-[#2A1518] text-[#E05A5A] border-[#522429]',
  REJECTED: 'bg-[#2A1518] text-[#E05A5A] border-[#522429]',
  ATTACK: 'bg-[#2A1518] text-[#E05A5A] border-[#522429]',
  HIT: 'bg-[#2A1518] text-[#E05A5A] border-[#522429]',
  OFFLINE: 'bg-[#2A1518] text-[#E05A5A] border-[#522429]',
  MEDIUM: 'bg-[#261E11] text-[#D99B26] border-[#4C3A1B]',
  WARNING: 'bg-[#261E11] text-[#D99B26] border-[#4C3A1B]',
  ADVISORY: 'bg-[#261E11] text-[#D99B26] border-[#4C3A1B]',
  FLAGGED: 'bg-[#261E11] text-[#D99B26] border-[#4C3A1B]',
  PENDING: 'bg-[#261E11] text-[#D99B26] border-[#4C3A1B]',
  SIGNAL: 'bg-[#261E11] text-[#D99B26] border-[#4C3A1B]',
  RECOMMENDED: 'bg-[#261E11] text-[#D99B26] border-[#4C3A1B]',
  PROPOSED: 'bg-[#261E11] text-[#D99B26] border-[#4C3A1B]',
  HEALTHY: 'bg-[#10241C] text-[#34B37E] border-[#1E4736]',
  APPROVED: 'bg-[#10241C] text-[#34B37E] border-[#1E4736]',
  BENIGN: 'bg-[#10241C] text-[#34B37E] border-[#1E4736]',
  ALLOW: 'bg-[#10241C] text-[#34B37E] border-[#1E4736]',
  PRESERVED: 'bg-[#10241C] text-[#34B37E] border-[#1E4736]',
  CLEAR: 'bg-[#10241C] text-[#34B37E] border-[#1E4736]',
  NORMAL: 'bg-[#10241C] text-[#34B37E] border-[#1E4736]',
  ACTIVE: 'bg-[#10241C] text-[#34B37E] border-[#1E4736]',
  LOW: 'bg-[#1C2029] text-[#8A919E] border-[#232730]',
  NONE: 'bg-[#1C2029] text-[#8A919E] border-[#232730]',
};

export default function StatusBadge({ value, label = null }) {
  const key = String(value || 'NONE').toUpperCase();
  const tone = TONE_MAP[key] || 'bg-[#1C2029] text-[#8A919E] border-[#232730]';
  return (
    <span
      className={`inline-flex items-center border px-1.5 py-0.5 font-mono text-[10px] font-medium tracking-wide uppercase whitespace-nowrap ${tone}`}
    >
      {label || key}
    </span>
  );
}
