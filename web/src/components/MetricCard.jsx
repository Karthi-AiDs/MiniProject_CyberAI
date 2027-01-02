const ACCENT_MAP = {
  neutral: 'text-[#E6E8EE]',
  crit: 'text-[#E05A5A]',
  warn: 'text-[#D99B26]',
  ok: 'text-[#34B37E]',
  muted: 'text-[#8A919E]',
};

export default function MetricCard({ label, value, sublabel = null, tone = 'neutral', mono = true }) {
  const color = ACCENT_MAP[tone] || ACCENT_MAP.neutral;
  return (
    <div className="border border-[#232730] bg-[#151820] px-3.5 py-3">
      <div className="text-[11px] font-medium tracking-wide text-[#8A919E] uppercase">{label}</div>
      <div className={`mt-1.5 text-[20px] leading-tight font-semibold num-tabular ${mono ? 'font-mono' : ''} ${color}`}>
        {value}
      </div>
      {sublabel ? (
        <div className="mt-1 truncate font-mono text-[11px] text-[#5F6673]">{sublabel}</div>
      ) : null}
    </div>
  );
}
