import { RefreshCw } from 'lucide-react';
import { ROUTES } from '../constants/rules';
import { useWorkspace } from '../context/WorkspaceContext';

export default function TopStatusBar({ activeRoute }) {
  const { health, activeResult, refreshHealth, refreshDecisions, refreshAudit, apiKey } = useWorkspace();
  const routeMeta = ROUTES.find((r) => r.id === activeRoute) || ROUTES[0];
  const isHealthy = health?.status === 'healthy';

  const handleRefresh = () => {
    refreshHealth();
    if (apiKey) {
      refreshDecisions();
      refreshAudit();
    }
  };

  return (
    <header className="flex h-12 shrink-0 items-center justify-between border-b border-[#232730] bg-[#151820] px-5">
      <div className="flex items-center gap-3">
        <h1 className="text-[13px] font-semibold tracking-tight text-[#E6E8EE]">{routeMeta.label}</h1>
        {activeResult ? (
          <span className="border border-[#232730] bg-[#0E1015] px-1.5 py-0.5 font-mono text-[10px] text-[#8A919E]">
            {activeResult.scenario_id}
          </span>
        ) : null}
      </div>

      <div className="flex items-center gap-2">
        <span className="hidden border border-[#4C3A1B] bg-[#261E11] px-1.5 py-0.5 font-mono text-[10px] text-[#D99B26] md:inline-flex">
          requires_approval=True
        </span>
        <span className="hidden border border-[#1E4736] bg-[#10241C] px-1.5 py-0.5 font-mono text-[10px] text-[#34B37E] md:inline-flex">
          is_executed=False
        </span>
        <div className="flex items-center gap-1.5 border border-[#232730] bg-[#0E1015] px-2 py-0.5 font-mono text-[10px]">
          <span className={`h-1.5 w-1.5 ${isHealthy ? 'bg-[#34B37E]' : 'bg-[#E05A5A]'}`} />
          <span className={isHealthy ? 'text-[#34B37E]' : 'text-[#E05A5A]'}>
            {isHealthy ? `healthy · v${health.schema_version}` : 'offline'}
          </span>
        </div>
        <button
          type="button"
          onClick={handleRefresh}
          title="Refresh status"
          className="border border-[#232730] bg-[#0E1015] p-1 text-[#8A919E] hover:text-[#E6E8EE]"
        >
          <RefreshCw className="h-3.5 w-3.5" strokeWidth={1.6} />
        </button>
      </div>
    </header>
  );
}
