import { useState } from 'react';
import {
  Activity,
  FlaskConical,
  GitFork,
  KeyRound,
  LayoutDashboard,
  ScrollText,
  ShieldCheck,
} from 'lucide-react';
import { ROUTES } from '../constants/rules';
import { useWorkspace } from '../context/WorkspaceContext';

const ICONS = {
  overview: LayoutDashboard,
  'scenario-lab': FlaskConical,
  'propagation-graph': GitFork,
  'hybrid-detection': Activity,
  'approval-queue': ShieldCheck,
  'audit-trail': ScrollText,
};

export default function Sidebar({ activeRoute, onNavigate }) {
  const { apiUrl, setApiUrl, apiKey, setApiKey, refreshHealth } = useWorkspace();
  const [configOpen, setConfigOpen] = useState(!apiKey);
  const [draftUrl, setDraftUrl] = useState(apiUrl);
  const [draftKey, setDraftKey] = useState(apiKey);

  const handleApply = (e) => {
    e.preventDefault();
    setApiUrl(draftUrl);
    setApiKey(draftKey);
    refreshHealth();
    setConfigOpen(false);
  };

  return (
    <aside className="flex h-screen w-[228px] shrink-0 flex-col border-r border-[#232730] bg-[#151820]">
      <div className="flex h-12 items-center justify-between border-b border-[#232730] px-4">
        <div className="flex items-center gap-2">
          <div className="h-2.5 w-2.5 bg-[#34B37E]" />
          <span className="text-[13px] font-semibold tracking-tight text-[#E6E8EE]">CyberSentinel</span>
        </div>
        <span className="border border-[#232730] bg-[#0E1015] px-1.5 py-0.5 font-mono text-[10px] text-[#8A919E]">
          SOC
        </span>
      </div>

      <nav className="flex-1 space-y-0.5 p-2">
        {ROUTES.map((route) => {
          const Icon = ICONS[route.id] || LayoutDashboard;
          const active = activeRoute === route.id;
          return (
            <button
              key={route.id}
              type="button"
              onClick={() => onNavigate(route.id)}
              className={`flex w-full items-center gap-2.5 border px-2.5 py-1.5 text-left text-[12px] font-medium transition-colors ${
                active
                  ? 'border-[#232730] bg-[#1A1E28] text-[#E6E8EE]'
                  : 'border-transparent text-[#8A919E] hover:bg-[#1A1E28]/60 hover:text-[#E6E8EE]'
              }`}
            >
              <Icon className="h-3.5 w-3.5 shrink-0" strokeWidth={1.6} />
              <span>{route.label}</span>
            </button>
          );
        })}
      </nav>

      <div className="border-t border-[#232730] p-2.5">
        <button
          type="button"
          onClick={() => {
            setDraftUrl(apiUrl);
            setDraftKey(apiKey);
            setConfigOpen((prev) => !prev);
          }}
          className="flex w-full items-center justify-between border border-[#232730] bg-[#0E1015] px-2.5 py-1.5 text-[11px] font-medium text-[#8A919E] hover:text-[#E6E8EE]"
        >
          <span className="flex items-center gap-1.5">
            <KeyRound className="h-3 w-3" strokeWidth={1.6} />
            API Connection
          </span>
          <span className={`font-mono text-[10px] ${apiKey ? 'text-[#34B37E]' : 'text-[#D99B26]'}`}>
            {apiKey ? 'KEY SET' : 'NO KEY'}
          </span>
        </button>

        {configOpen ? (
          <form onSubmit={handleApply} className="mt-2 space-y-2 border border-[#232730] bg-[#0E1015] p-2.5">
            <div>
              <label className="mb-1 block text-[10px] font-medium tracking-wide text-[#8A919E] uppercase">
                API Base URL
              </label>
              <input
                type="text"
                value={draftUrl}
                onChange={(e) => setDraftUrl(e.target.value)}
                className="w-full border border-[#232730] bg-[#151820] px-2 py-1 font-mono text-[11px] text-[#E6E8EE] outline-none focus:border-[#475569]"
              />
            </div>
            <div>
              <label className="mb-1 block text-[10px] font-medium tracking-wide text-[#8A919E] uppercase">
                X-API-Key
              </label>
              <input
                type="password"
                placeholder="Operator key"
                value={draftKey}
                onChange={(e) => setDraftKey(e.target.value)}
                className="w-full border border-[#232730] bg-[#151820] px-2 py-1 font-mono text-[11px] text-[#E6E8EE] outline-none focus:border-[#475569]"
              />
            </div>
            <button
              type="submit"
              className="w-full border border-[#232730] bg-[#1A1E28] px-2 py-1 text-[11px] font-medium text-[#E6E8EE] hover:bg-[#232730]"
            >
              Apply
            </button>
          </form>
        ) : null}
      </div>
    </aside>
  );
}
