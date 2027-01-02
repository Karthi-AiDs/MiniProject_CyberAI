import { useEffect, useState } from 'react';
import Sidebar from './components/Sidebar';
import TopStatusBar from './components/TopStatusBar';
import { ROUTES } from './constants/rules';
import ApprovalQueue from './pages/ApprovalQueue';
import AuditTrail from './pages/AuditTrail';
import HybridDetection from './pages/HybridDetection';
import Overview from './pages/Overview';
import PropagationGraph from './pages/PropagationGraph';
import ScenarioLab from './pages/ScenarioLab';

const VALID_ROUTES = new Set(ROUTES.map((r) => r.id));

function readHashRoute() {
  const hash = window.location.hash.replace(/^#\/?/, '').trim();
  return VALID_ROUTES.has(hash) ? hash : 'overview';
}

export default function App() {
  const [activeRoute, setActiveRoute] = useState(readHashRoute);

  useEffect(() => {
    const onHashChange = () => setActiveRoute(readHashRoute());
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const navigate = (routeId) => {
    if (!VALID_ROUTES.has(routeId)) return;
    window.location.hash = `#${routeId}`;
    setActiveRoute(routeId);
  };

  const renderPage = () => {
    switch (activeRoute) {
      case 'scenario-lab':
        return <ScenarioLab />;
      case 'propagation-graph':
        return <PropagationGraph />;
      case 'hybrid-detection':
        return <HybridDetection />;
      case 'approval-queue':
        return <ApprovalQueue />;
      case 'audit-trail':
        return <AuditTrail />;
      default:
        return <Overview onNavigate={navigate} />;
    }
  };

  return (
    <div className="flex h-screen overflow-hidden bg-[#0E1015] text-[#E6E8EE]">
      <Sidebar activeRoute={activeRoute} onNavigate={navigate} />
      <div className="flex min-w-0 flex-1 flex-col">
        <TopStatusBar activeRoute={activeRoute} />
        <main className="flex-1 overflow-y-auto p-5">{renderPage()}</main>
      </div>
    </div>
  );
}
