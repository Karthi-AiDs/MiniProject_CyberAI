import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import {
  DEFAULT_API_URL,
  getHealth,
  listAuditRecords,
  listContainmentDecisions,
  listScenarios,
  runScenario,
  submitContainmentDecision,
} from '../api/client';

const WorkspaceContext = createContext(null);

const STORAGE_URL_KEY = 'cs_api_url';
const STORAGE_API_KEY = 'cs_api_key';

export function WorkspaceProvider({ children }) {
  const [apiUrl, setApiUrlState] = useState(() => sessionStorage.getItem(STORAGE_URL_KEY) || DEFAULT_API_URL);
  const [apiKey, setApiKeyState] = useState(() => sessionStorage.getItem(STORAGE_API_KEY) || '');

  const [health, setHealth] = useState(null);
  const [healthError, setHealthError] = useState(null);

  const [scenarios, setScenarios] = useState([]);
  const [scenariosError, setScenariosError] = useState(null);

  const [selectedScenarioId, setSelectedScenarioId] = useState('SCENARIO_6');
  const [baselineResult, setBaselineResult] = useState(null);
  const [activeResult, setActiveResult] = useState(null);
  const [runningScenario, setRunningScenario] = useState(false);
  const [runError, setRunError] = useState(null);

  const [decisions, setDecisions] = useState([]);
  const [decisionsError, setDecisionsError] = useState(null);

  const [auditRecords, setAuditRecords] = useState([]);
  const [auditError, setAuditError] = useState(null);

  const setApiUrl = useCallback((value) => {
    const clean = value.trim().replace(/\/+$/, '');
    setApiUrlState(clean);
    sessionStorage.setItem(STORAGE_URL_KEY, clean);
  }, []);

  const setApiKey = useCallback((value) => {
    const clean = value.trim();
    setApiKeyState(clean);
    if (clean) {
      sessionStorage.setItem(STORAGE_API_KEY, clean);
    } else {
      sessionStorage.removeItem(STORAGE_API_KEY);
    }
  }, []);

  const refreshHealth = useCallback(async () => {
    try {
      const data = await getHealth(apiUrl);
      setHealth(data);
      setHealthError(null);
      return data;
    } catch (err) {
      setHealth(null);
      setHealthError(err.message);
      return null;
    }
  }, [apiUrl]);

  const refreshScenarios = useCallback(async () => {
    if (!apiKey) {
      setScenarios([]);
      setScenariosError('Operator or Reader API key required.');
      return [];
    }
    try {
      const data = await listScenarios(apiUrl, apiKey);
      const list = data?.scenarios || [];
      setScenarios(list);
      setScenariosError(null);
      return list;
    } catch (err) {
      setScenarios([]);
      setScenariosError(`${err.status ? `HTTP ${err.status}: ` : ''}${err.message}`);
      return [];
    }
  }, [apiUrl, apiKey]);

  const refreshDecisions = useCallback(
    async (scenarioFilter = null) => {
      if (!apiKey) {
        setDecisions([]);
        setDecisionsError('Operator API key required to read decisions.');
        return [];
      }
      try {
        const data = await listContainmentDecisions(
          apiUrl,
          apiKey,
          scenarioFilter ? { scenario_id: scenarioFilter } : null,
        );
        const list = data?.decisions || [];
        setDecisions(list);
        setDecisionsError(null);
        return list;
      } catch (err) {
        setDecisions([]);
        setDecisionsError(`${err.status ? `HTTP ${err.status}: ` : ''}${err.message}`);
        return [];
      }
    },
    [apiUrl, apiKey],
  );

  const refreshAudit = useCallback(async () => {
    if (!apiKey) {
      setAuditRecords([]);
      setAuditError('API key required to read audit records.');
      return [];
    }
    try {
      const data = await listAuditRecords(apiUrl, apiKey, { limit: 100 });
      const list = Array.isArray(data) ? data : [];
      setAuditRecords(list);
      setAuditError(null);
      return list;
    } catch (err) {
      setAuditRecords([]);
      setAuditError(`${err.status ? `HTTP ${err.status}: ` : ''}${err.message}`);
      return [];
    }
  }, [apiUrl, apiKey]);

  const executeScenario = useCallback(
    async (scenarioId) => {
      if (!apiKey) {
        setRunError('Operator API key required to run scenarios.');
        return null;
      }
      setRunningScenario(true);
      setRunError(null);
      try {
        const selected = await runScenario(apiUrl, apiKey, scenarioId);
        setActiveResult(selected);
        setSelectedScenarioId(scenarioId);
        if (scenarioId === 'NORMAL_OPERATION') {
          setBaselineResult(selected);
        } else if (!baselineResult) {
          const base = await runScenario(apiUrl, apiKey, 'NORMAL_OPERATION');
          setBaselineResult(base);
        }
        return selected;
      } catch (err) {
        setRunError(`${err.status ? `HTTP ${err.status}: ` : ''}${err.message}`);
        return null;
      } finally {
        setRunningScenario(false);
      }
    },
    [apiUrl, apiKey, baselineResult],
  );

  const recordDecision = useCallback(
    async (payload) => {
      const created = await submitContainmentDecision(apiUrl, apiKey, payload);
      await Promise.all([refreshDecisions(), refreshAudit()]);
      return created;
    },
    [apiUrl, apiKey, refreshDecisions, refreshAudit],
  );

  useEffect(() => {
    refreshHealth();
  }, [refreshHealth]);

  useEffect(() => {
    if (apiKey) {
      refreshScenarios();
      refreshDecisions();
      refreshAudit();
    } else {
      setScenarios([]);
      setDecisions([]);
      setAuditRecords([]);
      setScenariosError('Set an API key in the sidebar to connect.');
      setDecisionsError('Set an Operator API key in the sidebar.');
      setAuditError('Set an API key in the sidebar.');
    }
  }, [apiKey, refreshScenarios, refreshDecisions, refreshAudit]);

  const value = {
    apiUrl,
    setApiUrl,
    apiKey,
    setApiKey,
    health,
    healthError,
    refreshHealth,
    scenarios,
    scenariosError,
    refreshScenarios,
    selectedScenarioId,
    setSelectedScenarioId,
    baselineResult,
    activeResult,
    runningScenario,
    runError,
    executeScenario,
    decisions,
    decisionsError,
    refreshDecisions,
    recordDecision,
    auditRecords,
    auditError,
    refreshAudit,
  };

  return <WorkspaceContext.Provider value={value}>{children}</WorkspaceContext.Provider>;
}

export function useWorkspace() {
  const ctx = useContext(WorkspaceContext);
  if (!ctx) {
    throw new Error('useWorkspace must be used inside WorkspaceProvider');
  }
  return ctx;
}
