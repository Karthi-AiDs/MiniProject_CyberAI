export const DEFAULT_API_URL = (import.meta.env.VITE_API_URL || 'http://127.0.0.1:8000').replace(/\/+$/, '');

export class ApiError extends Error {
  constructor(message, status, code = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

async function request(baseUrl, path, { method = 'GET', apiKey = '', body = null, params = null } = {}) {
  const cleanBase = (baseUrl || DEFAULT_API_URL).replace(/\/+$/, '');
  const url = new URL(`${cleanBase}${path}`);
  if (params) {
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '') {
        url.searchParams.set(k, String(v));
      }
    });
  }

  const headers = { Accept: 'application/json' };
  if (apiKey) {
    headers['X-API-Key'] = apiKey;
  }
  if (body !== null) {
    headers['Content-Type'] = 'application/json';
  }

  let res;
  try {
    res = await fetch(url.toString(), {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError(`Network error reaching ${cleanBase}`, 0, 'NETWORK_ERROR');
  }

  const contentType = res.headers.get('content-type') || '';
  const data = contentType.includes('application/json') ? await res.json().catch(() => null) : null;

  if (!res.ok) {
    const detail = data?.detail || data?.message || `HTTP ${res.status}`;
    const msg = Array.isArray(detail) ? detail.map((d) => d.msg || String(d)).join('; ') : String(detail);
    throw new ApiError(msg, res.status, data?.error || null);
  }

  return data;
}

export function getHealth(apiUrl) {
  return request(apiUrl, '/health');
}

export function listScenarios(apiUrl, apiKey) {
  return request(apiUrl, '/api/v1/demo/scenarios', { apiKey });
}

export function runScenario(apiUrl, apiKey, scenarioId) {
  return request(apiUrl, `/api/v1/demo/scenarios/${encodeURIComponent(scenarioId)}/run`, {
    method: 'POST',
    apiKey,
  });
}

export function submitContainmentDecision(apiUrl, apiKey, payload) {
  return request(apiUrl, '/api/v1/demo/containment/decision', {
    method: 'POST',
    apiKey,
    body: payload,
  });
}

export function listContainmentDecisions(apiUrl, apiKey, params = null) {
  return request(apiUrl, '/api/v1/demo/containment/decisions', { apiKey, params });
}

export function listAuditRecords(apiUrl, apiKey, params = null) {
  return request(apiUrl, '/api/v1/audit', { apiKey, params });
}
