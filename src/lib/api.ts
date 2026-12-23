import type {
  ClickedLinkRecord,
  DashboardStats,
  MatchType,
  ScanRequestPayload,
  ScanResponsePayload,
  SecurityAlert,
  ThreatSeverity,
  ThreatSignature,
  ThreatType,
} from '../shared/types.ts';

async function requestJson<T>(url: string, options?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      ...(sessionStorage.getItem('riskwiseApiToken')
        ? { Authorization: `Token ${sessionStorage.getItem('riskwiseApiToken')}` }
        : {}),
      ...(options?.headers || {}),
    },
  });

  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const errBody = await res.json();
      if (errBody?.error) message = String(errBody.error);
      else if (typeof errBody?.detail === 'string') message = errBody.detail;
    } catch {
      // ignore non-json error
    }
    throw new Error(message);
  }

  if (res.status === 204) {
    return undefined as T;
  }

  return res.json() as Promise<T>;
}

async function requestList<T>(url: string): Promise<T[]> {
  const response = await requestJson<T[] | { results: T[] }>(url);
  return Array.isArray(response) ? response : response.results;
}

export const api = {
  getAuthToken: () => sessionStorage.getItem('riskwiseApiToken'),

  login: async (username: string, password: string) => {
    const data = await requestJson<{ token: string }>('/api/auth/token/', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    });
    sessionStorage.setItem('riskwiseApiToken', data.token);
    return data;
  },

  logout: async () => {
    try {
      await requestJson<void>('/api/auth/logout/', { method: 'POST' });
    } finally {
      sessionStorage.removeItem('riskwiseApiToken');
    }
  },

  getStats: () => requestJson<DashboardStats>('/api/stats/'),

  scanUrl: (payload: ScanRequestPayload) =>
    requestJson<ScanResponsePayload>('/api/links/scan/', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  getClickHistory: (params?: { verdict?: string; q?: string; limit?: number }) => {
    const qs = new URLSearchParams();
    if (params?.verdict && params.verdict !== 'ALL') qs.set('verdict', params.verdict);
    if (params?.q) qs.set('q', params.q);
    if (params?.limit) qs.set('limit', String(params.limit));
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestList<ClickedLinkRecord>(`/api/links/history/${suffix}`);
  },

  overrideClickRecord: (id: number) =>
    requestJson<ClickedLinkRecord>(`/api/links/history/${id}/override/`, {
      method: 'POST',
    }),

  deleteClickRecord: (id: number) =>
    requestJson<void>(`/api/links/history/${id}/`, {
      method: 'DELETE',
    }),

  getThreats: (params?: { threat_type?: string; q?: string }) => {
    const qs = new URLSearchParams();
    if (params?.threat_type && params.threat_type !== 'ALL') qs.set('threat_type', params.threat_type);
    if (params?.q) qs.set('q', params.q);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return requestList<ThreatSignature>(`/api/threats/${suffix}`);
  },

  createThreat: (payload: {
    indicator: string;
    match_type: MatchType;
    threat_type: ThreatType;
    severity: ThreatSeverity;
    source_feed: string;
    description: string;
  }) =>
    requestJson<ThreatSignature>('/api/threats/', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  updateThreat: (id: number, payload: { is_active?: boolean; severity?: ThreatSeverity }) =>
    requestJson<ThreatSignature>(`/api/threats/${id}/`, {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  deleteThreat: (id: number) =>
    requestJson<void>(`/api/threats/${id}/`, {
      method: 'DELETE',
    }),

  getAlerts: (unacknowledged = false) =>
    requestList<SecurityAlert>(`/api/alerts/${unacknowledged ? '?unacknowledged=true' : ''}`),

  acknowledgeAlert: (id: number) =>
    requestJson<SecurityAlert>(`/api/alerts/${id}/acknowledge/`, {
      method: 'POST',
    }),

  acknowledgeAllAlerts: () =>
    requestJson<{ ok: boolean }>('/api/alerts/acknowledge-all/', {
      method: 'POST',
    }),

  updateSettings: (payload: { protection_enabled?: boolean; auto_block_malicious?: boolean }) =>
    requestJson<{ ok: boolean }>('/api/settings/', {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }),

  getCodeFiles: () =>
    requestJson<{
      django_backend: Array<{ relPath: string; content: string }>;
      browser_extension: Array<{ relPath: string; content: string }>;
    }>('/api/code-files/'),
};
