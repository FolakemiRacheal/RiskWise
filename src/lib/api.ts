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
    headers: {
      'Content-Type': 'application/json',
      ...(options?.headers || {}),
    },
    ...options,
  });

  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const errBody = await res.json();
      if (errBody?.error) message = String(errBody.error);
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

export const api = {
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
    return requestJson<ClickedLinkRecord[]>(`/api/links/history/${suffix}`);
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
    return requestJson<ThreatSignature[]>(`/api/threats/${suffix}`);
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
    requestJson<SecurityAlert[]>(`/api/alerts/${unacknowledged ? '?unacknowledged=true' : ''}`),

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
