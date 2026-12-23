// RiskWise Background Service Worker (Manifest V3)
const DEFAULT_API_BASE = 'http://127.0.0.1:8000';
const RECENT_SCAN_DEDUP_MS = 2500;

const recentScans = new Map();
const allowOnceUrls = new Set();

async function getConfig() {
  const data = await chrome.storage.local.get({
    apiBaseUrl: DEFAULT_API_BASE,
    extensionToken: '',
    protectionEnabled: true,
    recentLogs: [],
  });
  return data;
}

async function scanUrlWithBackend({ url, source_page_url = '', anchor_text = '' }) {
  const config = await getConfig();
  url = stripUrlSecrets(url);
  source_page_url = source_page_url ? stripUrlSecrets(source_page_url) : '';
  if (!url) {
    console.warn('RiskWise skipped a scan because the URL could not be sanitized.');
    return { error: true, should_block: false };
  }
  if (!config.protectionEnabled) {
    return { skipped: true, should_block: false };
  }

  function stripUrlSecrets(rawUrl) {
    try {
      const url = new URL(rawUrl);
      url.username = '';
      url.password = '';
      url.search = '';
      url.hash = '';
      return url.toString();
    } catch {
      return '';
    }
  }

  if (allowOnceUrls.has(url)) {
    allowOnceUrls.delete(url);
    return { bypassed: true, should_block: false };
  }

  const now = Date.now();
  const prev = recentScans.get(url);
  if (prev && now - prev.timestamp < RECENT_SCAN_DEDUP_MS) {
    return prev.result;
  }

  const headers = {
    'Content-Type': 'application/json',
  };
  if (config.extensionToken) {
    headers['X-Extension-Token'] = config.extensionToken;
  }

  try {
    const endpoint = `${config.apiBaseUrl.replace(/\/+$/, '')}/api/links/scan/`;
    const res = await fetch(endpoint, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        url,
        source_page_url,
        anchor_text,
        client_source: 'browser_extension',
      }),
    });

    if (!res.ok) {
      throw new Error(`HTTP ${res.status}`);
    }

    const result = await res.json();
    recentScans.set(url, { timestamp: now, result });

    // Persist compact log for popup display
    const nextLogs = [
      {
        id: result.record.id,
        url: result.record.url,
        domain: result.record.domain,
        verdict: result.record.verdict,
        risk_score: result.record.risk_score,
        action_taken: result.record.action_taken,
        clicked_at: result.record.clicked_at,
      },
      ...(config.recentLogs || []),
    ].slice(0, 25);
    await chrome.storage.local.set({ recentLogs: nextLogs });

    if (result.should_notify && result.alert) {
      chrome.notifications.create(`riskwise-alert-${result.record.id}`, {
        type: 'basic',
        iconUrl: 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
        title: `RiskWise: ${result.alert.severity} Threat Detected`,
        message: `${result.alert.title} — Risk Score ${result.record.risk_score}/100`,
        priority: 2,
      });
    }

    updateToolbarBadge(result.record.verdict);
    return result;
  } catch (err) {
    console.warn('RiskWise scan fallback (API unreachable):', err);
    return { error: true, should_block: false };
  }
}

function updateToolbarBadge(verdict) {
  if (verdict === 'MALICIOUS') {
    chrome.action.setBadgeText({ text: '!' });
    chrome.action.setBadgeBackgroundColor({ color: '#DC2626' });
  } else if (verdict === 'SUSPICIOUS') {
    chrome.action.setBadgeText({ text: '?' });
    chrome.action.setBadgeBackgroundColor({ color: '#D97706' });
  } else {
    chrome.action.setBadgeText({ text: 'OK' });
    chrome.action.setBadgeBackgroundColor({ color: '#16A34A' });
  }
}

function redirectToBlockedPage(tabId, scanResult) {
  if (!tabId || tabId < 0) return;
  const rec = scanResult.record;
  const primaryThreat = rec.matched_threats?.[0]?.threat_type || rec.heuristic_flags?.[0]?.label || 'Security Threat';
  const reason = rec.matched_threats?.[0]?.description || rec.heuristic_flags?.[0]?.detail || 'Blocked by RiskWise real-time scanner.';

  const params = new URLSearchParams({
    recordId: String(rec.id || ''),
    url: rec.url,
    domain: rec.domain,
    verdict: rec.verdict,
    score: String(rec.risk_score),
    threat: primaryThreat,
    reason,
  });

  chrome.tabs.update(tabId, {
    url: chrome.runtime.getURL(`blocked.html?${params.toString()}`),
  });
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'SCAN_CLICKED_URL') {
    scanUrlWithBackend({
      url: message.url,
      source_page_url: message.source_page_url,
      anchor_text: message.anchor_text,
    }).then((result) => {
      if (result.should_block && sender.tab?.id) {
        redirectToBlockedPage(sender.tab.id, result);
      }
      sendResponse(result);
    });
    return true;
  }

  if (message.type === 'ALLOW_ONCE_OVERRIDE') {
    allowOnceUrls.add(message.url);
    getConfig().then(async (config) => {
      if (message.recordId) {
        try {
          const endpoint = `${config.apiBaseUrl.replace(/\/+$/, '')}/api/links/history/${message.recordId}/override/`;
          await fetch(endpoint, { method: 'POST' });
        } catch {
          // Ignore network error on override telemetry
        }
      }
      sendResponse({ ok: true });
    });
    return true;
  }
});

chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const url = details.url;
  if (!url || !/^https?:\/\//i.test(url)) return;
  if (url.startsWith(DEFAULT_API_BASE)) return;

  const result = await scanUrlWithBackend({
    url,
    source_page_url: 'browser_navigation',
    anchor_text: '',
  });

  if (result && result.should_block) {
    redirectToBlockedPage(details.tabId, result);
  }
});
