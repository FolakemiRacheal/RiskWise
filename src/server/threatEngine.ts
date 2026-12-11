import crypto from 'node:crypto';
import type Database from 'better-sqlite3';
import type {
  ActionTaken,
  ClickedLinkRecord,
  ClientSource,
  HeuristicFlag,
  MatchedThreatInfo,
  ScanRequestPayload,
  ScanResponsePayload,
  ScanVerdict,
  SecurityAlert,
  ThreatSeverity,
} from '../shared/types.ts';

const PROTECTED_BRANDS = [
  'paypal',
  'microsoft',
  'microsoftonline',
  'google',
  'apple',
  'amazon',
  'github',
  'coinbase',
  'binance',
  'chase',
  'bankofamerica',
  'wellsfargo',
  'docusign',
  'dropbox',
  'okta',
  'stripe',
  'linkedin',
  'netflix',
  'cloudflare',
  'telegram',
];

const HIGH_RISK_TLDS = new Set([
  'tk',
  'ml',
  'ga',
  'cf',
  'gq',
  'zip',
  'mov',
  'top',
  'click',
  'xyz',
  'buzz',
  'pw',
  'ws',
  'icu',
]);

const EXECUTABLE_EXTENSIONS = [
  '.exe',
  '.msi',
  '.scr',
  '.bat',
  '.cmd',
  '.ps1',
  '.vbs',
  '.hta',
  '.apk',
  '.dmg',
];

const SENSITIVE_KEYWORDS = [
  'login',
  'signin',
  'verify',
  'account',
  'password',
  'secure',
  'update',
  'wallet',
  'recovery',
  'oauth',
  'auth',
  'invoice',
  'billing',
  'confirm',
  'session',
];

const TRUSTED_ALLOWLIST_DOMAINS = new Set([
  'google.com',
  'github.com',
  'docs.djangoproject.com',
  'djangoproject.com',
  'django-rest-framework.org',
  'python.org',
  'pypi.org',
  'developer.mozilla.org',
  'mozilla.org',
  'microsoft.com',
  'apple.com',
  'paypal.com',
  'amazon.com',
  'coinbase.com',
  'binance.com',
  'stripe.com',
  'okta.com',
  'dropbox.com',
  'docusign.com',
  'cloudflare.com',
  'linkedin.com',
  'netflix.com',
  'wikipedia.org',
  'stackoverflow.com',
  'npmjs.com',
]);

interface ThreatRow {
  id: number;
  indicator: string;
  match_type: MatchedThreatInfo['match_type'];
  threat_type: MatchedThreatInfo['threat_type'];
  severity: ThreatSeverity;
  source_feed: string;
  description: string;
  sha256_hash: string | null;
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => Array(n + 1).fill(0));
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
    }
  }
  return dp[m][n];
}

function isIpv4Host(hostname: string): boolean {
  return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname);
}

function isTrustedDomain(hostname: string): boolean {
  const clean = hostname.toLowerCase();
  for (const trusted of TRUSTED_ALLOWLIST_DOMAINS) {
    if (clean === trusted || clean.endsWith('.' + trusted)) {
      return true;
    }
  }
  return false;
}

function severityPoints(severity: ThreatSeverity): number {
  switch (severity) {
    case 'CRITICAL':
      return 85;
    case 'HIGH':
      return 65;
    case 'MEDIUM':
      return 45;
    case 'LOW':
      return 25;
  }
}

export function normalizeUrlInput(rawInput: string): {
  parsed: URL | null;
  normalizedUrl: string;
  domain: string;
  sha256Url: string;
} {
  let candidate = rawInput.trim();
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(candidate) && !candidate.startsWith('javascript:') && !candidate.startsWith('data:')) {
    candidate = 'https://' + candidate;
  }

  try {
    const parsed = new URL(candidate);
    const normalizedUrl = parsed.href;
    const domain = parsed.hostname.toLowerCase();
    const sha256Url = crypto.createHash('sha256').update(normalizedUrl).digest('hex');
    return { parsed, normalizedUrl, domain, sha256Url };
  } catch {
    const domain = candidate.split('/')[0]?.toLowerCase() || 'invalid-url';
    const sha256Url = crypto.createHash('sha256').update(candidate).digest('hex');
    return { parsed: null, normalizedUrl: candidate, domain, sha256Url };
  }
}

export function scanAndRecordUrl(
  db: Database.Database,
  payload: ScanRequestPayload,
): ScanResponsePayload {
  const startNs = performance.now();
  const rawUrl = payload.url.trim();
  const { parsed, normalizedUrl, domain, sha256Url } = normalizeUrlInput(rawUrl);

  const settingsRows = db.prepare('SELECT key, value FROM app_settings').all() as Array<{ key: string; value: string }>;
  const settingsMap = new Map(settingsRows.map((r) => [r.key, r.value]));
  const protectionEnabled = settingsMap.get('protection_enabled') !== 'false';
  const autoBlockMalicious = settingsMap.get('auto_block_malicious') !== 'false';

  const activeThreats = db
    .prepare(
      `SELECT id, indicator, match_type, threat_type, severity, source_feed, description, sha256_hash
       FROM threat_signatures WHERE is_active = 1`,
    )
    .all() as ThreatRow[];

  const matchedThreats: MatchedThreatInfo[] = [];
  const heuristicFlags: HeuristicFlag[] = [];

  const fullLower = normalizedUrl.toLowerCase();
  const pathAndQuery = parsed ? (parsed.pathname + parsed.search).toLowerCase() : fullLower;

  // 1. Database Threat Signature Matching
  for (const threat of activeThreats) {
    const indicatorLower = threat.indicator.toLowerCase();
    let matched = false;

    if (threat.match_type === 'exact_domain') {
      matched = domain === indicatorLower;
    } else if (threat.match_type === 'domain_suffix') {
      matched = domain === indicatorLower || domain.endsWith('.' + indicatorLower);
    } else if (threat.match_type === 'ip_address') {
      matched = domain === indicatorLower || domain === `[${indicatorLower}]`;
    } else if (threat.match_type === 'sha256_hash') {
      matched = sha256Url === indicatorLower || threat.sha256_hash === sha256Url;
    } else if (threat.match_type === 'url_pattern') {
      try {
        const regex = new RegExp(threat.indicator, 'i');
        matched = regex.test(normalizedUrl);
      } catch {
        matched = fullLower.includes(indicatorLower);
      }
    }

    if (matched) {
      matchedThreats.push({
        id: threat.id,
        indicator: threat.indicator,
        match_type: threat.match_type,
        threat_type: threat.threat_type,
        severity: threat.severity,
        source_feed: threat.source_feed,
        description: threat.description,
      });
    }
  }

  // 2. Real-Time Heuristic & Lexical Analysis
  const trusted = isTrustedDomain(domain);

  if (rawUrl.toLowerCase().startsWith('javascript:') || rawUrl.toLowerCase().startsWith('data:text/html')) {
    heuristicFlags.push({
      code: 'DANGEROUS_SCHEME',
      label: 'Executable URI Scheme',
      severity: 'CRITICAL',
      points: 85,
      detail: 'Link attempts to execute inline script or HTML payload via URI scheme.',
    });
  }

  if (parsed && parsed.username) {
    heuristicFlags.push({
      code: 'AT_AUTHORITY_OBFUSCATION',
      label: 'Authority Spoofing (@ Symbol)',
      severity: 'HIGH',
      points: 50,
      detail: `URL embeds "${parsed.username}@" before the real destination host "${domain}".`,
    });
  }

  if (domain.includes('xn--')) {
    heuristicFlags.push({
      code: 'PUNYCODE_IDN_HOMOGRAPH',
      label: 'Punycode / IDN Homograph',
      severity: 'HIGH',
      points: 45,
      detail: 'Hostname uses Punycode encoding (xn--), often used for lookalike character spoofing.',
    });
  }

  if (isIpv4Host(domain)) {
    heuristicFlags.push({
      code: 'RAW_IP_HOST',
      label: 'Raw IPv4 Hostname',
      severity: 'HIGH',
      points: 35,
      detail: 'URL resolves directly to an IPv4 address rather than an audited domain name.',
    });
  }

  const labels = domain.split('.').filter(Boolean);
  const tld = labels.length > 0 ? labels[labels.length - 1] : '';
  const hasSensitiveKeywords = SENSITIVE_KEYWORDS.some(
    (kw) => domain.includes(kw) || pathAndQuery.includes(kw),
  );

  if (parsed && parsed.protocol === 'http:' && hasSensitiveKeywords && domain !== 'localhost' && domain !== '127.0.0.1') {
    heuristicFlags.push({
      code: 'INSECURE_HTTP_AUTH',
      label: 'Unencrypted Credential Path',
      severity: 'MEDIUM',
      points: 25,
      detail: 'Sensitive login or verification keywords detected over unencrypted HTTP.',
    });
  }

  if (HIGH_RISK_TLDS.has(tld) && (hasSensitiveKeywords || matchedThreats.length > 0)) {
    heuristicFlags.push({
      code: 'HIGH_RISK_TLD_AUTH',
      label: 'High-Abuse TLD + Auth Lure',
      severity: 'MEDIUM',
      points: 25,
      detail: `Domain uses high-abuse ".${tld}" TLD alongside account/authentication keywords.`,
    });
  } else if (HIGH_RISK_TLDS.has(tld) && !trusted) {
    heuristicFlags.push({
      code: 'HIGH_RISK_TLD',
      label: 'High-Abuse TLD',
      severity: 'LOW',
      points: 15,
      detail: `Domain uses ".${tld}", a top-level domain disproportionately represented in phishing feeds.`,
    });
  }

  if (labels.length >= 5 && !trusted) {
    heuristicFlags.push({
      code: 'EXCESSIVE_SUBDOMAINS',
      label: 'Excessive Subdomain Depth',
      severity: 'MEDIUM',
      points: 25,
      detail: `Hostname contains ${labels.length} domain labels, commonly used to bury the real registrar domain.`,
    });
  }

  const matchedExt = EXECUTABLE_EXTENSIONS.find((ext) => parsed?.pathname.toLowerCase().endsWith(ext));
  if (matchedExt && !trusted) {
    heuristicFlags.push({
      code: 'EXECUTABLE_PAYLOAD_LINK',
      label: 'Direct Executable Download',
      severity: 'HIGH',
      points: 50,
      detail: `Link points directly to an executable or installer binary (${matchedExt}).`,
    });
  }

  // Brand impersonation & typosquatting check
  if (!trusted && domain && !isIpv4Host(domain)) {
    const sld = labels.length >= 2 ? labels[labels.length - 2] : domain;
    const normalizedForLookalike = sld
      .replace(/0/g, 'o')
      .replace(/1/g, 'l')
      .replace(/3/g, 'e')
      .replace(/5/g, 's')
      .replace(/rn/g, 'm');

    for (const brand of PROTECTED_BRANDS) {
      if (domain.includes(brand)) {
        heuristicFlags.push({
          code: 'BRAND_KEYWORD_IMPERSONATION',
          label: 'Brand Keyword in Unverified Domain',
          severity: 'HIGH',
          points: 35,
          detail: `Hostname embeds protected brand "${brand}" outside its official domain.`,
        });
        break;
      }

      if (Math.abs(normalizedForLookalike.length - brand.length) <= 2) {
        const dist = levenshtein(normalizedForLookalike, brand);
        if (dist > 0 && dist <= 2 && brand.length >= 5) {
          heuristicFlags.push({
            code: 'TYPOSQUAT_LOOKALIKE',
            label: 'Typosquatting Similarity',
            severity: 'HIGH',
            points: 45,
            detail: `Domain label "${sld}" closely resembles protected brand "${brand}" (edit distance ${dist}).`,
          });
          break;
        }
      }
    }
  }

  // 3. Risk Score & Verdict Aggregation
  let riskScore = 0;
  for (const m of matchedThreats) {
    riskScore = Math.max(riskScore, severityPoints(m.severity));
  }
  const heuristicSum = heuristicFlags.reduce((acc, f) => acc + f.points, 0);
  if (matchedThreats.length > 0) {
    riskScore = Math.min(100, riskScore + Math.round(heuristicSum * 0.35));
  } else {
    riskScore = Math.min(100, heuristicSum);
  }

  let verdict: ScanVerdict = 'SAFE';
  if (matchedThreats.length > 0 || riskScore >= 70) {
    verdict = 'MALICIOUS';
  } else if (riskScore >= 30) {
    verdict = 'SUSPICIOUS';
  }

  let actionTaken: ActionTaken = 'ALLOWED';
  if (protectionEnabled) {
    if (verdict === 'MALICIOUS') {
      actionTaken = autoBlockMalicious ? 'BLOCKED' : 'WARNED';
    } else if (verdict === 'SUSPICIOUS') {
      actionTaken = 'WARNED';
    }
  }

  const scanDurationMs = Number((performance.now() - startNs).toFixed(2));
  const clickedAt = new Date().toISOString();
  const clientSource: ClientSource = payload.client_source ?? 'manual_scanner';
  const sourcePageUrl = payload.source_page_url ?? '';
  const anchorText = payload.anchor_text ?? '';

  if (payload.dry_run) {
    return {
      record: {
        id: 0,
        url: rawUrl,
        normalized_url: normalizedUrl,
        domain,
        sha256_url: sha256Url,
        source_page_url: sourcePageUrl,
        anchor_text: anchorText,
        client_source: clientSource,
        verdict,
        risk_score: riskScore,
        action_taken: actionTaken,
        matched_threats: matchedThreats,
        heuristic_flags: heuristicFlags,
        scan_duration_ms: scanDurationMs,
        clicked_at: clickedAt,
      },
      alert: null,
      should_block: actionTaken === 'BLOCKED',
      should_notify: verdict !== 'SAFE',
    };
  }

  const insertLink = db.prepare(`
    INSERT INTO clicked_links (
      url, normalized_url, domain, sha256_url, source_page_url, anchor_text,
      client_source, verdict, risk_score, action_taken, matched_threats_json,
      heuristic_flags_json, scan_duration_ms, clicked_at
    ) VALUES (
      @url, @normalized_url, @domain, @sha256_url, @source_page_url, @anchor_text,
      @client_source, @verdict, @risk_score, @action_taken, @matched_threats_json,
      @heuristic_flags_json, @scan_duration_ms, @clicked_at
    )
  `);

  const updateHit = db.prepare('UPDATE threat_signatures SET hit_count = hit_count + 1 WHERE id = ?');

  const insertAlert = db.prepare(`
    INSERT INTO security_alerts (
      clicked_link_id, url, domain, severity, verdict, risk_score,
      title, message, threat_type, acknowledged, created_at
    ) VALUES (
      @clicked_link_id, @url, @domain, @severity, @verdict, @risk_score,
      @title, @message, @threat_type, 0, @created_at
    )
  `);

  let insertedRecordId = 0;
  let createdAlert: SecurityAlert | null = null;

  const tx = db.transaction(() => {
    const info = insertLink.run({
      url: rawUrl,
      normalized_url: normalizedUrl,
      domain,
      sha256_url: sha256Url,
      source_page_url: sourcePageUrl,
      anchor_text: anchorText,
      client_source: clientSource,
      verdict,
      risk_score: riskScore,
      action_taken: actionTaken,
      matched_threats_json: JSON.stringify(matchedThreats),
      heuristic_flags_json: JSON.stringify(heuristicFlags),
      scan_duration_ms: scanDurationMs,
      clicked_at: clickedAt,
    });

    insertedRecordId = Number(info.lastInsertRowid);

    for (const m of matchedThreats) {
      updateHit.run(m.id);
    }

    if (verdict === 'MALICIOUS' || verdict === 'SUSPICIOUS') {
      const primaryThreat = matchedThreats[0];
      const topFlag = heuristicFlags[0];
      const alertSeverity: ThreatSeverity =
        primaryThreat?.severity ?? topFlag?.severity ?? (verdict === 'MALICIOUS' ? 'HIGH' : 'MEDIUM');
      const threatType = primaryThreat?.threat_type ?? topFlag?.label ?? 'Suspicious URL';
      const title =
        verdict === 'MALICIOUS'
          ? `${actionTaken === 'BLOCKED' ? 'Blocked' : 'Detected'} ${threatType} on ${domain}`
          : `Suspicious link flagged on ${domain}`;
      const message =
        primaryThreat?.description ??
        topFlag?.detail ??
        `Real-time scanner flagged ${domain} with a risk score of ${riskScore}/100.`;

      const alertInfo = insertAlert.run({
        clicked_link_id: insertedRecordId,
        url: rawUrl,
        domain,
        severity: alertSeverity,
        verdict,
        risk_score: riskScore,
        title,
        message,
        threat_type: threatType,
        created_at: clickedAt,
      });

      createdAlert = {
        id: Number(alertInfo.lastInsertRowid),
        clicked_link_id: insertedRecordId,
        url: rawUrl,
        domain,
        severity: alertSeverity,
        verdict,
        risk_score: riskScore,
        title,
        message,
        threat_type: threatType,
        acknowledged: false,
        acknowledged_at: null,
        created_at: clickedAt,
      };
    }
  });

  tx();

  const record: ClickedLinkRecord = {
    id: insertedRecordId,
    url: rawUrl,
    normalized_url: normalizedUrl,
    domain,
    sha256_url: sha256Url,
    source_page_url: sourcePageUrl,
    anchor_text: anchorText,
    client_source: clientSource,
    verdict,
    risk_score: riskScore,
    action_taken: actionTaken,
    matched_threats: matchedThreats,
    heuristic_flags: heuristicFlags,
    scan_duration_ms: scanDurationMs,
    clicked_at: clickedAt,
  };

  return {
    record,
    alert: createdAlert,
    should_block: actionTaken === 'BLOCKED',
    should_notify: verdict !== 'SAFE',
  };
}
