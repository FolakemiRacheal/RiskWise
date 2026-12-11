import crypto from 'node:crypto';
import path from 'node:path';
import Database from 'better-sqlite3';

const DB_PATH = path.resolve(process.cwd(), 'riskwise.db');

let dbInstance: Database.Database | null = null;

interface SeedThreat {
  indicator: string;
  match_type: 'exact_domain' | 'domain_suffix' | 'url_pattern' | 'ip_address' | 'sha256_hash';
  threat_type:
    | 'Phishing'
    | 'Malware'
    | 'Credential Harvester'
    | 'Typosquatting'
    | 'C2 / Botnet'
    | 'Cryptojacking'
    | 'Dropper / Payload';
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  source_feed: string;
  description: string;
}

const SEED_THREATS: SeedThreat[] = [
  {
    indicator: 'login-microsoftonline-verify.com',
    match_type: 'domain_suffix',
    threat_type: 'Credential Harvester',
    severity: 'CRITICAL',
    source_feed: 'OpenPhish',
    description: 'M365 OAuth credential harvesting portal impersonating Microsoft Entra ID login.',
  },
  {
    indicator: 'paypal-secure-verify-account.tk',
    match_type: 'domain_suffix',
    threat_type: 'Phishing',
    severity: 'CRITICAL',
    source_feed: 'PhishTank',
    description: 'Fake PayPal account verification form collecting card numbers and CVVs.',
  },
  {
    indicator: 'cdn-update-flashplayer.xyz',
    match_type: 'domain_suffix',
    threat_type: 'Dropper / Payload',
    severity: 'CRITICAL',
    source_feed: 'URLhaus',
    description: 'Serves trojanized executable installers disguised as browser runtime updates.',
  },
  {
    indicator: 'github-security-alert-verify.com',
    match_type: 'domain_suffix',
    threat_type: 'Credential Harvester',
    severity: 'CRITICAL',
    source_feed: 'RiskWise Intel',
    description: 'Developer PAT & SSH key phishing campaign targeting repository maintainers.',
  },
  {
    indicator: 'docusign-invoice-review.ml',
    match_type: 'domain_suffix',
    threat_type: 'Phishing',
    severity: 'HIGH',
    source_feed: 'OpenPhish',
    description: 'Spear-phishing invoice lure redirecting victims to rogue SSO login pages.',
  },
  {
    indicator: 'chase-online-banking-auth.ga',
    match_type: 'domain_suffix',
    threat_type: 'Credential Harvester',
    severity: 'CRITICAL',
    source_feed: 'PhishTank',
    description: 'Financial credential theft kit targeting retail banking sessions.',
  },
  {
    indicator: 'coinbase-wallet-recovery.cf',
    match_type: 'domain_suffix',
    threat_type: 'Phishing',
    severity: 'CRITICAL',
    source_feed: 'CryptoScamDB',
    description: 'Seed-phrase drainer portal mimicking Coinbase Wallet restore flow.',
  },
  {
    indicator: 'binance-airdrop-claim.top',
    match_type: 'domain_suffix',
    threat_type: 'Phishing',
    severity: 'HIGH',
    source_feed: 'CryptoScamDB',
    description: 'Wallet approval drainer smart-contract phishing site.',
  },
  {
    indicator: 'appleid-support-locked.com',
    match_type: 'domain_suffix',
    threat_type: 'Credential Harvester',
    severity: 'HIGH',
    source_feed: 'OpenPhish',
    description: 'Fake Apple ID unlock wizard harvesting 2FA recovery codes.',
  },
  {
    indicator: 'amaz0n-order-refund.info',
    match_type: 'domain_suffix',
    threat_type: 'Typosquatting',
    severity: 'HIGH',
    source_feed: 'RiskWise Intel',
    description: 'Lookalike e-commerce refund portal using zero-digit substitution.',
  },
  {
    indicator: 'paypa1-resolution-center.com',
    match_type: 'domain_suffix',
    threat_type: 'Typosquatting',
    severity: 'CRITICAL',
    source_feed: 'PhishTank',
    description: 'Classic numeral-1 homoglyph domain targeting payment disputes.',
  },
  {
    indicator: '185.220.101.4',
    match_type: 'ip_address',
    threat_type: 'C2 / Botnet',
    severity: 'CRITICAL',
    source_feed: 'Feodo Tracker',
    description: 'Known Emotet / QakBot command-and-control staging endpoint.',
  },
  {
    indicator: '198.51.100.42',
    match_type: 'ip_address',
    threat_type: 'Credential Harvester',
    severity: 'HIGH',
    source_feed: 'AbuseIPDB',
    description: 'Unattributed IP host observed serving raw credential phishing forms.',
  },
  {
    indicator: '45.155.205.91',
    match_type: 'ip_address',
    threat_type: 'Malware',
    severity: 'CRITICAL',
    source_feed: 'URLhaus',
    description: 'Active malware payload distribution node hosting ELF and PE binaries.',
  },
  {
    indicator: 'wp-content/uploads/.*\\.exe$',
    match_type: 'url_pattern',
    threat_type: 'Malware',
    severity: 'CRITICAL',
    source_feed: 'URLhaus',
    description: 'Compromised WordPress upload directory serving Windows PE executables.',
  },
  {
    indicator: 'coinhive-miner-cdn.pw',
    match_type: 'domain_suffix',
    threat_type: 'Cryptojacking',
    severity: 'MEDIUM',
    source_feed: 'NoCoin List',
    description: 'Unauthorized WebAssembly browser cryptominer script host.',
  },
  {
    indicator: 'miner-pool-worker.ws',
    match_type: 'domain_suffix',
    threat_type: 'Cryptojacking',
    severity: 'MEDIUM',
    source_feed: 'NoCoin List',
    description: 'Browser Monero WebSocket mining proxy endpoint.',
  },
  {
    indicator: 'dropbox-shared-file-viewer.gq',
    match_type: 'domain_suffix',
    threat_type: 'Credential Harvester',
    severity: 'HIGH',
    source_feed: 'OpenPhish',
    description: 'Fake cloud file-share gate requesting corporate email credentials.',
  },
  {
    indicator: 'okta-sso-session-expired.net',
    match_type: 'domain_suffix',
    threat_type: 'Credential Harvester',
    severity: 'CRITICAL',
    source_feed: 'RiskWise Intel',
    description: 'Reverse-proxy AitM phishing kit targeting enterprise Okta MFA tokens.',
  },
  {
    indicator: 'stripe-payout-hold-verify.com',
    match_type: 'domain_suffix',
    threat_type: 'Phishing',
    severity: 'HIGH',
    source_feed: 'PhishTank',
    description: 'Merchant dashboard impersonation requesting bank routing & API keys.',
  },
  {
    indicator: 'evil-payload-dropper.test',
    match_type: 'domain_suffix',
    threat_type: 'Malware',
    severity: 'CRITICAL',
    source_feed: 'RiskWise QA Feed',
    description: 'Dedicated test malware signature for verifying real-time interception.',
  },
  {
    indicator: 'phishing-bank-login.test',
    match_type: 'domain_suffix',
    threat_type: 'Phishing',
    severity: 'CRITICAL',
    source_feed: 'RiskWise QA Feed',
    description: 'Dedicated test phishing domain for verifying real-time threat alerts.',
  },
  {
    indicator: 'slack-workspace-invite-auth.click',
    match_type: 'domain_suffix',
    threat_type: 'Credential Harvester',
    severity: 'HIGH',
    source_feed: 'OpenPhish',
    description: 'Workspace invitation lure harvesting OAuth tokens and session cookies.',
  },
  {
    indicator: 'office365-quarantine-release.buzz',
    match_type: 'domain_suffix',
    threat_type: 'Phishing',
    severity: 'HIGH',
    source_feed: 'OpenPhish',
    description: 'Fake spam-quarantine digest link leading to credential harvester.',
  },
  {
    indicator: '/gate\\.php\\?cmd=',
    match_type: 'url_pattern',
    threat_type: 'C2 / Botnet',
    severity: 'CRITICAL',
    source_feed: 'ThreatFox',
    description: 'Botnet beacon URI pattern commonly used by stealer malware.',
  },
  {
    indicator: 'telegram-desktop-update.org',
    match_type: 'domain_suffix',
    threat_type: 'Dropper / Payload',
    severity: 'CRITICAL',
    source_feed: 'URLhaus',
    description: 'Trojanized messaging client installer delivering RedLine Stealer.',
  },
  {
    indicator: 'zoom-client-hd-patch.com',
    match_type: 'domain_suffix',
    threat_type: 'Dropper / Payload',
    severity: 'HIGH',
    source_feed: 'URLhaus',
    description: 'Fake video-conferencing update page distributing macOS/Windows info-stealers.',
  },
  {
    indicator: 'cloudflare-ddos-check-verify.xyz',
    match_type: 'domain_suffix',
    threat_type: 'Dropper / Payload',
    severity: 'CRITICAL',
    source_feed: 'ThreatFox',
    description: 'Fake ClickFix CAPTCHA page instructing users to run malicious PowerShell.',
  },
];

export function getDb(): Database.Database {
  if (dbInstance) {
    return dbInstance;
  }

  const db = new Database(DB_PATH);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');

  db.exec(`
    CREATE TABLE IF NOT EXISTS threat_signatures (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      indicator TEXT NOT NULL UNIQUE,
      match_type TEXT NOT NULL,
      threat_type TEXT NOT NULL,
      severity TEXT NOT NULL,
      source_feed TEXT NOT NULL,
      description TEXT NOT NULL,
      sha256_hash TEXT,
      is_active INTEGER NOT NULL DEFAULT 1,
      hit_count INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS clicked_links (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      url TEXT NOT NULL,
      normalized_url TEXT NOT NULL,
      domain TEXT NOT NULL,
      sha256_url TEXT NOT NULL,
      source_page_url TEXT NOT NULL DEFAULT '',
      anchor_text TEXT NOT NULL DEFAULT '',
      client_source TEXT NOT NULL DEFAULT 'browser_extension',
      verdict TEXT NOT NULL,
      risk_score INTEGER NOT NULL,
      action_taken TEXT NOT NULL,
      matched_threats_json TEXT NOT NULL DEFAULT '[]',
      heuristic_flags_json TEXT NOT NULL DEFAULT '[]',
      scan_duration_ms REAL NOT NULL DEFAULT 0,
      clicked_at TEXT NOT NULL DEFAULT (datetime('now'))
    );

    CREATE TABLE IF NOT EXISTS security_alerts (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      clicked_link_id INTEGER NOT NULL,
      url TEXT NOT NULL,
      domain TEXT NOT NULL,
      severity TEXT NOT NULL,
      verdict TEXT NOT NULL,
      risk_score INTEGER NOT NULL,
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      threat_type TEXT NOT NULL,
      acknowledged INTEGER NOT NULL DEFAULT 0,
      acknowledged_at TEXT,
      created_at TEXT NOT NULL DEFAULT (datetime('now')),
      FOREIGN KEY (clicked_link_id) REFERENCES clicked_links(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS app_settings (
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_clicked_links_clicked_at ON clicked_links(clicked_at DESC);
    CREATE INDEX IF NOT EXISTS idx_clicked_links_verdict ON clicked_links(verdict);
    CREATE INDEX IF NOT EXISTS idx_clicked_links_domain ON clicked_links(domain);
    CREATE INDEX IF NOT EXISTS idx_alerts_ack ON security_alerts(acknowledged, created_at DESC);
  `);

  const threatCountRow = db.prepare('SELECT COUNT(*) as cnt FROM threat_signatures').get() as { cnt: number };
  if (threatCountRow.cnt === 0) {
    const insertThreat = db.prepare(`
      INSERT INTO threat_signatures (indicator, match_type, threat_type, severity, source_feed, description, sha256_hash, is_active, hit_count)
      VALUES (@indicator, @match_type, @threat_type, @severity, @source_feed, @description, @sha256_hash, 1, 0)
    `);
    const seedTx = db.transaction((items: SeedThreat[]) => {
      for (const item of items) {
        const hash = crypto.createHash('sha256').update(item.indicator.toLowerCase()).digest('hex');
        insertThreat.run({ ...item, sha256_hash: hash });
      }
    });
    seedTx(SEED_THREATS);
  }

  // Initialize settings if not present
  const ensureSetting = db.prepare('INSERT OR IGNORE INTO app_settings (key, value) VALUES (?, ?)');
  ensureSetting.run('protection_enabled', 'true');
  ensureSetting.run('auto_block_malicious', 'true');
  ensureSetting.run('extension_token', 'rw_ext_live_' + crypto.createHash('sha256').update('riskwise-default').digest('hex').slice(0, 24));

  // Seed initial realistic click audit history if completely empty so first launch is immediately informative
  const clickCountRow = db.prepare('SELECT COUNT(*) as cnt FROM clicked_links').get() as { cnt: number };
  if (clickCountRow.cnt === 0) {
    seedInitialClickHistory(db);
  }

  dbInstance = db;
  return db;
}

function seedInitialClickHistory(db: Database.Database) {
  const now = Date.now();
  const initialRecords = [
    {
      url: 'https://docs.djangoproject.com/en/5.1/topics/http/views/',
      domain: 'docs.djangoproject.com',
      source_page_url: 'https://www.google.com/search?q=django+rest+framework',
      anchor_text: 'Django Documentation — Views',
      client_source: 'browser_extension',
      verdict: 'SAFE',
      risk_score: 0,
      action_taken: 'ALLOWED',
      matched_threats_json: '[]',
      heuristic_flags_json: '[]',
      scan_duration_ms: 1.4,
      offsetMins: 42,
    },
    {
      url: 'https://www.django-rest-framework.org/api-guide/viewsets/',
      domain: 'www.django-rest-framework.org',
      source_page_url: 'https://github.com/encode/django-rest-framework',
      anchor_text: 'ViewSets — Django REST framework',
      client_source: 'browser_extension',
      verdict: 'SAFE',
      risk_score: 0,
      action_taken: 'ALLOWED',
      matched_threats_json: '[]',
      heuristic_flags_json: '[]',
      scan_duration_ms: 1.1,
      offsetMins: 35,
    },
    {
      url: 'https://login-microsoftonline-verify.com/oauth2/authorize?client_id=4910',
      domain: 'login-microsoftonline-verify.com',
      source_page_url: 'https://mail.workspace.local/inbox/4821',
      anchor_text: 'Review Q4 Security Policy Update',
      client_source: 'browser_extension',
      verdict: 'MALICIOUS',
      risk_score: 96,
      action_taken: 'BLOCKED',
      matched_threats_json: JSON.stringify([
        {
          id: 1,
          indicator: 'login-microsoftonline-verify.com',
          match_type: 'domain_suffix',
          threat_type: 'Credential Harvester',
          severity: 'CRITICAL',
          source_feed: 'OpenPhish',
          description: 'M365 OAuth credential harvesting portal impersonating Microsoft Entra ID login.',
        },
      ]),
      heuristic_flags_json: JSON.stringify([
        {
          code: 'BRAND_KEYWORD_IMPERSONATION',
          label: 'Brand Impersonation Keyword',
          severity: 'HIGH',
          points: 25,
          detail: 'Hostname contains protected brand "microsoftonline" on an unverified domain.',
        },
      ]),
      scan_duration_ms: 2.3,
      offsetMins: 24,
    },
    {
      url: 'http://198.51.100.42/portal/invoice-login.php',
      domain: '198.51.100.42',
      source_page_url: 'https://mail.workspace.local/inbox/4819',
      anchor_text: 'Download Wire Transfer Receipt #8841',
      client_source: 'browser_extension',
      verdict: 'MALICIOUS',
      risk_score: 88,
      action_taken: 'BLOCKED',
      matched_threats_json: JSON.stringify([
        {
          id: 13,
          indicator: '198.51.100.42',
          match_type: 'ip_address',
          threat_type: 'Credential Harvester',
          severity: 'HIGH',
          source_feed: 'AbuseIPDB',
          description: 'Unattributed IP host observed serving raw credential phishing forms.',
        },
      ]),
      heuristic_flags_json: JSON.stringify([
        {
          code: 'RAW_IP_HOST',
          label: 'Raw IPv4 Hostname',
          severity: 'HIGH',
          points: 30,
          detail: 'URL routes directly to an IPv4 address instead of a verifiable domain.',
        },
        {
          code: 'INSECURE_HTTP_AUTH',
          label: 'Unencrypted Login Path',
          severity: 'MEDIUM',
          points: 20,
          detail: 'Credential path ("login") transmitted over unencrypted HTTP.',
        },
      ]),
      scan_duration_ms: 1.9,
      offsetMins: 18,
    },
    {
      url: 'https://secure-auth-session.top/account/verify',
      domain: 'secure-auth-session.top',
      source_page_url: 'https://forum.example.org/threads/992',
      anchor_text: 'Verify account session',
      client_source: 'browser_extension',
      verdict: 'SUSPICIOUS',
      risk_score: 45,
      action_taken: 'WARNED',
      matched_threats_json: '[]',
      heuristic_flags_json: JSON.stringify([
        {
          code: 'HIGH_RISK_TLD_AUTH',
          label: 'High-Abuse TLD + Auth Keywords',
          severity: 'MEDIUM',
          points: 25,
          detail: 'Domain uses ".top" TLD combined with authentication lure terms ("auth", "verify").',
        },
        {
          code: 'SENSITIVE_PATH_TOKENS',
          label: 'Credential Path Pattern',
          severity: 'LOW',
          points: 20,
          detail: 'Path contains multiple sensitive verification keywords (/account/verify).',
        },
      ]),
      scan_duration_ms: 1.7,
      offsetMins: 9,
    },
    {
      url: 'https://github.com/encode/django-rest-framework',
      domain: 'github.com',
      source_page_url: 'https://www.django-rest-framework.org/',
      anchor_text: 'encode/django-rest-framework',
      client_source: 'browser_extension',
      verdict: 'SAFE',
      risk_score: 0,
      action_taken: 'ALLOWED',
      matched_threats_json: '[]',
      heuristic_flags_json: '[]',
      scan_duration_ms: 0.9,
      offsetMins: 4,
    },
  ];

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

  const insertAlert = db.prepare(`
    INSERT INTO security_alerts (
      clicked_link_id, url, domain, severity, verdict, risk_score,
      title, message, threat_type, acknowledged, created_at
    ) VALUES (
      @clicked_link_id, @url, @domain, @severity, @verdict, @risk_score,
      @title, @message, @threat_type, @acknowledged, @created_at
    )
  `);

  const updateHitCount = db.prepare(`
    UPDATE threat_signatures SET hit_count = hit_count + 1 WHERE indicator = ?
  `);

  const tx = db.transaction(() => {
    for (const rec of initialRecords) {
      const ts = new Date(now - rec.offsetMins * 60_000).toISOString();
      const sha = crypto.createHash('sha256').update(rec.url).digest('hex');
      const info = insertLink.run({
        url: rec.url,
        normalized_url: rec.url,
        domain: rec.domain,
        sha256_url: sha,
        source_page_url: rec.source_page_url,
        anchor_text: rec.anchor_text,
        client_source: rec.client_source,
        verdict: rec.verdict,
        risk_score: rec.risk_score,
        action_taken: rec.action_taken,
        matched_threats_json: rec.matched_threats_json,
        heuristic_flags_json: rec.heuristic_flags_json,
        scan_duration_ms: rec.scan_duration_ms,
        clicked_at: ts,
      });

      const matched = JSON.parse(rec.matched_threats_json) as Array<{ indicator: string; threat_type: string; severity: string; description: string }>;
      for (const m of matched) {
        updateHitCount.run(m.indicator);
      }

      if (rec.verdict === 'MALICIOUS' || rec.verdict === 'SUSPICIOUS') {
        const primaryThreat = matched[0];
        insertAlert.run({
          clicked_link_id: Number(info.lastInsertRowid),
          url: rec.url,
          domain: rec.domain,
          severity: primaryThreat ? primaryThreat.severity : 'MEDIUM',
          verdict: rec.verdict,
          risk_score: rec.risk_score,
          title:
            rec.verdict === 'MALICIOUS'
              ? `Blocked ${primaryThreat?.threat_type ?? 'Malicious Link'} on ${rec.domain}`
              : `Suspicious URL characteristics detected on ${rec.domain}`,
          message:
            primaryThreat?.description ??
            `Heuristic scanner flagged ${rec.domain} with a risk score of ${rec.risk_score}/100.`,
          threat_type: primaryThreat?.threat_type ?? 'Heuristic Anomaly',
          acknowledged: rec.offsetMins > 20 ? 1 : 0,
          created_at: ts,
        });
      }
    }
  });

  tx();
}
