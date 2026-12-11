import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import express from 'express';
import JSZip from 'jszip';
import { createServer as createViteServer } from 'vite';
import { getDb } from './src/server/db.ts';
import { scanAndRecordUrl } from './src/server/threatEngine.ts';
import type {
  ClickedLinkRecord,
  DashboardStats,
  MatchType,
  ScanRequestPayload,
  SecurityAlert,
  ThreatSeverity,
  ThreatSignature,
  ThreatType,
} from './src/shared/types.ts';

dotenv.config();

const PORT = Number(process.env.PORT) || 3000;
const app = express();
const db = getDb();

// Connected SSE listeners for real-time threat notifications
const sseClients = new Set<express.Response>();

function broadcastSseEvent(event: string, data: unknown) {
  const payload = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(payload);
    } catch {
      sseClients.delete(res);
    }
  }
}

app.use(express.json({ limit: '1mb' }));

// Allow browser extensions & external DRF clients to call /api/*
app.use('/api', (req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, PUT, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-Extension-Token');
  if (req.method === 'OPTIONS') {
    res.status(204).end();
    return;
  }
  next();
});

function mapClickedRow(row: Record<string, unknown>): ClickedLinkRecord {
  return {
    id: Number(row.id),
    url: String(row.url),
    normalized_url: String(row.normalized_url),
    domain: String(row.domain),
    sha256_url: String(row.sha256_url),
    source_page_url: String(row.source_page_url || ''),
    anchor_text: String(row.anchor_text || ''),
    client_source: String(row.client_source) as ClickedLinkRecord['client_source'],
    verdict: String(row.verdict) as ClickedLinkRecord['verdict'],
    risk_score: Number(row.risk_score),
    action_taken: String(row.action_taken) as ClickedLinkRecord['action_taken'],
    matched_threats: JSON.parse(String(row.matched_threats_json || '[]')),
    heuristic_flags: JSON.parse(String(row.heuristic_flags_json || '[]')),
    scan_duration_ms: Number(row.scan_duration_ms),
    clicked_at: String(row.clicked_at),
  };
}

function mapThreatRow(row: Record<string, unknown>): ThreatSignature {
  return {
    id: Number(row.id),
    indicator: String(row.indicator),
    match_type: String(row.match_type) as MatchType,
    threat_type: String(row.threat_type) as ThreatType,
    severity: String(row.severity) as ThreatSeverity,
    source_feed: String(row.source_feed),
    description: String(row.description || ''),
    sha256_hash: row.sha256_hash ? String(row.sha256_hash) : null,
    is_active: Boolean(row.is_active),
    hit_count: Number(row.hit_count),
    created_at: String(row.created_at),
  };
}

function mapAlertRow(row: Record<string, unknown>): SecurityAlert {
  return {
    id: Number(row.id),
    clicked_link_id: Number(row.clicked_link_id),
    url: String(row.url),
    domain: String(row.domain),
    severity: String(row.severity) as ThreatSeverity,
    verdict: String(row.verdict) as SecurityAlert['verdict'],
    risk_score: Number(row.risk_score),
    title: String(row.title),
    message: String(row.message),
    threat_type: String(row.threat_type),
    acknowledged: Boolean(row.acknowledged),
    acknowledged_at: row.acknowledged_at ? String(row.acknowledged_at) : null,
    created_at: String(row.created_at),
  };
}

// 1. Real-Time Scan Endpoint (DRF-compatible contract)
app.post('/api/links/scan', (req, res) => {
  handleScan(req, res);
});
app.post('/api/links/scan/', (req, res) => {
  handleScan(req, res);
});

function handleScan(req: express.Request, res: express.Response) {
  const body = req.body as Partial<ScanRequestPayload>;
  if (!body || typeof body.url !== 'string' || !body.url.trim()) {
    res.status(400).json({ error: 'A valid "url" string is required.' });
    return;
  }

  const result = scanAndRecordUrl(db, {
    url: body.url,
    source_page_url: typeof body.source_page_url === 'string' ? body.source_page_url : '',
    anchor_text: typeof body.anchor_text === 'string' ? body.anchor_text : '',
    client_source: body.client_source || 'browser_extension',
    dry_run: Boolean(body.dry_run),
  });

  if (!body.dry_run) {
    broadcastSseEvent('link_scanned', result);
  }

  res.status(201).json(result);
}

// 2. Click Audit History Endpoints
app.get('/api/links/history/', (req, res) => {
  const verdict = String(req.query.verdict || '').toUpperCase();
  const q = String(req.query.q || '').trim().toLowerCase();
  const limit = Math.min(200, Math.max(1, Number(req.query.limit) || 100));

  let sql = 'SELECT * FROM clicked_links WHERE 1=1';
  const params: unknown[] = [];

  if (verdict && verdict !== 'ALL') {
    sql += ' AND verdict = ?';
    params.push(verdict);
  }
  if (q) {
    sql += ' AND (LOWER(url) LIKE ? OR LOWER(domain) LIKE ? OR LOWER(source_page_url) LIKE ? OR LOWER(anchor_text) LIKE ?)';
    const pattern = `%${q}%`;
    params.push(pattern, pattern, pattern, pattern);
  }

  sql += ' ORDER BY clicked_at DESC, id DESC LIMIT ?';
  params.push(limit);

  const rows = db.prepare(sql).all(...params) as Array<Record<string, unknown>>;
  res.json(rows.map(mapClickedRow));
});

app.post('/api/links/history/:id/override/', (req, res) => {
  const id = Number(req.params.id);
  const existing = db.prepare('SELECT * FROM clicked_links WHERE id = ?').get(id) as Record<string, unknown> | undefined;
  if (!existing) {
    res.status(404).json({ error: 'Click record not found.' });
    return;
  }
  db.prepare("UPDATE clicked_links SET action_taken = 'OVERRIDDEN' WHERE id = ?").run(id);
  const updated = db.prepare('SELECT * FROM clicked_links WHERE id = ?').get(id) as Record<string, unknown>;
  const mapped = mapClickedRow(updated);
  broadcastSseEvent('record_updated', mapped);
  res.json(mapped);
});

app.delete('/api/links/history/:id/', (req, res) => {
  const id = Number(req.params.id);
  const info = db.prepare('DELETE FROM clicked_links WHERE id = ?').run(id);
  if (info.changes === 0) {
    res.status(404).json({ error: 'Click record not found.' });
    return;
  }
  res.status(204).end();
});

// 3. Threat Signatures Database Endpoints
app.get('/api/threats/', (req, res) => {
  const threatType = String(req.query.threat_type || '');
  const q = String(req.query.q || '').trim().toLowerCase();

  let sql = 'SELECT * FROM threat_signatures WHERE 1=1';
  const params: unknown[] = [];

  if (threatType && threatType !== 'ALL') {
    sql += ' AND threat_type = ?';
    params.push(threatType);
  }
  if (q) {
    sql += ' AND (LOWER(indicator) LIKE ? OR LOWER(description) LIKE ? OR LOWER(source_feed) LIKE ?)';
    const pattern = `%${q}%`;
    params.push(pattern, pattern, pattern);
  }

  sql += ' ORDER BY hit_count DESC, id DESC';
  const rows = db.prepare(sql).all(...params) as Array<Record<string, unknown>>;
  res.json(rows.map(mapThreatRow));
});

app.post('/api/threats/', (req, res) => {
  const { indicator, match_type, threat_type, severity, source_feed, description } = req.body ?? {};
  if (!indicator || typeof indicator !== 'string' || !indicator.trim()) {
    res.status(400).json({ error: 'Indicator is required.' });
    return;
  }

  const cleanIndicator = indicator.trim().toLowerCase();
  const sha = crypto.createHash('sha256').update(cleanIndicator).digest('hex');

  try {
    const info = db
      .prepare(
        `INSERT INTO threat_signatures (indicator, match_type, threat_type, severity, source_feed, description, sha256_hash, is_active, hit_count)
         VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0)`,
      )
      .run(
        cleanIndicator,
        match_type || 'domain_suffix',
        threat_type || 'Phishing',
        severity || 'HIGH',
        source_feed || 'Analyst Blocklist',
        description || 'Added manually via RiskWise Security Console.',
        sha,
      );

    const created = db.prepare('SELECT * FROM threat_signatures WHERE id = ?').get(Number(info.lastInsertRowid)) as Record<string, unknown>;
    res.status(201).json(mapThreatRow(created));
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Failed to create threat signature';
    if (msg.includes('UNIQUE')) {
      res.status(409).json({ error: 'This indicator already exists in the threat database.' });
      return;
    }
    res.status(500).json({ error: msg });
  }
});

app.patch('/api/threats/:id/', (req, res) => {
  const id = Number(req.params.id);
  const existing = db.prepare('SELECT * FROM threat_signatures WHERE id = ?').get(id) as Record<string, unknown> | undefined;
  if (!existing) {
    res.status(404).json({ error: 'Threat signature not found.' });
    return;
  }

  const isActive = typeof req.body?.is_active === 'boolean' ? (req.body.is_active ? 1 : 0) : Number(existing.is_active);
  const severity = typeof req.body?.severity === 'string' ? req.body.severity : String(existing.severity);
  db.prepare('UPDATE threat_signatures SET is_active = ?, severity = ? WHERE id = ?').run(isActive, severity, id);

  const updated = db.prepare('SELECT * FROM threat_signatures WHERE id = ?').get(id) as Record<string, unknown>;
  res.json(mapThreatRow(updated));
});

app.delete('/api/threats/:id/', (req, res) => {
  const id = Number(req.params.id);
  const info = db.prepare('DELETE FROM threat_signatures WHERE id = ?').run(id);
  if (info.changes === 0) {
    res.status(404).json({ error: 'Threat signature not found.' });
    return;
  }
  res.status(204).end();
});

// 4. Real-Time Security Alerts & SSE Stream
app.get('/api/alerts/', (req, res) => {
  const unackOnly = req.query.unacknowledged === 'true';
  const sql = unackOnly
    ? 'SELECT * FROM security_alerts WHERE acknowledged = 0 ORDER BY created_at DESC LIMIT 50'
    : 'SELECT * FROM security_alerts ORDER BY created_at DESC LIMIT 100';
  const rows = db.prepare(sql).all() as Array<Record<string, unknown>>;
  res.json(rows.map(mapAlertRow));
});

app.post('/api/alerts/:id/acknowledge/', (req, res) => {
  const id = Number(req.params.id);
  const now = new Date().toISOString();
  const info = db
    .prepare('UPDATE security_alerts SET acknowledged = 1, acknowledged_at = ? WHERE id = ?')
    .run(now, id);
  if (info.changes === 0) {
    res.status(404).json({ error: 'Alert not found.' });
    return;
  }
  const updated = db.prepare('SELECT * FROM security_alerts WHERE id = ?').get(id) as Record<string, unknown>;
  res.json(mapAlertRow(updated));
});

app.post('/api/alerts/acknowledge-all/', (_req, res) => {
  const now = new Date().toISOString();
  db.prepare('UPDATE security_alerts SET acknowledged = 1, acknowledged_at = ? WHERE acknowledged = 0').run(now);
  res.json({ ok: true });
});

app.get('/api/alerts/stream/', (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders?.();

  res.write(`event: connected\ndata: ${JSON.stringify({ ok: true })}\n\n`);
  sseClients.add(res);

  const heartbeat = setInterval(() => {
    try {
      res.write(': heartbeat\n\n');
    } catch {
      clearInterval(heartbeat);
      sseClients.delete(res);
    }
  }, 25_000);

  req.on('close', () => {
    clearInterval(heartbeat);
    sseClients.delete(res);
  });
});

// 5. Stats & Settings Endpoints
app.get('/api/stats/', (_req, res) => {
  const counts = db
    .prepare(
      `SELECT
        COUNT(*) as total,
        SUM(CASE WHEN verdict = 'MALICIOUS' THEN 1 ELSE 0 END) as malicious,
        SUM(CASE WHEN verdict = 'SUSPICIOUS' THEN 1 ELSE 0 END) as suspicious,
        SUM(CASE WHEN verdict = 'SAFE' THEN 1 ELSE 0 END) as safe,
        AVG(scan_duration_ms) as avg_ms
      FROM clicked_links`,
    )
    .get() as { total: number; malicious: number | null; suspicious: number | null; safe: number | null; avg_ms: number | null };

  const threatCount = db
    .prepare('SELECT COUNT(*) as cnt FROM threat_signatures WHERE is_active = 1')
    .get() as { cnt: number };

  const alertCount = db
    .prepare('SELECT COUNT(*) as cnt FROM security_alerts WHERE acknowledged = 0')
    .get() as { cnt: number };

  const settingsRows = db.prepare('SELECT key, value FROM app_settings').all() as Array<{ key: string; value: string }>;
  const settingsMap = new Map(settingsRows.map((r) => [r.key, r.value]));

  const recentRows = db
    .prepare(
      `SELECT
        strftime('%H:00', clicked_at) as hour,
        SUM(CASE WHEN verdict = 'SAFE' THEN 1 ELSE 0 END) as safe,
        SUM(CASE WHEN verdict = 'SUSPICIOUS' THEN 1 ELSE 0 END) as suspicious,
        SUM(CASE WHEN verdict = 'MALICIOUS' THEN 1 ELSE 0 END) as malicious
      FROM clicked_links
      GROUP BY strftime('%Y-%m-%d %H', clicked_at)
      ORDER BY clicked_at ASC
      LIMIT 12`,
    )
    .all() as Array<{ hour: string; safe: number; suspicious: number; malicious: number }>;

  const stats: DashboardStats = {
    total_links_scanned: Number(counts.total || 0),
    malicious_blocked: Number(counts.malicious || 0),
    suspicious_warned: Number(counts.suspicious || 0),
    safe_allowed: Number(counts.safe || 0),
    active_threat_signatures: Number(threatCount.cnt || 0),
    unacknowledged_alerts: Number(alertCount.cnt || 0),
    avg_scan_duration_ms: Number(Number(counts.avg_ms || 0).toFixed(2)),
    protection_enabled: settingsMap.get('protection_enabled') !== 'false',
    auto_block_malicious: settingsMap.get('auto_block_malicious') !== 'false',
    extension_token: settingsMap.get('extension_token') || '',
    recent_hourly_counts: recentRows,
  };

  res.json(stats);
});

app.patch('/api/settings/', (req, res) => {
  const { protection_enabled, auto_block_malicious } = req.body ?? {};
  const upsert = db.prepare('INSERT OR REPLACE INTO app_settings (key, value) VALUES (?, ?)');
  if (typeof protection_enabled === 'boolean') {
    upsert.run('protection_enabled', String(protection_enabled));
  }
  if (typeof auto_block_malicious === 'boolean') {
    upsert.run('auto_block_malicious', String(auto_block_malicious));
  }
  res.json({ ok: true });
});

// 6. Code Inspector & Downloadable Extension / Django REST Framework ZIP Exports
function collectFilesRecursively(dirPath: string, baseDir: string): Array<{ relPath: string; content: string }> {
  if (!fs.existsSync(dirPath)) return [];
  const results: Array<{ relPath: string; content: string }> = [];
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.name === '__pycache__' || entry.name === 'db.sqlite3' || entry.name.startsWith('.')) continue;
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectFilesRecursively(full, baseDir));
    } else {
      const relPath = path.relative(baseDir, full).replace(/\\/g, '/');
      results.push({ relPath, content: fs.readFileSync(full, 'utf-8') });
    }
  }
  return results;
}

app.get('/api/code-files/', (_req, res) => {
  const drfDir = path.resolve(process.cwd(), 'django_backend');
  const extDir = path.resolve(process.cwd(), 'browser_extension');
  res.json({
    django_backend: collectFilesRecursively(drfDir, drfDir),
    browser_extension: collectFilesRecursively(extDir, extDir),
  });
});

app.get('/api/export/extension.zip', async (req, res) => {
  const target = String(req.query.target || 'live');
  const requestOrigin =
    process.env.APP_URL && process.env.APP_URL !== 'MY_APP_URL'
      ? process.env.APP_URL.replace(/\/+$/, '')
      : `${req.protocol}://${req.get('host')}`;
  const apiUrl = target === 'local' ? 'http://127.0.0.1:8000' : requestOrigin;

  const extDir = path.resolve(process.cwd(), 'browser_extension');
  const files = collectFilesRecursively(extDir, extDir);
  const zip = new JSZip();

  for (const file of files) {
    let content = file.content;
    if (file.relPath === 'background.js' || file.relPath === 'popup.js') {
      content = content.replaceAll('http://127.0.0.1:8000', apiUrl);
    }
    zip.file(`riskwise-extension/${file.relPath}`, content);
  }

  const buffer = await zip.generateAsync({ type: 'nodebuffer' });
  res.setHeader('Content-Type', 'application/zip');
  res.setHeader('Content-Disposition', 'attachment; filename="riskwise-browser-extension.zip"');
  res.send(buffer);
});

app.get('/api/export/drf-backend.zip', async (_req, res) => {
  const drfDir = path.resolve(process.cwd(), 'django_backend');
  const files = collectFilesRecursively(drfDir, drfDir);
  const zip = new JSZip();

  for (const file of files) {
    zip.file(`riskwise-django-rest/${file.relPath}`, file.content);
  }

  const buffer = await zip.generateAsync({ type: 'nodebuffer' });
  res.setHeader('Content-Type', 'application/zip');
  res.setHeader('Content-Disposition', 'attachment; filename="riskwise-django-rest-framework.zip"');
  res.send(buffer);
});

async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`RiskWise server running at http://0.0.0.0:${PORT}`);
  });
}

startServer();
