import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';
import express from 'express';
import JSZip from 'jszip';
import { createServer as createViteServer } from 'vite';

dotenv.config();

const PORT = Number(process.env.PORT) || 3000;
const API_PROXY_TARGET = process.env.API_PROXY_TARGET || 'http://127.0.0.1:8000';
const app = express();

app.use(express.json({ limit: '1mb' }));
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

function collectFilesRecursively(
  dirPath: string,
  baseDir: string,
): Array<{ relPath: string; content: string }> {
  if (!fs.existsSync(dirPath)) return [];
  const results: Array<{ relPath: string; content: string }> = [];
  const excludedDirectories = new Set([
    '.git',
    '.venv',
    '__pycache__',
    'dist',
    'node_modules',
    'venv',
  ]);
  const entries = fs.readdirSync(dirPath, { withFileTypes: true });

  for (const entry of entries) {
    if (entry.name.startsWith('.') || excludedDirectories.has(entry.name)) continue;
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectFilesRecursively(fullPath, baseDir));
    } else if (!/\.(?:db|sqlite|sqlite3)(?:-|$)/i.test(entry.name)) {
      const relPath = path.relative(baseDir, fullPath).replace(/\\/g, '/');
      results.push({ relPath, content: fs.readFileSync(fullPath, 'utf-8') });
    }
  }

  return results;
}

app.get('/api/code-files/', (_req, res) => {
  const djangoDir = path.resolve(process.cwd(), 'django_backend');
  const extensionDir = path.resolve(process.cwd(), 'browser_extension');
  res.json({
    django_backend: collectFilesRecursively(djangoDir, djangoDir),
    browser_extension: collectFilesRecursively(extensionDir, extensionDir),
  });
});

app.get('/api/export/extension.zip', async (req, res, next) => {
  try {
    const target = String(req.query.target || 'live');
    const requestOrigin =
      process.env.APP_URL && process.env.APP_URL !== 'MY_APP_URL'
        ? process.env.APP_URL.replace(/\/+$/, '')
        : `${req.protocol}://${req.get('host')}`;
    const apiUrl = target === 'local' ? 'http://127.0.0.1:8000' : requestOrigin;
    const extensionDir = path.resolve(process.cwd(), 'browser_extension');
    const zip = new JSZip();

    for (const file of collectFilesRecursively(extensionDir, extensionDir)) {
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
  } catch (error) {
    next(error);
  }
});

app.get('/api/export/drf-backend.zip', async (_req, res, next) => {
  try {
    const djangoDir = path.resolve(process.cwd(), 'django_backend');
    const zip = new JSZip();
    for (const file of collectFilesRecursively(djangoDir, djangoDir)) {
      zip.file(`riskwise-django-rest/${file.relPath}`, file.content);
    }
    const buffer = await zip.generateAsync({ type: 'nodebuffer' });
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader(
      'Content-Disposition',
      'attachment; filename="riskwise-django-rest-framework.zip"',
    );
    res.send(buffer);
  } catch (error) {
    next(error);
  }
});

app.use('/api', async (req, res, next) => {
  try {
    const headers = new Headers();
    for (const [name, value] of Object.entries(req.headers)) {
      if (
        value &&
        !['connection', 'content-length', 'expect', 'host', 'transfer-encoding'].includes(
          name.toLowerCase(),
        )
      ) {
        headers.set(name, Array.isArray(value) ? value.join(', ') : value);
      }
    }
    const hasBody = !['GET', 'HEAD'].includes(req.method);
    const response = await fetch(new URL(req.originalUrl, API_PROXY_TARGET), {
      method: req.method,
      headers,
      body: hasBody ? JSON.stringify(req.body ?? {}) : undefined,
    });

    res.status(response.status);
    response.headers.forEach((value, name) => {
      if (!['connection', 'content-encoding', 'content-length', 'transfer-encoding'].includes(name)) {
        res.setHeader(name, value);
      }
    });
    res.send(Buffer.from(await response.arrayBuffer()));
  } catch (error) {
    console.error('Django API proxy request failed.', error);
    next(error);
  }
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
    console.log(`RiskWise frontend running at http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((error: unknown) => {
  console.error('Unable to start the RiskWise frontend server.', error);
  process.exitCode = 1;
});
