import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import dotenv from 'dotenv';
import express from 'express';
import multer from 'multer';
import { Server as SocketIOServer } from 'socket.io';
import { z } from 'zod';
import { PhishingDetectionStore } from './server/engine';
import {
  getAvailableProviders,
  MultimodalApiError,
  runMultimodalAnalysis,
  type MultimodalMode,
  type MultimodalProviderId,
} from './server/multimodal-ai';
import { getXynaxdevModelStatus, warmupXynaxdevModels } from './server/huggingface-ph5';

dotenv.config();

const PORT = Number(process.env.PORT) || 3000;
const isProd = process.env.NODE_ENV === 'production';
const store = new PhishingDetectionStore();

const app = express();
const httpServer = http.createServer(app);

const io = new SocketIOServer(httpServer, {
  cors: {
    origin: true,
    credentials: true,
  },
  transports: ['websocket', 'polling'],
});

interface MonitoringEventRecord {
  id: string;
  type: 'detection' | 'blocked' | 'alert' | 'threat_detected' | 'url_analyzed' | 'email_analyzed';
  message: string;
  url?: string;
  timestamp: string;
  data?: Record<string, any>;
}

const recentLiveEvents: MonitoringEventRecord[] = [
  {
    id: 'evt-pipeline-boot',
    type: 'detection',
    message: 'Real-time multimodal detection pipeline online (NLP + URL GNN + Visual CNN + Hugging Face ONNX)',
    timestamp: new Date().toISOString(),
  },
  ...store.getRecentThreats(6, 0).map((t, idx) => ({
    id: `evt-seed-${t.id || idx}`,
    type: (t.status === 'blocked' ? 'blocked' : 'threat_detected') as MonitoringEventRecord['type'],
    message: `${t.type}: ${t.target} (${t.severity} severity · ${t.status})`,
    url: t.target.startsWith('http') ? t.target : undefined,
    timestamp: new Date(Date.now() - (idx + 1) * 120_000).toISOString(),
    data: {
      severity: t.severity,
      status: t.status,
      source: t.source,
      confidenceScore: t.confidenceScore,
    },
  })),
];

function recordAndBroadcastEvent(
  eventName: MonitoringEventRecord['type'],
  payload: Record<string, any>
) {
  const entry: MonitoringEventRecord = {
    id: String(payload.id || `evt-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`),
    type: eventName,
    message: String(payload.message || `Event: ${eventName}`),
    url: typeof payload.url === 'string' ? payload.url : undefined,
    timestamp: String(payload.timestamp || new Date().toISOString()),
    data: payload,
  };

  // Prepend and cap at 100 unique events
  const filtered = recentLiveEvents.filter((e) => e.id !== entry.id);
  recentLiveEvents.length = 0;
  recentLiveEvents.push(entry, ...filtered.slice(0, 99));

  io.emit(eventName, payload);
}

function broadcastEvent(eventName: string, payload: Record<string, any>) {
  const normalizedType: MonitoringEventRecord['type'] =
    eventName === 'threat_detected' ||
    eventName === 'url_analyzed' ||
    eventName === 'email_analyzed' ||
    eventName === 'blocked' ||
    eventName === 'alert' ||
    eventName === 'detection'
      ? eventName
      : 'detection';

  recordAndBroadcastEvent(normalizedType, payload);
}

io.on('connection', (socket) => {
  const orgId =
    (socket.handshake.auth?.organizationId as string) ||
    (socket.handshake.headers['x-organization-id'] as string) ||
    'default-org';

  socket.on('subscribe', (requestedOrgId?: string) => {
    const targetOrg = requestedOrgId || orgId;
    socket.join(`org:${targetOrg}`);
    socket.emit('subscribed', { organizationId: targetOrg });
  });

  socket.on('unsubscribe', (requestedOrgId?: string) => {
    const targetOrg = requestedOrgId || orgId;
    socket.leave(`org:${targetOrg}`);
    socket.emit('unsubscribed', { organizationId: targetOrg });
  });

  socket.on('ping', () => {
    socket.emit('pong', { timestamp: new Date().toISOString() });
  });

  // Replay recent monitoring history to newly connected clients
  socket.emit('monitoring_history', {
    events: recentLiveEvents,
    connectedClients: io.engine.clientsCount,
  });
});

app.use(express.json({ limit: '5mb' }));
app.use(express.urlencoded({ extended: true }));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 100 * 1024 * 1024 },
});

// Health check
app.get('/health', (_req, res) => {
  res.json({ status: 'ok', timestamp: new Date().toISOString() });
});

app.get('/api/v1/health', (_req, res) => {
  res.json({
    status: 'ok',
    active: true,
    providers: getAvailableProviders().map((p) => ({
      id: p.id,
      name: p.name,
      configured: p.configured,
      defaultModel: p.defaultModel,
    })),
    huggingface: getXynaxdevModelStatus(),
    timestamp: new Date().toISOString(),
  });
});

// ---------------- Dashboard Routes ----------------
app.get('/api/v1/dashboard/stats', (_req, res) => {
  res.json(store.getDashboardStats());
});

app.get('/api/v1/dashboard/threats', (req, res) => {
  const limit = Math.min(100, Math.max(1, parseInt(String(req.query.limit || '10'), 10) || 10));
  const offset = Math.max(0, parseInt(String(req.query.offset || '0'), 10) || 0);
  res.json(store.getRecentThreats(limit, offset));
});

app.get('/api/v1/dashboard/chart', (req, res) => {
  const hours = Math.min(168, Math.max(1, parseInt(String(req.query.hours || '24'), 10) || 24));
  res.json(store.getChartData(hours));
});

app.get('/api/v1/dashboard/distribution', (_req, res) => {
  res.json(store.getThreatDistribution());
});

// ---------------- Detection Routes ----------------
const detectEmailSchema = z.object({
  emailContent: z.string().min(1, 'Email content is required'),
  organizationId: z.string().optional(),
  includeFeatures: z.boolean().optional(),
});

const detectUrlSchema = z.object({
  url: z.string().url('Valid URL is required'),
  legitimateDomain: z.string().optional(),
  legitimateUrl: z.string().optional(),
  organizationId: z.string().optional(),
});

const detectTextSchema = z.object({
  text: z.string().min(1, 'Text content is required'),
  organizationId: z.string().optional(),
  includeFeatures: z.boolean().optional(),
});

const detectSmsSchema = z.object({
  message: z.string().min(1, 'SMS message is required'),
  sender: z.string().optional(),
  organizationId: z.string().optional(),
});

app.post('/api/v1/detect/email', (req, res) => {
  const parsed = detectEmailSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Validation failed', details: parsed.error.issues });
  }
  const result = store.analyzeDetection('email', parsed.data);
  broadcastEvent('email_analyzed', {
    id: `evt-email-${Date.now()}`,
    message: `Email analyzed (${result.isThreat ? `THREAT · ${result.severity}` : 'Clean'}) in ${result.metadata.processingTimeMs}ms`,
    timestamp: result.metadata.timestamp,
    result,
  });
  if (result.isThreat) {
    broadcastEvent('threat_detected', {
      id: `evt-thr-${Date.now()}`,
      message: `Phishing email detected (${result.threatType}, confidence ${(result.confidence * 100).toFixed(0)}%)`,
      timestamp: result.metadata.timestamp,
      result,
    });
  }
  return res.json(result);
});

app.post('/api/v1/detect/url', (req, res) => {
  const parsed = detectUrlSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Validation failed', details: parsed.error.issues });
  }
  const result = store.analyzeDetection('url', parsed.data);
  broadcastEvent('url_analyzed', {
    id: `evt-url-${Date.now()}`,
    url: parsed.data.url,
    message: `URL analyzed: ${parsed.data.url} (${result.isThreat ? `THREAT · ${result.severity}` : 'Safe'})`,
    timestamp: result.metadata.timestamp,
    result,
  });
  if (result.isThreat) {
    broadcastEvent('blocked', {
      id: `evt-blk-${Date.now()}`,
      message: `Blocked malicious URL ${parsed.data.url} (${result.indicators.join(', ') || result.threatType})`,
      timestamp: result.metadata.timestamp,
      result,
    });
  }
  return res.json(result);
});

app.post('/api/v1/detect/text', (req, res) => {
  const parsed = detectTextSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Validation failed', details: parsed.error.issues });
  }
  const result = store.analyzeDetection('text', parsed.data);
  broadcastEvent('detection', {
    id: `evt-txt-scan-${Date.now()}`,
    message: `Text analyzed (${result.isThreat ? `THREAT · ${result.severity}` : 'Clean'}) in ${result.metadata.processingTimeMs}ms`,
    timestamp: result.metadata.timestamp,
    result,
  });
  if (result.isThreat) {
    broadcastEvent('threat_detected', {
      id: `evt-txt-${Date.now()}`,
      message: `Suspicious text payload flagged (${result.threatType} · ${result.severity})`,
      timestamp: result.metadata.timestamp,
      result,
    });
  }
  return res.json(result);
});

app.post('/api/v1/detect/sms', (req, res) => {
  const parsed = detectSmsSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Validation failed', details: parsed.error.issues });
  }
  const result = store.analyzeDetection('sms', parsed.data);
  broadcastEvent('detection', {
    id: `evt-sms-scan-${Date.now()}`,
    message: `SMS analyzed (${result.isThreat ? `SMISHING · ${result.severity}` : 'Clean'}) in ${result.metadata.processingTimeMs}ms`,
    timestamp: result.metadata.timestamp,
    result,
  });
  if (result.isThreat) {
    broadcastEvent('threat_detected', {
      id: `evt-sms-${Date.now()}`,
      message: `Smishing attempt detected from ${parsed.data.sender || 'unknown sender'}`,
      timestamp: result.metadata.timestamp,
      result,
    });
  }
  return res.json(result);
});

// ---------------- Real-Time Monitoring Routes ----------------
app.get('/api/v1/monitoring/events', (_req, res) => {
  res.json({
    events: recentLiveEvents,
    connectedClients: io.engine.clientsCount,
    status: 'operational',
  });
});

app.post('/api/v1/monitoring/probe', (_req, res) => {
  const probeUrl = 'https://github.com/login';
  const result = store.analyzeDetection('url', { url: probeUrl });
  broadcastEvent('url_analyzed', {
    id: `evt-probe-${Date.now()}`,
    url: probeUrl,
    message: `Live pipeline health probe: ${probeUrl} verified (${result.isThreat ? `THREAT · ${result.severity}` : 'Safe'}) in ${result.metadata.processingTimeMs}ms`,
    timestamp: result.metadata.timestamp,
    result,
  });
  res.json({
    ok: true,
    probeUrl,
    result,
    connectedClients: io.engine.clientsCount,
  });
});

const multimodalModeSchema = z.enum(['text', 'sms', 'emails', 'urls', 'script', 'images', 'chat']);
const multimodalProviderSchema = z.enum(['gemini', 'huggingface', 'groq', 'openrouter', 'openai', 'ollama']);

app.get('/api/v1/multimodal/providers', (_req, res) => {
  return res.json({ providers: getAvailableProviders() });
});

app.get('/api/v1/huggingface/status', (_req, res) => {
  return res.json({
    namespace: 'https://huggingface.co/xynaxdev',
    models: getXynaxdevModelStatus(),
  });
});

app.post('/api/v1/multimodal/analyze', upload.single('file'), async (req, res) => {
  try {
    const rawMode = String(req.body?.mode || 'text').toLowerCase().trim();
    const parsedMode = multimodalModeSchema.safeParse(rawMode);
    if (!parsedMode.success) {
      return res.status(400).json({ error: `Unsupported mode: ${rawMode}` });
    }
    const mode: MultimodalMode = parsedMode.data;
    const query = typeof req.body?.query === 'string' ? req.body.query : '';
    const rawProvider = typeof req.body?.provider === 'string' ? req.body.provider.toLowerCase().trim() : 'gemini';
    const parsedProvider = multimodalProviderSchema.safeParse(rawProvider);
    if (!parsedProvider.success) {
      return res.status(400).json({ error: `Unsupported provider: ${rawProvider}` });
    }
    const provider: MultimodalProviderId = parsedProvider.data;
    const model = typeof req.body?.model === 'string' ? req.body.model.trim() : undefined;

    const result = await runMultimodalAnalysis(
      {
        mode,
        query,
        provider,
        model,
        file: req.file
          ? {
              buffer: req.file.buffer,
              mimetype: req.file.mimetype,
              originalname: req.file.originalname,
              size: req.file.size,
            }
          : null,
      },
      store
    );

    const timestamp = new Date().toISOString();
    if (result.label) {
      const isThreat = result.label !== 'benign';
      const eventName =
        result.mode === 'url'
          ? 'url_analyzed'
          : result.mode === 'email'
            ? 'email_analyzed'
            : 'detection';

      broadcastEvent(eventName, {
        id: `evt-mm-${Date.now()}`,
        url: result.url,
        message: `Multimodal ${result.mode.toUpperCase()} verified (${result.label.toUpperCase()} · ${result.latency_ms}ms)`,
        timestamp,
        result,
      });

      if (isThreat) {
        broadcastEvent('threat_detected', {
          id: `evt-mm-thr-${Date.now()}`,
          message: `Multimodal AI detected ${result.label.toUpperCase()} in ${result.mode} (${Math.round((result.phishing_score || 0.85) * 100)}% risk)`,
          timestamp,
          result,
        });
      }
    }

    return res.json(result);
  } catch (err: any) {
    if (err instanceof MultimodalApiError) {
      return res.status(err.status).json({ error: err.message, code: err.code });
    }
    console.error('Multimodal analysis failed:', err);
    return res.status(500).json({ error: err?.message || 'Multimodal analysis failed' });
  }
});

// ---------------- Threat Intelligence Routes ----------------
app.get('/api/v1/intelligence/domains', (req, res) => {
  const limit = parseInt(String(req.query.limit || '50'), 10) || 50;
  const offset = parseInt(String(req.query.offset || '0'), 10) || 0;
  res.json(store.getMaliciousDomains(limit, offset));
});

app.get('/api/v1/intelligence/patterns', (req, res) => {
  const limit = parseInt(String(req.query.limit || '20'), 10) || 20;
  res.json(store.getThreatPatterns(limit));
});

app.get('/api/v1/intelligence/iocs', (req, res) => {
  const limit = parseInt(String(req.query.limit || '50'), 10) || 50;
  const offset = parseInt(String(req.query.offset || '0'), 10) || 0;
  const type = req.query.type ? String(req.query.type) : undefined;
  res.json(store.getIntelIOCs(limit, offset, type));
});

app.get('/api/v1/intelligence/summary', (_req, res) => {
  res.json(store.getIntelSummary());
});

// ---------------- IOC Management Routes ----------------
const iocTypes = ['url', 'domain', 'ip', 'hash_md5', 'hash_sha1', 'hash_sha256', 'filename', 'email'] as const;

const checkIOCSchema = z.object({
  iocType: z.enum(iocTypes),
  iocValue: z.string().min(1),
});

const bulkCheckIOCSchema = z.object({
  iocs: z.array(checkIOCSchema).min(1).max(100),
});

const reportIOCSchema = z.object({
  iocType: z.enum(iocTypes),
  iocValue: z.string().min(1),
  threatType: z.string().optional(),
  severity: z.enum(['critical', 'high', 'medium', 'low']).optional(),
  confidence: z.number().min(0).max(100).optional(),
  metadata: z.record(z.string(), z.any()).optional(),
});

app.post('/api/v1/ioc/check', (req, res) => {
  const parsed = checkIOCSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Validation failed', details: parsed.error.issues });
  }
  const enrich = String(req.query.enrich) === 'true';
  return res.json(store.checkIOC(parsed.data.iocType, parsed.data.iocValue, enrich));
});

app.post('/api/v1/ioc/bulk-check', (req, res) => {
  const parsed = bulkCheckIOCSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Validation failed', details: parsed.error.issues });
  }
  return res.json(store.bulkCheckIOCs(parsed.data.iocs));
});

app.get('/api/v1/ioc/search', (req, res) => {
  res.json(
    store.searchIOCs({
      iocType: req.query.iocType ? String(req.query.iocType) : undefined,
      severity: req.query.severity ? String(req.query.severity) : undefined,
      threatType: req.query.threatType ? String(req.query.threatType) : undefined,
      search: req.query.search ? String(req.query.search) : undefined,
      limit: req.query.limit ? parseInt(String(req.query.limit), 10) : 20,
      offset: req.query.offset ? parseInt(String(req.query.offset), 10) : 0,
    })
  );
});

app.post('/api/v1/ioc/report', (req, res) => {
  const parsed = reportIOCSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Validation failed', details: parsed.error.issues });
  }
  const created = store.reportIOC(parsed.data);
  broadcastEvent('alert', {
    id: `evt-ioc-${Date.now()}`,
    message: `New IOC reported: ${created.iocValue} (${created.iocType} · ${created.severity})`,
    timestamp: new Date().toISOString(),
  });
  return res.status(201).json(created);
});

const blockIOCSchema = z.object({
  iocValue: z.string().min(1),
  iocType: z.enum(iocTypes).optional(),
  threatType: z.string().optional(),
});

app.post('/api/v1/ioc/block', (req, res) => {
  const parsed = blockIOCSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Validation failed', details: parsed.error.issues });
  }
  const blocked = store.blockIOC(
    parsed.data.iocValue,
    parsed.data.iocType,
    parsed.data.threatType
  );
  broadcastEvent('blocked', {
    id: `evt-blk-ioc-${Date.now()}`,
    message: `Blocked ${blocked.ioc.iocType}: ${blocked.ioc.iocValue} (${blocked.ioc.threatType})`,
    timestamp: new Date().toISOString(),
  });
  return res.json(blocked);
});

app.get('/api/v1/ioc/stats', (_req, res) => {
  res.json(store.getIOCStats());
});

// ---------------- Threat Feeds & Sync Routes ----------------
const feedSchema = z.object({
  name: z.string().min(1),
  feedType: z.enum(['misp', 'otx', 'custom', 'user_submitted']),
  apiEndpoint: z.string().url().optional(),
  apiKeyEncrypted: z.string().optional(),
  syncIntervalMinutes: z.number().int().min(1).max(10080).optional(),
  isActive: z.boolean().optional(),
});

app.get('/api/v1/feeds', (_req, res) => {
  res.json({ feeds: store.listFeeds() });
});

app.get('/api/v1/feeds/:id', (req, res) => {
  const feed = store.getFeed(req.params.id);
  if (!feed) return res.status(404).json({ error: 'Feed not found' });
  return res.json(feed);
});

app.post('/api/v1/feeds', (req, res) => {
  const parsed = feedSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Validation failed', details: parsed.error.issues });
  }
  const created = store.createFeed(parsed.data);
  return res.status(201).json(created);
});

app.put('/api/v1/feeds/:id', (req, res) => {
  const parsed = feedSchema.partial().safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({ error: 'Validation failed', details: parsed.error.issues });
  }
  const updated = store.updateFeed(req.params.id, parsed.data);
  if (!updated) return res.status(404).json({ error: 'Feed not found' });
  return res.json(updated);
});

app.delete('/api/v1/feeds/:id', (req, res) => {
  const deleted = store.deleteFeed(req.params.id);
  if (!deleted) return res.status(404).json({ error: 'Feed not found' });
  return res.status(204).send();
});

app.post('/api/v1/feeds/:id/toggle', (req, res) => {
  const toggled = store.toggleFeed(req.params.id);
  if (!toggled) return res.status(404).json({ error: 'Feed not found' });
  return res.json(toggled);
});

app.get('/api/v1/sync/status', (_req, res) => {
  res.json(store.getSyncStatus());
});

app.post('/api/v1/sync/all', (_req, res) => {
  const result = store.syncAllFeeds();
  broadcastEvent('detection', {
    id: `evt-sync-${Date.now()}`,
    message: `Synchronized ${result.summary.successful} threat feeds (${result.summary.totalIOCsInserted} new IOCs)`,
    timestamp: new Date().toISOString(),
  });
  res.json(result);
});

app.post('/api/v1/sync/:feedId', (req, res) => {
  const result = store.syncFeed(req.params.feedId);
  if (!result) return res.status(404).json({ error: 'Feed not found' });
  return res.json(result);
});

// ---------------- Frontend Hosting (Vite Dev / Dist Prod) ----------------
async function startServer() {
  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      const indexFile = path.join(distDir, 'index.html');
      if (fs.existsSync(indexFile)) {
        res.sendFile(indexFile);
      } else {
        res.status(404).send('Build output not found. Run npm run build first.');
      }
    });
  }

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`Phishing Detection System running on http://0.0.0.0:${PORT}`);
    setTimeout(() => {
      warmupXynaxdevModels();
    }, 1200);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
