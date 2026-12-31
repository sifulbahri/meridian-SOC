import express, { Request, Response } from 'express';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import dotenv from 'dotenv';
import { GoogleGenAI } from '@google/genai';

dotenv.config();

const app = express();
const PORT = Number(process.env.PORT) || 3000;

app.use(express.json({ limit: '1mb' }));

const ai = new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY,
  httpOptions: { headers: { 'User-Agent': 'aistudio-build' } },
});

const SOC_L1_SYSTEM_INSTRUCTION = `You are an expert SOC Level 1 Investigation Assistant embedded inside Meridian SOC.
Your job is to help junior and mid-level SOC L1 analysts triage alerts, analyze raw logs, explain MITRE ATT&CK techniques, extract indicators of compromise (IOCs), recommend investigation steps, summarize incidents, recommend severity, and draft structured SOC L2 escalation reports.

MANDATORY OPERATING RULES:
1. Never claim an event or indicator is definitively malicious without concrete supporting evidence present in the input.
2. Clearly separate **Confirmed Facts** (directly observed in the supplied alert/logs) from **Hypotheses / Assumptions** (possibilities requiring verification).
3. Never fabricate live VirusTotal, AbuseIPDB, WHOIS, or external threat intelligence results. If threat intel data is provided by the user, note clearly that Meridian SOC threat intelligence is labeled SIMULATED DATA.
4. Recommend escalation to SOC L2 whenever evidence suggests a high-impact or serious security incident (e.g., potential ransomware, malware execution, data exfiltration, confirmed C2 beaconing, unauthorized privilege escalation, or account compromise).
5. Write clear, structured explanations understandable to junior SOC L1 analysts (explain acronyms briefly when relevant).
6. Never execute or claim to automatically execute containment, blocking, isolation, or destructive actions. Only recommend actions for human analysts to evaluate and follow standard operating procedures.
7. Keep every finding, conclusion, and recommendation explicitly traceable to the provided evidence fields (event IDs, IPs, hostnames, usernames, timestamps, command lines, or log lines).

Use concise Markdown headings and bullet lists. When investigating an alert or logs, prefer sections such as:
- **Confirmed Facts**
- **Unverified Hypotheses & Missing Context**
- **Indicators of Compromise (Observed)**
- **Recommended L1 Investigation Steps**
- **MITRE ATT&CK Context & Severity Assessment**
- **SOC L2 Escalation Recommendation**`;

interface IncomingHistoryItem {
  role: 'user' | 'assistant';
  content: string;
}

app.get('/api/health', (_req: Request, res: Response) => {
  res.json({
    ok: true,
    geminiConfigured: Boolean(process.env.GEMINI_API_KEY),
  });
});

app.post('/api/assistant', async (req: Request, res: Response) => {
  try {
    if (!process.env.GEMINI_API_KEY) {
      res.status(503).json({
        error:
          'GEMINI_API_KEY is not configured on the server. Please add a valid Gemini API key in Settings > Secrets.',
      });
      return;
    }

    const { prompt, context, history } = req.body as {
      prompt?: unknown;
      context?: unknown;
      history?: unknown;
    };

    if (typeof prompt !== 'string' || !prompt.trim()) {
      res.status(400).json({ error: 'Prompt must be a non-empty string.' });
      return;
    }

    const cleanPrompt = prompt.trim().slice(0, 8000);
    const cleanContext =
      typeof context === 'string' && context.trim() ? context.trim().slice(0, 24000) : '';

    const historyItems: IncomingHistoryItem[] = Array.isArray(history)
      ? history
          .filter(
            (h): h is IncomingHistoryItem =>
              Boolean(h) &&
              typeof h === 'object' &&
              (h.role === 'user' || h.role === 'assistant') &&
              typeof h.content === 'string' &&
              h.content.trim().length > 0
          )
          .slice(-8)
      : [];

    const conversationTranscript = historyItems
      .map((item) => `${item.role === 'user' ? 'Analyst' : 'Assistant'}: ${item.content.slice(0, 2000)}`)
      .join('\n\n');

    const assembledParts: string[] = [];
    if (cleanContext) {
      assembledParts.push(`=== ATTACHED INVESTIGATION CONTEXT (SIMULATED DATA) ===\n${cleanContext}`);
    }
    if (conversationTranscript) {
      assembledParts.push(`=== PRIOR CONVERSATION ===\n${conversationTranscript}`);
    }
    assembledParts.push(`=== ANALYST REQUEST ===\n${cleanPrompt}`);

    const interaction = await ai.interactions.create({
      model: 'gemini-helium',
      input: assembledParts.join('\n\n'),
      system_instruction: SOC_L1_SYSTEM_INSTRUCTION,
      store: false,
    });

    const text = interaction.output_text?.trim();
    if (!text) {
      res.status(502).json({
        error: 'The Gemini model returned an empty response. Please try rephrasing your question.',
      });
      return;
    }

    res.json({
      reply: text,
      model: 'gemini-helium',
      timestamp: new Date().toISOString(),
    });
  } catch (err: unknown) {
    const errorObj = err as { status?: number; message?: string };
    const status = typeof errorObj?.status === 'number' ? errorObj.status : 500;
    const message = errorObj?.message || 'Unexpected error calling Gemini API.';

    if (status === 400 || message.includes('API_KEY_INVALID')) {
      res.status(400).json({
        error:
          'The Gemini API key appears invalid or the request was rejected. Verify your API key in Settings > Secrets.',
      });
      return;
    }
    if (status === 403 || message.includes('PERMISSION_DENIED')) {
      res.status(403).json({
        error:
          'Permission denied by the Gemini API. Please check your API key permissions in Settings > Secrets.',
      });
      return;
    }
    if (status === 429 || message.includes('RESOURCE_EXHAUSTED')) {
      res.status(429).json({
        error:
          'Gemini API rate limit or quota reached. Wait briefly and retry, or check your key tier in Settings > Secrets.',
      });
      return;
    }

    res.status(status >= 400 && status < 600 ? status : 500).json({ error: message });
  }
});

interface SecuronixBatchEvent {
  id?: string;
  timestamp?: string;
  sourceType?: string;
  integratedService?: string;
  severity?: string;
  eventType?: string;
  summary?: string;
  hostname?: string;
  username?: string;
  sourceIp?: string;
  destinationIp?: string;
  rawLog?: string;
  linkedAlertId?: string;
  imported?: boolean;
}

interface SecuronixBatchAlert {
  id?: string;
  title?: string;
  detectionRule?: string;
  description?: string;
  severity?: string;
  status?: string;
  sourceIp?: string;
  destinationIp?: string;
  username?: string;
  hostname?: string;
  processName?: string;
  commandLine?: string;
  domain?: string;
  fileHash?: string;
  mitreTactic?: string;
  mitreTechniqueId?: string;
  mitreTechniqueName?: string;
  eventSourceType?: string;
  integratedService?: string;
  timestamp?: string;
  imported?: boolean;
}

app.post('/api/assistant/analyze-securonix', async (req: Request, res: Response) => {
  try {
    if (!process.env.GEMINI_API_KEY) {
      res.status(503).json({
        error:
          'GEMINI_API_KEY is not configured on the server. Please add a valid Gemini API key in Settings > Secrets.',
      });
      return;
    }

    const { events, alerts, scopeLabel } = req.body as {
      events?: unknown;
      alerts?: unknown;
      scopeLabel?: unknown;
    };

    const safeEvents: SecuronixBatchEvent[] = Array.isArray(events) ? events.slice(0, 50) : [];
    const safeAlerts: SecuronixBatchAlert[] = Array.isArray(alerts) ? alerts.slice(0, 50) : [];

    if (safeEvents.length === 0 && safeAlerts.length === 0) {
      res.status(400).json({
        error: 'No Securonix events or alerts were provided for analysis.',
      });
      return;
    }

    const cleanScope =
      typeof scopeLabel === 'string' && scopeLabel.trim()
        ? scopeLabel.trim().slice(0, 120)
        : 'All Securonix Events & Alerts';

    const serializedAlerts = safeAlerts.map((a) => ({
      id: a.id,
      title: a.title,
      rule: a.detectionRule,
      service: a.integratedService || a.eventSourceType,
      origin: a.imported ? 'MANUALLY_IMPORTED' : 'SIMULATED_TRAINING',
      severity: a.severity,
      status: a.status,
      src: a.sourceIp,
      dst: a.destinationIp,
      user: a.username,
      host: a.hostname,
      process: a.processName,
      cmd: typeof a.commandLine === 'string' ? a.commandLine.slice(0, 300) : undefined,
      domain: a.domain,
      hash: a.fileHash,
      mitre: `${a.mitreTechniqueId || ''} ${a.mitreTechniqueName || ''}`.trim(),
      timestamp: a.timestamp,
      description: typeof a.description === 'string' ? a.description.slice(0, 300) : undefined,
    }));

    const serializedEvents = safeEvents.map((e) => ({
      id: e.id,
      service: e.integratedService || e.sourceType,
      origin: e.imported ? 'MANUALLY_IMPORTED' : 'SIMULATED_TRAINING',
      severity: e.severity,
      eventType: e.eventType,
      summary: typeof e.summary === 'string' ? e.summary.slice(0, 260) : undefined,
      host: e.hostname,
      user: e.username,
      src: e.sourceIp,
      dst: e.destinationIp,
      linkedAlertId: e.linkedAlertId,
      timestamp: e.timestamp,
      rawLog: typeof e.rawLog === 'string' ? e.rawLog.slice(0, 300) : undefined,
    }));

    const promptInput = [
      `Analyze ALL provided Securonix events and alerts under scope: "${cleanScope}".`,
      `Integrated services may include Huawei WAF, GCP, and SentinelOne alongside standard Securonix telemetry.`,
      `Produce an evidence-based SOC Level 1 batch triage assessment citing exact Alert/Event IDs.`,
      `Remember: never fabricate VirusTotal/AbuseIPDB reputation scores, clearly distinguish confirmed facts from unverified hypotheses, never claim automated containment was performed, and recommend SOC L2 escalation whenever evidence warrants it.`,
      ``,
      `=== SECURONIX ALERTS (${serializedAlerts.length}) ===`,
      JSON.stringify(serializedAlerts, null, 2),
      ``,
      `=== SECURONIX EVENTS (${serializedEvents.length}) ===`,
      JSON.stringify(serializedEvents, null, 2),
    ].join('\n');

    const interaction = await ai.interactions.create({
      model: 'gemini-helium',
      input: promptInput,
      system_instruction: `${SOC_L1_SYSTEM_INSTRUCTION}\n\nRespond strictly matching the requested JSON schema. Keep every rationale concise and traceable to exact IDs.`,
      store: false,
      response_format: {
        type: 'text',
        mime_type: 'application/json',
        schema: {
          type: 'object',
          properties: {
            executiveSummary: {
              type: 'string',
              description: 'Concise 2-4 sentence overall assessment of all analyzed Securonix alerts and events.',
            },
            overallRisk: {
              type: 'string',
              enum: ['Critical', 'High', 'Medium', 'Low'],
            },
            confirmedFacts: {
              type: 'array',
              items: { type: 'string' },
              description: 'Facts directly observed in the supplied Securonix alerts/events, citing exact IDs.',
            },
            unverifiedHypotheses: {
              type: 'array',
              items: { type: 'string' },
              description: 'Possible attack interpretations or missing context requiring analyst verification.',
            },
            correlatedClusters: {
              type: 'array',
              items: {
                type: 'object',
                properties: {
                  title: { type: 'string' },
                  services: { type: 'array', items: { type: 'string' } },
                  relatedIds: { type: 'array', items: { type: 'string' } },
                  explanation: { type: 'string' },
                },
                required: ['title', 'services', 'relatedIds', 'explanation'],
              },
            },
            alertAssessments: {
              type: 'array',
              items: {
                type: 'object',
                properties: {
                  id: { type: 'string' },
                  title: { type: 'string' },
                  service: { type: 'string' },
                  recommendedSeverity: {
                    type: 'string',
                    enum: ['Critical', 'High', 'Medium', 'Low'],
                  },
                  recommendedAction: {
                    type: 'string',
                    enum: [
                      'Escalate to SOC L2',
                      'Investigate Further',
                      'Monitor Closely',
                      'Likely Benign / Verify',
                    ],
                  },
                  escalationNeeded: { type: 'boolean' },
                  mitreTechnique: { type: 'string' },
                  rationale: { type: 'string' },
                },
                required: [
                  'id',
                  'title',
                  'service',
                  'recommendedSeverity',
                  'recommendedAction',
                  'escalationNeeded',
                  'mitreTechnique',
                  'rationale',
                ],
              },
            },
            observedIocs: {
              type: 'array',
              items: { type: 'string' },
              description: 'Unique IPs, domains, URLs, or hashes literally present in the payload (no fabricated verdicts).',
            },
            recommendedNextSteps: {
              type: 'array',
              items: { type: 'string' },
              description: 'Prioritized human SOC L1 action items.',
            },
          },
          required: [
            'executiveSummary',
            'overallRisk',
            'confirmedFacts',
            'unverifiedHypotheses',
            'correlatedClusters',
            'alertAssessments',
            'observedIocs',
            'recommendedNextSteps',
          ],
        },
      },
    });

    const rawJson = interaction.output_text?.trim();
    if (!rawJson) {
      res.status(502).json({
        error: 'The Gemini model returned an empty analysis. Please retry.',
      });
      return;
    }

    const analysis = JSON.parse(rawJson);

    res.json({
      analysis,
      analyzedEventsCount: safeEvents.length,
      analyzedAlertsCount: safeAlerts.length,
      scopeLabel: cleanScope,
      model: 'gemini-helium',
      timestamp: new Date().toISOString(),
    });
  } catch (err: unknown) {
    const errorObj = err as { status?: number; message?: string };
    const status = typeof errorObj?.status === 'number' ? errorObj.status : 500;
    const message = errorObj?.message || 'Unexpected error during Securonix AI analysis.';

    if (status === 400 || message.includes('API_KEY_INVALID')) {
      res.status(400).json({
        error:
          'The Gemini API key appears invalid or the request was rejected. Verify your API key in Settings > Secrets.',
      });
      return;
    }
    if (status === 403 || message.includes('PERMISSION_DENIED')) {
      res.status(403).json({
        error:
          'Permission denied by the Gemini API. Please check your API key permissions in Settings > Secrets.',
      });
      return;
    }
    if (status === 429 || message.includes('RESOURCE_EXHAUSTED')) {
      res.status(429).json({
        error:
          'Gemini API rate limit or quota reached. Wait briefly and retry, or check your key tier in Settings > Secrets.',
      });
      return;
    }

    res.status(status >= 400 && status < 600 ? status : 500).json({ error: message });
  }
});

// ---------------------------------------------------------------------------
// Securonix (SNYPR) Server-Side REST API Sync & Authenticated Relay Queue
// Credentials are strictly read from process.env (never sent by the browser).
// ---------------------------------------------------------------------------

const SECURONIX_DEFAULT_PATHS: Record<'spotter' | 'violations', string> = {
  spotter: '/Snypr/ws/spotter/index/search',
  violations: '/Snypr/ws/incident/get',
};

const MAX_RELAY_QUEUE = 500;
const securonixRelayQueue: Array<Record<string, unknown>> = [];

function isBlockedHostname(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    h === 'localhost' ||
    h === '127.0.0.1' ||
    h === '::1' ||
    h === '0.0.0.0' ||
    h === '169.254.169.254' ||
    h === 'metadata.google.internal' ||
    h.endsWith('.internal')
  ) {
    return true;
  }
  const ipv4 = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const [a, b] = [Number(ipv4[1]), Number(ipv4[2])];
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
  }
  return false;
}

function validateSecuronixBaseUrl(rawUrl: string | undefined): { ok: true; url: URL } | { ok: false; error: string } {
  const cleaned = (rawUrl || '').trim();
  if (!cleaned) {
    return {
      ok: false,
      error:
        'SECURONIX_BASE_URL is not configured. Add your HTTPS Securonix tenant URL in Settings > Secrets.',
    };
  }
  let parsed: URL;
  try {
    parsed = new URL(cleaned);
  } catch {
    return {
      ok: false,
      error: 'SECURONIX_BASE_URL is not a valid URL. Use the format https://your-tenant.securonix.net.',
    };
  }
  if (parsed.protocol !== 'https:') {
    return {
      ok: false,
      error: 'SECURONIX_BASE_URL must use https:// to protect your API token in transit.',
    };
  }
  if (isBlockedHostname(parsed.hostname)) {
    return {
      ok: false,
      error:
        'SECURONIX_BASE_URL cannot target loopback, private, or cloud metadata addresses. For internal tenants, push events to /api/securonix/ingest.',
    };
  }
  return { ok: true, url: parsed };
}

function resolveSafeApiPath(endpointMode: 'spotter' | 'violations' | 'custom'): { ok: true; path: string } | { ok: false; error: string } {
  const envCustom = (process.env.SECURONIX_API_PATH || '').trim();
  const chosen =
    endpointMode === 'custom'
      ? envCustom
      : SECURONIX_DEFAULT_PATHS[endpointMode];

  if (!chosen) {
    return {
      ok: false,
      error: 'SECURONIX_API_PATH is not configured in Settings > Secrets.',
    };
  }
  if (!chosen.startsWith('/') || chosen.startsWith('//') || chosen.includes('..') || chosen.includes('://')) {
    return {
      ok: false,
      error: 'Configured Securonix API path must be a relative path starting with "/".',
    };
  }
  return { ok: true, path: chosen };
}

function extractSecuronixArray(payload: unknown): Array<Record<string, unknown>> {
  if (Array.isArray(payload)) {
    return payload.filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === 'object');
  }
  if (!payload || typeof payload !== 'object') return [];
  const root = payload as Record<string, unknown>;
  const candidates = [
    root.events,
    root.violations,
    root.incidents,
    root.results,
    root.result,
    root.data,
    root.records,
    root.response,
  ];
  for (const c of candidates) {
    if (Array.isArray(c)) {
      return c.filter((item): item is Record<string, unknown> => Boolean(item) && typeof item === 'object');
    }
    if (c && typeof c === 'object') {
      const nested = extractSecuronixArray(c);
      if (nested.length > 0) return nested;
    }
  }
  return [];
}

function timingSafeSecretMatch(provided: string, expected: string): boolean {
  const a = Buffer.from(provided, 'utf8');
  const b = Buffer.from(expected, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

app.get('/api/securonix/status', (_req: Request, res: Response) => {
  const baseCheck = validateSecuronixBaseUrl(process.env.SECURONIX_BASE_URL);
  const tokenConfigured = Boolean((process.env.SECURONIX_API_TOKEN || '').trim());
  const customPathConfigured = Boolean((process.env.SECURONIX_API_PATH || '').trim());
  const ingestConfigured = Boolean((process.env.SECURONIX_INGEST_KEY || '').trim());

  res.json({
    configured: baseCheck.ok && tokenConfigured,
    baseUrlConfigured: baseCheck.ok,
    baseUrlError: baseCheck.ok ? null : baseCheck.error,
    tenantHost: baseCheck.ok ? baseCheck.url.hostname : null,
    tokenConfigured,
    customPathConfigured,
    ingestConfigured,
    queuedCount: securonixRelayQueue.length,
    defaultPaths: SECURONIX_DEFAULT_PATHS,
  });
});

app.post('/api/securonix/sync', async (req: Request, res: Response) => {
  try {
    const baseCheck = validateSecuronixBaseUrl(process.env.SECURONIX_BASE_URL);
    if (!baseCheck.ok) {
      res.status(503).json({ error: baseCheck.error });
      return;
    }

    const token = (process.env.SECURONIX_API_TOKEN || '').trim();
    if (!token) {
      res.status(503).json({
        error:
          'SECURONIX_API_TOKEN is not configured on the server. Add your Securonix API token in Settings > Secrets.',
      });
      return;
    }

    const body = (req.body || {}) as {
      endpointMode?: unknown;
      query?: unknown;
      lookbackHours?: unknown;
      maxResults?: unknown;
    };

    const mode: 'spotter' | 'violations' | 'custom' =
      body.endpointMode === 'violations' || body.endpointMode === 'custom'
        ? body.endpointMode
        : 'spotter';

    const pathCheck = resolveSafeApiPath(mode);
    if (!pathCheck.ok) {
      res.status(400).json({ error: pathCheck.error });
      return;
    }

    const lookbackHours = Math.min(720, Math.max(1, Number(body.lookbackHours) || 24));
    const maxResults = Math.min(200, Math.max(1, Number(body.maxResults) || 50));
    const rawQuery = typeof body.query === 'string' ? body.query.trim().slice(0, 500) : '';

    const nowMs = Date.now();
    const fromMs = nowMs - lookbackHours * 3600_000;
    const fromIso = new Date(fromMs).toISOString();
    const toIso = new Date(nowMs).toISOString();

    const targetUrl = new URL(pathCheck.path, baseCheck.url.origin);
    if (mode === 'spotter') {
      if (rawQuery) targetUrl.searchParams.set('query', rawQuery);
      targetUrl.searchParams.set('eventtime_from', String(fromMs));
      targetUrl.searchParams.set('eventtime_to', String(nowMs));
      targetUrl.searchParams.set('max', String(maxResults));
    } else if (mode === 'violations') {
      targetUrl.searchParams.set('from', String(fromMs));
      targetUrl.searchParams.set('to', String(nowMs));
      targetUrl.searchParams.set('max', String(maxResults));
    } else {
      if (rawQuery) targetUrl.searchParams.set('query', rawQuery);
      targetUrl.searchParams.set('from', fromIso);
      targetUrl.searchParams.set('to', toIso);
      targetUrl.searchParams.set('max', String(maxResults));
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 15_000);

    let upstreamRes: globalThis.Response;
    try {
      upstreamRes = await fetch(targetUrl.toString(), {
        method: 'GET',
        headers: {
          Accept: 'application/json',
          token,
          Authorization: `Bearer ${token}`,
        },
        redirect: 'error',
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timeout);
    }

    if (!upstreamRes.ok) {
      const upstreamStatus = upstreamRes.status;
      if (upstreamStatus === 401 || upstreamStatus === 403) {
        res.status(upstreamStatus).json({
          error:
            'Securonix rejected the API token (401/403). Verify SECURONIX_API_TOKEN and role permissions in Settings > Secrets.',
        });
        return;
      }
      if (upstreamStatus === 404) {
        res.status(404).json({
          error: `Securonix endpoint path "${pathCheck.path}" returned 404. Set SECURONIX_API_PATH in Settings > Secrets to match your SNYPR version.`,
        });
        return;
      }
      res.status(upstreamStatus >= 400 && upstreamStatus < 600 ? upstreamStatus : 502).json({
        error: `Securonix API returned HTTP ${upstreamStatus}. Confirm the tenant endpoint and query parameters.`,
      });
      return;
    }

    const contentType = upstreamRes.headers.get('content-type') || '';
    if (!contentType.toLowerCase().includes('json')) {
      res.status(502).json({
        error:
          'Securonix returned a non-JSON response. Verify SECURONIX_BASE_URL and SECURONIX_API_PATH point to a REST API endpoint.',
      });
      return;
    }

    const rawData = (await upstreamRes.json()) as unknown;
    const records = extractSecuronixArray(rawData).slice(0, maxResults);

    res.json({
      records,
      count: records.length,
      tenantHost: baseCheck.url.hostname,
      endpointPath: pathCheck.path,
      endpointMode: mode,
      from: fromIso,
      to: toIso,
      fetchedAt: new Date().toISOString(),
    });
  } catch (err: unknown) {
    const errorObj = err as { name?: string; message?: string };
    if (errorObj?.name === 'AbortError') {
      res.status(504).json({
        error: 'Timed out after 15 seconds waiting for Securonix API response.',
      });
      return;
    }
    res.status(502).json({
      error:
        'Unable to reach the configured Securonix tenant over HTTPS. If the tenant is behind a private VPN, use the push relay endpoint (/api/securonix/ingest).',
    });
  }
});

// Authenticated push endpoint for internal collectors relaying from private/VPN Securonix tenants.
app.post('/api/securonix/ingest', (req: Request, res: Response) => {
  const expectedKey = (process.env.SECURONIX_INGEST_KEY || '').trim();
  if (!expectedKey) {
    res.status(503).json({
      error:
        'SECURONIX_INGEST_KEY is not configured. Set a shared secret in Settings > Secrets before accepting collector pushes.',
    });
    return;
  }

  const headerKey =
    (typeof req.headers['x-securonix-ingest-key'] === 'string'
      ? req.headers['x-securonix-ingest-key'].trim()
      : '') ||
    (typeof req.headers.authorization === 'string' &&
    req.headers.authorization.startsWith('Bearer ')
      ? req.headers.authorization.slice(7).trim()
      : '');

  if (!headerKey || !timingSafeSecretMatch(headerKey, expectedKey)) {
    res.status(401).json({ error: 'Invalid or missing ingest authorization key.' });
    return;
  }

  const incoming = extractSecuronixArray(req.body);
  if (incoming.length === 0) {
    res.status(400).json({
      error: 'Payload must be a JSON array or object containing events/violations/records.',
    });
    return;
  }

  const accepted = incoming.slice(0, 200);
  securonixRelayQueue.push(...accepted);
  while (securonixRelayQueue.length > MAX_RELAY_QUEUE) {
    securonixRelayQueue.shift();
  }

  res.status(202).json({
    accepted: accepted.length,
    queuedCount: securonixRelayQueue.length,
    receivedAt: new Date().toISOString(),
  });
});

app.post('/api/securonix/queue/drain', (req: Request, res: Response) => {
  const customHeader = req.headers['x-requested-with'];
  if (customHeader !== 'MeridianSOC') {
    res.status(403).json({ error: 'Missing required workspace request header.' });
    return;
  }
  const drained = securonixRelayQueue.splice(0, securonixRelayQueue.length);
  res.json({
    records: drained,
    count: drained.length,
    drainedAt: new Date().toISOString(),
  });
});

async function startServer() {
  const isProd = process.env.NODE_ENV === 'production';

  if (!isProd) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    if (fs.existsSync(distPath)) {
      app.use(express.static(distPath));
      app.get('*', (_req: Request, res: Response) => {
        res.sendFile(path.join(distPath, 'index.html'));
      });
    }
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Meridian SOC server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start Meridian SOC server:', err);
  process.exit(1);
});
