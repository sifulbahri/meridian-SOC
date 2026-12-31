import express, { Request, Response } from 'express';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import net from 'net';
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

// ---------------------------------------------------------------------------
// Threat Intelligence Enrichment Proxy (VirusTotal API v3 & AbuseIPDB API v2)
// Keys are strictly read from process.env and never sent to the browser.
// ---------------------------------------------------------------------------

function classifyIoc(raw: string): 'IP' | 'SHA256' | 'SHA1' | 'MD5' | 'URL' | 'Domain' {
  const value = raw.trim();
  if (/^https?:\/\//i.test(value)) return 'URL';
  if (net.isIP(value) !== 0) return 'IP';
  if (/^[a-fA-F0-9]{64}$/.test(value)) return 'SHA256';
  if (/^[a-fA-F0-9]{40}$/.test(value)) return 'SHA1';
  if (/^[a-fA-F0-9]{32}$/.test(value)) return 'MD5';
  return 'Domain';
}

function isValidDomainName(value: string): boolean {
  return /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/.test(value);
}

function isPrivateOrReservedIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return false;
  const [a, b] = parts;
  if (a === 10 || a === 127 || a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

async function fetchJsonWithTimeout(
  url: string,
  headers: Record<string, string>,
  timeoutMs = 10_000
): Promise<{ ok: boolean; status: number; data: Record<string, unknown> | null; error?: string }> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: 'GET',
      headers,
      redirect: 'error',
      signal: controller.signal,
    });
    const contentType = res.headers.get('content-type') || '';
    const data = contentType.toLowerCase().includes('json')
      ? ((await res.json()) as Record<string, unknown>)
      : null;
    if (!res.ok) {
      return { ok: false, status: res.status, data };
    }
    return { ok: true, status: res.status, data };
  } catch (err: unknown) {
    const e = err as { name?: string };
    if (e?.name === 'AbortError') {
      return { ok: false, status: 504, data: null, error: 'Upstream API request timed out.' };
    }
    return { ok: false, status: 502, data: null, error: 'Unable to reach upstream threat intelligence API.' };
  } finally {
    clearTimeout(timeout);
  }
}

app.get('/api/threat-intel/status', (_req: Request, res: Response) => {
  const virusTotalConfigured = Boolean((process.env.VIRUSTOTAL_API_KEY || '').trim());
  const abuseIpDbConfigured = Boolean((process.env.ABUSEIPDB_API_KEY || '').trim());
  res.json({
    virusTotalConfigured,
    abuseIpDbConfigured,
    liveEnabled: virusTotalConfigured || abuseIpDbConfigured,
  });
});

app.post('/api/threat-intel/enrich', async (req: Request, res: Response) => {
  const rawIndicator =
    typeof req.body?.indicator === 'string' ? req.body.indicator.trim() : '';

  if (!rawIndicator || rawIndicator.length > 2048) {
    res.status(400).json({ error: 'Provide a valid IP, domain, URL, or file hash (max 2048 characters).' });
    return;
  }

  const iocType = classifyIoc(rawIndicator);
  if (iocType === 'Domain' && !isValidDomainName(rawIndicator)) {
    res.status(400).json({ error: 'Indicator format is invalid. Enter a valid IPv4/IPv6, domain, URL, MD5, SHA1, or SHA256 hash.' });
    return;
  }
  if (iocType === 'URL') {
    try {
      const u = new URL(rawIndicator);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') {
        res.status(400).json({ error: 'URL indicator must use http:// or https://.' });
        return;
      }
    } catch {
      res.status(400).json({ error: 'Invalid URL indicator.' });
      return;
    }
  }

  const vtKey = (process.env.VIRUSTOTAL_API_KEY || '').trim();
  const abuseKey = (process.env.ABUSEIPDB_API_KEY || '').trim();

  if (!vtKey && !abuseKey) {
    res.json({
      mode: 'unconfigured',
      indicator: rawIndicator,
      type: iocType,
      virusTotalConfigured: false,
      abuseIpDbConfigured: false,
      message:
        'No live threat intelligence API keys configured. Add VIRUSTOTAL_API_KEY and/or ABUSEIPDB_API_KEY in Settings > Secrets.',
    });
    return;
  }

  const isPrivateIp = iocType === 'IP' && net.isIPv4(rawIndicator) && isPrivateOrReservedIpv4(rawIndicator);

  let vtResult: {
    status: 'live' | 'error' | 'not_configured' | 'skipped';
    error?: string;
    data?: Record<string, unknown>;
  } = { status: vtKey ? 'skipped' : 'not_configured' };

  let abuseResult: {
    status: 'live' | 'error' | 'not_configured' | 'skipped';
    error?: string;
    data?: Record<string, unknown>;
  } = { status: abuseKey ? 'skipped' : 'not_configured' };

  if (isPrivateIp) {
    vtResult = { status: 'skipped', error: 'Private RFC1918/reserved IP addresses are not queried against VirusTotal.' };
    abuseResult = { status: 'skipped', error: 'Private RFC1918/reserved IP addresses are not queried against AbuseIPDB.' };
  } else {
    const tasks: Promise<void>[] = [];

    if (vtKey) {
      tasks.push(
        (async () => {
          let vtUrl = '';
          if (iocType === 'IP') {
            vtUrl = `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(rawIndicator)}`;
          } else if (iocType === 'Domain') {
            vtUrl = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(rawIndicator)}`;
          } else if (iocType === 'MD5' || iocType === 'SHA1' || iocType === 'SHA256') {
            vtUrl = `https://www.virustotal.com/api/v3/files/${encodeURIComponent(rawIndicator)}`;
          } else {
            const urlId = Buffer.from(rawIndicator, 'utf8')
              .toString('base64')
              .replace(/\+/g, '-')
              .replace(/\//g, '_')
              .replace(/=+$/g, '');
            vtUrl = `https://www.virustotal.com/api/v3/urls/${encodeURIComponent(urlId)}`;
          }

          const resp = await fetchJsonWithTimeout(vtUrl, {
            Accept: 'application/json',
            'x-apikey': vtKey,
          });

          if (!resp.ok || !resp.data) {
            const msg =
              resp.status === 401 || resp.status === 403
                ? 'VirusTotal rejected VIRUSTOTAL_API_KEY (401/403). Verify it in Settings > Secrets.'
                : resp.status === 404
                  ? 'Indicator not found in VirusTotal database.'
                  : resp.status === 429
                    ? 'VirusTotal API rate limit exceeded (429). Retry shortly.'
                    : resp.error || `VirusTotal returned HTTP ${resp.status}.`;
            vtResult = { status: 'error', error: msg };
            return;
          }

          const rootData = (resp.data.data || {}) as Record<string, unknown>;
          const attrs = (rootData.attributes || {}) as Record<string, unknown>;
          const stats = (attrs.last_analysis_stats || {}) as Record<string, number>;
          const resultsMap = (attrs.last_analysis_results || {}) as Record<string, Record<string, unknown>>;

          const malicious = Number(stats.malicious) || 0;
          const suspicious = Number(stats.suspicious) || 0;
          const harmless = Number(stats.harmless) || 0;
          const undetected = Number(stats.undetected) || 0;
          const totalEngines = malicious + suspicious + harmless + undetected;

          const vendorsAll = Object.entries(resultsMap).map(([engine, entry]) => ({
            engine,
            verdict:
              entry.category === 'malicious' || entry.category === 'suspicious'
                ? (entry.category as 'malicious' | 'suspicious')
                : entry.category === 'harmless'
                  ? ('clean' as const)
                  : ('undetected' as const),
            category: String(entry.result || entry.category || 'clean'),
          }));
          // Prioritize flagged engines first, cap to 16 rows
          vendorsAll.sort((a, b) => {
            const rank = (v: string) => (v === 'malicious' ? 0 : v === 'suspicious' ? 1 : v === 'clean' ? 2 : 3);
            return rank(a.verdict) - rank(b.verdict);
          });

          const rawCategories = attrs.categories;
          const categories =
            rawCategories && typeof rawCategories === 'object'
              ? Array.from(new Set(Object.values(rawCategories as Record<string, string>))).slice(0, 8)
              : [];

          const lastAnalysisTs = Number(attrs.last_analysis_date);
          const firstSeenTs = Number(attrs.first_submission_date || attrs.whois_date);

          vtResult = {
            status: 'live',
            data: {
              reputationScore: Number(attrs.reputation) || 0,
              malicious,
              suspicious,
              harmless,
              undetected,
              totalEngines: totalEngines || 0,
              categories: categories.length > 0 ? categories : ['Uncategorized'],
              firstSeen:
                Number.isFinite(firstSeenTs) && firstSeenTs > 0
                  ? new Date(firstSeenTs * 1000).toISOString().slice(0, 10)
                  : 'N/A',
              lastAnalysis:
                Number.isFinite(lastAnalysisTs) && lastAnalysisTs > 0
                  ? new Date(lastAnalysisTs * 1000).toISOString().slice(0, 10)
                  : new Date().toISOString().slice(0, 10),
              vendors: vendorsAll.slice(0, 16),
              asOwner: typeof attrs.as_owner === 'string' ? attrs.as_owner : undefined,
              country: typeof attrs.country === 'string' ? attrs.country : undefined,
            },
          };
        })()
      );
    }

    if (abuseKey && iocType === 'IP') {
      tasks.push(
        (async () => {
          const abuseUrl = new URL('https://api.abuseipdb.com/api/v2/check');
          abuseUrl.searchParams.set('ipAddress', rawIndicator);
          abuseUrl.searchParams.set('maxAgeInDays', '90');
          abuseUrl.searchParams.set('verbose', '');

          const resp = await fetchJsonWithTimeout(abuseUrl.toString(), {
            Accept: 'application/json',
            Key: abuseKey,
          });

          if (!resp.ok || !resp.data) {
            const msg =
              resp.status === 401 || resp.status === 403
                ? 'AbuseIPDB rejected ABUSEIPDB_API_KEY (401/403). Verify it in Settings > Secrets.'
                : resp.status === 429
                  ? 'AbuseIPDB API daily quota or rate limit exceeded (429).'
                  : resp.error || `AbuseIPDB returned HTTP ${resp.status}.`;
            abuseResult = { status: 'error', error: msg };
            return;
          }

          const d = (resp.data.data || {}) as Record<string, unknown>;
          abuseResult = {
            status: 'live',
            data: {
              abuseConfidenceScore: Number(d.abuseConfidenceScore) || 0,
              totalReports: Number(d.totalReports) || 0,
              distinctUsers: Number(d.numDistinctUsers) || 0,
              countryCode: typeof d.countryCode === 'string' ? d.countryCode : 'N/A',
              countryName: typeof d.countryName === 'string' ? d.countryName : typeof d.countryCode === 'string' ? d.countryCode : 'Unknown',
              isp: typeof d.isp === 'string' ? d.isp : 'Unknown ISP',
              domain: typeof d.domain === 'string' ? d.domain : 'N/A',
              usageType: typeof d.usageType === 'string' ? d.usageType : 'Unknown',
              isWhitelisted: Boolean(d.isWhitelisted),
              isTor: Boolean(d.isTor),
              lastReportedAt:
                typeof d.lastReportedAt === 'string' && d.lastReportedAt ? d.lastReportedAt : 'N/A',
            },
          };
        })()
      );
    }

    await Promise.all(tasks);
  }

  const anyLive = vtResult.status === 'live' || abuseResult.status === 'live';
  const bothNeededAndLive =
    iocType === 'IP'
      ? vtResult.status === 'live' && abuseResult.status === 'live'
      : vtResult.status === 'live';

  res.json({
    mode: isPrivateIp ? 'private-ip' : bothNeededAndLive ? 'live' : anyLive ? 'partial' : 'error',
    indicator: rawIndicator,
    type: iocType,
    isPrivateIp,
    virusTotalConfigured: Boolean(vtKey),
    abuseIpDbConfigured: Boolean(abuseKey),
    virusTotal: vtResult,
    abuseIpDb: abuseResult,
    queriedAt: new Date().toISOString(),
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
