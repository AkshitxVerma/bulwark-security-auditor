import { readFile } from 'node:fs/promises';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { extname, resolve, sep } from 'node:path';
import { audit as realAudit } from './core/audit.ts';
import { BlockedError, FetchError } from './core/net.ts';
import type { Report } from './core/types.ts';

export interface AppOptions {
  /** Trust X-Real-IP. Only turn on behind a proxy that overwrites it. */
  trustProxy?: boolean;
  dist?: string;
  limit?: number;
  windowMs?: number;
  maxConcurrent?: number;
  audit?: (url: string) => Promise<Report>;
}

const TYPES: Record<string, string> = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml' };

const SECURITY_HEADERS = {
  'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'permissions-policy': 'camera=(), microphone=(), geolocation=()',
  'cross-origin-opener-policy': 'same-origin'
};

export function createApp(options: AppOptions = {}): Server {
  const { trustProxy = false, limit = 10, windowMs = 10 * 60_000, maxConcurrent = 4, audit = realAudit } = options;
  const dist = resolve(options.dist ?? 'dist');
  const hits = new Map<string, number[]>();
  let running = 0;

  function limited(ip: string): boolean {
    const now = Date.now();
    if (hits.size > 5000) for (const [k, times] of hits) if (now - (times.at(-1) ?? 0) > windowMs) hits.delete(k);
    const recent = (hits.get(ip) ?? []).filter((t) => now - t < windowMs);
    if (recent.length >= limit) return true;
    recent.push(now);
    hits.set(ip, recent);
    return false;
  }

  async function scan(req: IncomingMessage, res: ServerResponse) {
    if (req.method !== 'POST') return json(res, 405, { error: 'Use POST.' }, { allow: 'POST' });
    // Browsers cannot send JSON cross-site without a CORS preflight, which this server never approves.
    if (!/^application\/json\b/i.test(req.headers['content-type'] ?? '')) return json(res, 415, { error: 'Send JSON.' });
    let url: unknown;
    try { url = (JSON.parse(await readBody(req, 4096)) as { url?: unknown } | null)?.url; } catch { return json(res, 400, { error: 'Bad request.' }); }
    if (typeof url !== 'string') return json(res, 400, { error: 'Enter a website address.' });

    const proxied = trustProxy ? req.headers['x-real-ip'] : undefined;
    if (limited(String(proxied ?? req.socket.remoteAddress))) return json(res, 429, { error: 'Too many audits. Try again in a few minutes.' });
    if (running >= maxConcurrent) return json(res, 503, { error: 'Busy right now. Try again in a moment.' });
    running++;
    try {
      return json(res, 200, await audit(url));
    } catch (e) {
      if (e instanceof BlockedError) return json(res, 400, { error: e.message });
      if (e instanceof FetchError) return json(res, 422, { error: e.message });
      console.error(e);
      return json(res, 500, { error: 'The audit failed. Try again.' });
    } finally { running--; }
  }

  async function asset(req: IncomingMessage, res: ServerResponse, pathname: string) {
    if (req.method !== 'GET' && req.method !== 'HEAD') return json(res, 405, { error: 'Method not allowed.' });
    let file: string;
    try { file = resolve(dist, `.${pathname === '/' ? '/index.html' : decodeURIComponent(pathname)}`); } catch { return json(res, 400, { error: 'Bad path.' }); }
    if (!file.startsWith(dist + sep) || file.includes('\0')) return json(res, 400, { error: 'Bad path.' });
    try {
      const data = await readFile(file);
      res.writeHead(200, { 'content-type': TYPES[extname(file)] ?? 'application/octet-stream', 'cache-control': pathname.startsWith('/assets/') ? 'public, max-age=31536000, immutable' : 'no-cache' });
      res.end(req.method === 'HEAD' ? undefined : data);
    } catch { json(res, 404, { error: 'Not found.' }); }
  }

  const server = createServer((req, res) => {
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.setHeader(k, v);
    const pathname = (req.url ?? '/').split('?')[0] ?? '/';
    const work = pathname === '/api/scan' ? scan(req, res) : asset(req, res, pathname);
    work.catch((e) => { console.error(e); if (!res.headersSent) json(res, 500, { error: 'Something went wrong.' }); else res.destroy(); });
  });
  server.requestTimeout = 10_000;
  return server;
}

function json(res: ServerResponse, status: number, body: unknown, extra: Record<string, string> = {}) {
  res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', ...extra });
  res.end(JSON.stringify(body));
}

async function readBody(req: IncomingMessage, max: number) {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req as AsyncIterable<Buffer>) {
    size += chunk.length;
    if (size > max) throw new Error('Body too large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString('utf8');
}
