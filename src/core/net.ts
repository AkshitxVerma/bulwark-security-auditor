// SSRF-hardened HTTP client. Every URL here comes from a stranger, so:
//  1. only http/https on ports 80/443, without credentials;
//  2. every address the name resolves to must be public;
//  3. the socket connects to the address that was checked (no DNS rebinding);
//  4. each redirect goes through the same checks;
//  5. time and size are capped.
import { lookup as dnsLookup } from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import { BlockList, isIP, type LookupFunction } from 'node:net';
import type { TLSSocket } from 'node:tls';
import type { Page, TlsInfo } from './types.ts';

export class BlockedError extends Error {}
export class FetchError extends Error {}

const BLOCKED_V4 = new BlockList();
for (const [net, bits] of [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16],
  ['198.18.0.0', 15], ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]
] as const) BLOCKED_V4.addSubnet(net, bits, 'ipv4');

// IPv6 is default-deny: only global unicast (2000::/3), minus ranges that can wrap or tunnel other addresses.
const GLOBAL_V6 = new BlockList();
GLOBAL_V6.addSubnet('2000::', 3, 'ipv6');
const BLOCKED_V6 = new BlockList();
for (const [net, bits] of [['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20]] as const) {
  BLOCKED_V6.addSubnet(net, bits, 'ipv6');
}

export function isPublicAddress(ip: string): boolean {
  const family = isIP(ip);
  if (family === 4) return !BLOCKED_V4.check(ip, 'ipv4');
  if (family === 6) return GLOBAL_V6.check(ip, 'ipv6') && !BLOCKED_V6.check(ip, 'ipv6');
  return false;
}

export interface FetchOptions {
  timeoutMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
  /** Tests only: lets the client reach local fixture servers. Never set from user input. */
  allowPrivate?: boolean;
  /** Injectable for tests. */
  resolve?: (host: string) => Promise<{ address: string; family: number }[]>;
}

export function parseTarget(input: string): URL {
  const raw = input.trim();
  if (!raw || raw.length > 2048) throw new BlockedError('Enter a website address.');
  let url: URL;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`);
  } catch {
    throw new BlockedError('That is not a valid website address.');
  }
  url.hash = '';
  return url;
}

function assertUrlAllowed(url: URL, allowPrivate: boolean) {
  if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new BlockedError('Only http and https addresses can be audited.');
  if (url.username || url.password) throw new BlockedError('Remove the username and password from the address.');
  // URL drops default ports, so anything left is non-standard.
  if (url.port && !allowPrivate) throw new BlockedError('Only the standard web ports can be audited.');
}

async function resolvePublic(url: URL, opts: FetchOptions) {
  const host = url.hostname.replace(/^\[|\]$/g, '');
  const literal = isIP(host);
  let addresses: { address: string; family: number }[];
  if (literal) addresses = [{ address: host, family: literal }];
  else {
    try {
      addresses = await (opts.resolve ?? ((h) => dnsLookup(h, { all: true })))(host);
    } catch {
      throw new FetchError('The domain name could not be found.');
    }
  }
  const first = addresses[0];
  if (!first) throw new FetchError('The domain name could not be found.');
  // One private answer is enough to refuse: a mixed reply is how rebinding attacks look.
  if (!opts.allowPrivate && !addresses.every((a) => isPublicAddress(a.address))) {
    throw new BlockedError('That address is not on the public internet.');
  }
  return first;
}

function withDeadline<T>(work: Promise<T>, ms: number): Promise<T> {
  let timer: NodeJS.Timeout;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new FetchError('The site took too long to respond.')), ms);
  });
  return Promise.race([work, deadline]).finally(() => clearTimeout(timer));
}

async function requestOnce(url: URL, opts: FetchOptions): Promise<Omit<Page, 'redirects'>> {
  const timeoutMs = opts.timeoutMs ?? 10_000;
  const maxBytes = opts.maxBytes ?? 512 * 1024;
  const pinned = await withDeadline(resolvePublic(url, opts), timeoutMs);
  const lookup: LookupFunction = (_host, options, callback) => {
    if (options.all) (callback as unknown as (e: null, a: typeof pinned[]) => void)(null, [pinned]);
    else callback(null, pinned.address, pinned.family);
  };

  return new Promise((resolve, reject) => {
    const client = url.protocol === 'https:' ? https : http;
    const req = client.request(url, {
      method: 'GET',
      agent: false,
      lookup,
      headers: { 'user-agent': 'Bulwark-Security-Auditor/1.0', accept: 'text/html,*/*;q=0.5', 'accept-encoding': 'identity' }
    });
    const timer = setTimeout(() => req.destroy(new FetchError('The site took too long to respond.')), timeoutMs);
    const fail = (e: Error) => { clearTimeout(timer); reject(e); };
    req.on('error', (e: NodeJS.ErrnoException) => fail(e instanceof FetchError ? e : new FetchError(describe(e))));
    req.on('response', (res) => {
      let tls: TlsInfo | undefined;
      if (url.protocol === 'https:') {
        const socket = res.socket as TLSSocket;
        const cert = socket.getPeerCertificate();
        const org = cert.issuer?.O ?? cert.issuer?.CN ?? 'unknown';
        tls = { protocol: socket.getProtocol() ?? 'unknown', validTo: cert.valid_to ?? '', issuer: Array.isArray(org) ? org.join(', ') : org };
      }
      const chunks: Buffer[] = [];
      let size = 0;
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        const readable = !res.headers['content-encoding'] && /text|html|xml|json/i.test(res.headers['content-type'] ?? 'text');
        const body = readable ? Buffer.concat(chunks).subarray(0, maxBytes).toString('utf8') : '';
        resolve({ url: url.href, status: res.statusCode ?? 0, headers: res.headers, body, ...(tls && { tls }) });
      };
      res.on('data', (c: Buffer) => {
        chunks.push(c);
        size += c.length;
        if (size >= maxBytes) { done(); req.destroy(); }
      });
      res.on('end', done);
      res.on('error', (e) => { if (!settled) fail(new FetchError(describe(e))); });
    });
    req.end();
  });
}

function describe(e: NodeJS.ErrnoException): string {
  const code = e.code ?? '';
  if (code === 'CERT_HAS_EXPIRED') return 'The TLS certificate has expired.';
  if (code === 'ERR_TLS_CERT_ALTNAME_INVALID') return 'The TLS certificate is for a different domain.';
  if (/SELF_SIGNED|UNABLE_TO_|CERT_/.test(code)) return 'The TLS certificate is not trusted.';
  if (code === 'ECONNREFUSED') return 'The connection was refused.';
  return 'The site could not be reached.';
}

export async function safeFetch(start: URL, opts: FetchOptions = {}): Promise<Page> {
  let url = start;
  const redirects: string[] = [];
  for (;;) {
    assertUrlAllowed(url, opts.allowPrivate ?? false);
    const page = await requestOnce(url, opts);
    const location = page.headers.location;
    if (![301, 302, 303, 307, 308].includes(page.status) || typeof location !== 'string') return { ...page, redirects };
    if (redirects.length >= (opts.maxRedirects ?? 5)) throw new FetchError('The site redirects too many times.');
    try { url = new URL(location, url); } catch { throw new FetchError('The site sent an invalid redirect.'); }
    redirects.push(url.href);
  }
}
