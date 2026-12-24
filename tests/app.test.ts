import type { Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import { createApp, type AppOptions } from '../src/app.ts';
import type { Report } from '../src/core/types.ts';

const report: Report = { target: 'https://example.com/', finalUrl: 'https://example.com/', scannedAt: '', score: 100, grade: 'A', findings: [] };
let server: Server | undefined;
async function start(options: AppOptions = {}) {
  server = createApp({ audit: async () => report, dist: 'tests', ...options });
  await new Promise<void>((r) => server!.listen(0, '127.0.0.1', r));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}
afterEach(() => { server?.closeAllConnections(); server?.close(); });
const scan = (base: string, body: string, headers: Record<string, string> = {}) =>
  fetch(`${base}/api/scan`, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body });
const ok = JSON.stringify({ url: 'example.com' });

describe('API', () => {
  it('returns a report with strict headers', async () => {
    const res = await scan(await start(), ok);
    expect(res.status).toBe(200);
    expect(res.headers.get('content-security-policy')).toContain("default-src 'none'");
    expect(await res.json()).toEqual(report);
  });
  it.each([['{', 400], ['null', 400], ['{}', 400], ['{"url":5}', 400], [JSON.stringify({ url: 'a'.repeat(5000) }), 400]])('rejects a bad body', async (body, status) => {
    expect((await scan(await start(), body)).status).toBe(status);
  });
  it('refuses form posts, so other sites cannot trigger audits', async () => expect((await scan(await start(), ok, { 'content-type': 'text/plain' })).status).toBe(415));
  it('refuses GET', async () => expect((await fetch(`${await start()}/api/scan`)).status).toBe(405));
  it('blocks internal targets with the real engine', async () => {
    const base = await start({ audit: undefined });
    const res = await scan(base, JSON.stringify({ url: 'http://169.254.169.254/' }));
    expect(res.status).toBe(400);
  });
  it('limits each visitor and ignores a spoofed X-Real-IP by default', async () => {
    const base = await start({ limit: 2 });
    const codes = [];
    for (const ip of ['1.1.1.1', '2.2.2.2', '3.3.3.3']) codes.push((await scan(base, ok, { 'x-real-ip': ip })).status);
    expect(codes).toEqual([200, 200, 429]);
  });
  it('limits how many audits run at once', async () => {
    let release = () => {};
    const gate = new Promise<void>((r) => { release = r; });
    const base = await start({ maxConcurrent: 1, audit: async () => { await gate; return report; } });
    const first = scan(base, ok);
    await new Promise((r) => setTimeout(r, 50));
    expect((await scan(base, ok)).status).toBe(503);
    release();
    expect((await first).status).toBe(200);
  });
  it('hides internal errors', async () => {
    const res = await scan(await start({ audit: async () => { throw new Error('secret path /srv'); } }), ok);
    expect(res.status).toBe(500);
    expect(await res.text()).not.toContain('secret');
  });
});

it.each(['/..%2fpackage.json', '/%2e%2e%2fpackage.json', '/%00', '/%'])('does not serve files outside the site: %s', async (path) => {
  expect((await fetch(`${await start()}${path}`)).status).toBe(400);
});
