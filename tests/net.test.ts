import { createServer, type RequestListener, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { BlockedError, isPublicAddress, parseTarget, safeFetch } from '../src/core/net.ts';

const servers: Server[] = [];
async function serve(handler: RequestListener) {
  const s = createServer(handler);
  servers.push(s);
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  return (s.address() as AddressInfo).port;
}
afterEach(() => { for (const s of servers.splice(0)) { s.closeAllConnections(); s.close(); } });

describe('address filter', () => {
  it.each(['127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.1', '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1', '255.255.255.255',
    '::1', '::', 'fe80::1', 'fd00::1', 'ff02::1', '::ffff:127.0.0.1', '::ffff:8.8.8.8', '64:ff9b::7f00:1', '2002:7f00:1::', '2001::1', '2001:db8::1', 'nonsense'])('blocks %s', (ip) => {
    expect(isPublicAddress(ip)).toBe(false);
  });
  it.each(['8.8.8.8', '1.1.1.1', '172.32.0.1', '100.128.0.1', '2606:4700:4700::1111', '2a00:1450:4001::1'])('allows %s', (ip) => {
    expect(isPublicAddress(ip)).toBe(true);
  });
});

describe('SSRF defence', () => {
  it.each(['http://127.0.0.1/', 'http://2130706433/', 'http://0x7f.1/', 'http://0177.0.0.1/', 'http://127.1/', 'http://[::1]/', 'http://[::ffff:127.0.0.1]/', 'http://169.254.169.254/latest/meta-data/',
    'http://localhost/', 'file:///etc/passwd', 'gopher://example.com/', 'http://user:pass@example.com/', 'http://example.com:22/'])('refuses %s', async (u) => {
    await expect(safeFetch(parseTarget(u))).rejects.toBeInstanceOf(BlockedError);
  });

  it('refuses a public name that resolves to a private address', async () => {
    await expect(safeFetch(new URL('http://evil.example/'), { resolve: async () => [{ address: '10.0.0.5', family: 4 }] })).rejects.toBeInstanceOf(BlockedError);
  });

  it('refuses when only one of several addresses is private', async () => {
    const resolve = async () => [{ address: '8.8.8.8', family: 4 }, { address: '127.0.0.1', family: 4 }];
    await expect(safeFetch(new URL('http://evil.example/'), { resolve })).rejects.toBeInstanceOf(BlockedError);
  });

  it('connects to the address it checked, resolving only once', async () => {
    const port = await serve((req, res) => res.end(`host=${req.headers.host}`));
    const resolve = vi.fn(async () => [{ address: '127.0.0.1', family: 4 }]);
    const page = await safeFetch(new URL(`http://pinned.invalid:${port}/`), { allowPrivate: true, resolve });
    expect(page.body).toBe(`host=pinned.invalid:${port}`);
    expect(resolve).toHaveBeenCalledTimes(1);
  });

  it.each(['file:///etc/passwd', 'http://user:pw@example.com/'])('checks redirect targets too: %s', async (location) => {
    const port = await serve((_q, res) => res.writeHead(302, { location }).end());
    await expect(safeFetch(new URL(`http://127.0.0.1:${port}/`), { allowPrivate: true })).rejects.toBeInstanceOf(BlockedError);
  });
});

describe('limits', () => {
  it('stops redirect loops', async () => {
    const port = await serve((_q, res) => res.writeHead(302, { location: '/again' }).end());
    await expect(safeFetch(new URL(`http://127.0.0.1:${port}/`), { allowPrivate: true })).rejects.toThrow('redirects too many times');
  });
  it('caps an endless body', async () => {
    const port = await serve((_q, res) => { const t = setInterval(() => res.write('x'.repeat(1000)), 1); res.on('close', () => clearInterval(t)); });
    const page = await safeFetch(new URL(`http://127.0.0.1:${port}/`), { allowPrivate: true, maxBytes: 5000 });
    expect(page.body).toHaveLength(5000);
  });
  it('times out on a server that drips data', async () => {
    const port = await serve((_q, res) => { const t = setInterval(() => res.write('x'), 20); res.on('close', () => clearInterval(t)); });
    await expect(safeFetch(new URL(`http://127.0.0.1:${port}/`), { allowPrivate: true, timeoutMs: 200 })).rejects.toThrow();
  });
  it('times out on slow DNS', async () => {
    await expect(safeFetch(new URL('http://slow.example/'), { timeoutMs: 50, resolve: () => new Promise(() => {}) })).rejects.toThrow('too long');
  });
});
