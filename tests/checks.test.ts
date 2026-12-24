import { describe, expect, it } from 'vitest';
import { scoreFindings } from '../src/core/audit.ts';
import { runChecks } from '../src/core/checks.ts';
import { cspWeaknesses, limitsFraming } from '../src/core/csp.ts';
import { toMarkdown } from '../src/core/markdown.ts';
import type { Evidence, Page } from '../src/core/types.ts';

const now = new Date('2026-12-24T00:00:00Z');
const STRONG = "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'";
const good: Page['headers'] = {
  'strict-transport-security': 'max-age=31536000', 'content-security-policy': STRONG, 'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer', 'permissions-policy': 'camera=()', server: 'nginx'
};
function evidence(headers: Page['headers'] = good, body = ''): Evidence {
  const https: Page = { url: 'https://example.com/', status: 200, headers, body, redirects: [], tls: { protocol: 'TLSv1.3', validTo: 'Mar 24 00:00:00 2027 GMT', issuer: 'Test CA' } };
  return { https, http: https, securityTxt: true, now };
}
const find = (id: string, e: Evidence) => runChecks(e).find((f) => f.id === id)!;

describe('whole audit', () => {
  it('gives a hardened page 100', () => expect(scoreFindings(runChecks(evidence()))).toEqual({ score: 100, grade: 'A' }));
  it('fails critically when HTTPS is broken', () => {
    const f = runChecks({ ...evidence(), https: { error: 'The TLS certificate has expired.' } });
    expect(f[0]).toMatchObject({ id: 'https', status: 'fail', severity: 'critical' });
    expect(scoreFindings(f).grade).toBe('F');
  });
  it('flags a page left on HTTP', () => {
    const e = evidence();
    expect(find('http-redirect', { ...e, http: { ...(e.https as Page), url: 'http://example.com/' } })).toMatchObject({ status: 'fail', severity: 'high' });
  });
});

describe('content security policy', () => {
  it('accepts a strong policy', () => expect(cspWeaknesses(STRONG)).toEqual([]));
  it('finds unsafe-inline, eval and wildcards', () => expect(cspWeaknesses("script-src * 'unsafe-inline' 'unsafe-eval'; object-src 'none'; base-uri 'self'")).toHaveLength(3));
  it('ignores unsafe-inline next to a nonce', () => expect(cspWeaknesses("script-src 'nonce-abc' 'unsafe-inline'; object-src 'none'; base-uri 'none'")).toEqual([]));
  it('ignores host fallbacks next to strict-dynamic', () => expect(cspWeaknesses("script-src 'nonce-abc' 'strict-dynamic' https: 'unsafe-inline'; object-src 'none'; base-uri 'none'")).toEqual([]));
  it('lets a strict second policy cover a loose first one', () => expect(cspWeaknesses(`default-src *, ${STRONG}`)).toEqual([]));
  it('uses the first copy of a repeated directive', () => expect(cspWeaknesses("script-src *; script-src 'self'; object-src 'none'; base-uri 'none'")).toHaveLength(1));
  it('does not accept frame-ancestors *', () => expect(limitsFraming('frame-ancestors *')).toBe(false));
  it('does not credit report-only', () => expect(find('csp', evidence({ 'content-security-policy-report-only': STRONG })).status).toBe('fail'));
  it('reads a policy from a meta tag', () => expect(find('csp', evidence({}, `<meta http-equiv="Content-Security-Policy" content="${STRONG}">`)).status).toBe('pass'));
  it('ignores frame-ancestors in a meta tag, as browsers do', () => expect(find('framing', evidence({}, `<meta http-equiv="Content-Security-Policy" content="${STRONG}">`)).status).toBe('fail'));
});

describe('cookies', () => {
  it('treats a bare session cookie as high and never reports its value', () => {
    const f = find('cookies', evidence({ 'set-cookie': ['sessionid=SECRETVALUE; Path=/'] }));
    expect(f).toMatchObject({ status: 'fail', severity: 'high' });
    expect(JSON.stringify(f)).not.toContain('SECRETVALUE');
  });
  it('treats a preference cookie as low', () => expect(find('cookies', evidence({ 'set-cookie': ['theme=dark'] })).severity).toBe('low'));
  it('passes a protected cookie', () => expect(find('cookies', evidence({ 'set-cookie': ['sid=1; Secure; HttpOnly; SameSite=Lax'] })).status).toBe('pass'));
});

describe('page source', () => {
  it('finds scripts over HTTP', () => expect(find('mixed-content', evidence(good, '<script src="http://cdn.test/a.js"></script>')).severity).toBe('high'));
  it('ignores commented-out tags and plain links', () => expect(find('mixed-content', evidence(good, '<!-- <script src="http://x.test/a.js"></script> --><a href="http://x.test">x</a><link rel="canonical" href="http://x.test">')).status).toBe('pass'));
  it('finds unpinned third-party scripts', () => expect(find('sri', evidence(good, '<script src="https://cdn.test/a.js"></script><script src="/own.js"></script>')).evidence).toBe('1 unpinned, from cdn.test'));
  it('accepts pinned scripts', () => expect(find('sri', evidence(good, "<script src='//cdn.test/a.js' integrity='sha384-x'></script>")).status).toBe('pass'));
  it('survives a malformed script address', () => expect(find('sri', evidence(good, '<script src="https://["></script>')).status).toBe('pass'));
});

describe('other headers', () => {
  it('flags an exact server version', () => expect(find('versions', evidence({ server: 'nginx/1.24.0' })).status).toBe('fail'));
  it('flags short HSTS', () => expect(find('hsts', evidence({ 'strict-transport-security': 'max-age=60' })).severity).toBe('low'));
  it('flags a certificate close to expiry', () => expect(find('certificate', { ...evidence(), now: new Date('2027-03-20T00:00:00Z') }).status).toBe('fail'));
  it('flags the null CORS origin', () => expect(find('cors', evidence({ 'access-control-allow-origin': 'null' })).status).toBe('fail'));
});

it('keeps hostile evidence inert in Markdown', () => {
  const findings = runChecks(evidence({ server: 'x/1.0 `<img src=x onerror=alert(1)>`' }));
  const md = toMarkdown({ target: '', finalUrl: 'https://example.com/', scannedAt: '', score: 0, grade: 'F', findings });
  expect(md).toContain("`server: x/1.0 '<img src=x onerror=alert(1)>'`");
});
