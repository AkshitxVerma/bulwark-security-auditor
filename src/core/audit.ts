import { runChecks } from './checks.ts';
import { BlockedError, FetchError, parseTarget, safeFetch, type FetchOptions } from './net.ts';
import type { Finding, Page, Report, Severity } from './types.ts';

const COST: Record<Severity, number> = { critical: 60, high: 20, medium: 10, low: 4, info: 0 };
const ORDER: Severity[] = ['critical', 'high', 'medium', 'low', 'info'];

export function scoreFindings(findings: Finding[]) {
  const lost = findings.reduce((sum, f) => sum + (f.status === 'fail' ? COST[f.severity] : 0), 0);
  const score = Math.max(0, 100 - lost);
  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 65 ? 'C' : score >= 50 ? 'D' : 'F';
  return { score, grade };
}

/** Passive audit: at most three starting URLs, GET only, no payloads and no guessing of paths. */
export async function audit(input: string, opts: FetchOptions = {}): Promise<Report> {
  const target = parseTarget(input);
  const secure = new URL(target); secure.protocol = 'https:';
  const plain = new URL(target); plain.protocol = 'http:';

  const attempt = (url: URL): Promise<Page | { error: string }> => safeFetch(url, opts).catch((e: unknown) => {
    if (e instanceof FetchError) return { error: e.message };
    throw e; // BlockedError and bugs stop the audit.
  });

  const [https, http] = await Promise.all([attempt(secure), attempt(plain)]);
  if ('error' in https && 'error' in http) throw new FetchError(https.error);

  let securityTxt = false;
  if (!('error' in https)) {
    try {
      const page = await safeFetch(new URL('/.well-known/security.txt', https.url), { ...opts, maxBytes: 16_384 });
      securityTxt = page.status === 200 && /^contact:/im.test(page.body);
    } catch (e) {
      if (!(e instanceof FetchError || e instanceof BlockedError)) throw e;
    }
  }

  const now = new Date();
  const rank = (f: Finding) => (f.status === 'fail' ? ORDER.indexOf(f.severity) : f.status === 'info' ? 10 : 20);
  const findings = runChecks({ https, http, securityTxt, now }).sort((a, b) => rank(a) - rank(b));
  const reached = 'error' in https ? (http as Page) : https;
  return { target: target.href, finalUrl: reached.url, scannedAt: now.toISOString(), ...scoreFindings(findings), findings };
}
