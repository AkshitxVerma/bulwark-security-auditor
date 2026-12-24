import { cspWeaknesses, limitsFraming } from './csp.ts';
import type { Evidence, Finding, Page, Severity } from './types.ts';

const MDN = 'https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/';

const header = (page: Page, name: string) => {
  const v = page.headers[name];
  return Array.isArray(v) ? v.join(', ') : v ?? '';
};
const clip = (s: string, n = 160) => (s.length > n ? `${s.slice(0, n)}…` : s);

type Info = Pick<Finding, 'id' | 'title' | 'why' | 'fix' | 'reference'>;
const pass = (i: Info, evidence: string): Finding => ({ ...i, status: 'pass', severity: 'info', evidence });
const fail = (i: Info, severity: Severity, evidence: string): Finding => ({ ...i, status: 'fail', severity, evidence });
const note = (i: Info, evidence: string): Finding => ({ ...i, status: 'info', severity: 'info', evidence });

export function runChecks(e: Evidence): Finding[] {
  const page = 'error' in e.https ? null : e.https;
  const out: Finding[] = [checkHttps(e), checkRedirect(e)];
  if (!page) return out;
  out.push(checkCertificate(page, e.now), checkHsts(page), checkCsp(page), checkFraming(page), checkNosniff(page),
    checkReferrer(page), checkCors(page), checkCookies(page), checkMixedContent(page), checkIntegrity(page),
    checkVersions(page), checkPermissions(page), checkSecurityTxt(e));
  return out;
}

function checkHttps(e: Evidence): Finding {
  const i: Info = {
    id: 'https', title: 'HTTPS connection',
    why: 'Without working HTTPS, anyone on the network path can read or change traffic, including passwords.',
    fix: 'Install a trusted certificate, for example with certbot:\nsudo certbot --nginx -d example.com',
    reference: 'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'
  };
  if ('error' in e.https) return fail(i, 'critical', e.https.error);
  if (!e.https.url.startsWith('https:')) return fail(i, 'critical', `HTTPS redirects to an unencrypted page: ${clip(e.https.url)}`);
  return pass(i, `HTTP ${e.https.status} over ${e.https.tls?.protocol ?? 'TLS'}`);
}

function checkRedirect(e: Evidence): Finding {
  const i: Info = {
    id: 'http-redirect', title: 'Redirect from HTTP to HTTPS',
    why: 'Visitors who type the address without https:// stay on an unencrypted page.',
    fix: 'nginx:\nserver {\n  listen 80;\n  server_name example.com;\n  return 301 https://$host$request_uri;\n}',
    reference: 'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html'
  };
  if ('error' in e.http) return note(i, `Port 80 did not give a usable response. ${e.http.error}`);
  return e.http.url.startsWith('https:') ? pass(i, `Redirects to ${clip(e.http.url)}`) : fail(i, 'high', 'The page is served over plain HTTP.');
}

function checkCertificate(p: Page, now: Date): Finding {
  const i: Info = {
    id: 'certificate', title: 'Certificate expiry',
    why: 'When a certificate expires, browsers block the site with a full-page warning.',
    fix: 'Check that automatic renewal works:\nsudo certbot renew --dry-run',
    reference: 'https://letsencrypt.org/docs/'
  };
  const expiry = Date.parse(p.tls?.validTo ?? '');
  if (Number.isNaN(expiry)) return note(i, 'No certificate dates were available.');
  const days = Math.floor((expiry - now.getTime()) / 86_400_000);
  const text = `${days} days left, issued by ${p.tls?.issuer}`;
  return days < 14 ? fail(i, 'medium', text) : pass(i, text);
}

function checkHsts(p: Page): Finding {
  const i: Info = {
    id: 'hsts', title: 'HTTPS on return visits (HSTS)',
    why: 'Without HSTS, an attacker on the network can downgrade a returning visitor to HTTP.',
    fix: 'nginx, once every page works over HTTPS:\nadd_header Strict-Transport-Security "max-age=31536000" always;',
    reference: `${MDN}Strict-Transport-Security`
  };
  const v = header(p, 'strict-transport-security');
  if (!v) return fail(i, 'medium', 'Header not sent.');
  const age = Number(/max-age\s*=\s*"?(\d+)/i.exec(v)?.[1] ?? 0);
  return age < 15_552_000 ? fail(i, 'low', `max-age is under 180 days: ${clip(v)}`) : pass(i, clip(v));
}

function checkCsp(p: Page): Finding {
  const i: Info = {
    id: 'csp', title: 'Content Security Policy',
    why: 'A strong policy is the main safety net if someone finds a cross-site scripting hole.',
    fix: "Start in report-only mode, fix what it reports, then enforce:\nadd_header Content-Security-Policy-Report-Only \"default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'\" always;",
    reference: 'https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html'
  };
  const sent = header(p, 'content-security-policy');
  const meta = tags(p.body, 'meta').filter((t) => attr(t, 'http-equiv')?.toLowerCase() === 'content-security-policy').map((t) => attr(t, 'content') ?? '');
  const v = [sent, ...meta].filter(Boolean).join(', ');
  if (!v) {
    const reportOnly = header(p, 'content-security-policy-report-only');
    return fail(i, 'medium', reportOnly ? 'Policy is report-only, so nothing is blocked yet.' : 'No policy sent.');
  }
  const weak = cspWeaknesses(v);
  if (!weak.length) return pass(i, clip(v));
  const serious = weak.some((w) => /unrestricted|unsafe-inline|any host/.test(w));
  return fail(i, serious ? 'medium' : 'low', `Weaknesses: ${weak.join('; ')}.`);
}

function checkFraming(p: Page): Finding {
  const i: Info = {
    id: 'framing', title: 'Clickjacking protection',
    why: 'A hostile site can load yours in an invisible frame and trick people into clicking buttons (clickjacking).',
    fix: "nginx:\nadd_header Content-Security-Policy \"frame-ancestors 'self'\" always;\n\nIf you already send a policy, add frame-ancestors to it instead.",
    reference: 'https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html'
  };
  if (limitsFraming(header(p, 'content-security-policy'))) return pass(i, 'frame-ancestors is set.');
  const xfo = header(p, 'x-frame-options');
  return /^\s*(deny|sameorigin)\s*$/i.test(xfo) ? pass(i, `X-Frame-Options: ${xfo}`) : fail(i, 'medium', xfo ? `Unusable X-Frame-Options: ${clip(xfo)}` : 'No framing protection sent.');
}

function checkNosniff(p: Page): Finding {
  const i: Info = {
    id: 'nosniff', title: 'File type guessing',
    why: 'Browsers may otherwise run an uploaded file as a script, whatever type the server declared.',
    fix: 'nginx:\nadd_header X-Content-Type-Options nosniff always;', reference: `${MDN}X-Content-Type-Options`
  };
  const v = header(p, 'x-content-type-options');
  return v.trim().toLowerCase() === 'nosniff' ? pass(i, 'nosniff') : fail(i, 'low', v ? `Unexpected value: ${clip(v)}` : 'Header not sent.');
}

function checkReferrer(p: Page): Finding {
  const i: Info = {
    id: 'referrer', title: 'Referrer privacy',
    why: 'Addresses can hold private details such as reset tokens, which unsafe policies send to other sites.',
    fix: 'nginx:\nadd_header Referrer-Policy strict-origin-when-cross-origin always;', reference: `${MDN}Referrer-Policy`
  };
  const v = header(p, 'referrer-policy').toLowerCase();
  if (!v) return note(i, 'Not set. Modern browsers use a safe default.');
  // Browsers use the last value they recognise.
  const last = v.split(',').map((s) => s.trim()).filter(Boolean).pop() ?? '';
  return ['unsafe-url', 'no-referrer-when-downgrade'].includes(last) ? fail(i, 'low', clip(v)) : pass(i, clip(v));
}

function checkCors(p: Page): Finding {
  const i: Info = {
    id: 'cors', title: 'Cross-origin access (CORS)',
    why: 'A loose policy can let any website read responses meant for your own pages.',
    fix: 'Return Access-Control-Allow-Origin only for origins on an exact allow-list.', reference: `${MDN}Access-Control-Allow-Origin`
  };
  const v = header(p, 'access-control-allow-origin').trim();
  if (!v) return pass(i, 'No cross-origin access granted on this page.');
  if (v === 'null') return fail(i, 'medium', 'Allows the "null" origin, which any sandboxed page can use.');
  return v === '*' ? note(i, 'Any site can read this page. That is fine only if it is fully public.') : pass(i, `Allowed origin: ${clip(v)}`);
}

function checkCookies(p: Page): Finding {
  const i: Info = {
    id: 'cookies', title: 'Cookie protection',
    why: 'Unprotected session cookies can be stolen by injected scripts or sent over plain HTTP.',
    fix: 'Set-Cookie: session=…; Secure; HttpOnly; SameSite=Lax; Path=/',
    reference: 'https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html'
  };
  const raw = p.headers['set-cookie'];
  const cookies = Array.isArray(raw) ? raw : raw ? [raw] : [];
  if (!cookies.length) return pass(i, 'No cookies set on this page.');
  const problems: string[] = [];
  let severity: Severity = 'low';
  for (const c of cookies) {
    const [pair = '', ...rest] = c.split(';');
    const name = pair.split('=')[0]?.trim() ?? '';
    const flags = rest.map((r) => r.trim().toLowerCase());
    const missing = [
      !flags.includes('secure') && 'Secure', !flags.includes('httponly') && 'HttpOnly',
      !flags.some((f) => f.startsWith('samesite=')) && 'SameSite'
    ].filter((m): m is string => !!m);
    if (!missing.length) continue;
    // Values are never reported: they may be live session tokens.
    problems.push(`${clip(name, 40)} lacks ${missing.join(', ')}`);
    if (/sess|sid|auth|token|jwt/i.test(name) && !/csrf|xsrf/i.test(name) && missing.some((m) => m !== 'SameSite')) severity = 'high';
  }
  return problems.length ? fail(i, severity, clip(problems.join('; '), 300)) : pass(i, `${cookies.length} checked.`);
}

function checkMixedContent(p: Page): Finding {
  const i: Info = {
    id: 'mixed-content', title: 'Mixed content',
    why: 'Files loaded over HTTP can be swapped in transit, and browsers block many of them.',
    fix: 'Change http:// to https:// in script, style, image and frame addresses.',
    reference: 'https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content'
  };
  const active = [...sources(p.body, 'script', 'src'), ...sources(p.body, 'iframe', 'src'), ...stylesheets(p.body).map((t) => attr(t, 'href') ?? '')].filter(isHttp);
  const passive = sources(p.body, 'img', 'src').filter(isHttp);
  if (active.length) return fail(i, 'high', `${active.length} active: ${clip(active[0] ?? '')}`);
  return passive.length ? fail(i, 'low', `${passive.length} images: ${clip(passive[0] ?? '')}`) : pass(i, 'None found in the page source.');
}

function checkIntegrity(p: Page): Finding {
  const i: Info = {
    id: 'sri', title: 'Third-party script integrity',
    why: 'If a third-party host is hacked, unpinned scripts run the attacker’s code on your site.',
    fix: 'Host the script yourself, or pin a fixed version:\n<script src="…" integrity="sha384-…" crossorigin="anonymous"></script>',
    reference: 'https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity'
  };
  const own = new URL(p.url).host;
  const external = tags(p.body, 'script').filter((t) => {
    try { const s = attr(t, 'src'); return !!s && new URL(s, p.url).host !== own; } catch { return false; }
  });
  if (!external.length) return pass(i, 'No third-party scripts in the page source.');
  const unpinned = external.filter((t) => !attr(t, 'integrity'));
  if (!unpinned.length) return pass(i, `${external.length} pinned.`);
  const hosts = [...new Set(unpinned.map((t) => new URL(attr(t, 'src') ?? '', p.url).host))];
  return fail(i, 'low', `${unpinned.length} unpinned, from ${clip(hosts.join(', '))}`);
}

function checkVersions(p: Page): Finding {
  const i: Info = {
    id: 'versions', title: 'Software version exposure',
    why: 'Exact versions help attackers match your server to known vulnerabilities. Hiding them does not replace updating.',
    fix: 'nginx:\nserver_tokens off;\n\nExpress:\napp.disable("x-powered-by");',
    reference: 'https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html'
  };
  const leaks = ['server', 'x-powered-by', 'x-aspnet-version'].map((h) => [h, header(p, h)] as const)
    .filter(([h, v]) => v && (/\d+\.\d+/.test(v) || h !== 'server')).map(([h, v]) => `${h}: ${v}`);
  return leaks.length ? fail(i, 'low', clip(leaks.join('; '))) : pass(i, 'No version numbers in headers.');
}

function checkPermissions(p: Page): Finding {
  const i: Info = {
    id: 'permissions', title: 'Device feature permissions',
    why: 'Limits what injected code or embedded frames can ask for, such as the camera or location.',
    fix: 'nginx:\nadd_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;', reference: `${MDN}Permissions-Policy`
  };
  const v = header(p, 'permissions-policy');
  return v ? pass(i, clip(v)) : note(i, 'Not set. Optional hardening.');
}

function checkSecurityTxt(e: Evidence): Finding {
  const i: Info = {
    id: 'security-txt', title: 'Security contact file',
    why: 'A security.txt file tells people who find a hole how to reach you privately.',
    fix: 'Serve /.well-known/security.txt:\nContact: mailto:security@example.com\nExpires: 2027-12-31T00:00:00Z', reference: 'https://securitytxt.org/'
  };
  return e.securityTxt ? pass(i, 'security.txt found.') : note(i, 'No security.txt. Optional but recommended.');
}

// Small tag reader for the page source. It does not run JavaScript, so tags added later are not seen.
function tags(html: string, name: string): string[] {
  return html.replace(/<!--[\s\S]*?-->/g, '').match(new RegExp(`<${name}\\b(?:[^>"']|"[^"]*"|'[^']*')*>`, 'gi')) ?? [];
}
function attr(tag: string, name: string): string | undefined {
  const m = new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i').exec(tag);
  return m ? (m[1] ?? m[2] ?? m[3])?.trim() : undefined;
}
const sources = (html: string, tag: string, name: string) => tags(html, tag).map((t) => attr(t, name) ?? '');
const stylesheets = (html: string) => tags(html, 'link').filter((t) => /\bstylesheet\b/i.test(attr(t, 'rel') ?? ''));
const isHttp = (u: string) => /^http:\/\//i.test(u);
