// Content-Security-Policy analysis. When a site sends several policies the browser enforces all of them,
// so a weakness only counts if every policy has it.
type Policy = Map<string, string[]>;

export function parsePolicies(header: string): Policy[] {
  return header.split(',').map((policy) => {
    const map: Policy = new Map();
    for (const part of policy.split(';')) {
      const [name, ...values] = part.trim().split(/\s+/);
      // The first copy of a directive wins, as in browsers.
      if (name && !map.has(name.toLowerCase())) map.set(name.toLowerCase(), values.map((v) => v.toLowerCase()));
    }
    return map;
  }).filter((p) => p.size > 0);
}

const RULES: [message: string, weak: (p: Policy) => boolean][] = [
  ['no script-src or default-src, so scripts are unrestricted', (p) => !scripts(p)],
  ["'unsafe-inline' lets injected inline scripts run", (p) => {
    const s = scripts(p);
    return !!s?.includes("'unsafe-inline'") && !s.some((v) => /^'(nonce-|sha(256|384|512)-)/.test(v)) && !s.includes("'strict-dynamic'");
  }],
  ["'unsafe-eval' lets strings run as code", (p) => !!scripts(p)?.includes("'unsafe-eval'")],
  ['scripts are allowed from any host', (p) => {
    const s = scripts(p);
    return !!s && !s.includes("'strict-dynamic'") && s.some((v) => ['*', 'http:', 'https:', 'data:', 'http://*', 'https://*'].includes(v));
  }],
  ['object-src does not block plugins', (p) => !(p.get('object-src') ?? p.get('default-src'))?.includes("'none'")],
  ['base-uri is missing, so an injected <base> tag can redirect relative scripts', (p) => !p.has('base-uri')]
];

function scripts(p: Policy) { return p.get('script-src') ?? p.get('default-src'); }

export function cspWeaknesses(header: string): string[] {
  const policies = parsePolicies(header);
  return RULES.filter(([, weak]) => policies.every(weak)).map(([message]) => message);
}

/** True when frame-ancestors limits who can embed the page. */
export function limitsFraming(header: string): boolean {
  return parsePolicies(header).some((p) => {
    const v = p.get('frame-ancestors');
    return !!v && !v.some((s) => ['*', 'http:', 'https:'].includes(s));
  });
}
