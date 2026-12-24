# Bulwark

A passive website security auditor. Enter an address and Bulwark checks 15 security settings, grades the page and gives the exact fix for each problem. It runs as a web app, a JSON API and a command-line tool that can fail a CI build.

**Stack:** TypeScript, Node.js (no runtime server dependencies), React, Vite, Vitest

## Why it was interesting to build

An auditor fetches addresses typed by strangers, which makes it a target for **server-side request forgery (SSRF)**: someone could ask it to read a cloud metadata service or an internal admin page. The fetcher in `src/core/net.ts` prevents this:

- allows only `http` and `https`, on standard ports, without credentials
- resolves the name and refuses it if **any** address is private, loopback, link-local or reserved (IPv6 is default-deny)
- connects to the exact address it checked, which defeats DNS rebinding
- repeats every check on each redirect
- caps time, response size and redirects

See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for each threat, its defence and the test that covers it.

## Run it

Needs Node.js 22.18 or newer.

```bash
npm install
npm run build
npm start          # http://127.0.0.1:4310
npm test
```

For development, run `npm start` and `npm run dev` in two terminals.

## Command line

```bash
node src/cli.ts example.com
node src/cli.ts example.com --markdown > report.md
node src/cli.ts example.com --fail-under 80   # exit code 1 if the score is lower
```

## What it checks

HTTPS, HTTP redirect, certificate expiry, HSTS, Content Security Policy strength, clickjacking, MIME sniffing, referrer policy, CORS, cookie flags, mixed content, third-party script integrity, version disclosure, Permissions-Policy and `security.txt`.

Scoring starts at 100. Each failure costs 60 (critical), 20 (high), 10 (medium) or 4 (low).

## How it is organised

| Path | Job |
|---|---|
| `src/core/net.ts` | SSRF-hardened HTTP client |
| `src/core/checks.ts`, `csp.ts` | Checks as pure functions, with no network access |
| `src/core/audit.ts` | Runs the requests and scores the result |
| `src/app.ts` | HTTP API, rate limits, security headers, static files |
| `src/cli.ts` | Command line |
| `web/` | React app |

## Limits

- Checks one page passively. It does not log in, submit forms, send attack payloads or guess paths.
- Reads the HTML as sent, so it misses tags that JavaScript adds later.
- Rate limits live in memory, so they reset on restart and apply to one process.
- A good grade does not prove a site is secure.

Only audit sites you own or have permission to check.
