# Threat model

Bulwark accepts an address from an untrusted visitor, fetches it from the server, and shows untrusted content from that site.

| Threat | Defence | Test |
|---|---|---|
| Reading internal services or cloud metadata (SSRF) | Every resolved address must be public; IPv6 is default-deny | `net.test.ts`: address filter, SSRF defence |
| Disguised addresses (`2130706433`, `0x7f.1`, `[::ffff:127.0.0.1]`) | The URL parser normalises them before the check | `refuses %s` |
| DNS rebinding | Resolves once and pins the socket to the checked address | `connects to the address it checked` |
| Redirect to an internal address | Every hop is checked again | `checks redirect targets too` |
| Port scanning through the service | Standard ports only | `refuses http://example.com:22/` |
| Endless or slow responses | Size cap and total time limit, including DNS | `limits` |
| Script injection from site content | React escapes output; Bulwark's own CSP blocks inline scripts | `returns a report with strict headers` |
| Injection into exported reports or the terminal | Evidence sits in Markdown code spans; the CLI strips control characters | `keeps hostile evidence inert` (Markdown only) |
| Leaking session tokens | Cookie values are never reported | `never reports its value` |
| Another website triggering audits (CSRF) | JSON only, and CORS is never approved | `refuses form posts` |
| Using Bulwark to flood a site | Per-visitor and concurrency limits | `limits each visitor`, `limits how many audits run at once` |
| Reading files off the server | Paths must resolve inside the build folder | `does not serve files outside the site` |

## Known gaps

- A distributed attacker with many addresses can get past the per-visitor limit. Put a proxy or shared limiter in front for public use.
- With `TRUST_PROXY=1`, the proxy must overwrite `X-Real-IP`, or visitors can fake it.
- For defence in depth, also block outbound traffic to private ranges at the firewall.
