#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { audit } from './core/audit.ts';
import { toMarkdown } from './core/markdown.ts';
import { BlockedError, FetchError } from './core/net.ts';

const HELP = `Usage: bulwark <site> [--json | --markdown] [--fail-under <0-100>]

Exit codes: 0 ok, 1 score below --fail-under, 2 could not audit.
Only audit sites you own or have permission to check.`;

function fatal(message: string): never {
  console.error(message);
  process.exit(2);
}

let args;
try {
  args = parseArgs({
    allowPositionals: true,
    options: { json: { type: 'boolean' }, markdown: { type: 'boolean' }, 'fail-under': { type: 'string' }, help: { type: 'boolean', short: 'h' } }
  });
} catch (e) { fatal(`${(e as Error).message}\n\n${HELP}`); }

const { values, positionals } = args;
if (values.help) { console.log(HELP); process.exit(0); }
const site = positionals[0] ?? fatal(HELP);
const minimum = values['fail-under'] === undefined ? 0 : Number(values['fail-under']);
if (!(minimum >= 0 && minimum <= 100)) fatal('--fail-under must be a number from 0 to 100.');

// Evidence is remote text: strip control characters so a site cannot send terminal escape codes.
const clean = (s: string) => s.replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ');

try {
  const r = await audit(site);
  if (values.json) console.log(JSON.stringify(r, null, 2));
  else if (values.markdown) console.log(toMarkdown(r));
  else {
    console.log(`\n${clean(r.finalUrl)}\nGrade ${r.grade}  ${r.score}/100\n`);
    for (const f of r.findings) {
      const label = f.status === 'fail' ? f.severity.toUpperCase() : f.status;
      console.log(`${label.padEnd(9)} ${f.title}\n          ${clean(f.evidence)}`);
    }
    console.log('');
  }
  process.exitCode = r.score < minimum ? 1 : 0;
} catch (e) {
  if (e instanceof BlockedError || e instanceof FetchError) fatal(e.message);
  throw e;
}
