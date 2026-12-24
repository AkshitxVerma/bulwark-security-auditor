import type { Report } from './types.ts';

// Evidence comes from the audited site, so it goes in a code span where Markdown and HTML are inert.
const code = (s: string) => `\`${s.replace(/`/g, "'").replace(/\s+/g, ' ')}\``;

export function toMarkdown(r: Report): string {
  const failed = r.findings.filter((f) => f.status === 'fail');
  const rest = r.findings.filter((f) => f.status !== 'fail');
  return [
    '# Security audit', '', `- **Site:** ${code(r.finalUrl)}`, `- **Date:** ${r.scannedAt}`, `- **Grade:** ${r.grade} (${r.score}/100)`, '',
    `## To fix (${failed.length})`, '',
    ...failed.flatMap((f) => [`### ${f.title}: failed (${f.severity})`, '', `Found: ${code(f.evidence)}`, '', f.why, '', '```', f.fix, '```', '', `Reference: ${f.reference}`, '']),
    '## Passed and notes', '', ...rest.map((f) => `- ${f.status === 'pass' ? 'Pass' : 'Note'}: ${f.title}. ${code(f.evidence)}`), '',
    '_Passive check of one page. A good grade does not prove a site is secure._', ''
  ].join('\n');
}
