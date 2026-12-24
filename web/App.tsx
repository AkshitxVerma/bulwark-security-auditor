import { useEffect, useRef, useState, type SubmitEvent } from 'react';
import { toMarkdown } from '../src/core/markdown.ts';
import type { Finding, Report } from '../src/core/types.ts';

type State = { kind: 'idle' } | { kind: 'loading' } | { kind: 'error'; message: string } | { kind: 'done'; report: Report };

export function App() {
  const [url, setUrl] = useState('');
  const [state, setState] = useState<State>({ kind: 'idle' });
  const result = useRef<HTMLElement>(null);

  useEffect(() => { if (state.kind === 'done') result.current?.focus(); }, [state]);

  async function submit(e: SubmitEvent<HTMLFormElement>) {
    e.preventDefault();
    setState({ kind: 'loading' });
    try {
      const res = await fetch('/api/scan', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ url }) });
      const data = await res.json() as Report | { error: string };
      setState('error' in data ? { kind: 'error', message: data.error } : { kind: 'done', report: data });
    } catch {
      setState({ kind: 'error', message: 'Bulwark could not be reached. Check that the server is running.' });
    }
  }

  return <>
    <header className="top">
      <div className="wrap">
        <p className="brand"><img src="/icon.svg" alt="" width="28" height="28" />Bulwark</p>
        <h1>Find the gaps in a website’s defences</h1>
        <p className="lede">Checks one page the way a browser sees it, then gives you the exact fix for each problem.</p>
        <form onSubmit={submit}>
          <label htmlFor="url">Website address</label>
          <div className="row">
            <input id="url" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="example.com" required maxLength={2048} autoComplete="url" autoCapitalize="none" spellCheck={false} inputMode="url" />
            <button disabled={state.kind === 'loading'}>{state.kind === 'loading' ? 'Checking…' : 'Audit site'}</button>
          </div>
          <p className="hint">Only audit sites you own or have permission to check.</p>
        </form>
        <p className="problem" role="alert">{state.kind === 'error' && state.message}</p>
      </div>
    </header>
    <main className="wrap" aria-busy={state.kind === 'loading'}>
      {state.kind === 'done' && <section ref={result} tabIndex={-1} aria-label="Audit result"><Result report={state.report} /></section>}
    </main>
  </>;
}

function Result({ report }: { report: Report }) {
  const failed = report.findings.filter((f) => f.status === 'fail');
  const notes = report.findings.filter((f) => f.status === 'info');
  const passed = report.findings.filter((f) => f.status === 'pass');
  return <>
    <div className="summary">
      <p className={`grade g${report.grade}`} aria-label={`Grade ${report.grade}`}>{report.grade}</p>
      <div>
        <h2>{report.finalUrl}</h2>
        <p>{report.score} out of 100. {failed.length} to fix, {notes.length} optional, {passed.length} passed.</p>
      </div>
      <button className="quiet" onClick={() => download(report)}>Download report</button>
    </div>
    <Group title="To fix" findings={failed} empty="Nothing to fix on this page." />
    {notes.length > 0 && <Group title="Optional" findings={notes} />}
    {passed.length > 0 && <Group title="Passed" findings={passed} />}
    <p className="limits">This is a passive check of one page. It doesn’t test logins, forms or application logic, so a good grade does not prove a site is secure.</p>
  </>;
}

function Group({ title, findings, empty }: { title: string; findings: Finding[]; empty?: string }) {
  return <section className="group">
    <h3>{title}</h3>
    {findings.length === 0 && <p>{empty}</p>}
    {findings.map((f) => <details key={f.id} open={f.severity === 'critical' || f.severity === 'high'}>
      <summary>
        <span className={`tag ${f.status === 'fail' ? f.severity : f.status}`}>{f.status === 'fail' ? f.severity : f.status === 'pass' ? 'pass' : 'note'}</span>
        <span className="name">{f.title}</span>
        <span className="evidence">{f.evidence}</span>
      </summary>
      <div className="detail">
        <p>{f.why}</p>
        {f.status !== 'pass' && <pre tabIndex={0}>{f.fix}</pre>}
        <a href={f.reference} target="_blank" rel="noreferrer">Read the reference</a>
      </div>
    </details>)}
  </section>;
}

function download(report: Report) {
  const href = URL.createObjectURL(new Blob([toMarkdown(report)], { type: 'text/markdown' }));
  const a = document.createElement('a');
  a.href = href;
  a.download = `bulwark-${new URL(report.finalUrl).hostname}.md`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(href), 1000);
}
