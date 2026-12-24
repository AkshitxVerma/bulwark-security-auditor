export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Status = 'pass' | 'fail' | 'info';

export interface Finding {
  id: string;
  title: string;
  status: Status;
  severity: Severity;
  /** What was actually observed. */
  evidence: string;
  why: string;
  fix: string;
  reference: string;
}

export interface TlsInfo { protocol: string; validTo: string; issuer: string }

export interface Page {
  url: string;
  status: number;
  headers: Record<string, string | string[] | undefined>;
  /** Response text, capped. Empty when the body was not readable text. */
  body: string;
  tls?: TlsInfo;
  redirects: string[];
}

/** Everything the checks may look at. Checks never touch the network. */
export interface Evidence {
  https: Page | { error: string };
  http: Page | { error: string };
  securityTxt: boolean;
  now: Date;
}

export interface Report {
  target: string;
  finalUrl: string;
  scannedAt: string;
  score: number;
  grade: string;
  findings: Finding[];
}
