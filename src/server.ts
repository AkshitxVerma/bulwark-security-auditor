import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createApp } from './app.ts';

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const port = Number(process.env.PORT ?? 4310);
  const host = process.env.HOST ?? '127.0.0.1';
  createApp({ dist: join(import.meta.dirname, '../dist'), trustProxy: process.env.TRUST_PROXY === '1' }).listen(port, host, () => console.log(`Bulwark is running on http://${host}:${port}`));
}
