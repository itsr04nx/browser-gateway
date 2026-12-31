import { spawnSync } from 'node:child_process';
import { rmSync } from 'node:fs';

rmSync(new URL('../dist', import.meta.url), { recursive: true, force: true });
for (const page of ['portal', 'gotos', 'status', 'offboarding']) {
  const r = spawnSync('./node_modules/.bin/vite', ['build'], {
    stdio: 'inherit',
    env: { ...process.env, UI_PAGE: page },
  });
  if (r.status !== 0) process.exit(r.status ?? 1);
}
