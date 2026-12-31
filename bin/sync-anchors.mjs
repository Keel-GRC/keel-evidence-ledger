#!/usr/bin/env node
/**
 * Copy new anchors from Keel's public ledger API into anchors/YYYY/YYYY-MM-DD.json.
 *
 *   node bin/sync-anchors.mjs [--api URL]
 *
 * Append-only: a day already in the repository is never rewritten. When the API returns
 * a different anchor for a day this repository already holds, the script exits 1 and
 * names the day, because that is exactly the change this log exists to expose.
 * An anchor still waiting on its timestamp is left for the next run.
 */
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const argApi = process.argv.indexOf('--api');
const api = argApi > 0 ? process.argv[argApi + 1] : 'https://app.keelgrc.com/api/public/ledger/anchors';
const anchorsDir = join(root, 'anchors');

function fileFor(day) {
  return join(anchorsDir, day.slice(0, 4), `${day}.json`);
}

function latestDay() {
  if (!existsSync(anchorsDir)) return null;
  const days = readdirSync(anchorsDir)
    .filter((y) => /^\d{4}$/.test(y))
    .flatMap((y) => readdirSync(join(anchorsDir, y)).filter((f) => /^\d{4}-\d{2}-\d{2}\.json$/.test(f)))
    .map((f) => f.slice(0, 10))
    .sort();
  return days.at(-1) ?? null;
}

const latest = latestDay();
// Re-read the last week as well, so a day committed earlier is compared against the API again.
const since = latest
  ? new Date(Date.parse(latest) - 7 * 86_400_000).toISOString().slice(0, 10)
  : '2026-01-01';
const res = await fetch(`${api}?since=${since}&limit=400`, { signal: AbortSignal.timeout(30_000) });
if (!res.ok) {
  console.error(`sync-anchors: ${api} answered ${res.status}`);
  process.exit(2);
}
const body = await res.json();
let added = 0;
let mismatched = 0;
for (const a of [...(body.anchors ?? [])].sort((x, y) => (x.day < y.day ? -1 : 1))) {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(a.day) || !/^[0-9a-f]{64}$/.test(a.anchorChain) || !/^[0-9a-f]{64}$/.test(a.root)) {
    console.error(`sync-anchors: skipping a malformed entry for ${a.day}`);
    continue;
  }
  if (!Array.isArray(a.timestamps) || a.timestamps.length === 0) continue;
  const path = fileFor(a.day);
  const entry = { format: body.format, ...a };
  if (existsSync(path)) {
    const held = JSON.parse(readFileSync(path, 'utf8'));
    if (held.anchorChain !== a.anchorChain || held.root !== a.root || held.prevAnchorChain !== a.prevAnchorChain) {
      console.error(`sync-anchors: ${a.day} differs from the committed anchor`);
      mismatched += 1;
    }
    continue;
  }
  mkdirSync(join(anchorsDir, a.day.slice(0, 4)), { recursive: true });
  writeFileSync(path, `${JSON.stringify(entry, null, 1)}\n`);
  console.log(`sync-anchors: added ${a.day}`);
  added += 1;
}
console.log(`sync-anchors: ${added} added`);
process.exit(mismatched > 0 ? 1 : 0);
