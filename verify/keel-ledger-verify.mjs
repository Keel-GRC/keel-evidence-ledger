#!/usr/bin/env node
/**
 * keel-ledger-verify: check a Keel evidence package against the evidence ledger.
 *
 *   node keel-ledger-verify.mjs <package.zip | unzipped folder> [--offline] [--skip-signature] [--json]
 *
 * What it proves, in order:
 *   1. every file in the package has the SHA-256 Keel recorded for it;
 *   2. the anchored day's entries hash to the day root, and the workspace's chain links
 *      every earlier day to that one;
 *   3. each item in the package is unchanged since the anchored day, and none that the
 *      day held is missing (items an automated check refreshed since are listed, items
 *      added since are listed as not yet covered);
 *   4. the day is inside that night's anchor (Merkle inclusion proof), and the anchor
 *      chain recomputes;
 *   5. an RFC 3161 timestamp authority signed that anchor chain, and when (the signature
 *      itself is checked with `openssl ts -verify` when OpenSSL is installed);
 *   6. the public log holds the same anchor chain (skipped with --offline).
 *
 * Exit 0 when nothing failed, 1 when something did, 2 when the input could not be read.
 * No dependencies beyond Node.js 18+. MIT licensed.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, relative, sep } from 'node:path';
import { inflateRawSync } from 'node:zlib';
import { fileURLToPath } from 'node:url';

const here = fileURLToPath(new URL('.', import.meta.url));
const L = await import(existsSync(join(here, 'ledger.mjs')) ? './ledger.mjs' : '../src/ledger.mjs');

// ---------------------------------------------------------------------------
// Reading the package: a zip (stored or deflated entries) or a folder.
// ---------------------------------------------------------------------------

/** @param {Buffer} buf @returns {Map<string, Uint8Array>} */
export function readZip(buf) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= Math.max(0, buf.length - 65_557); i--) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) throw new Error('not a zip file (no end of central directory)');
  const count = buf.readUInt16LE(eocd + 10);
  let off = buf.readUInt32LE(eocd + 16);
  const out = new Map();
  for (let n = 0; n < count; n++) {
    if (buf.readUInt32LE(off) !== 0x02014b50) throw new Error('zip: bad central directory');
    const method = buf.readUInt16LE(off + 10);
    const compSize = buf.readUInt32LE(off + 20);
    const nameLen = buf.readUInt16LE(off + 28);
    const extraLen = buf.readUInt16LE(off + 30);
    const commentLen = buf.readUInt16LE(off + 32);
    const local = buf.readUInt32LE(off + 42);
    const name = buf.subarray(off + 46, off + 46 + nameLen).toString('utf8');
    off += 46 + nameLen + extraLen + commentLen;
    if (buf.readUInt32LE(local) !== 0x04034b50) throw new Error(`zip: bad local header for ${name}`);
    const start = local + 30 + buf.readUInt16LE(local + 26) + buf.readUInt16LE(local + 28);
    const data = buf.subarray(start, start + compSize);
    if (name.endsWith('/')) continue;
    if (method === 0) out.set(name, new Uint8Array(data));
    else if (method === 8) out.set(name, new Uint8Array(inflateRawSync(data)));
    else throw new Error(`zip: ${name} uses compression method ${method}`);
  }
  return out;
}

/** @param {string} dir */
function readFolder(dir) {
  const out = new Map();
  const walk = (d) => {
    for (const e of readdirSync(d)) {
      const p = join(d, e);
      if (statSync(p).isDirectory()) walk(p);
      else out.set(relative(dir, p).split(sep).join('/'), new Uint8Array(readFileSync(p)));
    }
  };
  walk(dir);
  return out;
}

export function openPackage(path) {
  const files = statSync(path).isDirectory() ? readFolder(path) : readZip(readFileSync(path));
  // A folder unzipped one level deep (package/ledger/...) still works.
  if (!files.has('ledger/manifest.json')) {
    const prefix = [...files.keys()].find((k) => k.endsWith('/ledger/manifest.json'));
    if (prefix) {
      const base = prefix.slice(0, -'ledger/manifest.json'.length);
      return new Map([...files].filter(([k]) => k.startsWith(base)).map(([k, v]) => [k.slice(base.length), v]));
    }
  }
  return files;
}

// ---------------------------------------------------------------------------
// The checks.
// ---------------------------------------------------------------------------

const CA_BUNDLES = [
  '/etc/ssl/certs/ca-certificates.crt',
  '/etc/pki/tls/certs/ca-bundle.crt',
  '/etc/ssl/cert.pem',
  '/usr/local/etc/openssl/cert.pem',
  '/opt/homebrew/etc/openssl@3/cert.pem',
];

function opensslVerify(digestHex, tokenB64) {
  const bundle = process.env.KEEL_LEDGER_CAFILE ?? CA_BUNDLES.find((p) => existsSync(p));
  if (!bundle) return { checked: false, why: 'no CA bundle found; set KEEL_LEDGER_CAFILE' };
  const dir = mkdtempSync(join(tmpdir(), 'keel-ledger-'));
  try {
    const tok = join(dir, 'token.der');
    writeFileSync(tok, L.fromBase64(tokenB64));
    const out = execFileSync(
      'openssl',
      ['ts', '-verify', '-digest', digestHex, '-token_in', '-in', tok, '-CAfile', bundle],
      { stdio: ['ignore', 'pipe', 'pipe'] },
    ).toString();
    return { checked: true, ok: /Verification: OK/.test(out) };
  } catch (e) {
    if (e && e.code === 'ENOENT') return { checked: false, why: 'openssl is not installed' };
    const msg = `${e?.stdout ?? ''}${e?.stderr ?? ''}`.trim().split('\n').pop();
    return { checked: true, ok: false, why: msg };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function publicLogEntry(manifest) {
  const log = manifest.publicLog;
  if (!log) return { error: 'no public log reference in the manifest' };
  for (const url of [log.raw, log.api]) {
    try {
      const res = await fetch(url, { signal: AbortSignal.timeout(15_000) });
      if (!res.ok) continue;
      const body = await res.json();
      const entry = Array.isArray(body?.anchors) ? body.anchors.find((a) => a.day === manifest.day.day) : body;
      if (entry?.anchorChain) return { entry, url };
    } catch {
      /* try the next source */
    }
  }
  return { error: `could not read ${log.raw} or ${log.api}` };
}

/**
 * @param {Map<string, Uint8Array>} files the package, path -> bytes
 * @param {{ offline?: boolean, checkSignature?: boolean }} [opts] checkSignature false skips
 *   OpenSSL (--skip-signature); the run then says the signature was not checked.
 */
export async function verifyPackage(files, { offline = false, checkSignature = true } = {}) {
  /** @type {Array<{ level: 'ok' | 'fail' | 'warn' | 'info', check: string, detail: string }>} */
  const lines = [];
  const ok = (check, detail) => lines.push({ level: 'ok', check, detail });
  const fail = (check, detail) => lines.push({ level: 'fail', check, detail });
  const warn = (check, detail) => lines.push({ level: 'warn', check, detail });
  const info = (check, detail) => lines.push({ level: 'info', check, detail });
  const text = (p) => {
    const b = files.get(p);
    if (!b) throw new Error(`the package has no ${p}`);
    return JSON.parse(new TextDecoder().decode(b));
  };

  const manifest = text('ledger/manifest.json');
  if (manifest.format !== L.FORMAT) throw new Error(`unsupported ledger format ${manifest.format}`);
  const items = text('ledger/items.json');
  const entries = text('ledger/day-entries.json');
  const chain = text('ledger/chain.json');
  const title = new Map(items.map((i) => [i.id, i.title]));
  const name = (id) => (title.has(id) ? `${id} "${title.get(id)}"` : id);

  // 1. Files.
  let filesOk = 0;
  for (const it of items) {
    if (it.type !== 'file') continue;
    if (!it.file) {
      warn('file', `${name(it.id)}: no file in the package`);
      continue;
    }
    const bytes = files.get(it.file);
    if (!bytes) {
      fail('file', `${name(it.id)}: ${it.file} is missing from the package`);
      continue;
    }
    if (!it.sha256) {
      warn('file', `${name(it.id)}: no SHA-256 was recorded at upload, so the file cannot be checked`);
      continue;
    }
    const got = L.sha256Hex(bytes);
    if (got !== it.sha256.toLowerCase()) fail('file', `${name(it.id)}: ${it.file} does not match its recorded SHA-256`);
    else filesOk++;
  }
  ok('files', `${filesOk} file(s) match their recorded SHA-256`);

  const day = manifest.day;
  if (!day) {
    warn('ledger', 'no ledger day is recorded for this workspace yet');
    return summarize(lines, null);
  }

  // 2. Day root and chain.
  const root = L.dayRoot(entries);
  if (root !== day.root || entries.length !== day.leafCount) fail('day', `day-entries.json does not hash to the ${day.day} root`);
  else ok('day', `${day.day}: ${entries.length} entries hash to the recorded root`);
  let prev = L.GENESIS;
  let chainOk = true;
  for (const d of chain) {
    if (d.prevChain !== prev || L.dayChain(d.prevChain, d.day, d.root, d.leafCount) !== d.chain) {
      fail('chain', `the chain breaks at ${d.day}`);
      chainOk = false;
      break;
    }
    prev = d.chain;
  }
  if (chainOk) {
    const last = chain[chain.length - 1];
    // The manifest's day must be the chain's last row, field for field. Without this a
    // package could swap in its own root and entries while keeping the original chain,
    // anchor and timestamps, and every later check would vouch for the forged contents.
    if (
      !last ||
      last.day !== day.day ||
      last.chain !== day.chain ||
      last.root !== day.root ||
      last.leafCount !== day.leafCount ||
      L.dayChain(last.prevChain, day.day, day.root, day.leafCount) !== day.chain
    ) {
      fail('chain', `chain.json does not end at the ${day.day} root this package records`);
      chainOk = false;
    } else ok('chain', `${chain.length} day(s) link from the first day to ${day.day}`);
  }

  // 3. Items against the day.
  const cmp = L.compareToDay(entries, items);
  ok('items', `${cmp.unchanged.length} item(s) unchanged since ${day.day}`);
  for (const id of cmp.changed) fail('items', `${name(id)}: changed after ${day.day}`);
  for (const id of cmp.removed) fail('items', `${id}: in the ${day.day} ledger and missing from this package`);
  if (cmp.refreshed.length) info('items', `${cmp.refreshed.length} item(s) refreshed by an automated check or connector after ${day.day}`);
  if (cmp.added.length) info('items', `${cmp.added.length} item(s) added after ${day.day}, not yet anchored: ${cmp.added.map(name).join(', ')}`);

  // 4. Anchor.
  const anchor = manifest.anchor;
  if (!anchor) {
    warn('anchor', `${day.day} is not anchored yet`);
    return summarize(lines, null);
  }
  const leaf = L.workspaceAnchorLeaf(manifest.workspaceId, day.day, day.chain);
  if (!L.verifyInclusion(leaf, anchor.leafIndex, anchor.leafCount, anchor.proof, anchor.root)) fail('anchor', `the ${day.day} day is not inside the anchor root`);
  else ok('anchor', `the day is inside the ${anchor.day} anchor`);
  if (L.anchorChain(anchor.prevAnchorChain, anchor.day, anchor.root) !== anchor.anchorChain) fail('anchor', 'the anchor chain does not recompute');

  // 5. Timestamps.
  let stamped = false;
  for (const t of manifest.timestamps ?? []) {
    let parsed;
    try {
      parsed = L.parseTimeStampToken(L.fromBase64(t.token));
    } catch (e) {
      fail('timestamp', `${t.tsaUrl}: unreadable token (${e.message})`);
      continue;
    }
    if (parsed.digestHex !== anchor.anchorChain) {
      fail('timestamp', `${t.tsaUrl}: the token signs a different value`);
      continue;
    }
    const lag = Date.parse(parsed.genTime) - Date.parse(day.takenAt);
    if (lag < -300_000) fail('timestamp', `${t.tsaUrl}: signed at ${parsed.genTime}, before the day was taken`);
    const sig = checkSignature ? opensslVerify(anchor.anchorChain, t.token) : { checked: false, why: 'skipped by the caller' };
    if (sig.checked && !sig.ok) {
      fail('timestamp', `${t.tsaUrl}: signature does not verify${sig.why ? ` (${sig.why})` : ''}`);
      continue;
    }
    ok('timestamp', `${t.tsaUrl} signed the anchor at ${parsed.genTime}${sig.checked ? ', signature verified' : ''}`);
    if (!sig.checked) warn('timestamp', `signature not checked: ${sig.why}`);
    stamped = true;
  }
  if (!stamped) warn('timestamp', `no timestamp over the ${anchor.day} anchor yet`);

  // 6. Public log.
  if (offline) info('public log', 'skipped (--offline)');
  else {
    const r = await publicLogEntry(manifest);
    if (r.error) warn('public log', r.error);
    else if (r.entry.anchorChain !== anchor.anchorChain || r.entry.root !== anchor.root) fail('public log', `${r.url} records a different anchor for ${anchor.day}`);
    else ok('public log', `${r.url} records the same anchor`);
  }

  return summarize(lines, stamped ? day.day : null);
}

function summarize(lines, through) {
  const failed = lines.filter((l) => l.level === 'fail').length;
  return { passed: failed === 0, failed, verifiedThrough: failed === 0 ? through : null, lines };
}

async function main(argv) {
  const args = argv.filter((a) => !a.startsWith('--'));
  const flags = new Set(argv.filter((a) => a.startsWith('--')));
  if (args.length !== 1 || flags.has('--help')) {
    console.error('usage: keel-ledger-verify <package.zip | folder> [--offline] [--skip-signature] [--json]');
    return 2;
  }
  let result;
  try {
    result = await verifyPackage(openPackage(args[0]), {
      offline: flags.has('--offline'),
      checkSignature: !flags.has('--skip-signature'),
    });
  } catch (e) {
    console.error(`keel-ledger-verify: ${e instanceof Error ? e.message : String(e)}`);
    return 2;
  }
  if (flags.has('--json')) console.log(JSON.stringify(result, null, 1));
  else {
    const mark = { ok: 'ok  ', fail: 'FAIL', warn: 'warn', info: 'info' };
    for (const l of result.lines) console.log(`${mark[l.level]}  ${l.check}: ${l.detail}`);
    console.log(
      result.passed
        ? `\nPASS${result.verifiedThrough ? `: verified through ${result.verifiedThrough}` : ''}`
        : `\nFAIL: ${result.failed} check(s) failed`,
    );
  }
  return result.passed ? 0 : 1;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  process.exit(await main(process.argv.slice(2)));
}
