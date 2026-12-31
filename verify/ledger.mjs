/**
 * Keel evidence ledger, format 1 (D1213 a, D1216 a).
 *
 * This file is the specification. The app (nightly job, evidence package) and the
 * open-source verifier (bin/keel-ledger-verify.mjs) both import it, so the two can never
 * hash the same evidence two different ways. Its only import is node:crypto, so it runs
 * on Node 18+ and on Cloudflare Workers with nodejs_compat.
 *
 * WHAT IS HASHED
 *
 *   leaf    one evidence item: its id, type, a hash of its content, where it came from
 *           (a person, an automated check or a connector), when it was collected and
 *           created, and the ids of the controls it is linked to. Owner, expiry, title of
 *           a file or link item and `updated_at` are left out on purpose: reassigning an
 *           owner is not a change to the evidence.
 *   entry   what the day's tree commits to for one item: its id, its origin and its leaf
 *           hash, so a verifier knows from the anchored day itself (not from the package)
 *           which items were automated and may refresh.
 *   root    per workspace per day: an RFC 6962 Merkle tree over the entries, sorted by
 *           evidence id.
 *   chain   per workspace per day: hash(previous chain, day, root, leaf count). Rewriting
 *           any past day changes every chain after it.
 *   anchor  per day, across workspaces: an RFC 6962 Merkle tree over one hash per
 *           workspace (hash(workspace id, day, chain)), sorted, then chained to the
 *           previous day's anchor. The anchor chain is what an RFC 3161 timestamp
 *           authority signs and what the public log records. It is a hash of
 *           hashes: no workspace id, name, count or evidence content leaves Keel.
 *
 * Every hash is SHA-256, written as lowercase hex.
 */
import { createHash } from 'node:crypto';

export const FORMAT = 'keel-evidence-ledger/1';
export const GENESIS = '0'.repeat(64);

const enc = new TextEncoder();

/** @param {Uint8Array | string} data */
export function sha256Hex(data) {
  return createHash('sha256').update(typeof data === 'string' ? enc.encode(data) : data).digest('hex');
}

/** @param {string} hex */
export function hexToBytes(hex) {
  if (!/^(?:[0-9a-f]{2})*$/.test(hex)) throw new Error(`not lowercase hex: ${hex.slice(0, 16)}`);
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** @param {Uint8Array} b */
export function bytesToHex(b) {
  let s = '';
  for (const x of b) s += x.toString(16).padStart(2, '0');
  return s;
}

/**
 * JSON with object keys sorted at every depth, so the same value always serializes to the
 * same bytes. Used for attestation metadata, which arrives as a jsonb object.
 * @param {unknown} v
 * @returns {string}
 */
export function canonicalJson(v) {
  if (v === null || v === undefined) return 'null';
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(',')}]`;
  if (v instanceof Date) return JSON.stringify(v.toISOString());
  if (typeof v === 'object') {
    const keys = Object.keys(v).filter((k) => v[k] !== undefined).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(v[k])}`).join(',')}}`;
  }
  if (typeof v === 'number' && !Number.isFinite(v)) return 'null';
  return JSON.stringify(v);
}

/** @param {Date | string} d */
function iso(d) {
  return (d instanceof Date ? d : new Date(d)).toISOString();
}

/**
 * The content hash of one item.
 *   file         the SHA-256 recorded at upload ("" when none was recorded)
 *   link         sha256("link\n" + url)
 *   attestation  sha256("attestation\n" + title + "\n" + description + "\n" + metadata)
 *
 * @param {{ type: string, sha256?: string | null, url?: string | null, title?: string | null,
 *           description?: string | null, metadata?: unknown }} item
 */
export function contentHash(item) {
  if (item.type === 'file') return (item.sha256 ?? '').toLowerCase();
  if (item.type === 'link') return sha256Hex(`link\n${item.url ?? ''}`);
  return sha256Hex(
    `attestation\n${item.title ?? ''}\n${item.description ?? ''}\n${canonicalJson(item.metadata ?? null)}`,
  );
}

/**
 * Where an item came from. An automated check or a connector refreshes its own evidence on
 * a schedule, so a verifier reports a change to one of those as a refresh, not a tamper.
 * @param {{ automatedCheckId?: string | null, sourceConnector?: string | null, sourceCheckKey?: string | null }} item
 */
export function origin(item) {
  if (item.automatedCheckId) return `check:${item.automatedCheckId}`;
  if (item.sourceConnector) return `connector:${item.sourceConnector}:${item.sourceCheckKey ?? ''}`;
  return 'manual';
}

/**
 * @typedef {object} LedgerItem
 * @property {string} id
 * @property {'file' | 'link' | 'attestation'} type
 * @property {string | null} [sha256]
 * @property {string | null} [url]
 * @property {string | null} [title]
 * @property {string | null} [description]
 * @property {unknown} [metadata]
 * @property {string | null} [automatedCheckId]
 * @property {string | null} [sourceConnector]
 * @property {string | null} [sourceCheckKey]
 * @property {Date | string} collectedAt
 * @property {Date | string} createdAt
 * @property {string[]} controlIds
 */

/** The bytes a leaf hashes, before the 0x00 prefix. @param {LedgerItem} item */
export function leafData(item) {
  return JSON.stringify([
    'keel-ledger-leaf/1',
    item.id,
    item.type,
    contentHash(item),
    origin(item),
    iso(item.collectedAt),
    iso(item.createdAt),
    [...item.controlIds].sort(),
  ]);
}

/** RFC 6962 leaf hash: SHA-256(0x00 || data). @param {string} data */
export function leafHashOf(data) {
  const body = enc.encode(data);
  const buf = new Uint8Array(body.length + 1);
  buf.set(body, 1);
  return sha256Hex(buf);
}

/** @param {LedgerItem} item */
export function itemLeafHash(item) {
  return leafHashOf(leafData(item));
}

/**
 * One row of a day's tree: [evidenceId, origin, itemLeafHash]. The tree leaf is the hash of
 * all three, so the id and origin are covered by the root.
 * @typedef {[string, string, string]} DayEntry
 */

/** @param {DayEntry} e */
export function entryHash(e) {
  return leafHashOf(JSON.stringify(['keel-ledger-entry/1', e[0], e[1], e[2]]));
}

/**
 * The entries for a set of items, sorted by id (the order the root is taken in).
 * @param {LedgerItem[]} items
 * @returns {DayEntry[]}
 */
export function dayEntries(items) {
  return items
    .map((it) => /** @type {DayEntry} */ ([it.id, origin(it), itemLeafHash(it)]))
    .sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
}

/** @param {DayEntry[]} entries sorted by id */
export function dayRoot(entries) {
  return merkleRoot(entries.map(entryHash));
}

/** RFC 6962 interior node: SHA-256(0x01 || left || right). */
function nodeHash(left, right) {
  const buf = new Uint8Array(65);
  buf[0] = 1;
  buf.set(hexToBytes(left), 1);
  buf.set(hexToBytes(right), 33);
  return sha256Hex(buf);
}

function splitPoint(n) {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/**
 * RFC 6962 Merkle tree hash over leaf hashes, in the order given. The empty tree hashes to
 * SHA-256 of nothing.
 * @param {string[]} leaves
 * @returns {string}
 */
export function merkleRoot(leaves) {
  if (leaves.length === 0) return sha256Hex(new Uint8Array(0));
  if (leaves.length === 1) return leaves[0];
  const k = splitPoint(leaves.length);
  return nodeHash(merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}

/**
 * RFC 6962 audit path for the leaf at `index`.
 * @param {string[]} leaves
 * @param {number} index
 * @returns {string[]}
 */
export function inclusionProof(leaves, index) {
  if (index < 0 || index >= leaves.length) throw new Error('leaf index out of range');
  if (leaves.length === 1) return [];
  const k = splitPoint(leaves.length);
  return index < k
    ? [...inclusionProof(leaves.slice(0, k), index), merkleRoot(leaves.slice(k))]
    : [...inclusionProof(leaves.slice(k), index - k), merkleRoot(leaves.slice(0, k))];
}

/**
 * RFC 9162 section 2.1.3.2: does `leaf` at `index` in a tree of `size` hash to `root`?
 * @param {string} leaf
 * @param {number} index
 * @param {number} size
 * @param {string[]} proof
 * @param {string} root
 */
export function verifyInclusion(leaf, index, size, proof, root) {
  if (index < 0 || index >= size) return false;
  let fn = index;
  let sn = size - 1;
  let r = leaf;
  for (const p of proof) {
    if (sn === 0) return false;
    if (fn % 2 === 1 || fn === sn) {
      r = nodeHash(p, r);
      if (fn % 2 === 0) {
        while (fn % 2 === 0 && fn !== 0) {
          fn = Math.floor(fn / 2);
          sn = Math.floor(sn / 2);
        }
      }
    } else {
      r = nodeHash(r, p);
    }
    fn = Math.floor(fn / 2);
    sn = Math.floor(sn / 2);
  }
  return sn === 0 && r === root;
}

/** A workspace's chain value for one day. */
export function dayChain(prevChain, day, root, leafCount) {
  return sha256Hex(`keel-ledger-chain/1|${prevChain}|${day}|${root}|${leafCount}`);
}

/** The one hash a workspace contributes to a day's anchor. */
export function workspaceAnchorLeaf(workspaceId, day, chain) {
  return leafHashOf(`keel-ledger-workspace/1|${workspaceId}|${day}|${chain}`);
}

/** The anchor chain for one day: what the timestamp authority signs and the log records. */
export function anchorChain(prevAnchorChain, day, globalRoot) {
  return sha256Hex(`keel-ledger-anchor/1|${prevAnchorChain}|${day}|${globalRoot}`);
}

/**
 * The ledger day an evening run belongs to: the UTC calendar day before `takenAt`. The
 * nightly job runs just after midnight UTC, so the day it records is the one that just
 * ended.
 * @param {Date} takenAt
 */
export function ledgerDayFor(takenAt) {
  return new Date(takenAt.getTime() - 86_400_000).toISOString().slice(0, 10);
}

// ---------------------------------------------------------------------------
// RFC 3161 timestamps, without an ASN.1 library. Only the handful of DER shapes a
// TimeStampReq, a TimeStampResp and a TSTInfo use are written or read here. The
// signature on a token is checked by `openssl ts -verify` (see the verifier); this code
// reads which hash the authority signed and when.
// ---------------------------------------------------------------------------

function derLen(n) {
  if (n < 0x80) return [n];
  const bytes = [];
  for (let x = n; x > 0; x = Math.floor(x / 256)) bytes.unshift(x & 0xff);
  return [0x80 | bytes.length, ...bytes];
}

function tlv(tag, body) {
  return [tag, ...derLen(body.length), ...body];
}

const SHA256_OID = [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];

/**
 * A DER TimeStampReq for a SHA-256 digest, asking for the authority's certificate.
 * @param {string} digestHex
 * @param {Uint8Array} nonce 8 random bytes
 */
export function timeStampRequest(digestHex, nonce) {
  const digest = hexToBytes(digestHex);
  if (digest.length !== 32) throw new Error('digest must be 32 bytes');
  const n = [...nonce];
  n[0] &= 0x7f; // keep the INTEGER positive
  if (n[0] === 0) n[0] = 1; // and minimal
  const imprint = tlv(0x30, [...tlv(0x30, [...SHA256_OID, 0x05, 0x00]), ...tlv(0x04, [...digest])]);
  return new Uint8Array(tlv(0x30, [0x02, 0x01, 0x01, ...imprint, ...tlv(0x02, n), 0x01, 0x01, 0xff]));
}

/** @param {Uint8Array} buf @param {number} off */
function readTlv(buf, off) {
  if (off + 2 > buf.length) throw new Error('DER: truncated');
  const tag = buf[off];
  let len = buf[off + 1];
  let start = off + 2;
  if (len & 0x80) {
    const nb = len & 0x7f;
    if (nb === 0 || nb > 4) throw new Error('DER: unsupported length');
    len = 0;
    for (let i = 0; i < nb; i++) len = len * 256 + buf[start + i];
    start += nb;
  }
  const end = start + len;
  if (end > buf.length) throw new Error('DER: length past end');
  return { tag, start, end, raw: buf.subarray(off, end) };
}

function children(buf, node) {
  const out = [];
  for (let off = node.start; off < node.end; ) {
    const c = readTlv(buf, off);
    out.push(c);
    off = c.end;
  }
  return out;
}

/**
 * The status and the token from a DER TimeStampResp.
 * @param {Uint8Array} resp
 * @returns {{ status: number, token: Uint8Array | null }}
 */
export function parseTimeStampResponse(resp) {
  const top = readTlv(resp, 0);
  if (top.tag !== 0x30) throw new Error('TimeStampResp: not a SEQUENCE');
  const [statusInfo, token] = children(resp, top);
  const statusInt = children(resp, statusInfo)[0];
  if (!statusInt || statusInt.tag !== 0x02) throw new Error('TimeStampResp: no status');
  let status = 0;
  for (let i = statusInt.start; i < statusInt.end; i++) status = status * 256 + resp[i];
  return { status, token: token ? resp.slice(token.raw.byteOffset - resp.byteOffset, token.end) : null };
}

/**
 * Which SHA-256 digest a timestamp token covers, and the time the authority put on it.
 * Reads ContentInfo > SignedData > encapContentInfo > eContent > TSTInfo.
 * @param {Uint8Array} token DER ContentInfo
 * @returns {{ digestHex: string, genTime: string, serialHex: string }}
 */
export function parseTimeStampToken(token) {
  const ci = readTlv(token, 0);
  const [, explicit] = children(token, ci);
  if (!explicit || explicit.tag !== 0xa0) throw new Error('token: no SignedData');
  const signedData = children(token, explicit)[0];
  const sd = children(token, signedData);
  const encap = sd[2];
  if (!encap || encap.tag !== 0x30) throw new Error('token: no encapContentInfo');
  const [, eContentWrap] = children(token, encap);
  if (!eContentWrap || eContentWrap.tag !== 0xa0) throw new Error('token: no eContent');
  const octets = children(token, eContentWrap)[0];
  const tst = token.subarray(octets.start, octets.end);
  const info = readTlv(tst, 0);
  const f = children(tst, info);
  // version, policy, messageImprint, serialNumber, genTime, ...
  const imprint = children(tst, f[2]);
  const alg = children(tst, imprint[0])[0];
  const oid = [...tst.subarray(alg.raw.byteOffset - tst.byteOffset, alg.end)];
  if (oid.join() !== SHA256_OID.join()) throw new Error('token: digest is not SHA-256');
  const digestHex = bytesToHex(tst.subarray(imprint[1].start, imprint[1].end));
  const serialHex = bytesToHex(tst.subarray(f[3].start, f[3].end));
  const gt = new TextDecoder().decode(tst.subarray(f[4].start, f[4].end));
  const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:\.(\d+))?Z$/.exec(gt);
  if (!m) throw new Error(`token: unreadable genTime ${gt}`);
  const genTime = new Date(
    Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6], m[7] ? Math.round(Number(`0.${m[7]}`) * 1000) : 0),
  ).toISOString();
  return { digestHex, genTime, serialHex };
}

/** @param {Uint8Array} b */
export function toBase64(b) {
  let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s);
}

/** @param {string} s */
export function fromBase64(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// ---------------------------------------------------------------------------
// Comparing a package against an anchored day. Pure, so the verifier and the app's
// tests share it.
// ---------------------------------------------------------------------------

/**
 * Sort a package's current items against an anchored day.
 *   unchanged  same leaf hash as on the day
 *   refreshed  different, and the day's own entry says an automated check or connector
 *              produced it, which re-collects on a schedule
 *   changed    different, and the day says a person put it in Keel: a failure
 *   added      not in the day: collected after it, so not yet covered
 *   removed    in the day and not in the package: a failure
 *
 * @param {DayEntry[]} entries  the anchored day's entries
 * @param {LedgerItem[]} current  the items in the package
 */
export function compareToDay(entries, current) {
  const then = new Map(entries.map((e) => [e[0], e]));
  const seen = new Set();
  /** @type {{ unchanged: string[], changed: string[], refreshed: string[], added: string[], removed: string[] }} */
  const out = { unchanged: [], changed: [], refreshed: [], added: [], removed: [] };
  for (const item of current) {
    seen.add(item.id);
    const before = then.get(item.id);
    if (before === undefined) out.added.push(item.id);
    else if (before[2] === itemLeafHash(item)) out.unchanged.push(item.id);
    else if (before[1] !== 'manual' && origin(item) === before[1]) out.refreshed.push(item.id);
    else out.changed.push(item.id);
  }
  for (const e of entries) if (!seen.has(e[0])) out.removed.push(e[0]);
  return out;
}
