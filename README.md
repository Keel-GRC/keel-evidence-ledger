# Keel evidence ledger

The public log of the [Keel](https://keelgrc.com) evidence ledger, and the open-source verifier
that checks an evidence package against it.

Each night Keel hashes every evidence item in every workspace into a Merkle tree, chains each
workspace's tree to its previous day, and combines all of them into one anchor. An RFC 3161
timestamp authority signs the anchor. This repository keeps one file per day under
`anchors/YYYY/YYYY-MM-DD.json`, copied from
`https://app.keelgrc.com/api/public/ledger/anchors` by a scheduled workflow. Git history makes
the log append-only in public: a past day can't be changed here without the change showing.

Days up to 2026-12-29 were first published in an earlier copy of this log and were added here
together on 2026-12-31. The signed timestamp in each file, not the commit date, proves when that
day was anchored.

## What a day's file holds

Hashes and signatures only:

| Field | Meaning |
|---|---|
| `day` | The UTC day the anchor covers |
| `takenAt` | When the anchor was computed |
| `root` | Merkle root over one hash per workspace, padded with random leaves |
| `prevAnchorChain` | The previous day's `anchorChain` |
| `anchorChain` | `sha256("keel-ledger-anchor/1\|prevAnchorChain\|day\|root")`, the value the timestamp signs |
| `timestamps` | RFC 3161 tokens over `anchorChain`, base64, with the authority's URL |

No workspace ID, workspace name, evidence title, file or count appears in it. A workspace's
leaf is a hash of its ID, the day and its own chain, and only the workspace's evidence package
carries the proof that its leaf is in the tree.

## Verify a package

Download the evidence package from **Evidence > Ledger** in Keel, then run the verifier. It needs
Node.js 18 or later and has no dependencies. OpenSSL, when installed, is used to check the
timestamp authority's signature.

```sh
git clone https://github.com/Keel-GRC/keel-evidence-ledger.git
node keel-evidence-ledger/verify/keel-ledger-verify.mjs keel-evidence-package-2026-11-11.zip
```

It accepts the zip or its unzipped folder, and checks, in order:

1. every file in the package against the SHA-256 Keel recorded for it;
2. the anchored day's entries against the day root, and the workspace's chain from its first
   day to that one;
3. each item against the anchored day: an item changed or removed since then fails by name, an
   item an automated check or connector refreshed is listed, and an item added later is listed
   as not yet covered;
4. the day's inclusion proof against the anchor root, and the anchor chain;
5. the timestamp token's digest and time, and its signature;
6. the anchor against the public log file the package names, or Keel's API when that file can't be read.

Exit codes: 0 passed, 1 a check failed, 2 the package could not be read.

| Flag | Effect |
|---|---|
| `--offline` | Skip step 6 |
| `--skip-signature` | Skip the OpenSSL signature check and report it as a warning |
| `--json` | Print the result as JSON |

Set `KEEL_LEDGER_CAFILE` to a CA bundle when OpenSSL can't find the system one.

## License

MIT. See [LICENSE](LICENSE).
