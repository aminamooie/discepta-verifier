**discepta-verifier** verifies Discepta's analysis certificates (`analysis.cert` v1, v2 and v3) offline. It does not verify Matter journals or delivery records.

A certificate is a JSON file that the issuer signs when an analysis finishes. It
holds the findings, hashes of the findings and of the method that produced
them, and an Ed25519 signature over a root hash built from those values. This
command-line tool checks the signature with a public key you choose, recomputes
every signed hash from the data in the file, and, for v3 certificates of text
documents, checks the certificate against the original document.

It needs Node.js 22 or later. `verify` never uses the network.

## Quick start

Install once, from a clone of this repository. This step needs the npm
registry:

```sh
npm ci
npm run build
```

Everything below runs offline, from the repository folder. `examples/` holds an
invented memo, a certificate for it signed with a throwaway key, that key's
manifest, and tampered copies (see [Examples](#examples)).

The example certificate verifies. The output names the manifest the key came
from and the signing key's fingerprint, and lists every field as covered or
not covered by the signature. Expect exit code 0, with "Certificate verification successful".

```sh
node dist/index.js verify examples/certificate.json --manifest examples/keys.json
```

It was issued for exactly this document, and each anchored quote sits where
the certificate says. Expect exit code 0, with "Certificate verification successful".

```sh
node dist/index.js verify examples/certificate.json --manifest examples/keys.json --check-coherence examples/document.md
```

A finding edited after signing. Expect exit code 3, with "findingsDataHash mismatch".

```sh
node dist/index.js verify examples/tampered/findings.json --manifest examples/keys.json
```

A copy whose hashes were all recomputed and re-signed with another key. Expect exit code 3, with "Signature verification failed".

```sh
node dist/index.js verify examples/tampered/re-signed.json --manifest examples/keys.json
```

The same certificate against a copy of the document with one word changed.
Expect exit code 3, with "documentHash mismatch".

```sh
node dist/index.js verify examples/certificate.json --manifest examples/keys.json --check-coherence examples/tampered/document.md
```

The same certificate against a manifest in which its key is revoked. Expect exit code 4, with "The signing key is revoked".

```sh
node dist/index.js verify examples/certificate.json --manifest examples/tampered/keys-revoked.json
```

A filename edited after signing still verifies, because the signature does
not cover it; the output lists it under "Not covered by the signature". Expect exit code 0, with "board-approved-plan.md".

```sh
node dist/index.js verify examples/tampered/filename.json --manifest examples/keys.json
```

The keys in a manifest, each with its fingerprint. Expect exit code 0, with "sha256:41700319bc82cb14c604cb3c06bf34361246efca226c95c2b2f89a4458779f0e".

```sh
node dist/index.js keys list --manifest examples/keys.json
```

Add `--json` to any command for machine-readable output.

## Trust: where the keys come from

A certificate verifies if any key in the key manifest signed it, so the
manifest is the trust anchor.

- `verify --manifest <file>` uses that file. Without `--manifest`, `verify`
  uses the per-user cache that only `keys pull --url <url>` writes:
  `$XDG_CACHE_HOME/discepta-verifier/manifest.json`, or
  `~/.cache/discepta-verifier/manifest.json`.
- It never reads keys from the current directory, so a folder that ships its
  own manifest next to a forged certificate cannot make the forgery verify.
- `keys pull` has no default URL. It fetches over https only (plain http only
  for localhost), refuses redirects, and caches nothing invalid.
- Every run prints where the keys came from and the signing key's
  fingerprint: the SHA-256 of the raw public key.

Trust rests on comparing that fingerprint with one the issuer publishes
through a channel you trust. **There are no official Discepta keys or
fingerprints to pin yet.** Until there are, a pass proves only that the holder
of the key in your manifest signed the certificate. The key in
`examples/keys.json`, fingerprint
`sha256:41700319bc82cb14c604cb3c06bf34361246efca226c95c2b2f89a4458779f0e`,
is a throwaway made for the examples: trust it for nothing else.

## What a pass means

| Claim level | The question | Checked by |
| --- | --- | --- |
| Artifact integrity | Is this the certificate the key holder signed, unaltered, with findings (and, in v3, a candidate ledger) that hash to the signed values? | `verify`, for v1, v2 and v3 |
| Review-record coherence | Was this v3 certificate issued for this exact document, and does each anchored quote sit where it says? | `verify --check-coherence <doc>`, for v3 certificates of text documents |
| Pipeline reproducibility | Would rerunning the issuer's analysis give the same findings? | Not checked: `reproduce` always exits 2 |

None of them says the findings are right. [docs/certificates.md](docs/certificates.md)
explains each level, what each step checks, which fields each version signs,
and the hash recipes.

`verify` also fails a certificate whose signing key is revoked, or whose
`issuedAt` falls outside the key's validity window (exit 4). `--allow-revoked`
accepts a revoked key for a historical check of a certificate issued before
the revocation, and reports the key as revoked instead of a plain pass.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success (for `diff`: no structural drift) |
| 1 | Usage or other error, including `--check-coherence` on a v1 or v2 certificate or a PDF or DOCX source, and a refused `keys pull` URL |
| 2 | The certificate's structure is invalid (and `reproduce`, always) |
| 3 | A signature, hash or coherence check failed |
| 4 | The signing key was not valid at `issuedAt`: revoked, or outside its validity window |
| 5 | `diff`: structural drift (the core hash or the document hash differs) |
| 7 | The key manifest cannot be read or is invalid |
| 9 | No key manifest (no `--manifest` and nothing cached), or a network error in `keys pull` or `keys list --url` |

## Limits

- **v1 and v2 sign less.** Their signature covers the schema version, the core
  hash (and through it the findings) and the method versions; v2 adds the
  source lineage. Their `analysisId`, `issuedAt` and every `document` field
  could have been changed after signing, and the output lists them under "Not
  covered by the signature". v3 signs those too, except the document's ID,
  filename, content type and ingestion time. See the
  [table](docs/certificates.md#what-the-signature-covers).
- **Document checks are for text only.** `--check-coherence` needs a v3
  certificate whose source was read as plain UTF-8 text
  (`text-passthrough-v1`). PDF and DOCX sources need the issuer's text
  extractor, which is not included.
- **Coherence covers ledger rows, not findings.** It checks each anchored
  quote in the candidate ledger against the document. It does not check that
  each finding matches a ledger row, or that the `evidence` text inside a
  finding appears in the document.
- **`issuedAt` is the issuer's word.** The key-validity check compares it with
  the key's dates; in v1 and v2 the signature does not cover it.
- **`diff` does not verify.** It compares two certificates without checking
  signatures or hashes, so run `verify` on both first.
- **No rerun.** Nothing here reruns the issuer's analysis or judges its
  findings.
- **Analysis certificates only.** Matter journals, delivery records and other
  Discepta records are out of scope.

## Commands

Run them as `node dist/index.js ...` from a clone, or as `discepta-verifier ...`
once the package is installed.

| Command | What it does |
| --- | --- |
| `verify <certificate> [--manifest <file>] [--check-coherence <doc>] [--allow-revoked]` | Verify a certificate (exit codes above) |
| `keys pull --url <url>` | Fetch a key manifest over https into the per-user cache |
| `keys list [--manifest <file> \| --url <url>] [--show-expired]` | Show the keys in the cache, a file or a URL, with fingerprints |
| `diff <from> <to> [--verbose]` | Compare two certificates; exit 5 on structural drift |
| `reproduce <certificate>` | Not available: always exits 2 |

Global options: `--json`, `--quiet`, and `--no-network`, which refuses network
access for `keys pull` and `keys list --url`.

## Examples

`examples/make-examples.mjs` made everything in `examples/` from
`examples/document.md`, with a throwaway key whose private half was never
written down. It computes the hashes from the recipes in
[docs/certificates.md](docs/certificates.md#recipes) without this package's
code, so the examples also check that the recipes are complete.
`npm run examples` makes a fresh set with a new key.

| Certificate, document or manifest | What changed | `verify` result |
| --- | --- | --- |
| `certificate.json`, with `--manifest keys.json` | nothing | exit 0 |
| `tampered/findings.json` | a finding's title | exit 3, findingsDataHash mismatch |
| `tampered/claim-level.json` | claim level raised to `pipeline_reproducible` | exit 3, root hash mismatch |
| `tampered/ledger.json` | a rejected ledger row marked accepted | exit 3, candidateLedgerHash mismatch |
| `tampered/re-signed.json` | hashes recomputed and re-signed with another key | exit 3, signature verification failed |
| `tampered/no-signature.json` | the signature removed | exit 2 |
| `tampered/filename.json` | the filename, which the signature does not cover | exit 0, listed as not covered |
| `tampered/document.md`, with `--check-coherence` | "double" changed to "triple" | exit 3, documentHash mismatch |
| `tampered/keys-revoked.json`, as the manifest | the key revoked after the certificate was issued | exit 4; exit 0 with `--allow-revoked`, reported as revoked |

## Development

```sh
npm ci
npm run typecheck
npm test
npm run build
```

`npm test` builds `dist/` first, then runs every test, including tests that
run the built command exactly as this README shows. Development needs Node.js
22.12 or later, the test runner's minimum; the command itself runs on Node.js
22.

## How this was made

Built with AI coding agents under my rules, reviewed by a second model.

History starts at extraction: the code was copied from a private monorepo at
commit 5e295dc4 and changed from there, as the commit log shows.

## License

MIT. See [LICENSE](LICENSE).
