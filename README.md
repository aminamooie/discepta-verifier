# discepta-verifier

**Can you check an AI review without asking the company that made it?**

AI now reviews contracts, investment memos and other documents that people act on.
When such a review is passed on, its reader should be able to confirm that nobody
changed it along the way, without having to rely on the vendor. That is why my
product Discepta signs a certificate for each analysis, and why this small
TypeScript tool lets anyone check one on their own computer.

The tool checks the signature offline with a public key you trust and lists exactly
which parts of the review the signature protects. The `verify` command never uses
the network.

**[Compare ten cases](#compare-ten-cases-offline)** · [Run the CLI](#quick-start) · [Check the hash recipes](docs/certificates.md#recipes) · [What it taught me](#what-it-taught-me)

Supports Discepta analysis certificates (`analysis.cert` v1, v2 and v3).
Matter journals and delivery records use different formats and are outside its scope.
**[Watch The Other Side (3:55)](https://discepta.com/)** to follow a fictional deal
through Discepta. The signed delivery record shown in the film uses a different
format from the certificates checked here.

The figure shows two separate edits to the example certificate: a reworded
finding, and the document renamed `board-approved-plan.md`. The verifier rejects
the first. The filename is unsigned, so the second change passes. Neither the
filename nor the signature establishes approval.

<picture>
  <source media="(max-width: 600px)" srcset="docs/coverage-small.svg">
  <img src="docs/coverage.svg" alt="An edited finding fails the signed hash check. An edited filename passes because the signature excludes it.">
</picture>

## How it works

Discepta is an AI platform for adversarial diligence on high-stakes documents;
its agents stress-test and repair them. After each analysis it signs a
certificate, a JSON file that holds the findings and an Ed25519 signature over
hashes of the findings and the method.

Checking the signature alone shows only that the key holder signed a stored hash.
This tool also rebuilds the hashes of the findings from the file itself, so it
notices when a finding has been edited. It then tells you, field by field, what the
signature covers and what could have been changed after signing.

## What you can do with it

- **Verify a certificate** offline, against a list of public keys that you choose.
- **Match it to its document.** A v3 certificate can be checked against the original
  text, down to the position of each quote.
- **See how tampering shows up.** Run ten example cases with `npm run demo`, or
  browse them in [the offline walkthrough](walkthrough/index.html).
- **Write your own verifier.** The [hash recipes](docs/certificates.md#recipes) are
  documented, and a separate script built the examples from them.

## What it taught me

These lessons apply to any AI product that signs its output.

1. **Say what the signature does not cover.** A valid signature is easy to
   over-read. A renamed file still passes, because its name was never signed, so
   the tool lists every field of that kind.
2. **Unaltered does not mean right.** A pass shows that the signed parts have not
   changed. It says nothing about whether the findings are correct.
3. **Sign the context as well as the findings.** Versions 1 and 2 left the date and
   the document's details unsigned. Version 3 signs the date and the document's
   hashes ([coverage table](docs/certificates.md#what-the-signature-covers)).
4. **Test every field.** A [test](src/__tests__/coverage.test.ts) edits each field of
   the test certificates in turn and checks that exactly the edits to signed fields
   fail. [Another](src/__tests__/no-network.test.ts) confirms that `verify` never
   calls the network.

## Try it

Install once from a clone, with Node.js 22 or later ([versions](#development)).
Only this step uses the network, to reach the npm registry.

```sh
npm ci
npm run build
```

Then, offline, run the ten cases (the demo fails on any unexpected result):

```sh
npm run demo
```

```text
Original             exit 0    Certificate verification successful
Source matches       exit 0    Certificate verification successful
Finding edited       exit 3    findingsDataHash mismatch
Filename edited      exit 0    document.filename is outside the signature
Source edited        exit 3    documentHash mismatch
Ledger edited        exit 3    candidateLedgerHash mismatch
Claim raised         exit 3    Root hash mismatch
Other signer         exit 3    Signature verification failed
Signature removed    exit 2    Certificate schema validation failed
Key revoked          exit 4    The signing key is revoked
```

Or verify one certificate (output trimmed; `<clone>` is your clone's path):

```sh
node dist/index.js verify examples/certificate.json --manifest examples/keys.json
```

```text
✓ Certificate verification successful
  Schema:       analysis.cert.v3
  Verified:     artifact integrity (the signature over the root, and the findings, core and ledger hashes recomputed from this file)
  Not verified: pipeline reproducibility (the analysis was not rerun; see docs/certificates.md)

  Keys from:   <clone>/examples/keys.json (--manifest)
  Signing key: example-key-1 (active)
  Key window:  from 2026-12-01T00:00:00.000Z (no expiry given)
  Fingerprint: sha256:96c2aa25c7f16dbc54b510adb00e65dfd31ed788befbf882884ff8c34aba3c69
  Trust rests on this fingerprint: compare it with one the issuer publishes.

  Covered by the signature:
    schemaVersion                  analysis.cert.v3
    claimLevel                     review_record
    issuedAt                       2026-12-10T00:00:00.000Z
    analysisId                     example-analysis-1
    ...
    findingsCore                   all of it (claims 1, assumptions 1, contradictions 1, questions 1; risk score 58)
    candidateLedger                15 fields of each of its 5 rows, as a set (row order is not covered)

  Not covered by the signature (could have been changed after signing): 4 fields
    document.documentId            example-document-1
    document.filename              document.md
    document.contentType           text/markdown
    document.ingestedAt            2026-12-10T00:00:00.000Z
```

## Main limits

- **No official keys yet.** A pass shows only that the holder of your
  manifest's key signed it; Discepta has published none to compare with.
- **A pass is not a review.** It cannot say whether a finding is right, and
  nothing here reruns the analysis.
- **Not tried on a certificate Discepta itself issued.** Agreement with the
  issuer rests on fixtures copied from the issuer's private tests.

## Go deeper

- [What a certificate proves](docs/certificates.md): every check, what each
  version signs, and the hash recipes; [Terms](docs/certificates.md#terms)
  defines the words used here.
- Below: the [quick start](#quick-start),
  [keys and trust](#trust-where-the-keys-come-from),
  [exit codes](#exit-codes), [all limits](#limits) and
  [history](#how-this-was-made).

## Full documentation

Reference material: the ten-case demo in detail, the quick start, the trust
model, exit codes, limits, commands and examples.

### Compare ten cases offline

After downloading the repository, open [the local walkthrough](walkthrough/index.html) in
a browser. Select **Finding edited**, then **Filename edited**. Each case shows the
changed fields, the recorded result and the command to reproduce it. The page displays
an example. Run the CLI to verify a certificate.

From a clone, run `npm ci` once with Node.js 22 or later. Then run

```sh
npm run build
npm run demo
```

The demo runs the compiled CLI ten times. An edited finding fails with exit 3.
A changed source document also fails with exit 3 when provided for coherence checking.
The renamed file passes with exit 0 and the CLI lists the filename as unsigned.
A revoked key returns 4 under the default policy. Run `npm run --silent demo -- --json`
for the exact arguments and results. The demo itself succeeds only if every outcome
matches its expectation. Run `node scripts/inspect.mjs --check` to compare all ten results
with the walkthrough, or `node scripts/inspect.mjs --write` to regenerate it.

The example uses a throwaway key and an invented memo. For a real check you need
a trusted key from an independent channel. A signature cannot determine whether a
finding is correct.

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
from and the signing key's fingerprint, and lists each field of the
certificate, apart from the signature block, as covered or not covered by the
signature. Expect exit code 0, with "Certificate verification successful".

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

The keys in a manifest, each with its fingerprint. Expect exit code 0, with "sha256:96c2aa25c7f16dbc54b510adb00e65dfd31ed788befbf882884ff8c34aba3c69".

```sh
node dist/index.js keys list --manifest examples/keys.json
```

Add `--json` to any command for machine-readable output.

Every value read from a certificate or a key manifest is printed with each
character in the Unicode categories Cc (controls), Cf (format characters), Zl
(line separator) and Zp (paragraph separator) shown as a visible escape, so a
crafted file cannot recolour, reorder or hide what the terminal shows.
`--json` writes those characters as JSON escapes, which parse back to the
exact values.

## Trust: where the keys come from

`verify` checks the signature with the key manifest entry whose `keyId` the
certificate names, so the manifest, a JSON list of public keys, is the trust
anchor.

- `verify --manifest <file>` uses that file. Without `--manifest`, `verify`
  uses the per-user cache that only `keys pull --url <url>` writes:
  `$XDG_CACHE_HOME/discepta-verifier/manifest.json`, or
  `~/.cache/discepta-verifier/manifest.json`.
- It never reads keys from the current directory, so a folder that ships its
  own manifest next to a forged certificate cannot make the forgery verify.
- A manifest that lists one `keyId` twice, or one public key under two
  `keyId`s, is refused (exit 7). So is a manifest holding a key under which a
  signature needs no private key: the identity point or another point of
  small order, or an encoding that is not canonical.
- `keys pull` has no default URL. It fetches over https only (plain http only
  for localhost), refuses redirects, caches nothing invalid, and records the
  URL it fetched from. `verify` and `keys list` print that URL with the cache
  path.
- A URL is fetched as given, but recorded and printed only as its origin and
  path, never its query or fragment, so a token there is never written down.
  A URL with a username or password in it is refused (exit 2): a key manifest
  is public.
- Every run that finds the signing key in the manifest prints where the keys
  came from and the key's fingerprint, the SHA-256 of its 32 raw bytes, even
  when a later check fails and under `--quiet`.

Trust rests on comparing that fingerprint with one the issuer publishes
through a channel you trust. **There are no official Discepta keys or
fingerprints to pin yet.** Until there are, a pass proves only that the holder
of the key in your manifest signed the certificate. The key in
`examples/keys.json`, fingerprint
`sha256:96c2aa25c7f16dbc54b510adb00e65dfd31ed788befbf882884ff8c34aba3c69`,
is a throwaway made for the examples: trust it for nothing else.

## What a pass means

| Claim level | The question | Checked by |
| --- | --- | --- |
| Artifact integrity | Are the signed parts of this certificate unaltered since the key holder signed them, with findings (and, in v3, a candidate ledger) that hash to the signed values? | `verify`, for v1, v2 and v3 |
| Review-record coherence | Was this v3 certificate issued for this exact document, and does each anchored quote sit where it says? | `verify --check-coherence <doc>`, for v3 certificates of text documents |
| Pipeline reproducibility | Would rerunning the issuer's analysis give the same findings? | Not checked: `reproduce` always exits 2 |

None of them says the findings are right. [docs/certificates.md](docs/certificates.md)
explains each level, what each step checks, which fields each version signs,
and the hash recipes.

`verify` also fails a certificate whose signing key is revoked, or whose
`issuedAt` falls outside the key's validity window (exit 4). `--allow-revoked`
accepts a revoked key for a historical check of a certificate issued before
the revocation, and reports the key as revoked instead of a plain pass. It
cannot tell a genuine old certificate from one signed after the revocation
with a stolen key and a backdated `issuedAt`, because `issuedAt` is the
signer's word.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success (for `diff`: no structural drift) |
| 1 | Usage or other error, including `--check-coherence` on a v1 or v2 certificate or a PDF or DOCX source, and a `keys` URL that is not https (or http for localhost) |
| 2 | The certificate is not strict JSON or its structure is invalid: for example bytes that are not UTF-8, a member name given twice, a number out of range, an array or object nested deeper than 64 levels, a root value that could be read two ways, a required value that is missing, `null` or `""`, two ledger rows with the same step and ordinal, or a key named `__proto__` in the hashed data, which the issuer's hash skips. Also a `keys` URL with a username or password in it, and `reproduce`, always |
| 3 | A signature, hash or coherence check failed, including a signature not in its canonical form |
| 4 | The signing key was not valid at `issuedAt`: revoked, or outside its validity window |
| 5 | `diff`: structural drift (the stored core hash or document hash differs) |
| 7 | The key manifest cannot be read or is invalid, including bytes that are not UTF-8, an array or object nested deeper than 64 levels, a `keyId` or public key listed twice, or a public key of small order or not in canonical form |
| 9 | No key manifest (no `--manifest` and nothing cached, for `verify` and `keys list`), a fetch refused by `--no-network`, or a network error in `keys pull` or `keys list --url` |

## Limits

- **v1 and v2 sign less.** Their signature covers the schema version, the core
  hash (and through it the findings) and the method versions; v2 adds the
  source lineage. Their `analysisId`, `issuedAt` and every `document` field
  could have been changed after signing; the first line of the output says
  so, and the output lists them under "Not covered by the signature". v3
  signs those too, except the document's ID, filename, content type and
  ingestion time. See the
  [table](docs/certificates.md#what-the-signature-covers).
- **Some v3 values are checked only as signed values.**
  `hashes.candidateLedgerFileHash`, `hashes.candidateLedgerByteSize`,
  `hashes.reproducibilityProfileHash` and `hashes.reviewerAttestationHash`
  describe files that are not in the certificate: `verify` confirms the
  issuer signed them and compares them with nothing. The same holds for
  `lineage.promptSetHash`, a hash of prompts that are not published, and,
  without `--check-coherence`, for the document hashes.
- **Document checks are for text only.** `--check-coherence` needs a v3
  certificate whose source was read as plain UTF-8 text
  (`text-passthrough-v1`). PDF and DOCX sources need the issuer's text
  extractor, which is not included.
- **Coherence covers ledger rows, not findings.** It checks each anchored
  quote in the candidate ledger against the document. It does not check that
  each finding matches a ledger row, or that the `evidence` text inside a
  finding appears in the document.
- **`issuedAt` is the issuer's word.** The key-validity check compares it with
  the key's dates; in v1 and v2 the signature does not cover it, and a
  historical check cannot catch a backdated certificate signed with a stolen
  key.
- **`diff` does not verify.** It compares two certificates without checking
  signatures or hashes, so run `verify` on both first.
- **No rerun.** Nothing here reruns the issuer's analysis or judges its
  findings; a signed `pipeline_reproducible` claim is reported as the
  issuer's claim, unchecked.
- **Analysis certificates only.** Matter journals, delivery records and other
  Discepta records are out of scope.

## Commands

Run them as `node dist/index.js ...` from a clone. The package is not published
to npm yet.

| Command | What it does |
| --- | --- |
| `verify <certificate> [--manifest <file>] [--check-coherence <doc>] [--allow-revoked]` | Verify a certificate (exit codes above) |
| `keys pull --url <url>` | Fetch a key manifest over https into the per-user cache |
| `keys list [--manifest <file> \| --url <url>]` | List every key in the cache, a file or a URL, with fingerprints, marking expired and revoked keys |
| `diff <from> <to> [--verbose]` | Compare two certificates; exit 5 on structural drift |
| `reproduce <certificate>` | Not available: always exits 2 |

Global options: `--json`; `--quiet`, which leaves out `verify`'s field lists
but still prints its verdict, every qualification, where the keys came from
and the fingerprint (for `keys` and `diff` it prints nothing on success, so
only the exit code tells the result); and `--no-network`, which refuses
`keys pull` and `keys list --url` (exit 9).

Every command reports a failure the same way. Without `--json` it prints
"✗" and the message on stderr. With `--json` it prints one object on stdout:
`{"error": "<message>", "details": <more, only when there is more>, "exitCode": <code>}`.
A success never has an `error` member. A usage error is reported the same way,
with exit 1: a missing argument or option value, an unknown option or command,
or no command at all, whose details are the usage. `--help` and `--version`
print to stdout and exit 0.

## Examples

`examples/make-examples.mjs` made everything in `examples/` from
`examples/document.md`, with a throwaway key whose private half was never
written down. It computes the hashes from the recipes in
[docs/certificates.md](docs/certificates.md#recipes) without this package's
code, so the examples check the recipes on one document.
`npm run examples` makes a fresh set with a new key in a new temporary folder
and prints the folder's path; it never overwrites the committed files. To
replace them, run `node examples/make-examples.mjs examples`.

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
run the built command exactly as this README shows.

The command needs Node.js 22 or later: package.json's `engines` field says
`"node": ">=22"`. Running the tests needs a version that the test runner,
vitest, supports. Its `engines` field, recorded in package-lock.json, says
`^22.12.0 || ^24.0.0 || >=26.0.0`: Node.js 22.12 or a later 22 release, any
24 release, or 26 and later, so not 23 or 25. CI runs on Node.js 22 and 24.

## How this was made

Built with AI coding agents under my rules, reviewed by a second model.

The verifier runs independently of the service that issued the certificate.
The ten-case demo exercises the built command with a local manifest and disposable
example keys. See the [coverage table](docs/certificates.md#what-the-signature-covers).

History starts at extraction: the code was copied from a private monorepo at
commit 5e295dc4 and changed from there, as the commit log shows.

## License

MIT. See [LICENSE](LICENSE).
