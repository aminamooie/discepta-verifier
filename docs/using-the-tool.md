# Using the tool

This page has every command, where the keys come from, what the exit codes mean, and the limits in detail. If you
haven't run the tool yet, start with the [README](../README.md#check-a-certificate).
[What a certificate proves](certificates.md) goes one level deeper: every check, every signed field and every hash. Its
last section explains the [terms](certificates.md#terms).

[Eight commands to try](#eight-commands-to-try) · [Where the keys come from](#where-the-keys-come-from) ·
[What a pass means](#what-a-pass-means) · [All commands](#all-commands) · [Exit codes](#exit-codes) ·
[Limits in detail](#limits-in-detail) · [Working on the code](#working-on-the-code)

## Eight commands to try

After `npm ci` and `npm run build`, everything below runs offline, from the repository folder. The folder
[`examples/`](../examples/README.md) holds an invented memo, a certificate for it that is signed with a throwaway key,
a file with the public half of that key, and changed copies. Add `--json` to any command to get the answer as JSON.

**1. Check a certificate.** It passes (exit code 0): `Certificate verification successful`. The same line says how many
fields aren't signed. The answer also names the file that the key came from and the key's fingerprint, and it lists each
field of the certificate, apart from the signature itself, as covered or not covered by the signature.

```sh
node dist/index.js verify examples/certificate.json --manifest examples/keys.json
```

**2. Compare it with its document.** It passes (exit code 0) with one more line, `review-record coherence against` and
the memo's path: the certificate was issued for exactly this memo, and each quote with a recorded position is where the
certificate says.

```sh
node dist/index.js verify examples/certificate.json --manifest examples/keys.json --check-coherence examples/document.md
```

**3. Check a copy in which a finding was reworded.** It's rejected (exit code 3): `findingsDataHash mismatch`. The
findings no longer match their signed fingerprint.

```sh
node dist/index.js verify examples/tampered/findings.json --manifest examples/keys.json
```

**4. Check a forgery.** Here somebody changed the risk score, computed every hash again and signed with another key.
It's rejected (exit code 3): `Signature verification failed`.

```sh
node dist/index.js verify examples/tampered/re-signed.json --manifest examples/keys.json
```

**5. Compare the certificate with a changed document.** One word of the memo is different. It's rejected (exit code 3):
`documentHash mismatch`.

```sh
node dist/index.js verify examples/certificate.json --manifest examples/keys.json --check-coherence examples/tampered/document.md
```

**6. Check it when its key was revoked.** It's rejected (exit code 4): `The signing key is revoked`.

```sh
node dist/index.js verify examples/certificate.json --manifest examples/tampered/keys-revoked.json
```

**7. Check a copy with another document name in it.** It still passes (exit code 0), and the answer lists the new name,
`board-approved-plan.md`, under "Not covered by the signature".

```sh
node dist/index.js verify examples/tampered/filename.json --manifest examples/keys.json
```

**8. List the keys in a file.** Here it's one key (exit code 0), with the fingerprint
`sha256:96c2aa25c7f16dbc54b510adb00e65dfd31ed788befbf882884ff8c34aba3c69`.

```sh
node dist/index.js keys list --manifest examples/keys.json
```

**A certificate can come from anyone, so be careful with what it says.** The tool shows invisible control characters as
visible escapes, so a crafted file can't send commands to your terminal. Its words can still mislead you: a long value
can wrap onto the next line and look like a line of the answer. If a script reads the answer, use `--json`.
([Which characters are escaped](certificates.md#printing-untrusted-text))

## Where the keys come from

A signature is only worth as much as the key behind it. The keys are in a key manifest, which is a JSON list of public
keys, and `verify` checks the signature with the key manifest entry whose `keyId` the certificate names. So the manifest
is what you have to trust.

- **You choose it.** `verify --manifest <file>` uses that file. Without `--manifest`, `verify` uses the per-user cache
  that only `keys pull --url <url>` writes: `$XDG_CACHE_HOME/discepta-verifier/manifest.json`, or
  `~/.cache/discepta-verifier/manifest.json`.
- **It never comes with the certificate.** The tool doesn't read keys from the current folder, so somebody who puts
  their own key file next to a forged certificate gains nothing.
- **Unclear or weak keys are refused** (exit 7): a manifest that lists one `keyId` twice, or one public key under two
  `keyId`s, or a weak key, for which anybody could make a signature
  ([which keys are refused](certificates.md#what-a-pass-proves)).
- **`keys pull` has no default address.** It fetches over https only (plain http only for localhost), refuses redirects,
  caches nothing invalid, and records the URL it fetched from. `verify` and `keys list` print that URL with the cache
  path.
- **Keep secrets out of the address.** A URL is fetched as given, but recorded and printed only as its origin and path,
  never its query or fragment. So a token in the path would be written down. A URL with a username or password in it is
  refused (exit 2), since a key manifest is public.
- **You always see which key was used.** Every run that finds the signing key in the manifest prints where the keys came
  from and the key's fingerprint, which is the SHA-256 of its 32 raw bytes. It does so even when a later check fails,
  and under `--quiet`.

In the end, trust rests on comparing that fingerprint with one that the issuer publishes in a place you trust. **There
are no official Discepta keys or fingerprints to pin yet.** Until there are, a pass proves only that the holder of the
key in your manifest signed the certificate. The key in `examples/keys.json`, with the fingerprint
`sha256:96c2aa25c7f16dbc54b510adb00e65dfd31ed788befbf882884ff8c34aba3c69`, is a throwaway made for the examples. Trust
it for nothing else.

## What a pass means

There are three different questions, and the tool answers the first two:

| Question | Checked by |
| --- | --- |
| **Is it intact?** Are the signed parts of this certificate unaltered since the key holder signed them, with findings (and, in v3, a candidate ledger) that hash to the signed values? | `verify`, for v1, v2 and v3 |
| **Does it belong to this document?** Was this v3 certificate issued for this exact document, and does each anchored quote sit where it says? | `verify --check-coherence <doc>`, for v3 certificates of text documents |
| **Could it be repeated?** Would rerunning the issuer's analysis give the same findings? | Not checked: `reproduce` always exits 2 |

None of them says that the findings are right. [What a certificate proves](certificates.md) calls the three "artifact
integrity", "review-record coherence" and "pipeline reproducibility", and explains each step.

`verify` also fails a certificate whose signing key is revoked, or whose `issuedAt` falls outside the key's validity
window (exit 4). With `--allow-revoked` you can still check an older certificate, one that was issued before the key was
revoked. The answer then reports the key as revoked and isn't a plain pass. Such a check cannot tell a genuine old
certificate from one signed after the revocation with a stolen key and a backdated `issuedAt`, because `issuedAt` is the
signer's word.

## All commands

Run them as `node dist/index.js ...` from a clone. The package is not published to npm yet.

| Command | What it does |
| --- | --- |
| `verify <certificate> [--manifest <file>] [--check-coherence <doc>] [--allow-revoked]` | Check a certificate |
| `keys pull --url <url>` | Fetch a key manifest over https into the per-user cache |
| `keys list [--manifest <file> \| --url <url>]` | List every key in the cache, a file or a URL, with fingerprints, marking expired and revoked keys |
| `diff <from> <to> [--verbose]` | Compare two certificates; exit 5 on structural drift |
| `reproduce <certificate>` | Not available: always exits 2 |

Three options work with every command:

- `--json` prints the answer as JSON.
- `--quiet` leaves out `verify`'s field lists. It still prints the verdict with the number of unsigned fields, every
  qualification, where the keys came from and the fingerprint. For `keys` and `diff` it prints nothing on success, so
  only the exit code tells the result.
- `--no-network` refuses `keys pull` and `keys list --url` (exit 9). `verify` never uses the network, with or without
  it.

**When something fails,** every command reports it the same way. Without `--json` it prints "✗" and the message on
stderr. With `--json` it prints one object on stdout: `{"error": "<message>", "details": <more, only when there is
more>, "exitCode": <code>}`. A success never has an `error` member. A usage error is reported the same way, with exit 1:
a missing argument or option value, an unknown option or command, or no command at all, whose details are the usage.
`--help` and `--version` print to stdout and exit 0.

## Exit codes

A script can tell from the exit code what happened:

| Code | Meaning |
| --- | --- |
| 0 | Success. For `diff`: no structural drift. A revoked key passes only with `--allow-revoked`, and the answer says so. |
| 1 | Usage or other error, including `--check-coherence` on a v1 or v2 certificate or a PDF or DOCX source, and a `keys` URL that is not https (or http for localhost) |
| 2 | The certificate isn't valid JSON, or a part of it is missing or malformed ([everything that counts](certificates.md#artifact-integrity-verify), in steps 1 and 2). Also a `keys` URL with a username or password in it, and `reproduce`, always |
| 3 | A signature, hash or coherence check failed, including a signature not in its canonical form |
| 4 | The signing key was not valid at `issuedAt`: revoked, or outside its validity window |
| 5 | `diff`: structural drift (the stored core hash or document hash differs) |
| 7 | The key manifest can't be read or is invalid, for example because it lists a key twice or holds a weak key ([which keys are refused](certificates.md#what-a-pass-proves)) |
| 9 | No key manifest (no `--manifest` and nothing cached, for `verify` and `keys list`), a fetch refused by `--no-network`, or a network error in `keys pull` or `keys list --url` |

## Limits in detail

- **Versions 1 and 2 sign less.** Their signature covers the schema version, the core hash (and through it the findings)
  and the method versions; v2 adds the source lineage. Their `analysisId`, `issuedAt` and every `document` field could
  have been changed after signing. The first line of the output says so, and the output lists them under "Not covered by
  the signature". v3 signs those too, except the document's ID, filename, content type and ingestion time. The
  [table](certificates.md#what-the-signature-covers) has every field.
- **Some signed values in v3 can't be compared with anything here.** `hashes.candidateLedgerFileHash`,
  `hashes.candidateLedgerByteSize`, `hashes.reproducibilityProfileHash` and `hashes.reviewerAttestationHash` describe
  files that are not in the certificate: `verify` confirms the issuer signed them and compares them with nothing. The
  same holds for `lineage.promptSetHash`, a hash of prompts that are not published, and, without `--check-coherence`,
  for the document hashes.
- **Only text documents can be compared.** `--check-coherence` needs a v3 certificate whose source was read as plain
  UTF-8 text (`text-passthrough-v1`). PDF and DOCX sources need the issuer's text extractor, which is not included.
- **The comparison covers the recorded quotes, not the findings.** It checks each anchored quote in the candidate ledger
  against the document. It does not check that each finding matches a ledger row, or that the `evidence` text inside a
  finding appears in the document.
- **The date is the signer's word.** The key-validity check compares `issuedAt` with the key's dates. In v1 and v2 the
  signature does not cover it, and nothing here can catch a backdated certificate that was signed with a stolen key.
- **There may be a newer review.** An older certificate for the same document is genuine, too, and it passes. Compare
  its `issuedAt` and `analysisId` with what you expect. Version 3 signs both.
- **`diff` does not verify.** It compares two certificates without checking signatures or hashes, so run `verify` on
  both first.
- **Nothing is run again.** The tool doesn't repeat the issuer's analysis or judge its findings. It reports a signed
  `pipeline_reproducible` claim as the issuer's claim, unchecked.
- **Analysis certificates only.** Matter journals and delivery records use different formats and are outside its scope,
  as is every other Discepta record.

## Working on the code

```sh
npm ci
npm run typecheck
npm test
npm run build
```

`npm test` builds `dist/` first and then runs every test. Some of them run the built command exactly as the README and
this page show it.

The tool needs Node.js 22 or later: package.json's `engines` field says `"node": ">=22"`. The tests need a version that
the test runner, vitest, supports. Its `engines` field, recorded in package-lock.json, says `^22.12.0 || ^24.0.0 ||
>=26.0.0`: Node.js 22.12 or a later 22 release, any 24 release, or 26 and later, so not 23 or 25. CI runs on Node.js 22
and 24.

If you change an example or what the tool prints, draw the figure and the walkthrough again:

```sh
node scripts/figure.mjs --write
node scripts/inspect.mjs --write
```
