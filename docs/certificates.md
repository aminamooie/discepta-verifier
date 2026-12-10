# What a certificate proves

A Discepta analysis certificate is a JSON file that the issuer signs when an
analysis finishes. It holds the analysis findings (`findingsCore`: claims,
assumptions, contradictions, questions and metrics), hashes of those findings
and of the method that produced them, and an Ed25519 signature over a root hash
built from those values.

This verifier checks three formats:

| `schemaVersion` | Root hash covers | Notes |
| --- | --- | --- |
| `analysis.cert.v1` | 5 values | The original format. |
| `analysis.cert.v2` | 7 values | v1 plus a source lineage: the ID and core hash of the earlier analysis this one was built on. `lineage.sourceLineage` is required. |
| `analysis.cert.v3` | 24 values | Also binds the document, the prompt-set hash, the candidate ledger and a claim level, and embeds the candidate ledger itself. |

It does not verify any other kind of Discepta record, such as Matter journals
or delivery records.

## Three claim levels

| Level | The question | How to check it |
| --- | --- | --- |
| Artifact integrity | Is this the certificate the key holder signed, unaltered, and do the findings (and, in v3, the candidate ledger) inside it hash to the signed values? | `verify`, for v1, v2 and v3 |
| Review-record coherence | Was this v3 certificate issued for this exact document, and does each anchored quote sit where the certificate says it does? | `verify --check-coherence <doc>`, for v3 certificates of text documents |
| Pipeline reproducibility | Would rerunning the issuer's analysis on the document produce the same findings? | Not checked. `reproduce` always exits 2. |

Each level builds on the one before it. None of them says whether the findings
are right.

## Artifact integrity: `verify`

`verify` runs these steps in order and stops at the first failure:

1. Parse the JSON (exit 2 on failure) and check the structure: required fields,
   hash formats (`sha256:` and 64 lowercase hex digits), finding IDs (`C-001`,
   `A-001`, `X-001`, `Q-001`), the v2 source lineage, and for v3 the claim
   level, the lineage versions and the shape of every ledger row (exit 2).
2. Rebuild the root hash from the certificate's own fields and compare it with
   `hashes.certificateRootHash` (exit 3).
3. Recompute `findingsDataHash` from `findingsCore` (exit 3).
4. Recompute `coreHash` from the metrics, `engineVersion`, `promptSetVersion`
   and `findingsDataHash` (exit 3).
5. For v3, recompute `candidateLedgerHash` from the embedded ledger (exit 3).
6. Look up `verification.signature.publicKeyId` in the key manifest (see
   [Where the keys come from](#where-the-keys-come-from)): exit 3 if the key is
   not there, exit 7 if the manifest cannot be read or is malformed, exit 9 if
   there is no manifest.
7. Check the Ed25519 signature over the root hash with that public key
   (exit 3).
8. Check that the key was valid when the certificate says it was issued
   (exit 4); see [Revoked and expired keys](#revoked-and-expired-keys).

Steps 3 to 5 matter because the root holds hashes, not the data behind them.
Without them, someone could edit a finding, leave the stored hashes alone, and
the root and signature would still check out.

### What a pass proves

- Whoever holds the private key for that public key signed this root hash, and
  every value the root covers (table below) is as signed.
- The embedded `findingsCore`, every field of every finding and the metrics, is
  the one the signed hashes commit to.
- In v3, the embedded candidate ledger is the one `candidateLedgerHash`
  commits to. The hash covers 15 fields of each row (listed under
  [Recipes](#recipes)) and does not depend on row order.

### What a pass does not prove

- **That the key is Discepta's.** The verifier trusts whatever key manifest you
  give it: the manifest is the trust anchor. Compare the signing key's
  fingerprint, which every run prints, with one the issuer publishes. See
  [Where the keys come from](#where-the-keys-come-from).
- **That the findings are correct, complete or well reasoned.** A certificate
  records what an analysis produced. It is not a review of that analysis.
- **Anything about the fields the signature does not cover** (see the next
  table). They can be changed without failing verification.
- **When the certificate was signed.** `issuedAt` is what the issuer wrote.
  The key-validity check (step 8) compares it with the key's dates, but only
  v3 signs it: in v1 and v2 anyone could have edited it, and the output says
  so.

### Revoked and expired keys

Step 8 judges a genuine signature by a key in the manifest. Each rule below
fails with exit 4:

- A key with `status: "revoked"` fails. `--allow-revoked` accepts it for a
  historical check: the output then reports the key as revoked, with its
  `revokedAt` (or says the manifest gives none), never prints an unqualified
  "verified", and in `--json` sets `verdict` to `verified_with_revoked_key`
  instead of `verified`.
- `issuedAt` must not be before the key's `createdAt`.
- `issuedAt` must be before the key's `expiresAt`, when the manifest gives one.
- With `--allow-revoked`, `issuedAt` must be before the key's `revokedAt`, when
  the manifest gives one.
- `issuedAt` must be a timestamp the check can compare (see the manifest
  format under [Recipes](#recipes)).

So the window is `createdAt` (inclusive) to `expiresAt` (exclusive), ending
at `revokedAt` for a revoked key. A key that has since expired still verifies
certificates issued inside its window: expiry stops a key from signing, not
its old signatures from verifying. A key marked `retiring` passes, with a
warning.

### What the signature covers

| Field | v1 | v2 | v3 |
| --- | --- | --- | --- |
| `schemaVersion` | yes | yes | yes |
| `hashes.certificateRootHash` (the signed value itself) | yes | yes | yes |
| `findingsCore`, all of it, through `findingsDataHash` and `coreHash` | yes | yes | yes |
| `hashes.coreHash` | yes | yes | yes |
| `hashes.findingsDataHash` | through `coreHash` | through `coreHash` | yes |
| `lineage.engineVersion`, `promptSetVersion`, `coreSchemaVersion` | yes | yes | yes |
| `lineage.sourceLineage` (`sourceAnalysisId`, `sourceCoreHash`) | no | yes | yes; when absent, bound as empty |
| `claimLevel` | n/a | n/a | yes |
| `issuedAt`, `analysisId` | **no** | **no** | yes |
| `document.documentHash`, `document.byteSize` | **no** | **no** | yes |
| `document.canonicalTextHash`, `document.textExtractorVersion` | n/a | n/a | yes |
| `lineage.promptSetHash` | no | no | yes |
| `lineage.contractVersion`, `compilerVersion`, `normalizerVersion` | n/a | n/a | yes |
| `hashes.candidateLedgerHash`, and through it 15 fields of each embedded ledger row, as a set (not the row order) | n/a | n/a | yes |
| `hashes.candidateLedgerFileHash`, `candidateLedgerByteSize`, `reproducibilityProfileHash`, `reviewerAttestationHash` | n/a | n/a | yes; the files they name are not part of the certificate and are not checked |
| `document.documentId`, `filename`, `contentType`, `ingestedAt` | **no** | **no** | no |
| `lineage.manifestHash` | no | no | no |
| Ledger row fields other than the 15 hashed ones | n/a | n/a | no |
| Any other field, anywhere, including fields this verifier does not know | no | no | no |

v1 and v2 sign only the method and the findings: the schema version, the core
hash (and through it the findings and their hash), the engine, prompt-set and
core-schema versions, and in v2 the source lineage. Their `analysisId`,
`issuedAt` and every `document` field could have been changed after signing.

v3 binds, beyond that: `claimLevel`, `issuedAt`, `analysisId`,
`document.documentHash`, `document.byteSize`, `document.canonicalTextHash`,
`document.textExtractorVersion`, `hashes.findingsDataHash` (directly, as well
as through `coreHash`), `hashes.candidateLedgerHash` and through it 15 fields
of every embedded ledger row, `hashes.candidateLedgerFileHash`,
`hashes.candidateLedgerByteSize`, `hashes.reproducibilityProfileHash`,
`hashes.reviewerAttestationHash`, `lineage.promptSetHash`,
`lineage.contractVersion`, `lineage.compilerVersion` and
`lineage.normalizerVersion`. Its source lineage is optional; when it is
absent, the root binds two empty values in its place.

The root binds each value as text. A number and the same digits as a string
give the same root (`4096` and `"4096"`), as do an absent value, `null` and an
empty string. An object or array at a signed position is not bound by its
content, so the verifier labels it not covered.

The signature block, `verification.signature` (`algorithm`, `publicKeyId`,
`signatureB64`), is not in the root. `publicKeyId` only picks the key;
pointing it at a different key makes the signature check fail. The output
reports the block with the signing key rather than as certificate content.

### How the output labels fields

Every successful run lists each field of the certificate under one of two
headings: "Covered by the signature" and "Not covered by the signature (could
have been changed after signing)". `findingsCore` and the v3 ledger appear as
single entries. `--json` output carries the same as `coveredBySignature`
(`fields`, a map from dotted path to value, and `structures`) and
`notCoveredBySignature` (a map from dotted path to value). A key that is not a
plain identifier is quoted as JSON in its path, so a top-level key named
`hashes.coreHash` shows as `["hashes.coreHash"]`, never as the signed
`hashes.coreHash`. For v1 and v2, the output also warns that the key-validity
check compared the key's dates with an `issuedAt` the signature does not
cover.

### Where the keys come from

A certificate verifies if any key in the manifest signed it, so whoever picks
the manifest picks what verifies. `verify` therefore reads keys from exactly
two places:

1. the file you name with `--manifest <file>`; or else
2. the per-user cache, which only `keys pull --url <url>` writes:
   `$XDG_CACHE_HOME/discepta-verifier/manifest.json` when `XDG_CACHE_HOME` is
   an absolute path, otherwise `~/.cache/discepta-verifier/manifest.json`.

It never reads keys from the current directory, where a downloaded folder
could ship a manifest holding its own key next to a forged certificate, and it
never uses the network. `keys pull` takes no default URL, fetches only over
`https://` (plain `http://` only for `localhost`), refuses redirects, and
caches nothing unless the manifest is valid.

Every run that reaches the key prints where the manifest came from and the
signing key's fingerprint: `sha256:` and the hex SHA-256 of the 32 raw
public-key bytes (not of the base64 text). `--json` output carries the same in
`key.source`, `key.path` and `key.fingerprint`, and `keys list` prints the
fingerprint of every key.

Trust rests on comparing that fingerprint with one the issuer publishes
through a channel you trust. Discepta has not yet published official keys or
fingerprints, so there is nothing official to pin yet; until it does, a pass
only proves that the holder of the key in your manifest signed the
certificate.

## Review-record coherence: `verify --check-coherence <doc>`

This runs only after every artifact-integrity step has passed, and only for v3
certificates whose `document.textExtractorVersion` is `text-passthrough-v1`:
documents whose text is their own UTF-8 bytes. It checks, in order:

1. `byteSize`: the file's length in bytes.
2. `documentHash`: the SHA-256 of the file's raw bytes.
3. `canonicalTextHash`: the SHA-256 of the file decoded as UTF-8, with no
   normalization of any kind.
4. Evidence spans: for each ledger row that has both a `resolved_span` and an
   `evidence_quote_hash`, the text from `start` to `end` must hash to
   `evidence_quote_hash`. Offsets count UTF-16 code units (JavaScript string
   indexes), not bytes and not characters.

Any mismatch exits 3. A v1 or v2 certificate, or a v3 certificate of a PDF or
DOCX source, exits 1: extracting text from those formats needs the issuer's
extractor, which this verifier does not include.

### What a pass proves

- The certificate was issued for exactly this file.
- Every anchored quote in the candidate ledger is the text at its recorded
  position in the file.

### What a pass does not prove

- That each finding in `findingsCore` matches a ledger row, or that the
  `evidence` strings inside findings appear in the document. Only ledger rows
  are compared with the document.
- Anything about ledger rows without a span, such as candidates rejected
  because their quote was not found. They are covered by the ledger hash but
  are not compared with the document.
- How a repaired span was chosen. When a candidate's quote did not match the
  document word for word, the issuer may have recorded a repaired span
  (`repair_succeeded: true`). This verifier checks that the span's text hashes
  to the recorded quote hash, as for every anchored row, and nothing more.

## Pipeline reproducibility: not checked

Proving reproducibility would mean rerunning the issuer's analysis pipeline,
with the same engine, prompts and model, on the same document and comparing the
resulting `coreHash`. That cannot be done offline, and this verifier does not
attempt it. `reproduce` exists only to say so, and always exits 2.

A v3 certificate may carry `claimLevel: "pipeline_reproducible"`. A passing
`verify` then proves that the issuer signed that claim, not that the claim
holds.

## `diff` does not verify

`diff <from> <to>` compares two certificates: core hash, document hash,
finding counts, engine and prompt versions, and (with `--verbose`) which
finding IDs were added or removed. It exits 5 on structural drift, meaning the
core hash or the document hash differs. It checks the structure of both files
but no signatures and no hashes, so run `verify` on both certificates first.

## Recipes

For anyone writing a second implementation.

- `contentHash(s)` is `"sha256:"` followed by the lowercase hex SHA-256 of the
  UTF-8 bytes of `s`.
- Canonical JSON sorts object keys by UTF-16 code unit at every level, keeps
  array order and adds no whitespace. For parsed JSON this equals
  `JSON.stringify` applied to a copy with every object's keys sorted.
- `findingsDataHash` = `contentHash(canonical(findingsCore))`.
- `coreHash` = `contentHash(canonical({ engineVersion, findingsDataHash, metrics, promptSetVersion }))`,
  where `metrics` is `findingsCore.metrics`.
- `candidateLedgerHash` = `contentHash(canonical(rows))`, after keeping only
  these 15 fields of each row: `step_id`, `ordinal_in_step`, `local_id`,
  `raw_candidate_json`, `contract_status`, `rejection_reason`,
  `taxonomy_code`, `evidence_quote_hash`, `resolved_span`,
  `accepted_finding_id`, `repair_attempted`, `repair_succeeded`,
  `contract_version`, `compiler_version`, `normalizer_version`; then sorting
  by `step_id` (UTF-16 code unit order) and then `ordinal_in_step`.
- Root hash: the values below joined with `"\n"`, then `"sha256:"` and the hex
  SHA-256 of that string.
  - v1: `schemaVersion`, `coreHash`, `engineVersion`, `promptSetVersion`,
    `coreSchemaVersion`.
  - v2: the v1 values, then `sourceAnalysisId`, `sourceCoreHash`.
  - v3: `schemaVersion`, `claimLevel`, `issuedAt`, `analysisId`,
    `documentHash`, `byteSize`, `canonicalTextHash`, `textExtractorVersion`,
    `coreHash`, `findingsDataHash`, `candidateLedgerHash`,
    `candidateLedgerFileHash`, `candidateLedgerByteSize`,
    `reproducibilityProfileHash`, `reviewerAttestationHash`, `engineVersion`,
    `promptSetVersion`, `promptSetHash`, `contractVersion`, `compilerVersion`,
    `normalizerVersion`, `coreSchemaVersion`, `sourceAnalysisId`,
    `sourceCoreHash`. A missing optional value is an empty string; a number is
    written in decimal.
- Signature: a detached Ed25519 signature over the UTF-8 bytes of the root hash
  string, `sha256:` prefix included, in base64.
- Key manifest: `{ "manifestVersion": "keys.v1", "publishedAt": ..., "keys": [...] }`.
  Each key has `keyId`, `algo` (`eddsa_ed25519`), `publicKeyBase64` (32 raw
  bytes, base64), `createdAt`, an optional `expiresAt` (later than
  `createdAt`), `status` (`active`, `retiring` or `revoked`), and an optional
  `revokedAt`, allowed only with `status: "revoked"`.
- Key fingerprint: `"sha256:"` and the lowercase hex SHA-256 of the 32 raw
  public-key bytes.
- Timestamps in the key-validity check (`issuedAt`, `createdAt`, `expiresAt`,
  `revokedAt`) must be RFC 3339: `YYYY-MM-DD` (midnight UTC), or
  `YYYY-MM-DDTHH:MM[:SS[.fraction]]` followed by `Z` or an offset such as
  `+02:00`. A date-time without a zone is refused, because it would mean local
  time. The fraction may have up to 9 digits, and comparisons are exact.
