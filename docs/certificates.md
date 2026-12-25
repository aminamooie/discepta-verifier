# What a certificate proves

This page is the exact reference for Discepta's certificates: what each check does, which fields are signed, and how
every hash is computed. Read it if you want to know precisely what a pass means, or if you want to write your own
checker. For everyday use, [Using the tool](using-the-tool.md) is enough.

**The idea.** So that a review can be checked later, Discepta writes its findings into a JSON file, the certificate. It
computes a short fingerprint of the findings, called a hash, and combines it with other values into one root hash. It
signs that root hash with its private key. Anybody who has the file can compute the hashes again, and confirm with the
public key that nothing signed has changed since.

[What the signature covers](#what-the-signature-covers) · [Keys](#where-the-keys-come-from) ·
[Comparing with the document](#review-record-coherence-verify---check-coherence-doc) · [Hash recipes](#recipes) ·
[Terms](#terms)

## What is in a certificate

A certificate holds the findings of an analysis (`findingsCore`: claims, assumptions, contradictions, questions and
metrics), hashes of those findings and of the method that produced them, and an Ed25519 signature over the root hash.
[Terms](#terms) defines the words this page uses.

This verifier checks three formats:

| `schemaVersion` | Root hash covers | Notes |
| --- | --- | --- |
| `analysis.cert.v1` | 5 values | The original format. |
| `analysis.cert.v2` | 7 values | v1 plus a source lineage: the ID and core hash of the earlier analysis this one was built on. `lineage.sourceLineage` is required. |
| `analysis.cert.v3` | 24 values | Also binds the document, the prompt-set hash, the candidate ledger and a claim level, and embeds the candidate ledger itself. |

It does not verify any other kind of Discepta record, such as matter journals
or delivery records.

## Three claim levels

| Level | The question | How to check it |
| --- | --- | --- |
| Artifact integrity | Are the signed parts of this certificate unaltered since the key holder signed them, and do the findings (and, in v3, the candidate ledger) inside it hash to the signed values? | `verify`, for v1, v2 and v3 |
| Review-record coherence | Was this v3 certificate issued for this exact document, and does each anchored quote sit where the certificate says it does? | `verify --check-coherence <doc>`, for v3 certificates of text documents |
| Pipeline reproducibility | Would rerunning the issuer's analysis on the document produce the same findings? | Not checked. `reproduce` always exits 2. |

Each level builds on the one before it. None of them says whether the findings
are right. A v3 certificate also names, in its `claimLevel` field, the level
its issuer claims: `review_record` or `pipeline_reproducible` (see
[Terms](#terms)).

## Artifact integrity: `verify`

`verify` runs these steps in order and stops at the first failure:

1. Read the file as strict JSON (exit 2). The file must be UTF-8: a byte
   sequence that is not UTF-8 fails, and the message gives its byte offset.
   Nothing is read as U+FFFD, so a byte such as `FF` cannot stand in for a
   signed U+FFFD. (The original document for `--check-coherence` is decoded
   as the issuer decodes it, which does replace such bytes; see
   [Review-record coherence](#review-record-coherence-verify---check-coherence-doc).)
   One leading byte-order mark is allowed and ignored, as RFC 8259 permits.
   A member name given twice in one object (compared after decoding escapes,
   so `"title"` and its escaped spellings are the same name), a number too
   large to represent (such as `1e400`), and, inside `findingsCore` and
   `candidateLedger`, an integer beyond 2^53 - 1 whose digits would read back
   as a different number, all fail. So does an array or object nested deeper
   than 64 levels, counting the top-level object as level 1; the message gives
   the limit and the path to the first value past it. The check runs while the
   file is read, before any step that walks the value recursively. The
   issuer's code at commit 5e295dc4 nests 5 levels at most. Its certificate
   builder and generator write the parts its certificate types define, and
   the deepest values are a finding's `evidence`, `claimIds` or `targets`
   list and a ledger row's `raw_candidate_json` with its `severityInputs` or
   its list of links, a shape set by the strict output schemas the issuer
   gives the model. The key manifest format nests 3 levels: the manifest,
   `keys`, a key (`src/lib/manifest.ts` in this repository). The limit is
   more than 12 times 5. A key manifest nested too deep fails the same way,
   with exit 7.
2. Check the structure (exit 2): required fields, hash formats (`sha256:` and
   64 lowercase hex digits), finding IDs (`C-001`, `A-001`, `X-001`,
   `Q-001`), the v2 source lineage, for v3 the claim level, the lineage
   versions and the shape of every ledger row, that no two ledger rows share
   a `step_id` and `ordinal_in_step`, the type of every value the root hash
   binds (see [Root values](#root-values)), and that no key in the hashed data
   is named `__proto__` (see [Recipes](#recipes)).
3. Rebuild the root hash from the certificate's own fields and compare it with
   `hashes.certificateRootHash` (exit 3).
4. Recompute `findingsDataHash` from `findingsCore` (exit 3).
5. Recompute `coreHash` from the metrics, `engineVersion`, `promptSetVersion`
   and `findingsDataHash` (exit 3).
6. For v3, recompute `candidateLedgerHash` from the embedded ledger (exit 3).
7. Look up `verification.signature.publicKeyId` in the key manifest (see
   [Where the keys come from](#where-the-keys-come-from)): exit 3 if the key is
   not there, exit 7 if the manifest cannot be read or is invalid, exit 9 if
   there is no manifest.
8. Check the Ed25519 signature over the root hash with that public key
   (exit 3). Only the signature's canonical form passes: standard padded
   base64 of exactly 64 bytes, whose second half, S, is below the group order
   L, as RFC 8032 requires. Other spellings of the same bytes, and S + L, which
   some libraries accept as the same signature, fail.
9. Check that the key was valid when the certificate says it was issued
   (exit 4); see [Revoked and expired keys](#revoked-and-expired-keys).

Steps 4 to 6 matter because the root holds hashes, not the data behind them.
Without them, someone could edit a finding, leave the stored hashes alone, and
the root and signature would still check out.

Four v3 values describe files that are not in the certificate:
`hashes.candidateLedgerFileHash`, `hashes.candidateLedgerByteSize`,
`hashes.reproducibilityProfileHash` and `hashes.reviewerAttestationHash`.
`verify` checks them only as signed values: the signature shows the issuer
wrote them, and nothing here compares them with any file. The same holds for
`lineage.promptSetHash`, a hash of prompts this verifier does not have, and,
without `--check-coherence`, for the document hashes.

### What a pass proves

- Whoever holds the private key for the public key the certificate names
  signed this root hash, and every value the root covers (table below) is as
  signed.
- The embedded `findingsCore`, every field of every finding and the metrics, is
  the one the signed hashes commit to.
- In v3, the embedded candidate ledger is the one `candidateLedgerHash`
  commits to. The hash covers 15 fields of each row (listed under
  [Recipes](#recipes)). The rows are sorted before hashing, and no two rows
  may share a `step_id` and `ordinal_in_step` (the issuer keeps one row per
  pair), so the hash does not depend on the order of the rows in the file.

The first point holds only for a key that takes a private key to sign with, so
`verify` refuses a key manifest (exit 7, naming the `keyId`) that holds one of
these public keys:

- the identity point, or any other of the eight points of small order. Under
  such a key a signature can be made without any private key: R = identity
  and S = 0 verify every root under the identity, and about one root in 2, 4
  or 8 under the others, by the point's order;
- an encoding that is not canonical (RFC 8032, section 5.1.3): a y
  coordinate not below p = 2^255 - 19, or x = 0 with the sign bit set. Some
  libraries, among them the one this verifier uses, read such an encoding as
  the point it spells another way.

The check applies wherever the manifest comes from: `--manifest`, the
per-user cache, `keys list` and `keys pull`. A key of mixed order, a point of
large order plus a small-order part, is not checked: signing under it still
takes the private scalar of its large-order part. A key made the usual way,
the base point times a secret scalar, is never refused.

### What a pass does not prove

- **That the key is Discepta's.** The verifier trusts whatever key manifest you
  give it: the manifest is the trust anchor. Compare the signing key's
  fingerprint, which the output gives, with one the issuer publishes. See
  [Where the keys come from](#where-the-keys-come-from).
- **That the findings are correct, complete or well reasoned.** A certificate
  records what an analysis produced. It is not a review of that analysis.
- **Anything about the fields the signature does not cover** (see the next
  table). They can be changed without failing verification.
- **When the certificate was signed.** `issuedAt` is the signer's word. The
  key-validity check (step 9) compares it with the key's dates, but only v3
  signs it: in v1 and v2 anyone could have edited it, and the output says so.

### Revoked and expired keys

Step 9 judges a genuine signature by a key in the manifest. Each rule below
fails with exit 4:

- A key with `status: "revoked"` fails. `--allow-revoked` accepts it for a
  historical check: a check of a certificate issued before the revocation.
  The output then reports the key as revoked, with its `revokedAt` (or says
  the manifest gives none), never prints an unqualified "verified", and in
  `--json` sets `verdict` to `verified_with_revoked_key` instead of
  `verified`. A historical check cannot tell a genuine old certificate from
  one signed after the revocation with a stolen key and a backdated
  `issuedAt`, because `issuedAt` is the signer's word; the output says so.
- `issuedAt` must not be before the key's `createdAt`.
- `issuedAt` must be before the key's `expiresAt`, when the manifest gives one.
- With `--allow-revoked`, `issuedAt` must be before the key's `revokedAt`, when
  the manifest gives one.
- `issuedAt` must be a timestamp the check can compare (see the timestamp
  forms under [Recipes](#recipes)).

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
| `hashes.candidateLedgerFileHash`, `candidateLedgerByteSize`, `reproducibilityProfileHash`, `reviewerAttestationHash` | n/a | n/a | yes, as values; the files they describe are not part of the certificate and are not checked |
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

### Root values

The root joins its values as text, with a newline between each, so `verify`
refuses (exit 2) a certificate whose root values could be read two ways:

- a value holding a newline or any other control character from U+0000 to
  U+001F, which could move text from one value into the next;
- a value holding a lone surrogate, which UTF-8 would write as U+FFFD;
- an object or an array where the format has a value;
- a value of the wrong type. Every root value is text (a JSON string) except
  the two byte sizes, `document.byteSize` and `hashes.candidateLedgerByteSize`,
  which must be whole numbers from 0 to 2^53 - 1. So `4096` and `"4096"`,
  which would give the same root, can never both pass.

An absent value, `null` and an empty string are all written as the empty
string, and so give the same root. That is how the issuer writes an optional
value it does not have; [Recipes](#recipes) lists which values are optional.
A required value can be none of the three: `verify` refuses (exit 2) a
certificate in which one is absent, `null` or `""`, because the root could not
tell it from a value left out. The issuer has always written every required
value, the method versions of v1 and v2 among them (`engineVersion`,
`promptSetVersion`, `coreSchemaVersion`), as a string that is not empty.
`verify` also refuses a `document`, `lineage`, `hashes`, `findingsCore` or
`verification` that is not a JSON object, since every value in it would read
as absent.

The signature block, `verification.signature` (`algorithm`, `publicKeyId`,
`signatureB64`), is not in the root. `publicKeyId` only picks the key;
pointing it at a different key makes the signature check fail. The output
reports the block with the signing key rather than as certificate content.

### How the output labels fields

The first line of a pass says what kind of pass it is. "Certificate
verification successful" is kept for an unqualified pass, and the same line
says how many fields the signature does not cover: "4 fields are not signed and
could have been changed". A revoked key
accepted by `--allow-revoked` gives "Signature and hashes check out, but the
signing key is revoked", and a v1 or v2 certificate gives "Signature and hashes
check out, but analysis.cert.vN does not sign analysisId, issuedAt or any
document field". Lines starting with `!` follow, one for each qualification:
the revocation and what a historical check cannot tell, the v1 or v2 gap, a
`retiring` key, and a signed `pipeline_reproducible` claim, which this
verifier does not check. A passing `--check-coherence` adds a line naming the
document: "Verified: review-record coherence against" and its full path.

Then every field of the certificate, apart from the signature block, is listed
under one of two headings. "Covered by the signature" lists the signed values,
with `findingsCore` and the v3 ledger as single entries. "Not covered by the
signature (could have been changed after signing)" gives the number of fields
first, then the fields the certificate format defines, such as
`document.filename`, then, under "Not part of the certificate format", every
field the file adds that the format does not define. No field is left out,
however many there are. One thing is shortened: a value longer than 200
characters shows its first 200 and its length; `--json` gives it whole.
Nesting is never cut short: a file nested deeper than 64 levels is refused
when it is read (step 1), so every field shows at its full path. A key that
is not a plain identifier is quoted as JSON in its path, so a top-level key
named `hashes.coreHash` shows as `["hashes.coreHash"]`, never as the signed
`hashes.coreHash`.

`--json` output carries the same: `verdict`, `warnings`, `coveredBySignature`
(`fields`, a map from dotted path to value, and `structures`),
`notCoveredBySignature` (a map from dotted path to value), `key`, and, after a
passing `--check-coherence`, `coherenceChecked` and `coherenceDocument`. A
failure, from `verify` or any other command, is one object of another shape:
`error` (the message), `details` (only when there is more to say; when a check
fails after the key was found, it holds `key`) and `exitCode`.

`--quiet` leaves out the field lists and the lines on what was and was not
verified. It still prints the first line, every `!` line, the coherence line,
where the keys came from and the fingerprint.

### Printing untrusted text

Every value taken from a certificate or a key manifest is printed with each
character in the Unicode general categories Cc (control), Cf (format), Zl
(line separator) and Zp (paragraph separator) replaced by a visible escape:
`\x` and two hex digits up to U+00FF, `\u` and four hex digits up to U+FFFF,
and `\u{...}` with the code point in hex above that. Among them are the
terminal escape character, bidirectional controls such as U+202E and U+2066,
the Arabic letter mark U+061C, the soft hyphen U+00AD, the byte-order mark
U+FEFF, the interlinear annotation characters U+FFF9 to U+FFFB and the tag
characters U+E0001 and U+E0020 to U+E007F. So a crafted file cannot send control codes to a terminal or change the
direction of its text. Visible letters and spaces are left alone, so a long
value can still wrap onto the next line and look like a line of the answer. A
program should read `--json`, not this output. `--json` writes the same
characters as JSON escapes (two for a character above U+FFFF), so a JSON
parser still returns the exact values. The categories are those of the
Unicode tables in the running Node.js.

No value can make the output itself fail. The values the output reads for
itself must have the type the issuer writes, or `verify` fails (exit 2)
before it prints anything: the risk score, `findingsCore.metrics.riskScore`,
a number; the key ID and the signature, `verification.signature.publicKeyId`
and `signatureB64`, strings; and in v1 and v2 `issuedAt`, a string, which the
key-validity check reads. Every other value is printed as it is, a string as
text and anything else as its JSON text, and so is a value a failure message
names. The output is built whole before any of it is printed, so a verdict
never comes before a failure. A key manifest's `publishedAt`, which
`keys list` and `keys pull` print, must be present and is printed the same
way, whatever its type.

### Where the keys come from

`verify` checks the signature with the manifest entry whose `keyId` matches the
certificate's `verification.signature.publicKeyId`, so whoever picks the
manifest picks what verifies. A manifest that lists one `keyId` twice, or one
public key under two `keyId`s, is invalid (exit 7): otherwise the order of its
entries would decide which one counts, or a revoked key could come back under
a second name. `verify` reads keys from exactly two places:

1. the file you name with `--manifest <file>`; or else
2. the per-user cache, which only `keys pull --url <url>` writes:
   `$XDG_CACHE_HOME/discepta-verifier/manifest.json` when `XDG_CACHE_HOME` is
   an absolute path, otherwise `~/.cache/discepta-verifier/manifest.json`.

It never reads keys from the current directory, where a downloaded folder
could ship a manifest holding its own key next to a forged certificate, and it
never uses the network. `keys pull` takes no default URL, checks the URL
before fetching anything, fetches only over `https://` (plain `http://` only
for `localhost`), refuses redirects, and caches nothing unless the manifest is
valid. It fetches a URL as given but records and prints only its origin and
path, never its query or fragment, and it refuses a URL with a username or
password in it (exit 2). Beside the cached manifest it writes
`manifest-source.json`, with the URL, the time and the SHA-256 of the
manifest it wrote. `verify` and
`keys list` print that URL and time with the cache path, but only while the
cached manifest is still the one `keys pull` wrote; for a cached manifest put
there another way, they say the URL is not recorded.

Every run that finds the signing key in the manifest prints where the manifest
came from and the key's fingerprint, whether the run then passes or fails, and
under `--quiet` too: `sha256:` and the hex SHA-256 of the 32 raw public-key
bytes (not of the base64 text). `--json` output carries the same in
`key.source`, `key.path`, `key.fingerprint` and, for the cache,
`key.pulledFrom`.

`keys list` lists every key in the manifest with its fingerprint, including
expired and revoked keys, each marked as such: `verify` still accepts an
expired key for certificates issued before its expiry, and a revoked key with
`--allow-revoked`. With no `--manifest` or `--url` and nothing cached,
`keys list` exits 9, as `verify` does.

Trust rests on comparing that fingerprint with one the issuer publishes
through a channel you trust. Discepta has not yet published official keys or
fingerprints, so there is nothing official to pin yet; until it does, a pass
only proves that the holder of the key in your manifest signed the
certificate.

## Review-record coherence: `verify --check-coherence <doc>`

This runs only after every artifact-integrity step has passed, and only for v3
certificates whose `document.textExtractorVersion` is `text-passthrough-v1`:
documents whose text is their own bytes, read as UTF-8. It checks, in order:

1. `byteSize`: the file's length in bytes.
2. `documentHash`: the SHA-256 of the file's raw bytes.
3. `canonicalTextHash`: the SHA-256 of the file's text, decoded as the issuer
   decodes it: as UTF-8 by the WHATWG decoder (`new TextDecoder('utf-8')`),
   which drops one leading byte-order mark and replaces each invalid byte
   sequence with U+FFFD. Nothing else changes: no Unicode normalization, no
   line-ending change, no trimming. So `documentHash` covers a leading
   byte-order mark and `canonicalTextHash` does not.
4. Evidence spans: for each ledger row that has both a `resolved_span` and an
   `evidence_quote_hash` (an anchored quote), `start` and `end` must be whole
   numbers with `0 <= start <= end <=` the text's length, and the text from
   `start` up to but not including `end` must hash to `evidence_quote_hash`
   (see [Recipes](#recipes)). Offsets count UTF-16 code units (JavaScript
   string indexes), not bytes and not characters.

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
- How a repaired span was chosen. This verifier checks that a repaired span's
  text hashes to the recorded quote hash, as for every anchored quote, and
  nothing more.

## Pipeline reproducibility: not checked

Proving reproducibility would mean rerunning the issuer's analysis pipeline,
with the same engine, prompts and model, on the same document and comparing the
resulting `coreHash`. That cannot be done offline, and this verifier does not
attempt it. `reproduce` exists only to say so, and always exits 2.

A v3 certificate may carry `claimLevel: "pipeline_reproducible"`. A passing
`verify` then proves that the issuer signed that claim, not that the claim
holds, and its output says so.

## `diff` does not verify

`diff <from> <to>` compares two certificates as they are written. It reports
structural drift, and exits 5, when the stored core hash or the stored
document hash differs; otherwise it exits 0. It also reports whether
`findingsCore` differs, the finding counts (claims, assumptions,
contradictions and questions), and whether the engine or prompt-set version
differs, and with `--verbose` it names, by ID, the findings added, removed or
changed (the same ID with different content). It reads both files as step 1
of `verify` does and checks the structure of both (exit 2), but no signature
and no hash, so a stored hash need not match the file it sits in: run
`verify` on both certificates first. When the findings
differ but the stored core hashes do not, or the core hashes differ over the
same findings and versions, `diff` warns that at least one of the files would
fail `verify`.

## Recipes

For anyone writing a second implementation.

- `contentHash(s)` is `"sha256:"` followed by the lowercase hex SHA-256 of the
  UTF-8 bytes of `s`.
- Canonical JSON writes every object, at any depth, this way: sort its keys
  by UTF-16 code unit; then write the array-index keys first, in ascending
  numeric order, then the other keys in that sorted order. An array-index key
  is the canonical decimal form of an integer from 0 to 4294967294: `"0"`,
  `"2"` and `"10"` are array-index keys, while `"01"`, `"-1"`, `"1.5"` and
  `"4294967295"` are not. Arrays keep their order, nothing adds whitespace,
  and each key and each string, number, boolean or `null` is written as
  `JSON.stringify` writes it. So `{"b":1,"10":2,"a":3,"2":4}` is written
  `{"2":4,"10":2,"a":3,"b":1}`. In JavaScript this is `JSON.stringify` of a
  recursively sorted copy, an object rebuilt with its keys inserted in sorted
  order, which is how the issuer computes it at commit 5e295dc4.
- A key named `__proto__` in the hashed data (anywhere in `findingsCore`, and
  in v3 anywhere in `candidateLedger`) makes `verify` and `diff` refuse the
  certificate (exit 2). Rebuilding an object with that key runs JavaScript's
  prototype setter, so the issuer's hash skips the key, and the data under it
  would not be covered by the signature. Elsewhere in the file such a key is
  kept as data and listed as not covered by the signature.
- `findingsDataHash` = `contentHash(canonical(findingsCore))`.
- `coreHash` = `contentHash(canonical({ engineVersion, findingsDataHash, metrics, promptSetVersion }))`,
  where `metrics` is `findingsCore.metrics`.
- `candidateLedgerHash` = `contentHash(canonical(rows))`, after keeping only
  these 15 fields of each row: `step_id`, `ordinal_in_step`, `local_id`,
  `raw_candidate_json`, `contract_status`, `rejection_reason`,
  `taxonomy_code`, `evidence_quote_hash`, `resolved_span`,
  `accepted_finding_id`, `repair_attempted`, `repair_succeeded`,
  `contract_version`, `compiler_version`, `normalizer_version`; then sorting
  by `step_id` (UTF-16 code unit order) and then `ordinal_in_step`. No two rows
  may share a `step_id` and `ordinal_in_step`.
- `evidence_quote_hash` = `contentHash(text.slice(start, end))`, where `text`
  is the document's text decoded as under
  [Review-record coherence](#review-record-coherence-verify---check-coherence-doc),
  `start` and `end` come from `resolved_span`, both count UTF-16 code units,
  and `end` is exclusive.
- Root hash: the values below joined with `"\n"`, then `"sha256:"` and the hex
  SHA-256 of that string.
  - v1: `schemaVersion`, `coreHash`, `engineVersion`, `promptSetVersion`,
    `coreSchemaVersion`, all required.
  - v2: the v1 values, then `sourceAnalysisId`, `sourceCoreHash`, all
    required.
  - v3: `schemaVersion`, `claimLevel`, `issuedAt`, `analysisId`,
    `documentHash`, `byteSize`, `canonicalTextHash`, `textExtractorVersion`,
    `coreHash`, `findingsDataHash`, `candidateLedgerHash`,
    `candidateLedgerFileHash`, `candidateLedgerByteSize`,
    `reproducibilityProfileHash`, `reviewerAttestationHash`, `engineVersion`,
    `promptSetVersion`, `promptSetHash`, `contractVersion`, `compilerVersion`,
    `normalizerVersion`, `coreSchemaVersion`, `sourceAnalysisId`,
    `sourceCoreHash`. Of these, `document.byteSize`,
    `hashes.candidateLedgerFileHash`, `hashes.candidateLedgerByteSize`,
    `hashes.reproducibilityProfileHash`, `hashes.reviewerAttestationHash` and
    the source lineage (`lineage.sourceLineage`, and either of its two values)
    are optional; every other value is required.
  - A missing optional value, `null` and the empty string are all written as
    the empty string; a byte size is written in decimal. A required value
    must be none of the three (exit 2). See [Root values](#root-values) for
    the types each value must have.
- Signature: a detached Ed25519 signature over the UTF-8 bytes of the root hash
  string, `sha256:` prefix included, as standard padded base64 (RFC 4648,
  section 4) of its 64 bytes, with S below the group order (RFC 8032, section
  5.1.7).
- Key manifest: `{ "manifestVersion": "keys.v1", "publishedAt": ..., "keys": [...] }`,
  read as strict UTF-8 and strict JSON like a certificate, with one leading
  byte-order mark allowed. Each key has `keyId` (a non-empty string, not repeated in the
  manifest), `algo` (`eddsa_ed25519`), `publicKeyBase64` (standard padded
  base64 of the 32 raw bytes, not repeated in the manifest: a canonical
  encoding of a point that is not of small order, as under
  [What a pass proves](#what-a-pass-proves)), `createdAt`, an
  optional `expiresAt` (later than `createdAt`), `status` (`active`,
  `retiring` or `revoked`), and an optional `revokedAt`, allowed only with
  `status: "revoked"`.
- Key fingerprint: `"sha256:"` and the lowercase hex SHA-256 of the 32 raw
  public-key bytes.
- Timestamps in the key-validity check (`issuedAt`, `createdAt`, `expiresAt`,
  `revokedAt`) must take one of these forms, which overlap RFC 3339 without
  matching it:
  - `YYYY-MM-DD`, read as midnight UTC;
  - `YYYY-MM-DDTHH:MM:SS`, with an optional fraction of 1 to 9 digits, then
    `Z` or an offset such as `+02:00` or `-05:30`: RFC 3339's date-time, and
    `T` and `Z` may be lower case;
  - `YYYY-MM-DDTHH:MM` followed by `Z` or an offset, a form RFC 3339 lacks.

  Refused: a date-time without a zone (it would mean local time, which
  differs from machine to machine), a space in place of `T`, a leap second
  (`:60`), a fraction of more than 9 digits, an hour, minute or offset out of
  range, a day the calendar lacks (such as 30 February), and every other form.
  Comparisons are exact to the nanosecond.

## Terms

- **Discepta**: an AI platform for adversarial diligence on high-stakes
  documents; its agents stress-test and repair them.
- **Matter journals and delivery records**: Discepta's records of the work
  done on a matter (one piece of client work) and of what it delivered; a
  different format, which this verifier does not check.
- **Issuer**: the Discepta service that runs an analysis and signs its
  certificate with its private key.
- **Root hash** (`hashes.certificateRootHash`): one hash over the values a
  certificate binds, in a fixed order (see [Recipes](#recipes)). The
  signature is over the root hash, so it covers exactly those values.
- **Key manifest**: a JSON file listing public keys by `keyId`, each with its
  dates and status. `verify` checks the signature with the entry the
  certificate names, so the manifest is the trust anchor.
- **Fingerprint**: `sha256:` and the hex SHA-256 of a public key's 32 raw
  bytes, to compare with one the issuer publishes.
- **Candidate ledger** (v3): one row for each candidate finding a step of the
  analysis proposed: the candidate as proposed, whether it was accepted (and
  as which finding) or why it was rejected, and where its quote sits in the
  document. A v3 certificate embeds it, and `candidateLedgerHash` commits to
  it.
- **Anchored quote**: a ledger row whose quote was found in the document,
  with its position (`resolved_span`) and the hash of the text there
  (`evidence_quote_hash`).
- **Repaired span**: the position the issuer recorded for a quote that did
  not match the document word for word, after its repair step found the
  passage (`repair_attempted` and `repair_succeeded` are true).
- **Claim level**: how much a check establishes: artifact integrity,
  review-record coherence or pipeline reproducibility (see
  [Three claim levels](#three-claim-levels)). A v3 certificate's `claimLevel`
  names the level its issuer claims: `review_record` (the record of a review,
  which `--check-coherence` can check against the document) or
  `pipeline_reproducible` (a claim this verifier cannot check).
- **Source lineage** (`lineage.sourceLineage`): the ID and core hash of the
  earlier analysis this one was built on. Required in v2, optional in v3.
- **`text-passthrough-v1`**: the issuer's text extractor for plain-text
  documents. It takes the file's bytes as UTF-8 text, decoded as described
  under [Review-record coherence](#review-record-coherence-verify---check-coherence-doc).
- **Historical check**: verifying, with `--allow-revoked`, a certificate
  signed by a key that has been revoked since, on the strength of an
  `issuedAt` before the revocation.
- **Retiring**: a key status for a key that is being taken out of use.
  `verify` accepts a retiring key as it accepts an active one, and prints a
  warning.
- **`lineage.manifestHash`**: an optional field for a hash of a key manifest.
  The signature does not cover it, the issuer's code at commit 5e295dc4 never
  sets it, and `verify` checks only its format (`sha256:` and 64 lowercase hex
  digits) when it is present.
- **Structural drift**: what `diff` reports when the stored core hash or the
  stored document hash of two certificates differs. `diff` reports no other
  kind of drift.
