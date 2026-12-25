# Examples

Everything in this folder is invented. A bakery wants to open a second shop, and [`document.md`](document.md) is its
memo. The review of that memo is in one signed file, the certificate [`certificate.json`](certificate.json). The signing
key was made only for these files, and its private half was never written down. Trust it for nothing else.

| If you want to… | Use | Run |
| --- | --- | --- |
| see ten cases at once | all the files here, or [the page](../walkthrough/index.html) | `npm run demo` |
| check one certificate | [`certificate.json`](certificate.json), with its key in [`keys.json`](keys.json) and its memo in [`document.md`](document.md) | [the first command of the guide](../docs/using-the-tool.md#eight-commands-to-try) |
| make a fresh set with a new key | [`make-examples.mjs`](make-examples.mjs) | `npm run examples` |
| sign your own AI's output | the [starter](../starter/README.md), which has a small format of its own | `node starter/try-it.mjs` |

## The changed copies

| File | What was changed | Result |
| --- | --- | --- |
| [`tampered/findings.json`](tampered/findings.json) | the title of a finding | rejected (exit code 3): `findingsDataHash mismatch` |
| [`tampered/filename.json`](tampered/filename.json) | the memo's name inside the certificate, which isn't signed | passes (exit code 0): the name is listed under `Not covered by the signature` |
| [`tampered/document.md`](tampered/document.md) | one word of the memo: "double" became "triple" | rejected (exit code 3) when compared with the certificate: `documentHash mismatch` |
| [`tampered/ledger.json`](tampered/ledger.json) | a rejected finding is marked as accepted | rejected (exit code 3): `candidateLedgerHash mismatch` |
| [`tampered/claim-level.json`](tampered/claim-level.json) | the certificate claims more: `pipeline_reproducible` | rejected (exit code 3): `Root hash mismatch` |
| [`tampered/re-signed.json`](tampered/re-signed.json) | the risk score, with all hashes computed again and another key's signature | rejected (exit code 3): `Signature verification failed` |
| [`tampered/no-signature.json`](tampered/no-signature.json) | the signature is gone | rejected (exit code 2): `Certificate schema validation failed` |
| [`tampered/keys-revoked.json`](tampered/keys-revoked.json) | the key was revoked after the certificate was issued | rejected (exit code 4): `The signing key is revoked`. With `--allow-revoked` it passes, and the answer says that the key is revoked |

## How they were made

`make-examples.mjs` made all of these files from `document.md`. It computes the hashes from the
[recipes](../docs/certificates.md#recipes) without using this package's code, so the examples check the recipes on one
document.

`npm run examples` makes a fresh set with a new key in a new temporary folder and prints the folder's path. It never
overwrites the files here. To replace them, run `node examples/make-examples.mjs examples`.
