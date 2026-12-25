# discepta-verifier

**Can you tell whether an AI review was changed, without asking the company that made it?**

AI now reviews contracts, investment memos and other documents that people act on, and those reviews get passed on. The
last reader should be able to see whether one was changed along the way, without having to trust whoever passed it on.

[Discepta](https://discepta.com/) is my product, an AI platform for adversarial diligence on high-stakes documents. It
looks for the weak points in a contract or a memo before the other side does. It can sign a review of a text document as
a certificate, which is one JSON file with the findings and a signature. With the small command-line tool in this
repository, anyone can check offline that a signed AI review hasn't been changed. You choose the public keys that you
trust, and the `verify` command never uses the network.

For now, discepta.com offers neither certificates nor public keys, so you can try the tool on the signed example here.
If you build an AI product yourself, you can use the other half of this repository today: a
[starter](starter/README.md) that signs what your AI wrote, in a small format of its own.

[Sign your own AI's output](#sign-your-own-ais-output) · [Check a certificate](#check-a-certificate) ·
[What I learned](#what-i-learned) · [Using the tool](docs/using-the-tool.md) ·
[What a certificate proves](docs/certificates.md)

## A signature covers only what was signed

<p>
<picture>
  <source media="(max-width: 600px) and (prefers-color-scheme: dark)" srcset="docs/coverage-small-dark.svg">
  <source media="(max-width: 600px)" srcset="docs/coverage-small.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/coverage-dark.svg">
  <img src="docs/coverage.svg" alt="Two edits to the same signed review. The signature notices one. I reworded a finding, from &quot;Revenue doubles within six months&quot; to &quot;Revenue grows modestly&quot;. Noticed: the certificate is rejected. The findings are signed. I changed the document's name, from &quot;document.md&quot; to &quot;board-approved-plan.md&quot;. Not noticed: it still passes. The tool lists the name as not signed. A valid signature says nothing about the parts that were never signed.">
</picture>
</p>

This is the same certificate, changed twice. When I reworded a finding, the tool rejected it. When I changed the
document's name inside the certificate to `board-approved-plan.md`, it still passed, because the name isn't signed.
Nobody approved that plan.

So "valid" is only half of the answer. The tool also says which parts of the review are signed, and it lists every field
that somebody could have changed later.

## What you get if you clone it

- **A starter for your own product:** one small file that signs what your AI wrote and checks it later, in Node.js or in
  a browser. It needs no packages.
- **A command-line tool** that checks Discepta's certificates (`analysis.cert` v1, v2 and v3) against the public keys
  that you choose. If you also have the original text document, it checks that the certificate was made for exactly that
  text.
- **Ten cases to look at:** a signed review, checked alone and against its memo, and eight later changes to the review,
  the memo or the key file. Run them in the terminal, or open [a page that works offline](walkthrough/index.html).
- **The exact recipe for every hash,** so that you can [write your own checker](docs/certificates.md#recipes) and don't
  have to trust mine.

## Sign your own AI's output

If your product writes reviews, reports or decisions with AI, its readers have the same question. All you need for the
starter is Node.js 22 or later:

```sh
git clone https://github.com/aminamooie/discepta-verifier && cd discepta-verifier
node starter/try-it.mjs
```

This signs an example, changes every part of it in turn, and says which changes a reader would notice:

```text
Would a reader notice it?

  yes  issuedAt was changed
  yes  model was changed
  yes  findings[0].title was changed
  yes  findings[0].severity was changed
  yes  something was added to the review
  yes  the document was changed
  yes  somebody else signed it
  NO   fileName was changed: it isn't signed
  NO   something was added to the part that isn't signed
  NO   an older review was put in its place: that one is genuine, too
```

Put a document and a review of your own into [`starter/try-it.mjs`](starter/try-it.mjs) and run it again. The list then
shows your own fields. To use it for real, copy [`starter/signed-review.mjs`](starter/signed-review.mjs) into your
product. The [starter's page](starter/README.md) has the code for making the keys, for signing on your server and for
checking where somebody opens the review, and four things to decide first.

## Check a certificate

A certificate is one JSON file. This is part of the example, with notes on what its signature covers:

```jsonc
{
  "issuedAt": "2026-12-10T00:00:00.000Z",  // signed
  "document": {
    "filename": "document.md",  // not signed
    "documentHash": "sha256:c72c7a80..."  // signed: a fingerprint of the memo
  },
  "findingsCore": {  // signed, every word of it
    "claims": [{
      "title": "Revenue doubles within six months",
      "severity": "high",
      "evidence": ["The new shop will double monthly revenue within six months of opening."]
    }]
  },
  "verification": {
    "signature": {
      "publicKeyId": "example-key-1",  // the key to check it with
      "signatureB64": "9EJdncqJ..."
    }
  }
}
```

Install the tool and run the ten cases. Only the installation uses the network:

```sh
npm ci
npm run build
npm run demo
```

```text
One signed certificate: as it is, compared with its memo, and after eight changes.

Nothing changed              passes    the signature and the fingerprints fit
Compared with its memo       passes    this is the memo that was reviewed
A finding reworded           rejected  these aren't the findings that were signed
The memo renamed             passes    the name isn't signed, and the tool says so
A word changed in the memo   rejected  this isn't the memo that was reviewed
A rejected finding accepted  rejected  the record of rejected findings was changed
A stronger claim             rejected  what the certificate claims is signed, too
Signed by someone else       rejected  the trusted key didn't make this signature
The signature removed        rejected  without a signature it isn't a certificate
The key revoked              rejected  this key may no longer be used

"Passes" means that the signed parts are unchanged. It doesn't mean that the findings are right.
```

Then check the example yourself:

```sh
node dist/index.js verify examples/certificate.json --manifest examples/keys.json
```

The first line gives the answer, and says how many fields it doesn't speak for:

```text
✓ Certificate verification successful. 4 fields are not signed and could have been changed
```

The rest names the key and lists every field, first those that the signature covers and then the four that it doesn't.

[Eight commands to try, one by one](docs/using-the-tool.md#eight-commands-to-try)

## What I learned

These lessons apply to any AI product that signs its output.

1. **It's easy to read too much into a valid signature.** It speaks only for what was signed. So the tool counts the
   unsigned fields in the first line of its answer, and lists every one of them.
2. **"Unchanged" doesn't mean right, or up to date.** The tool can't say whether the findings are good, or whether there
   is a newer review of the same document. An old one is genuine, too.
3. **Checking the signature isn't enough.** It's made over hashes, which are short fingerprints of the findings, and not
   over the findings themselves. So the tool also computes those hashes again. Otherwise somebody could reword a
   finding, leave the hashes alone, and the signature would still be valid.
4. **My first two versions signed too little.** They left the date and the document's details unsigned. Version 3 signs
   the date and the document's fingerprints. ([What each version signs](docs/certificates.md#what-the-signature-covers))
5. **The key must not come from the sender.** Anyone can make a key and sign with it. So the tool never uses a key file
   just because it lies next to the certificate. You say which keys you trust.
6. **Every field needs its own test.** [One test](src/__tests__/coverage.test.ts) changes each field of the test
   certificates in turn, apart from the signature itself, and checks that exactly the changes to signed fields are
   noticed. [Another](src/__tests__/no-network.test.ts) makes sure that `verify` never calls the network.

## What is in this repository

| Path | What it holds |
| --- | --- |
| [`starter/`](starter/README.md) | The module for your own product, a script that tries it, and a page on how to use it |
| [`docs/using-the-tool.md`](docs/using-the-tool.md) | Every command, where the keys come from, the exit codes and the limits |
| [`docs/certificates.md`](docs/certificates.md) | Every check, what each version signs, the hash recipes and the [terms](docs/certificates.md#terms) |
| [`examples/`](examples/README.md) | An invented memo, its signed certificate, its key, and eight changed copies |
| [`walkthrough/index.html`](walkthrough/index.html) | The ten cases on one page. Open it from your copy in a browser. |
| [`src/`](src/) | The tool, and its tests in `src/__tests__/` |
| [`scripts/`](scripts/) | The ten-case demo, and what draws the page and the figure |

## Limits

- **There are no official Discepta keys or fingerprints to pin yet.** Until there are, a pass shows only that whoever
  holds the key in your key file signed the certificate. The key in `examples/keys.json` is a throwaway, so trust it for
  nothing else (fingerprint `sha256:96c2aa25c7f16dbc54b510adb00e65dfd31ed788befbf882884ff8c34aba3c69`).
- **I haven't tried it on a certificate that Discepta itself issued.** That both sides compute the same hashes rests on
  test cases copied from Discepta's private code.
- **Versions 1 and 2 sign less.** Their date and the document's details could have been changed after signing. The first
  line of the answer says so.
- **Only plain text can be compared with its certificate.** A PDF or a Word file needs Discepta's own text extractor,
  which isn't included. So far Discepta's code signs only reviews of plain text and Markdown.
- **The date is the signer's word.** Somebody with a stolen key can sign with an old date.
- **Nothing here runs the analysis again,** or judges whether it was any good.
- **It isn't on npm yet.** You run it from a clone.

[Each limit in detail](docs/using-the-tool.md#limits-in-detail)

## How I made it

I decided what a signature has to cover, what the tool must refuse, and what it must tell the reader. I worked with AI
coding agents (Claude Code and Codex). They wrote code and tests, reviewed the work and helped to draft these pages.

I took this code out of Discepta's private repository, so that it runs independently of the service that issued the
certificate. The history starts with that copy, and the commit log shows every change since.

**[Watch The Other Side (3:55)](https://discepta.com/)**, a film that follows an invented deal through Discepta. The
signed delivery record in the film has a format of its own, which this tool doesn't read.

MIT license, see [LICENSE](LICENSE).
