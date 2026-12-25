# Sign your own AI's output

If your product writes reviews, reports or decisions with AI, this folder is a starting point. One small module signs
what your AI wrote, and checks later whether somebody changed it. You don't need anything else from this repository.

| File | What it is |
| --- | --- |
| [`signed-review.mjs`](signed-review.mjs) | The module, to copy into your product. It needs no packages, and it runs in Node.js 22 or later and in browsers. |
| [`try-it.mjs`](try-it.mjs) | A script that shows what the module notices, first on an example and then on your own data. |

## 1. Try it on your own data

```sh
node starter/try-it.mjs
```

The script signs a review, changes every part of it in turn, and says which changes a reader would notice. Then put your
own data into the two places marked `CHANGE`, and run it again. The list now shows your fields.

## 2. Make a pair of keys, once

```js
import { writeFileSync } from 'node:fs';
import { fingerprint, keyToJson, newKeyPair } from './signed-review.mjs';

const { publicKey, privateKey } = await newKeyPair();
writeFileSync('public-key.json', JSON.stringify(await keyToJson(publicKey)));
writeFileSync('private-key.json', JSON.stringify(await keyToJson(privateKey)), { mode: 0o600 });
console.log(await fingerprint(publicKey));
```

The private key signs. Keep it where you keep your other secrets, such as the database password, and never in your
repository. The public key only checks, so anyone may have it. Publish it, or the fingerprint that this prints, in a
place that your readers already trust, such as your website.

## 3. Sign on your server, when you save what the AI wrote

```js
import { keyFromJson, signReview } from './signed-review.mjs';

const privateKey = await keyFromJson(JSON.parse(process.env.REVIEW_SIGNING_KEY));
const file = await signReview({
  review,
  document,
  notSigned: { fileName },
  keyId: 'my-key-1',
  privateKey,
});
```

`review` is what your AI wrote, as text or as an object. `document` is what it was about, as text or as bytes. If there
was none, pass an empty text here and in step 4. Save `file` as JSON, and pass it on together with the document.

## 4. Check it where somebody opens it

```js
import { checkReview, keyFromJson } from './signed-review.mjs';

const trustedKeys = new Map([['my-key-1', await keyFromJson(publicKeyJson)]]);
const { review, notSigned } = await checkReview({ file, document, trustedKeys });
```

This works in Node.js and in a web page. (Browsers offer the cryptography only on https pages and on localhost.)
`checkReview` throws an error if the review was changed, if somebody else signed it, or if it belongs to another
document. Show your readers `review`, and keep `notSigned` apart from it.

Take the public key from your own code or your website, never from the file or from whoever sent it. Anyone can make a
key and sign with it.

## What to decide first

1. **What you sign.** Everything that a reader needs to know: the findings, and also the date, the model and a version
   number. An older review of the same document is genuine, too, so compare the version when you check.
2. **What may still change.** Nobody notices a change to anything in `notSigned`. Keep it short, and tell your readers.
3. **Who does the checking.** If your own website shows a review and checks it too, your readers still have to trust
   your website. A signature helps most when the review leaves your product, as an attachment or in a shared folder.
4. **What happens when a key is lost or stolen.** The starter has no end date for a key, and no way to revoke one.
   [Discepta's certificates](../docs/certificates.md#revoked-and-expired-keys) show one way to do both.

A valid signature says that the review is unchanged. It doesn't say that the review is right.

The module signs with ECDSA on the curve P-384, which Node.js and browsers have built in. Discepta's certificates have
another format and another kind of signature (Ed25519), so the tool in this repository doesn't read these files.
