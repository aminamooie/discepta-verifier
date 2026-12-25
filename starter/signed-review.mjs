/**
 * Sign what your AI wrote, and check later whether somebody changed it.
 *
 * Copy this file into your product. It needs no packages, and it runs in Node.js 22 or later and
 * in browsers, because both have the same cryptography (Web Crypto) built in. README.md in this
 * folder shows where each function goes. To see them at work: node starter/try-it.mjs
 */

const { subtle } = globalThis.crypto;

// CHANGE: what these signatures are for. If the same key ever signs something else, give that a
// first line of its own. Then a signature for one can't be used for the other.
const PURPOSE = 'my-product review v1\n';

// The kind of key and of signature: ECDSA on the curve P-384.
const KEY = { name: 'ECDSA', namedCurve: 'P-384' };
const SIGNATURE = { name: 'ECDSA', hash: 'SHA-384' };

/**
 * Sign a review: `review` is what your AI wrote, as text or as an object for JSON. It becomes one
 * piece of text, together with a fingerprint of the document, and exactly that text is signed.
 * What you put into `notSigned` can still change later without anybody noticing.
 */
export async function signReview({ review, document, notSigned = {}, keyId, privateKey }) {
  const signed = JSON.stringify({ review, documentHash: await sha256(document) });
  const signature = await subtle.sign(SIGNATURE, privateKey, toBytes(PURPOSE + signed));
  return { signed, notSigned, keyId, signature: toBase64(signature) };
}

/**
 * Check a signed file. This throws an error if the review was changed, if somebody else signed
 * it, or if it belongs to another document.
 *
 * `trustedKeys` is a Map from key ID to public key. Don't take a key from the file, or from the
 * person who sent it: anyone can sign with a key of their own.
 *
 * Show your readers `review`, and keep `notSigned` apart from it: anyone could have changed that.
 */
export async function checkReview({ file, document, trustedKeys }) {
  const publicKey = trustedKeys.get(file.keyId);
  if (!publicKey) throw new Error(`"${file.keyId}" is not a key that you trust`);
  if (!(await subtle.verify(SIGNATURE, publicKey, fromBase64(file.signature), toBytes(PURPOSE + file.signed)))) {
    throw new Error('the review was changed after it was signed, or somebody else signed it');
  }
  const { review, documentHash } = JSON.parse(file.signed);
  if (documentHash !== (await sha256(document))) throw new Error('this is not the document that was reviewed');
  return { review, notSigned: file.notSigned };
}

/** Make a pair of keys once, and keep them. The private key signs, the public key checks. */
export const newKeyPair = () => subtle.generateKey(KEY, true, ['sign', 'verify']);

/** A key as JSON, to store it or to publish it, and back. */
export const keyToJson = (key) => subtle.exportKey('jwk', key);
export const keyFromJson = (json) => subtle.importKey('jwk', json, KEY, true, json.key_ops);

/** A short name for a public key, to compare it with the one that you publish. */
export const fingerprint = async (publicKey) => sha256(await subtle.exportKey('spki', publicKey));

async function sha256(data) {
  const digest = new Uint8Array(await subtle.digest('SHA-256', toBytes(data)));
  return 'sha256:' + Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('');
}

const toBytes = (data) => (typeof data === 'string' ? new TextEncoder().encode(data) : data);
const toBase64 = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)));
const fromBase64 = (text) => Uint8Array.from(atob(text), (character) => character.charCodeAt(0));
