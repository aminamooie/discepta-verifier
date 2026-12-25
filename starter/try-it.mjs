/**
 * Try signed-review.mjs, first on this example and then on your own data:
 *
 *   node starter/try-it.mjs
 *
 * It signs a review, then changes every part of it in turn, and says which changes a reader would
 * notice. Nothing is saved, and the key is gone when the script ends.
 */

import { checkReview, fingerprint, newKeyPair, signReview } from './signed-review.mjs';

// CHANGE: a document, and what your AI wrote about it. Put in everything that a reader needs to
// know, such as the date and the model. All of it is signed.
const DOCUMENT = 'The new shop will double monthly revenue within six months of opening.';
const REVIEW = {
  issuedAt: '2026-12-25T09:00:00Z',
  model: 'example-model-1',
  findings: [{ title: 'Revenue doubles within six months', severity: 'high' }],
};

// CHANGE: what may still change after signing. Keep it short, and tell your readers.
const NOT_SIGNED = { fileName: 'plan.md' };

const { publicKey, privateKey } = await newKeyPair();
const trustedKeys = new Map([['my-key-1', publicKey]]);
const sign = (review, key = privateKey) =>
  signReview({ review, document: DOCUMENT, notSigned: NOT_SIGNED, keyId: 'my-key-1', privateKey: key });
const passes = (file, document = DOCUMENT) =>
  checkReview({ file, document, trustedKeys }).then(() => true, () => false);

/** The way to every single value: ['review', 'findings', 0, 'title']. */
function values(value, path = []) {
  if (value === null || typeof value !== 'object' || Object.keys(value).length === 0) return [path];
  return Object.keys(value).flatMap((key) => values(value[key], [...path, Array.isArray(value) ? Number(key) : key]));
}

/** A copy in which one value is different. */
function withEdit(original, path) {
  const copy = structuredClone(original);
  const parent = path.slice(0, -1).reduce((value, key) => value[key], copy);
  parent[path.at(-1)] = `${parent[path.at(-1)]} (edited)`;
  return copy;
}

const nameOf = (path) =>
  path.slice(1).map((part, i) => (typeof part === 'number' ? `[${part}]` : i ? `.${part}` : part)).join('') || 'the review';

const file = await sign(REVIEW);
if (!(await passes(file))) throw new Error('The review that was just signed does not pass its own check.');

const content = JSON.parse(file.signed);
const inReview = values(content).filter(([first]) => first === 'review');
const changed = (part) => ({ ...file, signed: JSON.stringify(part) });

const cases = [
  ...inReview.map((path) => [`${nameOf(path)} was changed`, changed(withEdit(content, path))]),
  ['something was added to the review', changed({ ...content, approvedBy: 'the board' })],
  ['the document was changed', file, `${DOCUMENT} (edited)`],
  ['somebody else signed it', await sign(REVIEW, (await newKeyPair()).privateKey)],
  ...Object.keys(NOT_SIGNED).map((name) => [
    `${name} was changed: it isn't signed`,
    { ...file, notSigned: { ...NOT_SIGNED, [name]: 'something else' } },
  ]),
  ['something was added to the part that isn\'t signed', { ...file, notSigned: { ...NOT_SIGNED, approvedBy: 'the board' } }],
  ["an older review was put in its place: that one is genuine, too", await sign(withEdit(content, inReview[0]).review)],
];

console.log(`Signed with my-key-1 (${await fingerprint(publicKey)})\n`);
console.log('Would a reader notice it?\n');
for (const [name, received, document] of cases) console.log(`  ${(await passes(received, document)) ? 'NO ' : 'yes'}  ${name}`);
