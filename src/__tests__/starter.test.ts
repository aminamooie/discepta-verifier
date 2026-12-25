/**
 * The starter in starter/: a module to copy into a product, and a script that tries it.
 *
 * - signed-review.mjs gives a review back only if nothing signed was changed, the trusted key
 *   signed it, and it belongs to the document at hand.
 * - try-it.mjs prints what the README shows, and follows the data that somebody puts into it.
 * - The code in starter/README.md runs as it stands: make the keys, sign, check.
 */

import { describe, it, expect, beforeAll } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash, createPublicKey } from 'node:crypto';
import { copyFileSync, existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { ROOT } from './helpers/cli.js';

type Data = string | Uint8Array<ArrayBuffer>;
interface SignedFile {
  signed: string;
  notSigned: Record<string, unknown>;
  keyId: string;
  signature: string;
}
interface Starter {
  signReview(input: {
    review: unknown;
    document: Data;
    notSigned?: Record<string, unknown>;
    keyId: string;
    privateKey: CryptoKey;
  }): Promise<SignedFile>;
  checkReview(input: {
    file: SignedFile;
    document: Data;
    trustedKeys: Map<string, CryptoKey>;
  }): Promise<{ review: unknown; notSigned: Record<string, unknown> }>;
  newKeyPair(): Promise<CryptoKeyPair>;
  keyToJson(key: CryptoKey): Promise<JsonWebKey>;
  keyFromJson(json: JsonWebKey): Promise<CryptoKey>;
  fingerprint(publicKey: CryptoKey): Promise<string>;
}

const STARTER = join(ROOT, 'starter');
const read = (name: string) => readFileSync(join(STARTER, name), 'utf-8');

/** A new folder with a copy of the module, as in somebody's product. */
function product(...names: string[]): string {
  const dir = mkdtempSync(join(tmpdir(), 'discepta-verifier-starter-'));
  for (const name of ['signed-review.mjs', ...names]) copyFileSync(join(STARTER, name), join(dir, name));
  return dir;
}

function run(cwd: string, file: string, env: Record<string, string> = {}): string {
  const { status, stdout, stderr } = spawnSync(process.execPath, [file], { cwd, encoding: 'utf-8', env: { ...process.env, ...env } });
  expect(status, stderr).toBe(0);
  return stdout;
}

describe('starter/signed-review.mjs', () => {
  const DOCUMENT = 'The shop opens in spring.\nRent is 2,400 a month.';
  const REVIEW = { issuedAt: '2026-12-25', findings: [{ title: 'No count of passers-by', severity: 'high' }] };
  let starter: Starter;
  let keys: CryptoKeyPair;
  let file: SignedFile;
  let trustedKeys: Map<string, CryptoKey>;

  beforeAll(async () => {
    starter = (await import(pathToFileURL(join(STARTER, 'signed-review.mjs')).href)) as Starter;
    keys = await starter.newKeyPair();
    trustedKeys = new Map([['key-1', keys.publicKey]]);
    file = await starter.signReview({
      review: REVIEW,
      document: DOCUMENT,
      notSigned: { fileName: 'plan.md' },
      keyId: 'key-1',
      privateKey: keys.privateKey,
    });
  });

  const check = (changes: Partial<SignedFile> = {}, document: Data = DOCUMENT) =>
    starter.checkReview({ file: { ...file, ...changes }, document, trustedKeys });

  it('gives back the review, also after the file was saved as JSON, and keeps what is not signed apart', async () => {
    expect(await check()).toEqual({ review: REVIEW, notSigned: { fileName: 'plan.md' } });
    expect(await check(JSON.parse(JSON.stringify(file)))).toEqual({ review: REVIEW, notSigned: { fileName: 'plan.md' } });
  });

  it('refuses every change to the signed text, even one that JSON reads the same way', async () => {
    const changed = 'the review was changed after it was signed, or somebody else signed it';
    for (const [from, to] of [
      ['high', 'low'],
      ['2026-12-25', '2026-12-26'],
      ['"documentHash":"sha256:', '"documentHash":"sha256:0'],
      ['{"review"', '{"approvedBy":"the board","review"'],
      ['{"review"', '{ "review"'],
    ]) {
      expect(file.signed).toContain(from);
      await expect(check({ signed: file.signed.replace(from, to) }), to).rejects.toThrow(changed);
    }
  });

  it('refuses another document, and takes a document as text or as bytes', async () => {
    const other = 'this is not the document that was reviewed';
    await expect(check({}, `${DOCUMENT} `)).rejects.toThrow(other);
    await expect(check({}, '')).rejects.toThrow(other);
    await expect(check({}, new TextEncoder().encode(DOCUMENT))).resolves.toHaveProperty('review', REVIEW);
    await expect(check({}, new TextEncoder().encode(`${DOCUMENT} `))).rejects.toThrow(other);
  });

  it('refuses another signer under the same key ID, and a key that the reader does not trust', async () => {
    const stranger = await starter.newKeyPair();
    const forged = await starter.signReview({
      review: { ...REVIEW, findings: [] },
      document: DOCUMENT,
      keyId: 'key-1',
      privateKey: stranger.privateKey,
    });
    await expect(check(forged)).rejects.toThrow('somebody else signed it');
    await expect(check({ keyId: 'key-2' })).rejects.toThrow('"key-2" is not a key that you trust');
  });

  it('refuses what the same key signed for another purpose', async () => {
    const bytes = new TextEncoder().encode(file.signed);
    const bare = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-384' }, keys.privateKey, bytes);
    await expect(check({ signature: Buffer.from(bare).toString('base64') })).rejects.toThrow('was changed after it was signed');
  });

  it('cannot notice a change to notSigned, or an older review: both pass, as try-it.mjs and the README say', async () => {
    expect(await check({ notSigned: { fileName: 'board-approved-plan.md' } })).toEqual({
      review: REVIEW,
      notSigned: { fileName: 'board-approved-plan.md' },
    });
    const older = await starter.signReview({ review: 'All good.', document: DOCUMENT, keyId: 'key-1', privateKey: keys.privateKey });
    expect(await check(older)).toEqual({ review: 'All good.', notSigned: {} });
  });

  it('keeps a key as JSON, signs only with the private one, and names a public key by the SHA-256 of its standard form', async () => {
    const [privateJson, publicJson] = [await starter.keyToJson(keys.privateKey), await starter.keyToJson(keys.publicKey)];
    expect(publicJson).not.toHaveProperty('d');
    const again = await starter.signReview({
      review: REVIEW,
      document: DOCUMENT,
      keyId: 'key-1',
      privateKey: await starter.keyFromJson(privateJson),
    });
    const stored = new Map([['key-1', await starter.keyFromJson(publicJson)]]);
    expect(await starter.checkReview({ file: again, document: DOCUMENT, trustedKeys: stored })).toEqual({ review: REVIEW, notSigned: {} });
    await expect(
      starter.signReview({ review: REVIEW, document: DOCUMENT, keyId: 'key-1', privateKey: stored.get('key-1')! })
    ).rejects.toThrow();

    const spki = createPublicKey({ key: publicJson as never, format: 'jwk' }).export({ type: 'spki', format: 'der' });
    expect(await starter.fingerprint(keys.publicKey)).toBe('sha256:' + createHash('sha256').update(spki).digest('hex'));
  });

  it('needs nothing but itself: no import, and nothing that only Node.js has', () => {
    const code = read('signed-review.mjs').replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    expect(code).not.toMatch(/\bimport\b|\brequire\b|\bprocess\b|\bBuffer\b|node:/);
  });
});

describe('starter/try-it.mjs', () => {
  const answers = (output: string) => {
    const list = output.slice(output.indexOf('Would a reader notice it?')).trimEnd();
    return { list, lines: list.split('\n').slice(2) };
  };

  it('prints the list that the README shows: only what is not signed, and an older review, go unnoticed', () => {
    const { list, lines } = answers(run(ROOT, 'starter/try-it.mjs'));
    expect(readFileSync(join(ROOT, 'README.md'), 'utf-8')).toContain('```text\n' + list + '\n```');
    expect(lines).toEqual([
      '  yes  issuedAt was changed',
      '  yes  model was changed',
      '  yes  findings[0].title was changed',
      '  yes  findings[0].severity was changed',
      '  yes  something was added to the review',
      '  yes  the document was changed',
      '  yes  somebody else signed it',
      "  NO   fileName was changed: it isn't signed",
      "  NO   something was added to the part that isn't signed",
      '  NO   an older review was put in its place: that one is genuine, too',
    ]);
  });

  it.each([
    [
      "{ issuedAt: new Date(0), allergies: [], followUp: null, dose: 400, done: false, tags: ['a', { b: '' }] }",
      ['issuedAt', 'allergies', 'followUp', 'dose', 'done', 'tags[0]', 'tags[1].b'],
    ],
    ["'Just a text that an AI wrote.'", ['the review']],
  ])('follows the data that somebody puts in: %s', (review, names) => {
    const dir = product('try-it.mjs');
    const script = read('try-it.mjs');
    const changed = script.replace(/const REVIEW = \{[\s\S]*?\n\};/, `const REVIEW = ${review};`);
    expect(changed).not.toBe(script);
    writeFileSync(join(dir, 'try-it.mjs'), changed);
    const { lines } = answers(run(dir, 'try-it.mjs'));
    expect(lines.slice(0, names.length)).toEqual(names.map((name) => `  yes  ${name} was changed`));
    expect(lines[names.length]).toBe('  yes  something was added to the review');
  });

  it('marks the places to change, as the README counts them', () => {
    expect(read('try-it.mjs').match(/^\/\/ CHANGE: /gm)).toHaveLength(2);
    expect(read('README.md')).toContain('the two places marked `CHANGE`');
  });
});

describe('the code in starter/README.md', () => {
  it('runs as it stands: make the keys, sign on the server, check where somebody opens the review', () => {
    const [keys, sign, check, ...more] = [...read('README.md').matchAll(/^```js\n([\s\S]*?)^```$/gm)].map((m) => m[1]);
    expect(more).toEqual([]);
    const dir = product();
    const saved = (name: string) => readFileSync(join(dir, name), 'utf-8');

    writeFileSync(join(dir, 'keys.mjs'), keys);
    expect(run(dir, 'keys.mjs')).toMatch(/^sha256:[0-9a-f]{64}\n$/);
    expect(JSON.parse(saved('public-key.json'))).not.toHaveProperty('d');

    const given = "const review = { title: 'No basis' }, document = 'The plan.', fileName = 'plan.md';\n";
    writeFileSync(join(dir, 'sign.mjs'), `${given}${sign}\nconsole.log(JSON.stringify(file));`);
    const file = run(dir, 'sign.mjs', { REVIEW_SIGNING_KEY: saved('private-key.json') });
    expect(existsSync(join(dir, 'public-key.json'))).toBe(true);

    const checking = (document: string) => `
      const file = ${file.trim()}, publicKeyJson = ${saved('public-key.json')}, document = '${document}';
      ${check}
      console.log(JSON.stringify({ review, notSigned }));`;
    writeFileSync(join(dir, 'check.mjs'), checking('The plan.'));
    expect(JSON.parse(run(dir, 'check.mjs'))).toEqual({ review: { title: 'No basis' }, notSigned: { fileName: 'plan.md' } });
    writeFileSync(join(dir, 'check-other.mjs'), checking('Another plan.'));
    const refused = spawnSync(process.execPath, ['check-other.mjs'], { cwd: dir, encoding: 'utf-8' });
    expect(refused.status).toBe(1);
    expect(refused.stderr).toContain('this is not the document that was reviewed');
  });
});
