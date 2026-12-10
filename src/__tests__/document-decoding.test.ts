/**
 * How --check-coherence reads a text document: as the issuer's text-passthrough-v1 does.
 *
 * The issuer (src/lib/ingest/text.ts at 5e295dc4) hashes the raw bytes for documentHash and
 * decodes them with `new TextDecoder('utf-8')`: one leading byte-order mark is dropped and
 * each invalid byte sequence becomes U+FFFD. canonicalTextHash and the evidence spans are
 * over that decoded text. These tests pin the verifier to the same reading, through the CLI.
 */

import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { createHash } from 'node:crypto';
import { rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { runCli } from './helpers/cli.js';
import { DOCUMENT_TEXT, QUOTE, makeKey, manifestFor, seal, tempDir, v3Cert, writeJson, type TestKey } from './helpers/fixtures.js';
import { contentHash } from '../lib/hash.js';

/** A v3 certificate for `bytes`, with its text-derived values taken from `text`. */
function certFor(bytes: Buffer, text: string): ReturnType<typeof v3Cert> {
  const cert = v3Cert(text);
  cert.document.documentHash = 'sha256:' + createHash('sha256').update(bytes).digest('hex');
  cert.document.byteSize = bytes.length;
  return cert;
}

describe('built CLI: decoding the document for --check-coherence', () => {
  let dir: string;
  let key: TestKey;
  let manifestPath: string;

  beforeAll(() => {
    dir = tempDir('document-decoding');
    key = makeKey('key-decoding');
    manifestPath = writeJson(dir, 'keys.json', manifestFor([{ key }]));
  });

  afterAll(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  function check(name: string, bytes: Buffer, cert: ReturnType<typeof v3Cert>) {
    const docPath = join(dir, `${name}.md`);
    writeFileSync(docPath, bytes);
    const certPath = writeJson(dir, `${name}.json`, seal(cert, key));
    return runCli(['verify', certPath, '--manifest', manifestPath, '--check-coherence', docPath]);
  }

  it('a document that starts with a byte-order mark: the text, hash and spans leave the mark out (exit 0)', () => {
    const bytes = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(DOCUMENT_TEXT, 'utf8')]);
    // As the issuer does it: bytes hashed with the mark, text decoded without it.
    expect(check('bom-issuer', bytes, certFor(bytes, DOCUMENT_TEXT)).status).toBe(0);
  });

  it('a certificate that kept the mark in its text, as the old docs said, fails (exit 3)', () => {
    const bytes = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(DOCUMENT_TEXT, 'utf8')]);
    const withMark = '\u{FEFF}' + DOCUMENT_TEXT;
    const cert = certFor(bytes, withMark);
    expect(cert.document.canonicalTextHash).toBe(contentHash(withMark));
    const { status, stderr } = check('bom-kept', bytes, cert);
    expect(status).toBe(3);
    expect(stderr).toContain('canonicalTextHash mismatch');
  });

  it('only one leading mark is dropped: a second one stays in the text (exit 0)', () => {
    const bytes = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf, 0xef, 0xbb, 0xbf]), Buffer.from(DOCUMENT_TEXT, 'utf8')]);
    expect(check('bom-twice', bytes, certFor(bytes, '\u{FEFF}' + DOCUMENT_TEXT)).status).toBe(0);
  });

  it('an invalid byte becomes U+FFFD in the text (exit 0)', () => {
    const bytes = Buffer.concat([Buffer.from(DOCUMENT_TEXT, 'utf8'), Buffer.from([0x20, 0xff])]);
    const text = DOCUMENT_TEXT + ' \u{FFFD}';
    expect(text.indexOf(QUOTE)).toBe(DOCUMENT_TEXT.indexOf(QUOTE));
    expect(check('invalid-byte', bytes, certFor(bytes, text)).status).toBe(0);
  });
});
