/**
 * Reading a certificate file.
 *
 * The text is read strictly (see strict-json.ts): no repeated member names, no number that is
 * not finite once read. On top of that, an integer beyond 2^53 - 1 inside a hashed structure
 * (`findingsCore`, `candidateLedger`) must be written exactly as JavaScript writes it.
 *
 * Why: the findings and ledger hashes cover canonical JSON, which writes each number the way
 * JSON.stringify writes the value read from the file. Past 2^53 - 1 not every integer has a
 * double of its own, so the digits 9007199254740993 read back as 9007199254740992, and the hash
 * would cover a different number than the file shows. The issuer writes certificates with
 * JSON.stringify, so the integers it writes are always in the form that reads back unchanged,
 * and those pass, however large.
 */

import { JsonScanError, parseStrictJson, renderJsonPath } from './strict-json.js';

/** Top-level members whose whole content is hashed (findingsDataHash, candidateLedgerHash). */
const HASHED_STRUCTURES = new Set(['findingsCore', 'candidateLedger']);

/**
 * Parse a certificate file's text. Throws JsonScanError when the text is not strict JSON, or
 * when a hashed integer beyond 2^53 - 1 would read back as a different number.
 */
export function parseCertificateJson(text: string): unknown {
  const { value, numbers } = parseStrictJson(text);
  for (const number of numbers) {
    if (!HASHED_STRUCTURES.has(String(number.path[0]))) continue;
    if (!Number.isInteger(number.value) || Number.isSafeInteger(number.value)) continue;
    const readsAs = JSON.stringify(number.value);
    if (readsAs !== number.text) {
      throw new JsonScanError(
        `Number ${number.text} (at ${renderJsonPath(number.path)}, character ${number.offset}) ` +
          `is an integer beyond 2^53 - 1 that reads back as ${readsAs}, so the hash would cover ` +
          'a different number than the file shows',
        'number_changes_when_read',
        number.path,
        number.offset
      );
    }
  }
  return value;
}
