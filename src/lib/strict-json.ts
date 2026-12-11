/**
 * Strict JSON reading for files that come from outside this program: certificates and key
 * manifests.
 *
 * JSON.parse accepts two things a verifier must not:
 * - An object that names the same member twice. JSON.parse keeps the last value; another
 *   parser may keep the first, so two readers of one file could see two different documents
 *   while the signature checks out for one of them.
 * - A number too large for a double, such as 1e400. JSON.parse reads it as Infinity, which
 *   canonical JSON then writes as null, so the file and the hashed value disagree.
 *
 * `scanJson` checks the whole text against the JSON grammar (RFC 8259), rejects any object
 * that names a member twice (names compared after decoding escapes, so a name written with a
 * \u-escape is the same as the plain spelling), rejects any number that is not finite once
 * read, and reports every number
 * with its path and its text. Callers then read the value with JSON.parse: once the scan has
 * passed, the two agree.
 *
 * The scan is iterative, so deep nesting cannot overflow the call stack. It also refuses an
 * array or object nested deeper than MAX_JSON_DEPTH levels, so nothing that later walks the
 * value recursively (canonical JSON, the structure checks, the output) can run out of stack
 * on it.
 *
 * Before any of this, `decodeUtf8Strict` turns the file's bytes into text, refusing bytes that
 * are not UTF-8 instead of replacing them with U+FFFD.
 */

export type JsonPath = ReadonlyArray<string | number>;

/** A number as written in the file, where it is, and the value JSON.parse reads from it. */
export interface JsonNumber {
  path: JsonPath;
  text: string;
  value: number;
  /** Where the number starts in the text. */
  offset: number;
}

export type JsonScanReason =
  | 'syntax'
  | 'duplicate_member'
  | 'non_finite_number'
  | 'number_changes_when_read'
  | 'too_deep'
  | 'invalid_utf8';

/**
 * The deepest an array or object may be nested, counting the top-level value as level 1.
 *
 * The issuer nests 5 levels at most (its code at commit 5e295dc4: the certificate builder and
 * generator in src/lib/certificates/, the types they write, in schema.ts there and in
 * src/lib/db/schema-types.ts, and the step schemas in
 * src/lib/ai/contracts/structural-findings-v1.ts): a finding's `evidence`, `claimIds` or
 * `targets` list (certificate, findingsCore, claims, the finding, the list), and a ledger
 * row's raw candidate with its `severityInputs` or link list (certificate, candidateLedger,
 * the row, raw_candidate_json, the object or list). A key manifest nests 3 levels (manifest,
 * keys, a key; the types in manifest.ts). 64 is more than 12 times 5, and leaves 60 levels
 * under raw_candidate_json, where the issuer keeps each candidate as the model returned it
 * (rawCandidateJson in src/lib/ai/compiler/compile-candidates.ts), so its depth comes from
 * the output schema the model answers to rather than from the issuer's own types.
 */
export const MAX_JSON_DEPTH = 64;

export class JsonScanError extends Error {
  constructor(
    message: string,
    readonly reason: JsonScanReason,
    readonly path: JsonPath,
    readonly offset: number
  ) {
    super(message);
    this.name = 'JsonScanError';
  }
}

const IDENTIFIER = /^[A-Za-z_$][A-Za-z0-9_$]*$/;

/** A path as `$`, then `.name` or `["odd name"]` for members and `[3]` for array items. */
export function renderJsonPath(path: JsonPath): string {
  let out = '$';
  for (const segment of path) {
    if (typeof segment === 'number') out += `[${segment}]`;
    else out += IDENTIFIER.test(segment) ? `.${segment}` : `[${JSON.stringify(segment)}]`;
  }
  return out;
}

const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const HEX4 = /^[0-9a-fA-F]{4}$/;

interface Frame {
  kind: 'object' | 'array';
  /** Member names seen so far (objects only). */
  names: Set<string>;
  /** Index of the current item (arrays only). */
  index: number;
}

/**
 * Check `text` as strict JSON and list its numbers. Throws JsonScanError on a syntax error,
 * a repeated member name, a number that is not finite once read, or an array or object
 * nested deeper than MAX_JSON_DEPTH levels.
 */
export function scanJson(text: string): { numbers: JsonNumber[] } {
  const n = text.length;
  const numbers: JsonNumber[] = [];
  const stack: Frame[] = [];
  /** segments[d] is the member name or index of the value being read at depth d + 1. */
  const segments: Array<string | number> = [];
  let i = 0;

  const path = (): JsonPath => segments.slice(0, stack.length);
  const fail = (message: string, reason: JsonScanReason = 'syntax', at: JsonPath = path()): never => {
    throw new JsonScanError(`${message} (at ${renderJsonPath(at)}, character ${i})`, reason, at, i);
  };
  const skipWhitespace = (): void => {
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) i += 1;
      else break;
    }
  };

  /** Read the string that starts at text[i] (a quote) and return it decoded. */
  const readString = (): string => {
    i += 1; // opening quote
    let out = '';
    let runStart = i;
    while (i < n) {
      const c = text.charCodeAt(i);
      if (c === 0x22) {
        out += text.slice(runStart, i);
        i += 1;
        return out;
      }
      if (c < 0x20) fail('Unescaped control character in a string');
      if (c !== 0x5c) {
        i += 1;
        continue;
      }
      out += text.slice(runStart, i);
      const e = text[i + 1];
      if (e === 'u') {
        const hex = text.slice(i + 2, i + 6);
        if (!HEX4.test(hex)) fail('Invalid \\u escape in a string');
        out += String.fromCharCode(parseInt(hex, 16));
        i += 6;
      } else {
        const simple: Record<string, string> = { '"': '"', '\\': '\\', '/': '/', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' };
        if (e === undefined || !(e in simple)) fail('Invalid escape in a string');
        out += simple[e as string];
        i += 2;
      }
      runStart = i;
    }
    return fail('Unterminated string');
  };

  /** Read a member name, then the colon after it. */
  const readMemberName = (frame: Frame): void => {
    if (text[i] !== '"') fail('Expected a member name in double quotes');
    const start = i;
    const name = readString();
    if (frame.names.has(name)) {
      i = start;
      fail(`Duplicate member name ${JSON.stringify(name)}`, 'duplicate_member');
    }
    frame.names.add(name);
    segments[stack.length - 1] = name;
    skipWhitespace();
    if (text[i] !== ':') fail('Expected ":" after a member name');
    i += 1;
  };

  skipWhitespace();
  for (;;) {
    // Read one value at text[i]. Containers that are not empty push a frame and continue
    // with their first item; everything else completes a value.
    skipWhitespace();
    const c = text[i];
    let completed = true;
    if (c === '{' || c === '[') {
      // This container is at level stack.length + 1. An empty one counts too. The check is a
      // comparison in this loop, so a file of any depth stops here, at level MAX_JSON_DEPTH + 1.
      if (stack.length >= MAX_JSON_DEPTH) {
        fail(`JSON nested deeper than ${MAX_JSON_DEPTH} levels`, 'too_deep');
      }
      i += 1;
      skipWhitespace();
      const close = c === '{' ? '}' : ']';
      if (text[i] === close) {
        i += 1;
      } else {
        const frame: Frame = { kind: c === '{' ? 'object' : 'array', names: new Set(), index: 0 };
        stack.push(frame);
        if (frame.kind === 'object') readMemberName(frame);
        else segments[stack.length - 1] = 0;
        completed = false;
      }
    } else if (c === '"') {
      readString();
    } else if (c === '-' || (c !== undefined && c >= '0' && c <= '9')) {
      NUMBER.lastIndex = i;
      const match = NUMBER.exec(text);
      if (match === null) fail('Invalid number');
      const numberText = (match as RegExpExecArray)[0];
      const value = Number(numberText);
      if (!Number.isFinite(value)) {
        fail(`Number ${numberText} is too large to read as a finite number`, 'non_finite_number');
      }
      numbers.push({ path: path(), text: numberText, value, offset: i });
      i += numberText.length;
    } else if (text.startsWith('true', i)) {
      i += 4;
    } else if (text.startsWith('false', i)) {
      i += 5;
    } else if (text.startsWith('null', i)) {
      i += 4;
    } else {
      fail(i >= n ? 'Unexpected end of JSON' : 'Unexpected character');
    }
    if (!completed) continue;

    // A value is complete: close every container that ends here, then move to the next item.
    let next = false;
    while (!next) {
      skipWhitespace();
      const frame = stack[stack.length - 1];
      if (frame === undefined) {
        if (i !== n) fail('Unexpected text after the JSON value');
        return { numbers };
      }
      const ch = text[i];
      if (ch === ',') {
        i += 1;
        skipWhitespace();
        if (frame.kind === 'object') readMemberName(frame);
        else segments[stack.length - 1] = ++frame.index;
        next = true;
      } else if ((frame.kind === 'object' && ch === '}') || (frame.kind === 'array' && ch === ']')) {
        i += 1;
        stack.pop();
        segments.length = stack.length;
      } else {
        fail(frame.kind === 'object' ? 'Expected "," or "}"' : 'Expected "," or "]"');
      }
    }
  }
}

/**
 * Parse a JSON file strictly: `scanJson`, then JSON.parse. One byte-order mark (U+FEFF) at
 * the very start is ignored, as RFC 8259 (section 8.1) allows a parser to do; it changes no
 * value. Throws JsonScanError (or the SyntaxError JSON.parse would throw, which the scan
 * should already have caught).
 */
export function parseStrictJson(text: string): { value: unknown; numbers: JsonNumber[] } {
  const body = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const { numbers } = scanJson(body);
  return { value: JSON.parse(body) as unknown, numbers };
}

// ============================================================================
// UTF-8
// ============================================================================

/** For each lead byte, the length of its sequence and the allowed range of the byte after it. */
function utf8Lead(byte: number): { length: number; low: number; high: number } | null {
  if (byte >= 0xc2 && byte <= 0xdf) return { length: 2, low: 0x80, high: 0xbf };
  if (byte === 0xe0) return { length: 3, low: 0xa0, high: 0xbf }; // no overlong forms
  if (byte === 0xed) return { length: 3, low: 0x80, high: 0x9f }; // no surrogates
  if (byte >= 0xe1 && byte <= 0xef) return { length: 3, low: 0x80, high: 0xbf };
  if (byte === 0xf0) return { length: 4, low: 0x90, high: 0xbf }; // no overlong forms
  if (byte >= 0xf1 && byte <= 0xf3) return { length: 4, low: 0x80, high: 0xbf };
  if (byte === 0xf4) return { length: 4, low: 0x80, high: 0x8f }; // nothing above U+10FFFF
  return null;
}

/**
 * Where the first byte sequence that is not UTF-8 starts in `bytes`, or -1 when every byte is
 * part of a well-formed UTF-8 character (Unicode, Table 3-7: no overlong form, no surrogate,
 * nothing above U+10FFFF, no stray continuation byte, no character cut short).
 */
export function firstInvalidUtf8(bytes: Uint8Array): number {
  let i = 0;
  while (i < bytes.length) {
    const byte = bytes[i];
    if (byte < 0x80) {
      i += 1;
      continue;
    }
    const lead = utf8Lead(byte);
    if (lead === null || i + lead.length > bytes.length) return i;
    if (bytes[i + 1] < lead.low || bytes[i + 1] > lead.high) return i;
    for (let k = 2; k < lead.length; k += 1) {
      if (bytes[i + k] < 0x80 || bytes[i + k] > 0xbf) return i;
    }
    i += lead.length;
  }
  return -1;
}

/**
 * Decode a certificate's or a manifest's bytes as UTF-8 with a fatal decoder. A byte sequence
 * that is not UTF-8 is refused (JsonScanError, reason 'invalid_utf8', with its byte offset)
 * rather than read as U+FFFD: otherwise a byte such as FF could stand where the signed text had
 * U+FFFD, and two different files would read as the same text. A leading byte-order mark is
 * kept, for parseStrictJson to allow one.
 */
export function decodeUtf8Strict(bytes: Uint8Array): string {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    const offset = firstInvalidUtf8(bytes);
    const shown = Array.from(bytes.subarray(Math.max(offset, 0), Math.max(offset, 0) + 4), (b) =>
      b.toString(16).padStart(2, '0')
    ).join(' ');
    throw new JsonScanError(
      `The file is not valid UTF-8: the bytes from byte offset ${offset} (${shown}) do not begin a UTF-8 character`,
      'invalid_utf8',
      [],
      offset
    );
  }
}
