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
 * The scan is iterative, so deep nesting cannot overflow the call stack.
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

export type JsonScanReason = 'syntax' | 'duplicate_member' | 'non_finite_number' | 'number_changes_when_read';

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
 * a repeated member name or a number that is not finite once read.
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
