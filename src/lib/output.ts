/**
 * Output helpers shared by every command.
 *
 * Certificates and key manifests come from outside this program, and any string in them can
 * carry terminal control sequences or invisible characters. An ESC-led sequence can recolour,
 * move, rewrite or hide what a terminal shows, and a bidirectional control can reorder text,
 * so a certificate that failed could be made to look as if it passed.
 *
 * Every value printed in human-readable output therefore goes through `clean`, which replaces
 * each character in these Unicode general categories with a visible escape:
 * - Cc, control characters: C0 (U+0000 to U+001F), DEL and C1 (U+007F to U+009F);
 * - Cf, format characters: among them the soft hyphen (U+00AD), the Arabic letter mark
 *   (U+061C), zero-width characters, directional marks, embeddings, overrides and isolates
 *   (such as U+202E and U+2066), the byte-order mark (U+FEFF), interlinear annotation
 *   characters (U+FFF9 to U+FFFB) and tag characters (U+E0001, U+E0020 to U+E007F);
 * - Zl and Zp, the line and paragraph separators (U+2028, U+2029).
 * Up to U+00FF the escape is a backslash, x and two hex digits (\x1b); up to U+FFFF, a
 * backslash, u and four hex digits; above that, \u{...} with the code point in hex.
 *
 * JSON output stays JSON. `toJson` writes standard JSON, which already escapes C0 controls
 * inside strings, and writes every other character of those categories as JSON escapes (a
 * pair of them for a character above U+FFFF): the text holds none of them raw, and a JSON
 * parser still returns the exact original values.
 */

import chalk from 'chalk';

/** Unicode categories Cc, Cf, Zl and Zp. Shared with the tests, which check the docs list them. */
export const ESCAPED_CATEGORIES = ['Cc', 'Cf', 'Zl', 'Zp'] as const;

const UNSAFE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;

function hex(code: number, width: number): string {
  return code.toString(16).padStart(width, '0');
}

/** A value as one line of text that is safe to print to a terminal. */
export function clean(value: unknown): string {
  return String(value).replace(UNSAFE, (c) => {
    const code = c.codePointAt(0) ?? 0;
    if (code <= 0xff) return `\\x${hex(code, 2)}`;
    if (code <= 0xffff) return '\\' + `u${hex(code, 4)}`;
    return '\\' + `u{${hex(code, 1)}}`;
  });
}

/** Pretty-printed JSON with no raw control or invisible formatting characters. */
export function toJson(value: unknown): string {
  return JSON.stringify(value, null, 2).replace(UNSAFE, (c) => {
    // JSON.stringify escapes C0 controls inside strings, so a raw one here is a line break
    // between members, which must stay as it is.
    if ((c.codePointAt(0) ?? 0) < 0x20) return c;
    let out = '';
    for (let i = 0; i < c.length; i += 1) out += '\\' + `u${hex(c.charCodeAt(i), 4)}`;
    return out;
  });
}

/** Error details for JSON output. */
export function jsonDetails(details: unknown): unknown {
  if (details === null || details === undefined || details === '') return undefined;
  if (details instanceof Error) return details.message;
  return details;
}

/** Error details as human-readable lines, each one cleaned. */
export function detailLines(details: unknown): string[] {
  const value = jsonDetails(details);
  if (value === undefined) return [];
  if (typeof value === 'string') return [`  ${clean(value)}`];
  if (Array.isArray(value)) {
    return value.map((item) => `  ${clean(typeof item === 'string' ? item : JSON.stringify(item))}`);
  }
  return (JSON.stringify(value, null, 2) ?? String(value)).split('\n').map((line) => `  ${clean(line)}`);
}

/**
 * Report a failure: one JSON object on stdout with --json, otherwise cleaned lines on stderr.
 * `base` holds the command's own JSON fields, such as `{ valid: false }`.
 */
export function printFailure(
  json: boolean,
  base: Record<string, unknown>,
  message: string,
  details: unknown,
  code: number
): void {
  if (json) {
    console.log(toJson({ ...base, error: message, details: jsonDetails(details), exitCode: code }));
    return;
  }
  console.error(chalk.red(`✗ ${clean(message)}`));
  for (const line of detailLines(details)) console.error(line);
}
