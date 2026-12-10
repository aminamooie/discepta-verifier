/**
 * Output helpers shared by every command.
 *
 * Certificates and key manifests come from outside this program, and any string in them can
 * carry terminal control sequences. An ESC-led sequence can recolour, move, rewrite or hide
 * what a terminal shows, so a certificate that failed could be made to look as if it passed.
 * Every value printed in human-readable output therefore goes through `clean`, which replaces
 * control characters (C0, DEL and C1) with visible escapes such as \x1b, and does the same for
 * the invisible Unicode characters that can reorder or hide text: directional marks,
 * embeddings, overrides and isolates (such as U+202E), zero-width characters, line and
 * paragraph separators, and the byte-order mark.
 *
 * JSON output stays JSON. `toJson` writes standard JSON, which already escapes C0 controls,
 * and also writes DEL, C1 and those Unicode characters as \u escapes: the text holds none of
 * them raw, and a JSON parser still returns the exact original values.
 */

import chalk from 'chalk';

const UNSAFE =
  /[\x00-\x1f\x7f-\x9f\u{200b}-\u{200f}\u{2028}-\u{202e}\u{2060}-\u{2064}\u{2066}-\u{2069}\u{feff}]/gu;
const UNSAFE_AFTER_JSON =
  /[\x7f-\x9f\u{200b}-\u{200f}\u{2028}-\u{202e}\u{2060}-\u{2064}\u{2066}-\u{2069}\u{feff}]/gu;

function hex(code: number, width: number): string {
  return code.toString(16).padStart(width, '0');
}

/** A value as one line of text that is safe to print to a terminal. */
export function clean(value: unknown): string {
  return String(value).replace(UNSAFE, (c) => {
    const code = c.charCodeAt(0);
    return code <= 0xff ? `\\x${hex(code, 2)}` : `\\u${hex(code, 4)}`;
  });
}

/** Pretty-printed JSON with no raw control or invisible formatting characters. */
export function toJson(value: unknown): string {
  return JSON.stringify(value, null, 2).replace(UNSAFE_AFTER_JSON, (c) => `\\u${hex(c.charCodeAt(0), 4)}`);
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
