/**
 * Output helpers shared by every command, and what every command shares about ending a run:
 * the global options, the exit codes and the shape of a failure.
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

/**
 * A value as text, without calling anything the value defines, so it never throws: a
 * primitive as String() writes it, an object or array as its JSON text. (String() of an
 * object calls its toString, which a value such as {"toString": null} makes throw.)
 */
function textOf(value: unknown): string {
  if (value === null || (typeof value !== 'object' && typeof value !== 'function')) return String(value);
  try {
    return JSON.stringify(value) ?? Object.prototype.toString.call(value);
  } catch {
    return Object.prototype.toString.call(value);
  }
}

/** A value as one line of text that is safe to print to a terminal. Never throws. */
export function clean(value: unknown): string {
  return textOf(value).replace(UNSAFE, (c) => {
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

// ============================================================================
// Options, exit codes and failures, the same for every command
// ============================================================================

/** The options set on the program, which every command receives. */
export interface GlobalOptions {
  json?: boolean;
  quiet?: boolean;
  /** Commander sets this to false when --no-network is passed. */
  network?: boolean;
}

/**
 * Every exit code the CLI uses. The README's table lists exactly these. A command ends through
 * exitWithError or setExitCode below, which take no other code, and the program then exits
 * through exitWhenWritten, the one place it calls process.exit. Commander's own ends, 0 for
 * --help and --version and 1 for a usage error, reach the same place (see index.ts).
 */
export const EXIT_CODES = [0, 1, 2, 3, 4, 5, 7, 9] as const;
export type ExitCode = (typeof EXIT_CODES)[number];

/**
 * Thrown by exitWithError, once the failure is printed, to stop the command at once. The entry
 * point (index.ts) catches it and exits with its code when the output is written.
 */
export class CommandExit extends Error {
  constructor(readonly code: ExitCode) {
    super(`exit ${code}`);
    this.name = 'CommandExit';
  }
}

/**
 * Report a failure. With --json, every command prints the same shape, one object on stdout:
 *   { "error": <message>, "details": <more, only when there is more>, "exitCode": <code> }
 * Otherwise it prints "✗ <message>" and the details on stderr, each value cleaned.
 */
export function printFailure(json: boolean, message: string, details: unknown, code: ExitCode): void {
  if (json) {
    console.log(toJson({ error: message, details: jsonDetails(details), exitCode: code }));
    return;
  }
  console.error(chalk.red(`✗ ${clean(message)}`));
  for (const line of detailLines(details)) console.error(line);
}

/**
 * Report a failure (see printFailure) and stop the command with its code, by throwing
 * CommandExit. A failure reported already, which a command's catch-all passes back in as
 * `details`, is passed on as it is: reported once, with its own code.
 */
export function exitWithError(message: string, details: unknown, code: ExitCode, json = false): never {
  if (details instanceof CommandExit) throw details;
  printFailure(json, message, details, code);
  throw new CommandExit(code);
}

/** Set the code a command that ran to its end exits with. */
export function setExitCode(code: ExitCode): void {
  process.exitCode = code;
}

/** The code setExitCode set, or 0. */
export function finishedCode(): ExitCode {
  return typeof process.exitCode === 'number' ? (process.exitCode as ExitCode) : 0;
}

/**
 * Let a reader stop early. When whoever reads stdout or stderr closes the pipe (`| head`), what
 * is left has nowhere to go: the write fails with EPIPE, and the run still ends with its own
 * exit code rather than a crash. Any other write error is thrown as before.
 */
export function allowClosedPipes(): void {
  for (const stream of [process.stdout, process.stderr]) {
    stream.on('error', (error: NodeJS.ErrnoException) => {
      if (error.code !== 'EPIPE') throw error;
    });
  }
}

/** Resolves once everything written to `stream` so far has been handed to the operating system. */
function written(stream: NodeJS.WriteStream): Promise<void> {
  return new Promise((resolve) => {
    if (stream.destroyed || stream.writableEnded) {
      resolve();
      return;
    }
    // Writes complete in order, so this empty one completes after every earlier one.
    stream.write('', () => resolve());
  });
}

/**
 * Exit with `code` once stdout and stderr have written everything. Exiting at once would cut
 * off output still queued for a pipe: on macOS, anything past the pipe's 64 KiB buffer.
 */
export async function exitWhenWritten(code: ExitCode): Promise<never> {
  await Promise.all([written(process.stdout), written(process.stderr)]);
  process.exit(code);
}
