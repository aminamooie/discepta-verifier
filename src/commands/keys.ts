/**
 * Keys Command
 *
 * Key manifest management (list, pull).
 *
 * Subcommands:
 * - pull --url <url>: fetch a manifest (https, or http on this machine), validate it, and
 *   write it to the per-user cache that `verify` reads, recording the URL it came from.
 *   There is no default URL. A URL is fetched as given but recorded and printed only as its
 *   origin and path, never its query or fragment, which can hold a token.
 * - list: show every key in the per-user cache, in a file (--manifest) or at a URL (--url),
 *   each with its fingerprint. Expired and revoked keys are listed and marked, never hidden:
 *   `verify` still uses an expired key for certificates issued inside its window, and a
 *   revoked one with --allow-revoked.
 *
 * Exit Codes:
 * - 0: Success
 * - 1: Generic or usage error (including a URL that is not https, or not a URL)
 * - 2: A URL with a username or password in it
 * - 7: Key manifest unreadable or invalid
 * - 9: No cached manifest for list, a network error, or network access refused with --no-network
 */

import { resolve } from 'path';
import chalk from 'chalk';
import {
  loadManifestFromFile,
  loadManifestFromUrl,
  loadManifestFromCache,
  cacheManifest,
  cachedManifestPath,
  checkManifestUrl,
  manifestUrlForDisplay,
  publicKeyFingerprint,
  ManifestSchemaError,
  ManifestUrlError,
  type KeyManifest,
  type KeySource,
  type PublicKeyEntry,
} from '../lib/manifest.js';
import { clean, exitWithError, setExitCode, toJson, type GlobalOptions } from '../lib/output.js';
import { parseTimestamp } from '../lib/time.js';

export interface KeysListOptions {
  /** Manifest file to show instead of the per-user cache. */
  manifest?: string;
  /** Manifest URL to show instead of the per-user cache (not cached). */
  url?: string;
}

export interface KeysPullOptions {
  url: string;
}

interface KeyView {
  keyId: string;
  status: string;
  /** Whether expiresAt has passed. The key still verifies certificates issued before it. */
  expired: boolean;
  fingerprint: string;
  createdAt: string;
  expiresAt?: string;
  revokedAt?: string;
}

function keyView(key: PublicKeyEntry, nowNs: bigint): KeyView {
  const expires = key.expiresAt !== undefined ? parseTimestamp(key.expiresAt) : null;
  return {
    keyId: key.keyId,
    status: key.status,
    expired: expires !== null && expires <= nowNs,
    fingerprint: publicKeyFingerprint(key.publicKeyBase64),
    createdAt: key.createdAt,
    ...(key.expiresAt !== undefined ? { expiresAt: key.expiresAt } : {}),
    ...(key.revokedAt !== undefined ? { revokedAt: key.revokedAt } : {}),
  };
}

/** What a key's status means for `verify`, in a few words. */
function statusNote(key: KeyView): string {
  if (key.status === 'revoked') return 'verify accepts it only with --allow-revoked';
  if (key.expired) return 'expired: verify still accepts it for certificates issued before its expiry';
  if (key.status === 'retiring') return 'retiring: verify accepts it, with a warning';
  return 'verify accepts it for certificates issued inside its window';
}

/** Human lines for a manifest's keys, every value cleaned. */
function keyListLines(keys: KeyView[]): string[] {
  const lines: string[] = [];
  for (const key of keys) {
    const status = key.expired ? `${key.status}, expired` : key.status;
    lines.push(`  ${chalk.bold(clean(key.keyId))}`);
    lines.push(`    Status:      ${getStatusColor(key)(clean(status))} ${chalk.dim(`(${statusNote(key)})`)}`);
    lines.push(`    Fingerprint: ${clean(key.fingerprint)}`);
    lines.push(`    Created:     ${clean(key.createdAt)}`);
    if (key.expiresAt) {
      lines.push(`    Expires:     ${clean(key.expiresAt)}`);
    }
    if (key.revokedAt) {
      lines.push(`    Revoked:     ${clean(key.revokedAt)}`);
    }
  }
  lines.push('');
  lines.push(chalk.dim('  Trust rests on these fingerprints: compare them with ones the issuer publishes.'));
  return lines;
}

/**
 * Check that a manifest may be fetched from `url`: network access allowed (exit 9 with
 * --no-network) and a URL this verifier accepts (exit 1, or 2 for a username or password).
 * Nothing is printed or fetched first.
 */
function checkFetchAllowed(url: string, globalOpts: GlobalOptions): void {
  const json = globalOpts.json ?? false;
  if (globalOpts.network === false) {
    exitWithError('Network access is disabled (--no-network)', null, 9, json);
  }
  try {
    checkManifestUrl(url);
  } catch (error) {
    if (error instanceof ManifestUrlError) exitWithError(error.message, null, error.exitCode, json);
    throw error;
  }
}

/** A URL checkFetchAllowed accepted, as it may be printed: origin and path only. */
function shownUrl(url: string): string {
  return manifestUrlForDisplay(url) ?? '(not a URL)';
}

/** Fetch a manifest, mapping failures to exit codes 1 or 2 (refused URL), 7 (invalid) and 9 (network). */
async function fetchManifest(url: string, globalOpts: GlobalOptions): Promise<KeyManifest> {
  const json = globalOpts.json ?? false;
  checkFetchAllowed(url, globalOpts);
  try {
    return await loadManifestFromUrl(url);
  } catch (error) {
    if (error instanceof ManifestUrlError) {
      exitWithError(error.message, null, error.exitCode, json);
    }
    if (error instanceof ManifestSchemaError) {
      exitWithError('Key manifest schema validation failed', error.message, 7, json);
    }
    exitWithError(`Failed to fetch the key manifest from ${shownUrl(url)}`, error, 9, json);
  }
}

/**
 * Load the manifest to list: --manifest, else --url, else the per-user cache.
 */
async function loadManifestToList(
  options: KeysListOptions,
  globalOpts: GlobalOptions
): Promise<{ manifest: KeyManifest; source: KeySource }> {
  const json = globalOpts.json ?? false;
  if (options.manifest && options.url) {
    exitWithError('Use either --manifest or --url, not both', null, 1, json);
  }
  if (options.manifest) {
    const path = resolve(options.manifest);
    try {
      return { manifest: await loadManifestFromFile(path), source: { kind: 'manifest', location: path } };
    } catch (error) {
      exitWithError(`Failed to load key manifest: ${path}`, error, 7, json);
    }
  }
  if (options.url) {
    const manifest = await fetchManifest(options.url, globalOpts);
    return { manifest, source: { kind: 'url', location: shownUrl(options.url) } };
  }
  const cachePath = cachedManifestPath();
  let cached: Awaited<ReturnType<typeof loadManifestFromCache>>;
  try {
    cached = await loadManifestFromCache();
  } catch (error) {
    exitWithError(`Failed to load the cached key manifest: ${cachePath}`, error, 7, json);
  }
  if (!cached) {
    exitWithError(
      'No cached key manifest: run "keys pull --url <url>" first, or pass --manifest <file>',
      { cache: cachePath },
      9,
      json
    );
  }
  return {
    manifest: cached.manifest,
    source: {
      kind: 'cache',
      location: cached.path,
      ...(cached.pulledFrom ? { pulledFrom: cached.pulledFrom } : {}),
    },
  };
}

/** Where a listed manifest came from, as one human line. */
function sourceLine(source: KeySource): string {
  if (source.kind !== 'cache') return `  Source:    ${clean(source.location)} (${source.kind})`;
  const from = source.pulledFrom
    ? `pulled from ${clean(source.pulledFrom.url)} at ${clean(source.pulledFrom.fetchedAt)}`
    : 'the URL it came from is not recorded';
  return `  Source:    ${clean(source.location)} (per-user cache; ${from})`;
}

/**
 * Keys list command implementation.
 */
export async function keysListCommand(
  options: KeysListOptions,
  globalOpts: GlobalOptions
): Promise<void> {
  try {
    const { manifest, source } = await loadManifestToList(options, globalOpts);
    const nowNs = BigInt(Date.now()) * 1_000_000n;
    const views = manifest.keys.map((key) => keyView(key, nowNs));

    if (globalOpts.json) {
      console.log(
        toJson({
          source: source.kind,
          location: source.location,
          ...(source.pulledFrom ? { pulledFrom: source.pulledFrom } : {}),
          publishedAt: manifest.publishedAt,
          keyCount: views.length,
          keys: views,
        })
      );
    } else if (!globalOpts.quiet) {
      // Every manifest-derived value goes through clean(), and the listing is built whole
      // before any of it is printed. publishedAt is printed as it is, whatever its type.
      console.log(
        [
          chalk.bold('Key Manifest'),
          sourceLine(source),
          `  Published: ${clean(manifest.publishedAt)}`,
          `  Keys:      ${views.length}`,
          '',
          ...keyListLines(views),
        ].join('\n')
      );
    }

    // Set the code and return: exiting here would cut off a long listing written to a pipe.
    setExitCode(0);
  } catch (error) {
    exitWithError('Failed to list keys', error, 1, globalOpts.json ?? false);
  }
}

/**
 * Keys pull command implementation.
 */
export async function keysPullCommand(
  options: KeysPullOptions,
  globalOpts: GlobalOptions
): Promise<void> {
  const json = globalOpts.json ?? false;
  try {
    checkFetchAllowed(options.url, globalOpts);
    if (!globalOpts.quiet && !json) {
      console.log(chalk.dim(`Fetching from ${clean(shownUrl(options.url))}...`));
    }

    const manifest = await fetchManifest(options.url, globalOpts);
    const cached = await cacheManifest(manifest, options.url);
    const nowNs = BigInt(Date.now()) * 1_000_000n;
    const views = manifest.keys.map((key) => keyView(key, nowNs));

    if (json) {
      console.log(
        toJson({
          success: true,
          url: shownUrl(options.url),
          cachedTo: cached.path,
          pulledFrom: cached.pulledFrom,
          publishedAt: manifest.publishedAt,
          keyCount: views.length,
          keys: views,
        })
      );
    } else if (!globalOpts.quiet) {
      // Built whole before any of it is printed, so "✓" never comes before a failure.
      console.log(
        [
          chalk.green('✓ Manifest cached successfully'),
          `  Location:  ${clean(cached.path)}`,
          `  From:      ${clean(cached.pulledFrom.url)} at ${clean(cached.pulledFrom.fetchedAt)}`,
          `  Published: ${clean(manifest.publishedAt)}`,
          `  Keys:      ${views.length}`,
          '',
          ...keyListLines(views),
        ].join('\n')
      );
    }

    setExitCode(0);
  } catch (error) {
    exitWithError('Failed to pull manifest', error, 1, json);
  }
}

/**
 * Get chalk color function for a key's status.
 */
function getStatusColor(key: KeyView): (text: string) => string {
  if (key.status === 'revoked') return chalk.red;
  if (key.expired || key.status === 'retiring') return chalk.yellow;
  if (key.status === 'active') return chalk.green;
  return chalk.white;
}
