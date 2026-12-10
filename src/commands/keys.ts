/**
 * Keys Command
 *
 * Key manifest management (list, pull).
 *
 * Subcommands:
 * - pull --url <url>: fetch a manifest (https, or http on this machine), validate it, and
 *   write it to the per-user cache that `verify` reads. There is no default URL.
 * - list: show the keys in the per-user cache, in a file (--manifest) or at a URL (--url),
 *   each with its fingerprint.
 *
 * Exit Codes:
 * - 0: Success
 * - 1: Generic or usage error (including a refused URL, or no cached manifest for list)
 * - 7: Key manifest unreadable or invalid
 * - 9: Network error, or network access refused with --no-network
 */

import { resolve } from 'path';
import chalk from 'chalk';
import {
  loadManifestFromFile,
  loadManifestFromUrl,
  loadManifestFromCache,
  cacheManifest,
  cachedManifestPath,
  computeManifestHash,
  publicKeyFingerprint,
  ManifestSchemaError,
  ManifestUrlError,
  type KeyManifest,
  type KeySource,
  type PublicKeyEntry,
} from '../lib/manifest.js';
import { clean, printFailure, toJson } from '../lib/output.js';
import { parseTimestamp } from '../lib/time.js';

export interface KeysListOptions {
  /** Manifest file to show instead of the per-user cache. */
  manifest?: string;
  /** Manifest URL to show instead of the per-user cache (not cached). */
  url?: string;
  showExpired?: boolean;
}

export interface KeysPullOptions {
  url: string;
}

export interface GlobalOptions {
  json?: boolean;
  quiet?: boolean;
  /** Commander sets this to false when --no-network is passed */
  network?: boolean;
}

interface KeyView {
  keyId: string;
  status: string;
  fingerprint: string;
  createdAt: string;
  expiresAt?: string;
  revokedAt?: string;
}

function keyView(key: PublicKeyEntry): KeyView {
  return {
    keyId: key.keyId,
    status: key.status,
    fingerprint: publicKeyFingerprint(key.publicKeyBase64),
    createdAt: key.createdAt,
    ...(key.expiresAt !== undefined ? { expiresAt: key.expiresAt } : {}),
    ...(key.revokedAt !== undefined ? { revokedAt: key.revokedAt } : {}),
  };
}

/**
 * Exit with error message and code.
 */
function exitWithError(
  message: string,
  details: unknown | null,
  code: number,
  json = false
): never {
  printFailure(json, { success: false }, message, details, code);
  process.exit(code);
}

/** Human lines for a manifest's keys, every value cleaned. */
function printKeys(keys: KeyView[]): void {
  for (const key of keys) {
    console.log(`  ${chalk.bold(clean(key.keyId))}`);
    console.log(`    Status:      ${getStatusColor(key.status)(clean(key.status))}`);
    console.log(`    Fingerprint: ${clean(key.fingerprint)}`);
    console.log(`    Created:     ${clean(key.createdAt)}`);
    if (key.expiresAt) {
      console.log(`    Expires:     ${clean(key.expiresAt)}`);
    }
    if (key.revokedAt) {
      console.log(`    Revoked:     ${clean(key.revokedAt)}`);
    }
  }
  console.log('');
  console.log(chalk.dim('  Trust rests on these fingerprints: compare them with ones the issuer publishes.'));
}

/** Fetch a manifest, mapping failures to exit codes 1 (refused URL), 7 (invalid) and 9 (network). */
async function fetchManifest(url: string, globalOpts: GlobalOptions): Promise<KeyManifest> {
  if (globalOpts.network === false) {
    exitWithError('Network access is disabled (--no-network)', null, 9, globalOpts.json ?? false);
  }
  try {
    return await loadManifestFromUrl(url);
  } catch (error) {
    if (error instanceof ManifestUrlError) {
      exitWithError(error.message, null, 1, globalOpts.json ?? false);
    }
    if (error instanceof ManifestSchemaError) {
      exitWithError('Key manifest schema validation failed', error.message, 7, globalOpts.json ?? false);
    }
    exitWithError(`Failed to fetch the key manifest from ${url}`, error, 9, globalOpts.json ?? false);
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
    return { manifest: await fetchManifest(options.url, globalOpts), source: { kind: 'url', location: options.url } };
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
      1,
      json
    );
  }
  return { manifest: cached.manifest, source: { kind: 'cache', location: cached.path } };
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
    const manifestHash = computeManifestHash(manifest);

    // Filter expired if not showing them (the manifest's dates are validated on load)
    const nowNs = BigInt(Date.now()) * 1_000_000n;
    let keys = manifest.keys;
    if (!options.showExpired) {
      keys = keys.filter((key) => {
        if (key.expiresAt === undefined) return true;
        const expires = parseTimestamp(key.expiresAt);
        return expires === null || expires > nowNs;
      });
    }
    const views = keys.map(keyView);

    if (globalOpts.json) {
      console.log(
        toJson({
          source: source.kind,
          location: source.location,
          manifestHash,
          publishedAt: manifest.publishedAt,
          keyCount: views.length,
          keys: views,
        })
      );
    } else if (!globalOpts.quiet) {
      // Every manifest-derived value goes through clean().
      console.log(chalk.bold('Key Manifest'));
      console.log(`  Source:    ${clean(source.location)} (${source.kind})`);
      console.log(`  Hash:      ${manifestHash}`);
      console.log(`  Published: ${clean(manifest.publishedAt)}`);
      console.log(`  Keys:      ${views.length}`);
      console.log('');
      printKeys(views);
    }

    process.exit(0);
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
    if (!globalOpts.quiet && !json) {
      console.log(chalk.dim(`Fetching from ${clean(options.url)}...`));
    }

    const manifest = await fetchManifest(options.url, globalOpts);
    const cachedPath = await cacheManifest(manifest);
    const manifestHash = computeManifestHash(manifest);
    const views = manifest.keys.map(keyView);

    if (json) {
      console.log(
        toJson({
          success: true,
          url: options.url,
          cachedTo: cachedPath,
          manifestHash,
          publishedAt: manifest.publishedAt,
          keyCount: views.length,
          keys: views,
        })
      );
    } else if (!globalOpts.quiet) {
      console.log(chalk.green('✓ Manifest cached successfully'));
      console.log(`  Location:  ${clean(cachedPath)}`);
      console.log(`  Hash:      ${manifestHash}`);
      console.log(`  Published: ${clean(manifest.publishedAt)}`);
      console.log(`  Keys:      ${views.length}`);
      console.log('');
      printKeys(views);
    }

    process.exit(0);
  } catch (error) {
    exitWithError('Failed to pull manifest', error, 1, json);
  }
}

/**
 * Get chalk color function for key status.
 */
function getStatusColor(status: string): (text: string) => string {
  switch (status) {
    case 'active':
      return chalk.green;
    case 'retiring':
      return chalk.yellow;
    case 'revoked':
      return chalk.red;
    default:
      return chalk.white;
  }
}
