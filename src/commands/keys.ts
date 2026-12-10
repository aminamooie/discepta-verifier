/**
 * Keys Command
 *
 * Key manifest management (list, pull).
 *
 * Subcommands:
 * - list: Display keys from manifest (network, cache, or file)
 * - pull: Fetch and cache latest manifest from network
 *
 * Exit Codes:
 * - 0: Success
 * - 1: Generic error
 * - 7: Key manifest schema error
 * - 9: Network error
 */

import chalk from 'chalk';
import {
  loadManifestFromFile,
  loadManifestFromUrl,
  loadManifestFromCache,
  cacheManifest,
  computeManifestHash,
  DEFAULT_KEY_URL,
  ManifestSchemaError,
  type KeyManifest,
  type PublicKeyEntry,
} from '../lib/manifest.js';

export interface KeysListOptions {
  source?: 'network' | 'cache' | 'file';
  file?: string;
  showExpired?: boolean;
}

export interface KeysPullOptions {
  url?: string;
}

export interface GlobalOptions {
  json?: boolean;
  quiet?: boolean;
  /** Commander sets this to false when --no-network is passed */
  network?: boolean;
  keyFile?: string;
}

interface KeyListResult {
  manifestHash: string;
  publishedAt: string;
  keyCount: number;
  keys: Array<{
    keyId: string;
    status: string;
    createdAt: string;
    expiresAt?: string;
  }>;
}

interface KeyPullResult {
  success: boolean;
  cachedTo: string;
  manifestHash: string;
  publishedAt: string;
  keyCount: number;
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
  if (json) {
    console.log(
      JSON.stringify(
        {
          success: false,
          error: message,
          details: details || undefined,
          exitCode: code,
        },
        null,
        2
      )
    );
  } else {
    console.error(chalk.red(`✗ ${message}`));
    if (details) {
      console.error(details);
    }
  }
  process.exit(code);
}

/**
 * Load manifest from specified source.
 */
async function loadManifest(
  options: KeysListOptions,
  globalOpts: GlobalOptions
): Promise<KeyManifest> {
  const source = options.source || 'network';

  // File source
  if (source === 'file' || options.file || globalOpts.keyFile) {
    const filePath = options.file || globalOpts.keyFile;
    if (!filePath) {
      exitWithError('No key file specified', null, 1, globalOpts.json);
    }
    try {
      return await loadManifestFromFile(filePath);
    } catch (error) {
      exitWithError(`Failed to load key file: ${filePath}`, error, 7, globalOpts.json);
    }
  }

  // Cache source
  if (source === 'cache') {
    const cached = await loadManifestFromCache();
    if (!cached) {
      exitWithError('No cached manifest found', null, 1, globalOpts.json);
    }
    return cached;
  }

  // Network source (default)
  // Check if --no-network was passed (Commander sets network=false)
  if (globalOpts.network === false) {
    // Try cache as fallback
    const cached = await loadManifestFromCache();
    if (cached) {
      if (!globalOpts.quiet && !globalOpts.json) {
        console.log(chalk.dim('Using cached manifest (network disabled)'));
      }
      return cached;
    }
    exitWithError('Network disabled and no cache available', null, 9, globalOpts.json);
  }

  try {
    return await loadManifestFromUrl(DEFAULT_KEY_URL);
  } catch (error) {
    // Distinguish schema errors (exit 7) from network errors (try cache)
    if (error instanceof ManifestSchemaError) {
      exitWithError('Key manifest schema validation failed', error.message, 7, globalOpts.json);
    }
    // Try cache as fallback for network errors
    const cached = await loadManifestFromCache();
    if (cached) {
      if (!globalOpts.quiet && !globalOpts.json) {
        console.warn(chalk.yellow('⚠️  Network fetch failed, using cache'));
      }
      return cached;
    }
    exitWithError('Failed to fetch manifest and no cache available', error, 9, globalOpts.json);
  }
}

/**
 * Keys list command implementation.
 */
export async function keysListCommand(
  options: KeysListOptions,
  globalOpts: GlobalOptions
): Promise<void> {
  try {
    const manifest = await loadManifest(options, globalOpts);
    const manifestHash = computeManifestHash(manifest);

    // Filter expired if not showing them
    const now = new Date();
    let keys = manifest.keys;
    if (!options.showExpired) {
      keys = keys.filter((key) => {
        if (!key.expiresAt) return true;
        return new Date(key.expiresAt) > now;
      });
    }

    const result: KeyListResult = {
      manifestHash,
      publishedAt: manifest.publishedAt,
      keyCount: keys.length,
      keys: keys.map((key) => ({
        keyId: key.keyId,
        status: key.status,
        createdAt: key.createdAt,
        expiresAt: key.expiresAt,
      })),
    };

    if (globalOpts.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (!globalOpts.quiet) {
      console.log(chalk.bold('Key Manifest'));
      console.log(`  Hash: ${manifestHash.substring(0, 23)}...`);
      console.log(`  Published: ${manifest.publishedAt}`);
      console.log(`  Keys: ${keys.length}`);
      console.log('');

      for (const key of keys) {
        const statusColor = getStatusColor(key.status);
        console.log(`  ${chalk.bold(key.keyId)}`);
        console.log(`    Status: ${statusColor(key.status)}`);
        console.log(`    Created: ${key.createdAt}`);
        if (key.expiresAt) {
          console.log(`    Expires: ${key.expiresAt}`);
        }
        console.log('');
      }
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
  // Check if --no-network was passed (Commander sets network=false)
  if (globalOpts.network === false) {
    exitWithError('Cannot pull in offline mode', null, 9, globalOpts.json ?? false);
  }

  try {
    const url = options.url || DEFAULT_KEY_URL;

    if (!globalOpts.quiet && !globalOpts.json) {
      console.log(chalk.dim(`Fetching from ${url}...`));
    }

    const manifest = await loadManifestFromUrl(url);
    const cachedPath = await cacheManifest(manifest);
    const manifestHash = computeManifestHash(manifest);

    const result: KeyPullResult = {
      success: true,
      cachedTo: cachedPath,
      manifestHash,
      publishedAt: manifest.publishedAt,
      keyCount: manifest.keys.length,
    };

    if (globalOpts.json) {
      console.log(JSON.stringify(result, null, 2));
    } else if (!globalOpts.quiet) {
      console.log(chalk.green('✓ Manifest cached successfully'));
      console.log(`  Location: ${cachedPath}`);
      console.log(`  Hash: ${manifestHash.substring(0, 23)}...`);
      console.log(`  Published: ${manifest.publishedAt}`);
      console.log(`  Keys: ${manifest.keys.length}`);
    }

    process.exit(0);
  } catch (error) {
    // Distinguish schema errors (exit 7) from network errors (exit 9)
    if (error instanceof ManifestSchemaError) {
      exitWithError('Key manifest schema validation failed', error.message, 7, globalOpts.json ?? false);
    }
    exitWithError('Failed to pull manifest', error, 9, globalOpts.json ?? false);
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
