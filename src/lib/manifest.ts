/**
 * Key Manifest Service for CLI
 *
 * Loads, validates, and queries the public key manifest.
 *
 * The manifest is the trust anchor: a certificate verifies if it is signed by any key the
 * manifest lists. Keys therefore come from exactly two places, and never from the current
 * directory, where a downloaded folder could ship its own keys:
 *   1. a manifest file the user names with --manifest, or
 *   2. the per-user cache, which only `keys pull --url` writes:
 *      $XDG_CACHE_HOME/discepta-verifier/manifest.json when XDG_CACHE_HOME is an absolute
 *      path, else ~/.cache/discepta-verifier/manifest.json.
 */

import { createHash } from 'node:crypto';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { homedir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { sha256Hex, stableJSONStringify } from './hash.js';
import { parseTimestamp } from './time.js';

// ============================================================================
// Constants
// ============================================================================

export const MANIFEST_SCHEMA_VERSION = 'keys.v1' as const;
export const CACHE_APP_DIR = 'discepta-verifier';
export const FETCH_TIMEOUT_MS = 30_000;

// ============================================================================
// Types
// ============================================================================

export type KeyStatus = 'active' | 'retiring' | 'revoked';

export interface PublicKeyEntry {
  keyId: string;
  algo: 'eddsa_ed25519';
  publicKeyBase64: string;
  /** Start of the key's validity window. */
  createdAt: string;
  /** End of the window (exclusive), when given. */
  expiresAt?: string;
  status: KeyStatus;
  /** When the key was revoked; allowed only with status 'revoked'. */
  revokedAt?: string;
}

export interface KeyManifest {
  manifestVersion: typeof MANIFEST_SCHEMA_VERSION;
  publishedAt: string;
  keys: PublicKeyEntry[];
}

export interface ValidationResult {
  valid: boolean;
  errors: string[];
}

/**
 * Custom error class for manifest schema errors.
 * Allows distinguishing schema errors (exit 7) from network errors (exit 9).
 */
export class ManifestSchemaError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ManifestSchemaError';
  }
}

/** A manifest URL this verifier refuses to fetch (exit 1): not https, or not a URL. */
export class ManifestUrlError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ManifestUrlError';
  }
}

/** Where a manifest was loaded from, for the output. */
export interface KeySource {
  kind: 'manifest' | 'cache' | 'url';
  /** Absolute file path, or the URL for kind 'url'. */
  location: string;
}

// ============================================================================
// Per-user cache location
// ============================================================================

/**
 * The per-user cache directory. XDG_CACHE_HOME counts only when it is an absolute path (the
 * XDG rule); a relative value would put the trust anchor under the current directory.
 */
export function userCacheDir(env: NodeJS.ProcessEnv = process.env): string {
  const xdg = env.XDG_CACHE_HOME;
  const base = xdg && isAbsolute(xdg) ? xdg : join(homedir(), '.cache');
  return join(base, CACHE_APP_DIR);
}

/** The cached manifest that `keys pull --url` writes and `verify` reads. */
export function cachedManifestPath(env: NodeJS.ProcessEnv = process.env): string {
  return join(userCacheDir(env), 'manifest.json');
}

// ============================================================================
// Fingerprints
// ============================================================================

/**
 * A public key's fingerprint: `sha256:` and the hex SHA-256 of the raw public-key bytes (the
 * 32 bytes the base64 decodes to, not the base64 text). Compare it with a fingerprint the
 * issuer publishes.
 */
export function publicKeyFingerprint(publicKeyBase64: string): string {
  return 'sha256:' + createHash('sha256').update(Buffer.from(publicKeyBase64, 'base64')).digest('hex');
}

// ============================================================================
// Validation
// ============================================================================

const VALID_KEY_STATUSES: KeyStatus[] = ['active', 'retiring', 'revoked'];

/**
 * Validate manifest structure.
 */
export function validateManifestStructure(manifest: KeyManifest): ValidationResult {
  const errors: string[] = [];

  // Check that manifest is an object
  if (typeof manifest !== 'object' || manifest === null) {
    return { valid: false, errors: ['manifest must be an object'] };
  }

  // Check required top-level fields
  if (!manifest.manifestVersion) {
    errors.push('manifestVersion is required');
  } else if (manifest.manifestVersion !== MANIFEST_SCHEMA_VERSION) {
    errors.push(
      `manifestVersion must be '${MANIFEST_SCHEMA_VERSION}', got '${manifest.manifestVersion}'`
    );
  }

  if (!manifest.publishedAt) {
    errors.push('publishedAt is required');
  }

  if (!Array.isArray(manifest.keys)) {
    errors.push('keys must be an array');
    return { valid: false, errors };
  }

  // Validate each key entry
  for (let i = 0; i < manifest.keys.length; i++) {
    const key = manifest.keys[i];
    const prefix = `keys[${i}]`;

    if (!key.keyId) {
      errors.push(`${prefix}.keyId is required`);
    }

    if (!key.algo) {
      errors.push(`${prefix}.algo is required`);
    } else if (key.algo !== 'eddsa_ed25519') {
      errors.push(`${prefix}.algo must be 'eddsa_ed25519', got '${key.algo}'`);
    }

    if (!key.publicKeyBase64) {
      errors.push(`${prefix}.publicKeyBase64 is required`);
    }

    // Key dates bound the key's validity window, so each must be a timestamp the
    // key-validity check can compare exactly (see time.ts).
    let created: bigint | null = null;
    if (!key.createdAt) {
      errors.push(`${prefix}.createdAt is required`);
    } else {
      created = parseTimestamp(key.createdAt);
      if (created === null) errors.push(`${prefix}.createdAt must be an RFC 3339 timestamp`);
    }
    if (key.expiresAt !== undefined) {
      const expires = parseTimestamp(key.expiresAt);
      if (expires === null) {
        errors.push(`${prefix}.expiresAt must be an RFC 3339 timestamp`);
      } else if (created !== null && expires <= created) {
        errors.push(`${prefix}.expiresAt must be later than createdAt`);
      }
    }
    if (key.revokedAt !== undefined) {
      if (parseTimestamp(key.revokedAt) === null) {
        errors.push(`${prefix}.revokedAt must be an RFC 3339 timestamp`);
      }
      if (key.status !== 'revoked') {
        errors.push(`${prefix}.revokedAt is allowed only when status is 'revoked'`);
      }
    }

    if (!key.status) {
      errors.push(`${prefix}.status is required`);
    } else if (!VALID_KEY_STATUSES.includes(key.status)) {
      errors.push(
        `${prefix}.status must be one of [${VALID_KEY_STATUSES.join(', ')}], got '${key.status}'`
      );
    }
  }

  return { valid: errors.length === 0, errors };
}

// ============================================================================
// Manifest Loading
// ============================================================================

/**
 * Load and validate a key manifest from JSON string.
 * Throws ManifestSchemaError for JSON parse or validation failures.
 */
export function loadManifest(source: string): KeyManifest {
  let manifest: KeyManifest;

  try {
    manifest = JSON.parse(source);
  } catch (error) {
    throw new ManifestSchemaError(`Failed to parse manifest JSON: ${error}`);
  }

  // Validate structure
  const validation = validateManifestStructure(manifest);
  if (!validation.valid) {
    throw new ManifestSchemaError(`Invalid manifest structure: ${validation.errors.join(', ')}`);
  }

  return manifest;
}

/**
 * Load manifest from a local file.
 */
export async function loadManifestFromFile(path: string): Promise<KeyManifest> {
  const content = await readFile(path, 'utf-8');
  return loadManifest(content);
}

function isLoopbackHost(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '[::1]' || /^127(\.\d{1,3}){3}$/.test(hostname);
}

/**
 * Check a manifest URL before fetching it. A fetched manifest becomes the trust anchor, so it
 * must come over https; plain http is allowed only for a server on this machine.
 */
export function checkManifestUrl(raw: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new ManifestUrlError(`Not a valid URL: ${raw}`);
  }
  if (url.protocol === 'https:') return url;
  if (url.protocol === 'http:' && isLoopbackHost(url.hostname)) return url;
  throw new ManifestUrlError(
    `Refusing ${url.protocol}// for a key manifest: use https:// (plain http:// is allowed only for localhost)`
  );
}

/**
 * Load manifest from a URL (https, or http on this machine). Redirects are refused: the URL
 * given is the URL fetched.
 */
export async function loadManifestFromUrl(raw: string): Promise<KeyManifest> {
  const url = checkManifestUrl(raw);
  const response = await fetch(url, {
    redirect: 'error',
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  });
  if (!response.ok) {
    throw new Error(`Failed to fetch manifest: ${response.status} ${response.statusText}`);
  }
  const content = await response.text();
  return loadManifest(content);
}

/**
 * Load the manifest from the per-user cache. Returns null only when there is no cached
 * manifest; a cached manifest that is invalid throws ManifestSchemaError.
 */
export async function loadManifestFromCache(
  env: NodeJS.ProcessEnv = process.env
): Promise<{ manifest: KeyManifest; path: string } | null> {
  const path = cachedManifestPath(env);
  let content: string;
  try {
    content = await readFile(path, 'utf-8');
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw error;
  }
  return { manifest: loadManifest(content), path };
}

// ============================================================================
// Key Lookup
// ============================================================================

/**
 * Get a key by its ID.
 *
 * Returns the key regardless of status (including revoked keys).
 * This is necessary for verifying old certificates.
 */
export function getKeyById(manifest: KeyManifest, keyId: string): PublicKeyEntry | null {
  return manifest.keys.find((key) => key.keyId === keyId) || null;
}

/**
 * Get the active signing key from a manifest.
 *
 * Returns the newest active key that has not expired.
 */
export function getActiveSigningKey(manifest: KeyManifest): PublicKeyEntry | null {
  const now = new Date();

  // Filter to active, non-expired keys
  const activeKeys = manifest.keys.filter((key) => {
    if (key.status !== 'active') {
      return false;
    }

    if (key.expiresAt && new Date(key.expiresAt) <= now) {
      return false;
    }

    return true;
  });

  if (activeKeys.length === 0) {
    return null;
  }

  // Sort by createdAt descending (newest first)
  activeKeys.sort(
    (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
  );

  return activeKeys[0];
}

// ============================================================================
// Manifest Caching
// ============================================================================

/**
 * Write a manifest to the per-user cache (readable and writable by this user only), with a
 * timestamped archive copy. Only `keys pull --url` calls this.
 */
export async function cacheManifest(
  manifest: KeyManifest,
  env: NodeJS.ProcessEnv = process.env
): Promise<string> {
  const cacheDir = userCacheDir(env);
  await mkdir(cacheDir, { recursive: true, mode: 0o700 });

  const manifestJson = JSON.stringify(manifest, null, 2);

  // Write current version
  const currentPath = join(cacheDir, 'manifest.json');
  await writeFile(currentPath, manifestJson, { encoding: 'utf-8', mode: 0o600 });

  // Write timestamped archive
  const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
  const archivePath = join(cacheDir, `manifest-${timestamp}.json`);
  await writeFile(archivePath, manifestJson, { encoding: 'utf-8', mode: 0o600 });

  return currentPath;
}

/**
 * Compute deterministic hash of a manifest.
 */
export function computeManifestHash(manifest: KeyManifest): string {
  // Create canonical representation with sorted keys
  const canonical = {
    manifestVersion: manifest.manifestVersion,
    publishedAt: manifest.publishedAt,
    keys: [...manifest.keys].sort((a, b) => a.keyId.localeCompare(b.keyId)),
  };

  const canonicalString = stableJSONStringify(canonical);
  return 'sha256:' + sha256Hex(canonicalString);
}
