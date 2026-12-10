/**
 * Key Manifest Service for CLI
 *
 * Loads, validates, and queries the public key manifest.
 */

import { readFile, writeFile, mkdir } from 'fs/promises';
import { join, resolve } from 'path';
import { sha256Hex, stableJSONStringify } from './hash.js';

// ============================================================================
// Constants
// ============================================================================

export const MANIFEST_SCHEMA_VERSION = 'keys.v1' as const;
export const DEFAULT_KEY_URL = 'https://discepta.com/api/keys';
export const CACHE_DIR = '.cache/keys';

// ============================================================================
// Types
// ============================================================================

export type KeyStatus = 'active' | 'retiring' | 'revoked';

export interface PublicKeyEntry {
  keyId: string;
  algo: 'eddsa_ed25519';
  publicKeyBase64: string;
  createdAt: string;
  expiresAt?: string;
  status: KeyStatus;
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

    if (!key.createdAt) {
      errors.push(`${prefix}.createdAt is required`);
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

/**
 * Load manifest from a URL.
 */
export async function loadManifestFromUrl(url: string): Promise<KeyManifest> {
  const response = await fetch(url);
  if (!response.ok) {
    throw new Error(`Failed to fetch manifest: ${response.status} ${response.statusText}`);
  }
  const content = await response.text();
  return loadManifest(content);
}

/**
 * Load manifest from cache.
 */
export async function loadManifestFromCache(): Promise<KeyManifest | null> {
  try {
    const cachePath = resolve(process.cwd(), CACHE_DIR, 'manifest.json');
    return await loadManifestFromFile(cachePath);
  } catch {
    return null;
  }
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
 * Cache a manifest locally with timestamped archive.
 */
export async function cacheManifest(manifest: KeyManifest): Promise<string> {
  const cacheDir = resolve(process.cwd(), CACHE_DIR);

  // Ensure cache directory exists
  await mkdir(cacheDir, { recursive: true });

  const manifestJson = JSON.stringify(manifest, null, 2);

  // Write current version
  const currentPath = join(cacheDir, 'manifest.json');
  await writeFile(currentPath, manifestJson, 'utf-8');

  // Write timestamped archive
  const timestamp = new Date().toISOString().replace(/[:.]/g, '-');
  const archivePath = join(cacheDir, `manifest-${timestamp}.json`);
  await writeFile(archivePath, manifestJson, 'utf-8');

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
