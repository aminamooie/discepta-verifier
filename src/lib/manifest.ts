/**
 * Key Manifest Service for CLI
 *
 * Loads, validates, and queries the public key manifest.
 *
 * The manifest is the trust anchor: `verify` checks a certificate's signature with the
 * manifest entry whose keyId the certificate names, so whoever picks the manifest picks what
 * verifies. Keys therefore come from exactly two places, and never from the current
 * directory, where a downloaded folder could ship its own keys:
 *   1. a manifest file the user names with --manifest, or
 *   2. the per-user cache, which only `keys pull --url` writes:
 *      $XDG_CACHE_HOME/discepta-verifier/manifest.json when XDG_CACHE_HOME is an absolute
 *      path, else ~/.cache/discepta-verifier/manifest.json.
 *
 * A manifest must not contradict itself: each keyId and each public key may appear once.
 */

import { createHash } from 'node:crypto';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { homedir } from 'node:os';
import { isAbsolute, join } from 'node:path';
import { decodeCanonicalBase64, publicKeyProblem } from './crypto.js';
import { sha256Hex } from './hash.js';
import { quoted } from './schema.js';
import { decodeUtf8Strict, parseStrictJson } from './strict-json.js';
import { parseTimestamp } from './time.js';

// ============================================================================
// Constants
// ============================================================================

export const MANIFEST_SCHEMA_VERSION = 'keys.v1' as const;
export const CACHE_APP_DIR = 'discepta-verifier';
export const FETCH_TIMEOUT_MS = 30_000;

/** The file, next to the cached manifest, in which `keys pull` records where it came from. */
export const CACHE_SOURCE_FILE = 'manifest-source.json';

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

/**
 * A manifest URL this verifier refuses to fetch: not a URL, or not https (exit 1), or one
 * with a username or password in it (exit 2). The message never repeats the URL.
 */
export class ManifestUrlError extends Error {
  readonly exitCode: 1 | 2;

  constructor(message: string, exitCode: 1 | 2 = 1) {
    super(message);
    this.name = 'ManifestUrlError';
    this.exitCode = exitCode;
  }
}

/** Where `keys pull` fetched the cached manifest from, and when. */
export interface PulledFrom {
  url: string;
  fetchedAt: string;
}

/** Where a manifest was loaded from, for the output. */
export interface KeySource {
  kind: 'manifest' | 'cache' | 'url';
  /** Absolute file path, or the URL for kind 'url'. */
  location: string;
  /**
   * For the cache: the URL `keys pull` fetched it from, when the cache records one for
   * exactly this manifest file.
   */
  pulledFrom?: PulledFrom;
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

/** A timestamp the key-validity check can compare, or null (see time.ts). */
function timestampOf(value: unknown): bigint | null {
  return typeof value === 'string' ? parseTimestamp(value) : null;
}

/**
 * Validate manifest structure: the version, and for every key a non-empty string keyId, the
 * algorithm, a public key in canonical base64 of exactly 32 bytes, comparable dates and a
 * known status. A manifest that lists the same keyId or the same public key twice contradicts
 * itself (one entry could say active and the other revoked), so it is invalid. So is a key
 * that publicKeyProblem refuses (a point of small order, or an encoding that is not
 * canonical), under which a signature can be made without any private key. Every way a key
 * enters (--manifest, the cache, keys list and keys pull) reads the manifest through here.
 */
export function validateManifestStructure(input: unknown): ValidationResult {
  if (typeof input !== 'object' || input === null || Array.isArray(input)) {
    return { valid: false, errors: ['manifest must be an object'] };
  }
  const manifest = input as Record<string, unknown>;
  const errors: string[] = [];

  if (!manifest.manifestVersion) {
    errors.push('manifestVersion is required');
  } else if (manifest.manifestVersion !== MANIFEST_SCHEMA_VERSION) {
    errors.push(`manifestVersion must be '${MANIFEST_SCHEMA_VERSION}', got ${quoted(manifest.manifestVersion)}`);
  }

  if (!manifest.publishedAt) {
    errors.push('publishedAt is required');
  }

  if (!Array.isArray(manifest.keys)) {
    errors.push('keys must be an array');
    return { valid: false, errors };
  }

  const firstWithKeyId = new Map<string, number>();
  const firstWithPublicKey = new Map<string, number>();
  manifest.keys.forEach((entry: unknown, i: number) => {
    const prefix = `keys[${i}]`;
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      errors.push(`${prefix} must be an object`);
      return;
    }
    const key = entry as Record<string, unknown>;

    if (typeof key.keyId !== 'string' || key.keyId === '') {
      errors.push(`${prefix}.keyId must be a non-empty string`);
    } else {
      const first = firstWithKeyId.get(key.keyId);
      if (first === undefined) {
        firstWithKeyId.set(key.keyId, i);
      } else {
        errors.push(`${prefix}.keyId repeats keys[${first}].keyId: a manifest must list each keyId once`);
      }
    }

    if (!key.algo) {
      errors.push(`${prefix}.algo is required`);
    } else if (key.algo !== 'eddsa_ed25519') {
      errors.push(`${prefix}.algo must be 'eddsa_ed25519', got ${quoted(key.algo)}`);
    }

    if (key.publicKeyBase64 === undefined || key.publicKeyBase64 === null || key.publicKeyBase64 === '') {
      errors.push(`${prefix}.publicKeyBase64 is required`);
    } else {
      const publicKey = decodeCanonicalBase64(key.publicKeyBase64, 32);
      const weakness = publicKey === null ? null : publicKeyProblem(publicKey);
      if (publicKey === null) {
        errors.push(
          `${prefix}.publicKeyBase64 must be canonical base64 (standard alphabet, padded) of a 32-byte Ed25519 public key`
        );
      } else if (weakness !== null) {
        const named = typeof key.keyId === 'string' && key.keyId !== '' ? ` (keyId ${JSON.stringify(key.keyId)})` : '';
        errors.push(`${prefix}.publicKeyBase64${named} is refused: ${weakness}`);
      } else {
        const bytes = Buffer.from(publicKey).toString('hex');
        const first = firstWithPublicKey.get(bytes);
        if (first === undefined) {
          firstWithPublicKey.set(bytes, i);
        } else {
          errors.push(`${prefix} has the same public key as keys[${first}]: a manifest must list each key once`);
        }
      }
    }

    // Key dates bound the key's validity window, so each must be a timestamp the
    // key-validity check can compare exactly (see time.ts).
    let created: bigint | null = null;
    if (!key.createdAt) {
      errors.push(`${prefix}.createdAt is required`);
    } else {
      created = timestampOf(key.createdAt);
      if (created === null) errors.push(`${prefix}.createdAt must be an RFC 3339 timestamp`);
    }
    if (key.expiresAt !== undefined) {
      const expires = timestampOf(key.expiresAt);
      if (expires === null) {
        errors.push(`${prefix}.expiresAt must be an RFC 3339 timestamp`);
      } else if (created !== null && expires <= created) {
        errors.push(`${prefix}.expiresAt must be later than createdAt`);
      }
    }
    if (key.revokedAt !== undefined) {
      if (timestampOf(key.revokedAt) === null) {
        errors.push(`${prefix}.revokedAt must be an RFC 3339 timestamp`);
      }
      if (key.status !== 'revoked') {
        errors.push(`${prefix}.revokedAt is allowed only when status is 'revoked'`);
      }
    }

    if (!key.status) {
      errors.push(`${prefix}.status is required`);
    } else if (!VALID_KEY_STATUSES.includes(key.status as KeyStatus)) {
      errors.push(`${prefix}.status must be one of [${VALID_KEY_STATUSES.join(', ')}], got ${quoted(key.status)}`);
    }
  });

  return { valid: errors.length === 0, errors };
}

// ============================================================================
// Manifest Loading
// ============================================================================

/**
 * Load and validate a key manifest from its JSON text, read strictly (see strict-json.ts: no
 * repeated member names, no number too large to read). Throws ManifestSchemaError for parse
 * or validation failures.
 */
export function loadManifest(source: string): KeyManifest {
  let manifest: unknown;
  try {
    manifest = parseStrictJson(source).value;
  } catch (error) {
    throw new ManifestSchemaError(
      `Failed to parse manifest JSON: ${error instanceof Error ? error.message : String(error)}`
    );
  }

  const validation = validateManifestStructure(manifest);
  if (!validation.valid) {
    throw new ManifestSchemaError(`Invalid manifest structure: ${validation.errors.join(', ')}`);
  }

  return manifest as KeyManifest;
}

/**
 * A manifest file's bytes as text, decoded as strict UTF-8 (see strict-json.ts): bytes that
 * are not UTF-8 throw ManifestSchemaError, with their byte offset, and are never read as
 * U+FFFD. Every manifest, from a file, the cache or a URL, is read through here.
 */
export function decodeManifestBytes(bytes: Uint8Array): string {
  try {
    return decodeUtf8Strict(bytes);
  } catch (error) {
    throw new ManifestSchemaError(
      `Failed to parse manifest JSON: ${error instanceof Error ? error.message : String(error)}`
    );
  }
}

/**
 * Load manifest from a local file.
 */
export async function loadManifestFromFile(path: string): Promise<KeyManifest> {
  const content = decodeManifestBytes(await readFile(path));
  return loadManifest(content);
}

function isLoopbackHost(hostname: string): boolean {
  return hostname === 'localhost' || hostname === '[::1]' || /^127(\.\d{1,3}){3}$/.test(hostname);
}

/**
 * Check a manifest URL before fetching it. A fetched manifest becomes the trust anchor, so it
 * must come over https; plain http is allowed only for a server on this machine. A key
 * manifest is public, so a URL with a username or password in it is refused. No message
 * repeats the URL, which could hold a credential or a token.
 */
export function checkManifestUrl(raw: string): URL {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new ManifestUrlError('Not a valid URL (it is not repeated here, in case it holds a token)');
  }
  if (url.username !== '' || url.password !== '') {
    throw new ManifestUrlError(
      'Refusing a key manifest URL with a username or password in it: a key manifest is public, ' +
        'so its URL needs no credentials',
      2
    );
  }
  if (url.protocol === 'https:') return url;
  if (url.protocol === 'http:' && isLoopbackHost(url.hostname)) return url;
  throw new ManifestUrlError(
    `Refusing ${url.protocol}// for a key manifest: use https:// (plain http:// is allowed only for localhost)`
  );
}

/**
 * A manifest URL as it may be recorded or printed: its origin and path, without the query
 * or the fragment, which can hold a token (a presigned link, say). Null when `raw` is not a
 * URL. The fetch itself uses the URL as given.
 */
export function manifestUrlForDisplay(raw: string | URL): string | null {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  return url.origin === 'null' ? null : `${url.origin}${url.pathname}`;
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
  // The bytes, not response.text(), which would replace bytes that are not UTF-8.
  const content = decodeManifestBytes(new Uint8Array(await response.arrayBuffer()));
  return loadManifest(content);
}

/**
 * Where `keys pull` fetched this exact cached manifest from, or undefined. The record counts
 * only if it names the SHA-256 of the manifest file as it is now, so a manifest put in the
 * cache any other way is never credited to a URL. Its URL is cut to origin and path again
 * here, so a record holding a query is never printed whole.
 */
async function readPulledFrom(cacheDir: string, manifestText: string): Promise<PulledFrom | undefined> {
  try {
    const record = JSON.parse(await readFile(join(cacheDir, CACHE_SOURCE_FILE), 'utf-8')) as Record<string, unknown>;
    const url = typeof record.url === 'string' ? manifestUrlForDisplay(record.url) : null;
    if (record.manifestSha256 === sha256Hex(manifestText) && url !== null && typeof record.fetchedAt === 'string') {
      return { url, fetchedAt: record.fetchedAt };
    }
  } catch {
    // No record, or one this version cannot read: the source is unknown.
  }
  return undefined;
}

/**
 * Load the manifest from the per-user cache. Returns null only when there is no cached
 * manifest; a cached manifest that is invalid throws ManifestSchemaError.
 */
export async function loadManifestFromCache(
  env: NodeJS.ProcessEnv = process.env
): Promise<{ manifest: KeyManifest; path: string; pulledFrom?: PulledFrom } | null> {
  const path = cachedManifestPath(env);
  let bytes: Buffer;
  try {
    bytes = await readFile(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null;
    throw error;
  }
  const content = decodeManifestBytes(bytes);
  const manifest = loadManifest(content);
  const pulledFrom = await readPulledFrom(userCacheDir(env), content);
  return { manifest, path, ...(pulledFrom ? { pulledFrom } : {}) };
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

// ============================================================================
// Manifest Caching
// ============================================================================

/**
 * Write a manifest to the per-user cache (readable and writable by this user only), with a
 * timestamped archive copy, and record the URL it came from: its origin and path only, never
 * its query or fragment. Only `keys pull --url` calls this, with a URL checkManifestUrl
 * accepted.
 */
export async function cacheManifest(
  manifest: KeyManifest,
  sourceUrl: string,
  env: NodeJS.ProcessEnv = process.env
): Promise<{ path: string; pulledFrom: PulledFrom }> {
  const recordedUrl = manifestUrlForDisplay(sourceUrl);
  if (recordedUrl === null) throw new ManifestUrlError('Not a valid URL (it is not repeated here, in case it holds a token)');

  const cacheDir = userCacheDir(env);
  await mkdir(cacheDir, { recursive: true, mode: 0o700 });

  const manifestJson = JSON.stringify(manifest, null, 2);

  // Write current version
  const currentPath = join(cacheDir, 'manifest.json');
  await writeFile(currentPath, manifestJson, { encoding: 'utf-8', mode: 0o600 });

  // Write timestamped archive
  const fetchedAt = new Date().toISOString();
  const archivePath = join(cacheDir, `manifest-${fetchedAt.replace(/[:.]/g, '-')}.json`);
  await writeFile(archivePath, manifestJson, { encoding: 'utf-8', mode: 0o600 });

  // Record where it came from, tied to this exact file by its SHA-256.
  const pulledFrom: PulledFrom = { url: recordedUrl, fetchedAt };
  const record = { ...pulledFrom, manifestSha256: sha256Hex(manifestJson) };
  await writeFile(join(cacheDir, CACHE_SOURCE_FILE), JSON.stringify(record, null, 2), {
    encoding: 'utf-8',
    mode: 0o600,
  });

  return { path: currentPath, pulledFrom };
}
