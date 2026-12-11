/**
 * Was the signing key valid when the certificate says it was issued?
 *
 * Runs after the signature check, so it only ever judges a genuine signature by a key in the
 * manifest. The rules, each a failure with exit code 4:
 *   - the certificate's issuedAt must be a timestamp this verifier can compare;
 *   - a revoked key fails, unless the caller passes allowRevoked for a historical check;
 *   - issuedAt must not be before the key's createdAt;
 *   - issuedAt must be before the key's expiresAt, when the manifest gives one;
 *   - with allowRevoked, issuedAt must be before the key's revokedAt, when the manifest
 *     gives one.
 * The window is [createdAt, expiresAt) and, for a revoked key, ends at revokedAt.
 *
 * A key that has since expired still verifies certificates issued inside its window: expiry
 * stops a key from signing, not its old signatures from verifying.
 *
 * In analysis.cert v1 and v2, issuedAt is not covered by the signature, so for those versions
 * the check compares the key's window with a value anyone could have edited.
 */

import type { PublicKeyEntry } from './manifest.js';
import { quoted } from './schema.js';
import { parseTimestamp } from './time.js';

export type KeyValidityFailureCode =
  | 'issued_at_unparseable'
  | 'key_created_at_unparseable'
  | 'key_revoked'
  | 'issued_before_key_created'
  | 'issued_at_or_after_key_expiry'
  | 'issued_at_or_after_key_revocation';

export interface KeyValidityFailure {
  code: KeyValidityFailureCode;
  message: string;
  details: Record<string, string>;
}

export type KeyValidity =
  | { ok: true; revoked: boolean; revokedAt?: string }
  | { ok: false; failure: KeyValidityFailure };

function fail(code: KeyValidityFailureCode, message: string, details: Record<string, string>): KeyValidity {
  return { ok: false, failure: { code, message, details } };
}

export function checkKeyValidity(
  key: PublicKeyEntry,
  issuedAt: string,
  allowRevoked: boolean
): KeyValidity {
  const issued = parseTimestamp(issuedAt);
  if (issued === null) {
    return fail(
      'issued_at_unparseable',
      'Certificate issuedAt is not a timestamp the key-validity check can compare',
      // The schema has already refused an issuedAt that is not a string; quoted() keeps this
      // message from throwing even so.
      { issuedAt: typeof issuedAt === 'string' ? issuedAt : quoted(issuedAt) }
    );
  }

  const revoked = key.status === 'revoked';
  if (revoked && !allowRevoked) {
    return fail(
      'key_revoked',
      'The signing key is revoked (pass --allow-revoked to check a certificate issued before the revocation)',
      { keyId: key.keyId, revokedAt: key.revokedAt ?? 'not given in the manifest' }
    );
  }

  const created = parseTimestamp(key.createdAt);
  if (created === null) {
    return fail('key_created_at_unparseable', 'The signing key has no usable createdAt', {
      keyId: key.keyId,
      createdAt: String(key.createdAt),
    });
  }
  if (issued < created) {
    return fail('issued_before_key_created', 'Certificate issuedAt is before the signing key was created', {
      issuedAt,
      createdAt: key.createdAt,
    });
  }

  if (key.expiresAt !== undefined) {
    const expires = parseTimestamp(key.expiresAt);
    if (expires === null || issued >= expires) {
      return fail(
        'issued_at_or_after_key_expiry',
        'Certificate issuedAt is at or after the signing key expired',
        { issuedAt, expiresAt: String(key.expiresAt) }
      );
    }
  }

  if (revoked && key.revokedAt !== undefined) {
    const revokedAt = parseTimestamp(key.revokedAt);
    if (revokedAt === null || issued >= revokedAt) {
      return fail(
        'issued_at_or_after_key_revocation',
        'Certificate issuedAt is at or after the signing key was revoked',
        { issuedAt, revokedAt: String(key.revokedAt) }
      );
    }
  }

  return revoked ? { ok: true, revoked, revokedAt: key.revokedAt } : { ok: true, revoked };
}
