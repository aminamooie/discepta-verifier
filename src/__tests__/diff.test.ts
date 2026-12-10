/**
 * diffCertificates(), called directly, on sealed certificates.
 *
 * The CLI's own exit codes and wording are tested by running the built command in
 * diffCommand.test.ts.
 */

import { describe, it, expect } from 'vitest';
import { diffCertificates, DriftType } from '../lib/diff.js';
import { makeKey, seal, v1Cert, v3Cert } from './helpers/fixtures.js';

const key = makeKey('key-diff');

describe('diffCertificates()', () => {
  it('finds nothing between a certificate and its copy', () => {
    const cert = seal(v3Cert(), key);
    const diff = diffCertificates(cert, structuredClone(cert), true);
    expect(diff.driftType).toBe(DriftType.None);
    expect(diff.structuralDrift).toBe(false);
    expect(Object.values(diff.details).every((changed) => changed === false)).toBe(true);
    expect(diff.findingsDisagreeWithHashes).toBe(false);
    for (const change of Object.values(diff.findingsDiff ?? {})) {
      expect(change).toEqual({ added: [], removed: [], changed: [] });
    }
  });

  it('a finding whose content changed under the same ID is structural drift, and is named', () => {
    const from = seal(v3Cert(), key);
    const edited = v3Cert();
    edited.findingsCore.claims[0].title = 'A different claim';
    const to = seal(edited, key);
    const diff = diffCertificates(from, to, true);
    expect(diff.driftType).toBe(DriftType.Structural);
    expect(diff.details.coreHashChanged).toBe(true);
    expect(diff.details.findingsContentChanged).toBe(true);
    expect(diff.details.findingsCountChanged).toBe(false);
    expect(diff.findingsDiff?.claims).toEqual({ added: [], removed: [], changed: ['C-001'] });
  });

  it('counts questions with the other findings', () => {
    const from = seal(v3Cert(), key);
    const more = v3Cert();
    more.findingsCore.questions.push({ id: 'Q-001', type: 'question', title: 'Who signs off?' });
    const diff = diffCertificates(from, seal(more, key), true);
    expect(diff.details.findingsCountChanged).toBe(true);
    expect(diff.counts.from.questions).toBe(0);
    expect(diff.counts.to.questions).toBe(1);
    expect(diff.findingsDiff?.questions.added).toEqual(['Q-001']);
  });

  it('compares finding content regardless of key order', () => {
    const from = seal(v3Cert(), key);
    const to = structuredClone(from);
    const claim = to.findingsCore.claims[0] as unknown as Record<string, unknown>;
    to.findingsCore.claims[0] = Object.fromEntries(Object.entries(claim).reverse()) as never;
    expect(diffCertificates(from, to, true).findingsDiff?.claims.changed).toEqual([]);
  });

  it('flags findings that changed while the stored core hash did not: one file would fail verify', () => {
    const from = seal(v3Cert(), key);
    const tampered = structuredClone(from);
    tampered.findingsCore.claims.pop();
    const diff = diffCertificates(from, tampered);
    expect(diff.driftType).toBe(DriftType.None);
    expect(diff.findingsDisagreeWithHashes).toBe(true);
  });

  it('flags a changed stored core hash over identical findings and versions', () => {
    const from = seal(v1Cert(), key);
    const to = structuredClone(from);
    to.hashes.coreHash = 'sha256:' + '0'.repeat(64);
    const diff = diffCertificates(from, to);
    expect(diff.driftType).toBe(DriftType.Structural);
    expect(diff.findingsDisagreeWithHashes).toBe(true);
  });

  it('a different document is structural drift on its own', () => {
    const from = seal(v3Cert(), key);
    const other = seal(v3Cert('Another document entirely. Revenue will triple within two years.'), key);
    const diff = diffCertificates(from, other);
    expect(diff.details.documentChanged).toBe(true);
    expect(diff.details.coreHashChanged).toBe(false);
    expect(diff.structuralDrift).toBe(true);
  });
});
