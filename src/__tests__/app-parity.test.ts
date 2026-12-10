/**
 * Findings-hash parity contract (known-answer test).
 *
 * The verifier carries its own copies of computeFindingsDataHash and
 * computeCoreHash; the issuer that signs certificates has its own. If the two
 * ever drift apart, certificates the issuer signs would be rejected here (or
 * vice versa).
 *
 * This test pins the verifier's output for a fixed fixture to hardcoded
 * expected hashes. The fixture and both expected values are the ones the
 * issuer's own parity test asserts for its implementation, so if either side
 * changes its recipe, that side's test fails.
 *
 * If the hash format ever changes on purpose, update both implementations
 * together and recompute the expected values in both tests.
 */

import { describe, it, expect } from 'vitest';
import { computeFindingsDataHash, computeCoreHash } from '../lib/hash.js';
import type { CertificateFindingsCore } from '../lib/schema.js';

// Parity fixture, identical to the issuer's.
const PARITY_FIXTURE = {
  findingsCore: {
    claims: [
      {
        id: 'C-001',
        type: 'claim' as const,
        title: 'Parity test',
        description: 'd',
        severity: 'high' as const,
        confidence: 0.9,
        evidence: ['e1'],
      },
    ],
    assumptions: [
      {
        id: 'A-001',
        type: 'assumption' as const,
        title: 'Parity assumption',
        description: 'd',
        severity: 'medium' as const,
        confidence: 0.8,
      },
    ],
    contradictions: [],
    questions: [
      {
        id: 'Q-001',
        type: 'question' as const,
        title: 'Parity Q',
        description: 'd',
        severity: 'low' as const,
      },
    ],
    metrics: { totalFindings: 3, riskScore: 50, criticalCount: 0 },
  },
  engineVersion: '1.0.0-parity',
  promptSetVersion: 'v-parity',
};

// Expected values, the same ones the issuer's parity test pins.
const EXPECTED_FINDINGS_DATA_HASH =
  'sha256:d0d198a0b5c98840c365dcbb4977a612d0134a7c42b0953a4d904dbf115bdfa0';
const EXPECTED_CORE_HASH =
  'sha256:3c0dbfc2dd92e26fad6fbdde0e1d62726e902a2eb287d8dabb9b3786fa2856c1';

describe('findings-hash parity contract (known answers)', () => {
  it('computeFindingsDataHash matches the pinned parity-fixture value', () => {
    const fdh = computeFindingsDataHash(
      PARITY_FIXTURE.findingsCore as unknown as CertificateFindingsCore
    );
    expect(fdh).toBe(EXPECTED_FINDINGS_DATA_HASH);
  });

  it('computeCoreHash matches the pinned parity-fixture value', () => {
    const ch = computeCoreHash(
      PARITY_FIXTURE.findingsCore as unknown as CertificateFindingsCore,
      PARITY_FIXTURE.engineVersion,
      PARITY_FIXTURE.promptSetVersion,
      EXPECTED_FINDINGS_DATA_HASH
    );
    expect(ch).toBe(EXPECTED_CORE_HASH);
  });
});
