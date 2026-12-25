/**
 * What the pages for readers say (README.md, docs/using-the-tool.md, docs/certificates.md,
 * examples/README.md and starter/README.md), checked against the code wherever the code can answer: the
 * canonical-JSON example, the escaped character categories, which v3 root values are optional,
 * the timestamp forms, the claim levels, the nesting limit and the cache's source record.
 * Where the point is wording (an over-claim removed, a term defined, a limit stated), the
 * test pins the wording.
 */

import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT } from './helpers/cli.js';
import { makeKey, seal, v3Cert } from './helpers/fixtures.js';
import { stableJSONStringify } from '../lib/hash.js';
import { CACHE_SOURCE_FILE } from '../lib/manifest.js';
import { ESCAPED_CATEGORIES } from '../lib/output.js';
import {
  CLAIM_LEVEL_PIPELINE_REPRODUCIBLE,
  CLAIM_LEVEL_REVIEW_RECORD,
  validateCertificateStructure,
} from '../lib/schema.js';
import { MAX_JSON_DEPTH } from '../lib/strict-json.js';
import { parseTimestamp } from '../lib/time.js';

const read =(path: string) => readFileSync(join(ROOT, path), 'utf-8');
const README = read('README.md');
const GUIDE = read('docs/using-the-tool.md');
const DOCS = read('docs/certificates.md');
const EXAMPLES = read('examples/README.md');
const PAGES = [README, GUIDE, DOCS, EXAMPLES, read('starter/README.md')];
/** Text with every run of whitespace made one space, so line breaks do not matter. */
const flat = (text: string) => text.replace(/\s+/g, ' ');

function section(text: string, heading: string): string {
  const start = text.indexOf(`\n${heading}\n`);
  if (start < 0) throw new Error(`no "${heading}" section`);
  const rest = text.slice(start + heading.length + 2);
  const level = heading.split(' ')[0];
  const end = rest.search(new RegExp(`\\n${level} `));
  return end < 0 ? rest : rest.slice(0, end);
}

describe('canonical JSON (recipes)', () => {
  it("states the issuer's rule exactly, and its example is what the code writes", () => {
    expect(flat(DOCS)).toContain(
      'Canonical JSON writes every object, at any depth, this way: sort its keys by UTF-16 code unit; then write ' +
        'the array-index keys first, in ascending numeric order, then the other keys in that sorted order. An ' +
        'array-index key is the canonical decimal form of an integer from 0 to 4294967294'
    );
    expect(flat(DOCS)).toContain('So `{"b":1,"10":2,"a":3,"2":4}` is written `{"2":4,"10":2,"a":3,"b":1}`.');
    expect(stableJSONStringify(JSON.parse('{"b":1,"10":2,"a":3,"2":4}'))).toBe('{"2":4,"10":2,"a":3,"b":1}');
    expect(flat(DOCS)).toContain(
      'which is how the issuer computes it at commit 5e295dc4'
    );
    expect(flat(DOCS)).not.toContain('This difference is known and not yet resolved.');
    expect(flat(DOCS)).not.toContain('kept like any other key');
    for (const text of PAGES) expect(flat(text)).not.toContain('Integer-like keys');
  });

  it('states the __proto__ refusal and why', () => {
    expect(flat(DOCS)).toContain(
      'A key named `__proto__` in the hashed data (anywhere in `findingsCore`, and in v3 anywhere in ' +
        '`candidateLedger`) makes `verify` and `diff` refuse the certificate (exit 2). Rebuilding an object with that key ' +
        "runs JavaScript's prototype setter, so the issuer's hash skips the key, and the data under it would not " +
        'be covered by the signature.'
    );
    expect(flat(DOCS)).toContain('and that no key in the hashed data is named `__proto__`');
  });
});

describe('the exit-code table', () => {
  const row = (code: number) => GUIDE.split('\n').find((line) => line.startsWith(`| ${code} |`)) ?? '';

  it('points for exit 2 to the two steps that name every reason', () => {
    expect(row(2)).toContain('([everything that counts](certificates.md#artifact-integrity-verify), in steps 1 and 2)');
    const steps = flat(section(DOCS, '## Artifact integrity: `verify`'));
    const [one, two] = [steps.slice(steps.indexOf('1. Read'), steps.indexOf('2. Check')), steps.slice(steps.indexOf('2. Check'), steps.indexOf('3. Rebuild'))];
    expect(one).toContain('Read the file as strict JSON (exit 2). The file must be UTF-8');
    expect(one).toContain('A member name given twice in one object');
    expect(one).toContain('a number too large to represent');
    expect(one).toContain(`an array or object nested deeper than ${MAX_JSON_DEPTH} levels`);
    expect(two).toContain('Check the structure (exit 2): required fields, hash formats');
    expect(two).toContain('that no two ledger rows share a `step_id` and `ordinal_in_step`');
    expect(two).toContain('the type of every value the root hash binds (see [Root values](#root-values))');
    expect(two).toContain('no key in the hashed data is named `__proto__`');
  });

  it('points for exit 7 to the keys that are refused', () => {
    expect(row(7)).toContain('it lists a key twice or holds a weak key ([which keys are refused](certificates.md#what-a-pass-proves))');
  });
});

describe('printing untrusted text', () => {
  it('the docs name exactly the categories the code escapes, and the guide links to them', () => {
    expect([...ESCAPED_CATEGORIES]).toEqual(['Cc', 'Cf', 'Zl', 'Zp']);
    expect(flat(DOCS)).toContain(
      'Unicode general categories Cc (control), Cf (format), Zl (line separator) and Zp (paragraph separator)'
    );
    expect(flat(GUIDE)).toContain('([Which characters are escaped](certificates.md#printing-untrusted-text))');
  });

  it('claims only that control codes are stopped: ordinary words in a certificate can still mislead', () => {
    expect(flat(GUIDE)).toContain('a long value can wrap onto the next line and look like a line of the answer');
    expect(flat(DOCS)).toContain('a long value can still wrap onto the next line and look like a line of the answer');
    for (const text of [GUIDE, DOCS]) expect(flat(text)).not.toMatch(/cannot recolour|or hide what/);
  });

  it('every character the docs give as an example is in one of those categories', () => {
    const named = [0x202e, 0x2066, 0x061c, 0x00ad, 0xfeff, 0xfff9, 0xfffb, 0xe0001, 0xe0020, 0xe007f];
    for (const code of named) {
      const label = `U+${code.toString(16).toUpperCase().padStart(4, '0')}`;
      expect(DOCS, label).toContain(label);
      expect(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(String.fromCodePoint(code)), label).toBe(true);
    }
  });
});

describe('reading files', () => {
  it('states how the issuer decodes text: one leading byte-order mark dropped, invalid bytes to U+FFFD', () => {
    expect(flat(DOCS)).toContain(
      'drops one leading byte-order mark and replaces each invalid byte sequence with U+FFFD'
    );
    expect(flat(DOCS)).toContain('So `documentHash` covers a leading byte-order mark and `canonicalTextHash` does not.');
    expect(flat(DOCS)).not.toContain('decoded as UTF-8, with no normalization of any kind');
  });

  it('states that a certificate or manifest file may start with one byte-order mark', () => {
    expect(flat(DOCS)).toContain('One leading byte-order mark is allowed and ignored, as RFC 8259 permits.');
    expect(flat(DOCS)).toContain(
      'read as strict UTF-8 and strict JSON like a certificate, with one leading byte-order mark allowed'
    );
  });

  it('states that a certificate or manifest must be UTF-8, while the original document keeps the issuer decoding', () => {
    expect(flat(DOCS)).toContain(
      'The file must be UTF-8: a byte sequence that is not UTF-8 fails, and the message gives its byte offset. ' +
        'Nothing is read as U+FFFD'
    );
    expect(flat(DOCS)).toContain('is decoded as the issuer decodes it, which does replace such bytes');
  });

  it('states the nesting limit the code applies, with the issuer depth it was set against and both exit codes', () => {
    expect(MAX_JSON_DEPTH).toBe(64);
    expect(flat(DOCS)).toContain(
      `So does an array or object nested deeper than ${MAX_JSON_DEPTH} levels, counting the top-level object as ` +
        'level 1; the message gives the limit and the path to the first value past it. The check runs while the ' +
        "file is read, before any step that walks the value recursively. The issuer's code at commit 5e295dc4 " +
        'nests 5 levels at most. Its certificate builder and generator write the parts its certificate types define'
    );
    // The issuer's files are private, so the docs do not send readers to paths they cannot open.
    expect(DOCS).not.toMatch(/src\/lib\/(certificates|ai)\//);
    expect(flat(DOCS)).toContain(
      'The key manifest format nests 3 levels: the manifest, `keys`, a key (`src/lib/manifest.ts` in this ' +
        'repository). The limit is more than 12 times 5. A key manifest nested too deep fails the same way, with exit 7.'
    );
  });
});

describe('the trust anchor', () => {
  it('says the certificate names its key, never that any key in the manifest will do', () => {
    for (const text of PAGES) expect(flat(text)).not.toContain('verifies if any key');
    expect(flat(GUIDE)).toContain('the key manifest entry whose `keyId` the certificate names');
    expect(flat(DOCS)).toContain('the manifest entry whose `keyId` matches');
    expect(flat(DOCS)).toContain('A manifest that lists one `keyId` twice, or one public key under two `keyId`s, is invalid (exit 7)');
  });

  it('says keys pull records its URL, in the file the code writes', () => {
    expect(flat(DOCS)).toContain(`Beside the cached manifest it writes \`${CACHE_SOURCE_FILE}\``);
    expect(flat(GUIDE)).toContain('records the URL it fetched from');
  });

  it('says a URL is recorded and printed without its query or fragment, and one with credentials is refused', () => {
    expect(flat(DOCS)).toContain(
      'It fetches a URL as given but records and prints only its origin and path, never its query or fragment, ' +
        'and it refuses a URL with a username or password in it (exit 2).'
    );
    expect(flat(GUIDE)).toContain(
      'A URL is fetched as given, but recorded and printed only as its origin and path, never its query or fragment'
    );
    expect(flat(GUIDE)).toContain('So a token in the path would be written down.');
    expect(flat(GUIDE)).toContain('A URL with a username or password in it is refused (exit 2)');
    expect(flat(section(GUIDE, '## Exit codes'))).toContain('a `keys` URL with a username or password in it');
  });

  it('states the key policy beside what a pass proves: small order and non-canonical refused, mixed order not', () => {
    const proves = flat(section(DOCS, '### What a pass proves'));
    expect(proves).toContain('`verify` refuses a key manifest (exit 7, naming the `keyId`) that holds one of these public keys');
    expect(proves).toContain('the identity point, or any other of the eight points of small order');
    expect(proves).toContain(
      'an encoding that is not canonical (RFC 8032, section 5.1.3): a y coordinate not below p = 2^255 - 19, or x = 0 ' +
        'with the sign bit set'
    );
    expect(proves).toContain('`--manifest`, the per-user cache, `keys list` and `keys pull`');
    expect(proves).toContain('A key of mixed order, a point of large order plus a small-order part, is not checked');
    expect(flat(GUIDE)).toContain(
      'or a weak key, for which anybody could make a signature ([which keys are refused](certificates.md#what-a-pass-proves))'
    );
  });

  it('.gitignore no longer says keys pull writes .cache/ in the repository', () => {
    const gitignore = read('.gitignore');
    expect(gitignore).not.toContain('# Key manifest cache written by `keys pull`');
    expect(gitignore).toContain('`keys pull` never writes here');
  });
});

describe('terms', () => {
  // Found inside each test, so a missing section fails each test rather than the file.
  const terms = () => section(DOCS, '## Terms');

  it('are defined in docs/certificates.md, which the README links to', () => {
    expect(README).toContain('(docs/certificates.md#terms)');
    for (const term of [
      '**Discepta**',
      '**Matter journals and delivery records**',
      '**Issuer**',
      '**Root hash**',
      '**Key manifest**',
      '**Fingerprint**',
      '**Candidate ledger**',
      '**Anchored quote**',
      '**Repaired span**',
      '**Claim level**',
      '**Source lineage**',
      '**`text-passthrough-v1`**',
      '**Historical check**',
      '**Retiring**',
      '**`lineage.manifestHash`**',
      '**Structural drift**',
    ]) {
      expect(terms(), term).toContain(term);
    }
  });

  it('say what Discepta is in the agreed words', () => {
    const words = 'an AI platform for adversarial diligence on high-stakes documents';
    expect(flat(terms())).toContain(words);
    expect(flat(README)).toContain(`is my product, ${words}.`);
  });

  it('give the claim levels the code accepts', () => {
    for (const level of [CLAIM_LEVEL_REVIEW_RECORD, CLAIM_LEVEL_PIPELINE_REPRODUCIBLE]) {
      expect(terms()).toContain(`\`${level}\``);
    }
  });

  it('use no word the code no longer uses', () => {
    for (const text of PAGES) {
      expect(text).not.toMatch(/narrative drift/i);
      expect(text).not.toContain('rederivation');
      expect(text).not.toContain('--show-expired');
    }
  });
});

describe('recipes', () => {
  it('give the evidence-quote hash, with an exclusive end', () => {
    expect(flat(DOCS)).toContain('`evidence_quote_hash` = `contentHash(text.slice(start, end))`');
    expect(flat(DOCS)).toContain('both count UTF-16 code units, and `end` is exclusive');
  });

  it('list the optional v3 values, and the validator agrees', () => {
    expect(flat(DOCS)).toContain(
      'Of these, `document.byteSize`, `hashes.candidateLedgerFileHash`, `hashes.candidateLedgerByteSize`, ' +
        '`hashes.reproducibilityProfileHash`, `hashes.reviewerAttestationHash` and the source lineage ' +
        '(`lineage.sourceLineage`, and either of its two values) are optional; every other value is required.'
    );
    expect(flat(DOCS)).toContain('An absent value, `null` and an empty string are all written as the empty string');

    const key = makeKey('key-docs');
    const full = () => {
      const cert = v3Cert() as unknown as Record<string, Record<string, unknown>>;
      Object.assign(cert.hashes, {
        candidateLedgerFileHash: 'sha256:' + '1'.repeat(64),
        candidateLedgerByteSize: 2048,
        reproducibilityProfileHash: 'sha256:' + '2'.repeat(64),
        reviewerAttestationHash: 'sha256:' + '3'.repeat(64),
      });
      cert.lineage.sourceLineage = { sourceAnalysisId: 'analysis-0', sourceCoreHash: 'sha256:' + '4'.repeat(64) };
      return cert;
    };
    const without = (path: string[]) => {
      const cert = full();
      let parent: Record<string, unknown> = cert;
      for (const name of path.slice(0, -1)) parent = parent[name] as Record<string, unknown>;
      delete parent[path[path.length - 1]];
      return validateCertificateStructure(seal(cert as never, key));
    };

    expect(validateCertificateStructure(seal(full() as never, key))).toEqual({ valid: true, errors: [] });
    const optional = [
      ['document', 'byteSize'],
      ['hashes', 'candidateLedgerFileHash'],
      ['hashes', 'candidateLedgerByteSize'],
      ['hashes', 'reproducibilityProfileHash'],
      ['hashes', 'reviewerAttestationHash'],
      ['lineage', 'sourceLineage', 'sourceAnalysisId'],
      ['lineage', 'sourceLineage', 'sourceCoreHash'],
      ['lineage', 'sourceLineage'],
    ];
    for (const path of optional) expect(without(path).valid, path.join('.')).toBe(true);
    const required = [
      ['schemaVersion'],
      ['claimLevel'],
      ['issuedAt'],
      ['analysisId'],
      ['document', 'documentHash'],
      ['document', 'canonicalTextHash'],
      ['document', 'textExtractorVersion'],
      ['lineage', 'engineVersion'],
      ['lineage', 'promptSetVersion'],
      ['lineage', 'promptSetHash'],
      ['lineage', 'contractVersion'],
      ['lineage', 'compilerVersion'],
      ['lineage', 'normalizerVersion'],
      ['lineage', 'coreSchemaVersion'],
    ];
    for (const path of required) expect(without(path).valid, path.join('.')).toBe(false);
  });

  it('give the timestamp forms the check accepts and refuses', () => {
    const recipe = flat(DOCS);
    expect(recipe).toContain('must take one of these forms, which overlap RFC 3339 without matching it');
    expect(recipe).toContain('`YYYY-MM-DDTHH:MM` followed by `Z` or an offset, a form RFC 3339 lacks');
    for (const accepted of [
      '2026-06-20',
      '2026-06-20T12:00:00Z',
      '2026-06-20T12:00:00.123456789+02:00',
      '2026-06-20t12:00:00z',
      '2026-06-20T12:00Z',
      '2026-06-20T12:00-05:30',
    ]) {
      expect(parseTimestamp(accepted), accepted).not.toBeNull();
    }
    for (const refused of [
      '2026-06-20T12:00:00',
      '2026-06-20 12:00:00Z',
      '2026-06-30T23:59:60Z',
      '2026-06-20T12:00:00.1234567890Z',
      '2026-06-20T24:00:00Z',
      '2026-06-20T12:00:00+24:00',
      '2026-02-30',
      '20260620',
    ]) {
      expect(parseTimestamp(refused), refused).toBeNull();
    }
  });
});

describe('claims', () => {
  it('claim no more than the code does', () => {
    for (const text of PAGES) {
      expect(flat(text)).not.toContain('Is this the certificate the key holder signed, unaltered');
      expect(flat(text)).not.toContain('Every run prints');
      expect(flat(text)).not.toContain('once the package is installed');
      expect(flat(text)).not.toContain('also check that the recipes are complete');
      expect(flat(text)).not.toContain('recomputes every signed hash');
    }
    for (const text of [GUIDE, DOCS]) {
      expect(flat(text)).toContain('Are the signed parts of this certificate unaltered since the key holder signed them');
      expect(flat(text)).toContain('Every run that finds the signing key in the manifest prints');
    }
    expect(flat(README)).toContain("**It isn't on npm yet.** You run it from a clone.");
    expect(flat(GUIDE)).toContain('The package is not published to npm yet.');
    expect(flat(EXAMPLES)).toContain('so the examples check the recipes on one document');
    expect(flat(EXAMPLES)).toContain('`npm run examples` makes a fresh set with a new key in a new temporary folder');
  });

  it('say what the checks cannot tell', () => {
    const caveat =
      'cannot tell a genuine old certificate from one signed after the revocation with a stolen key and a backdated `issuedAt`';
    expect(flat(GUIDE)).toContain(caveat);
    expect(flat(DOCS)).toContain(caveat);

    const limits = flat(section(GUIDE, '## Limits in detail'));
    for (const name of [
      'hashes.candidateLedgerFileHash',
      'hashes.candidateLedgerByteSize',
      'hashes.reproducibilityProfileHash',
      'hashes.reviewerAttestationHash',
    ]) {
      expect(limits).toContain(`\`${name}\``);
      expect(flat(DOCS)).toContain(`\`${name}\``);
    }
    expect(limits).toContain('compares them with nothing');
    expect(flat(DOCS)).toContain('`verify` checks them only as signed values');
    expect(flat(DOCS)).toContain('a signed `pipeline_reproducible` claim, which this verifier does not check');
  });

  it('describe the output as it is: every field, the count first, and --quiet keeping qualifications', () => {
    expect(flat(DOCS)).toContain('No field is left out, however many there are.');
    expect(flat(DOCS)).not.toContain('Nothing is left out');
    expect(flat(DOCS)).toContain('gives the number of fields first');
    expect(flat(DOCS)).toContain('says how many fields the signature does not cover: "4 fields are not signed and could have been changed"');
    expect(flat(GUIDE)).toContain('It still prints the verdict with the number of unsigned fields');
    expect(flat(DOCS)).toContain('"Verified: review-record coherence against" and its full path');
    expect(flat(DOCS)).toContain(
      'It still prints the first line, every `!` line, the coherence line, where the keys came from and the fingerprint.'
    );
    expect(flat(DOCS)).toContain('`keys list` lists every key in the manifest with its fingerprint, including expired and revoked keys');
  });

  it('say what the field list shortens: long values only, since reading the file refuses deeper nesting', () => {
    expect(flat(DOCS)).toContain(
      'One thing is shortened: a value longer than 200 characters shows its first 200 and its length; `--json` gives it whole.'
    );
    expect(flat(DOCS)).toContain(
      `Nesting is never cut short: a file nested deeper than ${MAX_JSON_DEPTH} levels is refused when it is read ` +
        '(step 1), so every field shows at its full path.'
    );
    expect(flat(DOCS)).not.toContain('not shown]');
  });

  it('give the one JSON failure shape every command uses', () => {
    expect(flat(GUIDE)).toContain(
      'With `--json` it prints one object on stdout: `{"error": "<message>", "details": <more, only when there is more>, "exitCode": <code>}`.'
    );
    expect(flat(DOCS)).toContain('A failure, from `verify` or any other command, is one object of another shape:');
  });

  it('say a usage error is reported like any other failure, with exit 1, and --help and --version exit 0', () => {
    expect(flat(GUIDE)).toContain(
      'A usage error is reported the same way, with exit 1: a missing argument or option value, an unknown option or command, or no command at all, whose details are the usage. `--help` and `--version` print to stdout and exit 0.'
    );
  });

  it('say a required root value may not be absent, null or "", and why, with the v1 and v2 values required', () => {
    const rootValues = flat(section(DOCS, '### Root values'));
    expect(rootValues).toContain(
      'A required value can be none of the three: `verify` refuses (exit 2) a certificate in which one is absent, `null` or `""`, because the root could not tell it from a value left out. The issuer has always written every required value, the method versions of v1 and v2 among them (`engineVersion`, `promptSetVersion`, `coreSchemaVersion`), as a string that is not empty.'
    );
    expect(rootValues).toContain(
      '`verify` also refuses a `document`, `lineage`, `hashes`, `findingsCore` or `verification` that is not a JSON object, since every value in it would read as absent.'
    );
    const recipes = flat(section(DOCS, '## Recipes'));
    expect(recipes).toContain('- v1: `schemaVersion`, `coreHash`, `engineVersion`, `promptSetVersion`, `coreSchemaVersion`, all required.');
    expect(recipes).toContain('- v2: the v1 values, then `sourceAnalysisId`, `sourceCoreHash`, all required.');
    expect(recipes).toContain('A required value must be none of the three (exit 2).');
  });

  it('say no value can make the output fail: which values must have the issuer type, and how the rest print', () => {
    const printing = flat(section(DOCS, '### Printing untrusted text'));
    expect(printing).toContain(
      'No value can make the output itself fail. The values the output reads for itself must have the type the issuer writes, or `verify` fails (exit 2) before it prints anything: the risk score, `findingsCore.metrics.riskScore`, a number; the key ID and the signature, `verification.signature.publicKeyId` and `signatureB64`, strings; and in v1 and v2 `issuedAt`, a string, which the key-validity check reads.'
    );
    expect(printing).toContain(
      'Every other value is printed as it is, a string as text and anything else as its JSON text, and so is a value a failure message names. The output is built whole before any of it is printed, so a verdict never comes before a failure.'
    );
    expect(printing).toContain(
      "A key manifest's `publishedAt`, which `keys list` and `keys pull` print, must be present and is printed the same way, whatever its type."
    );
  });

  it('describe diff as it is: what it compares, and no drift class it does not check', () => {
    const diff = flat(section(DOCS, '## `diff` does not verify'));
    expect(diff).toContain('the finding counts (claims, assumptions, contradictions and questions)');
    expect(diff).toContain('names, by ID, the findings added, removed or changed');
    expect(diff).toContain(
      'It reads both files as step 1 of `verify` does and checks the structure of both (exit 2), but no signature and no hash'
    );
  });
});
