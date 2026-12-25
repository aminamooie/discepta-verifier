// Run the built verifier on ten invented, local examples: one certificate as it is, the same one
// compared with its memo, and eight changes to it, its memo or its key. Every run names its key
// file, so your own list of keys never matters here.
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));

// Each case: its name, the exit code and the words that the tool must give, and the same in plain
// words. A case uses certificate.json and keys.json and no memo, unless it says otherwise.
const cases = [
  { label: 'Nothing changed', exit: 0, says: 'Certificate verification successful',
    plain: 'the signature and the fingerprints fit' },
  { label: 'Compared with its memo', memo: 'document.md', exit: 0, says: 'Certificate verification successful',
    plain: 'this is the memo that was reviewed' },
  { label: 'A finding reworded', file: 'tampered/findings.json', exit: 3, says: 'findingsDataHash mismatch',
    plain: "these aren't the findings that were signed" },
  { label: 'The memo renamed', file: 'tampered/filename.json', exit: 0, says: 'Not covered by the signature',
    plain: "the name isn't signed, and the tool says so" },
  { label: 'A word changed in the memo', memo: 'tampered/document.md', exit: 3, says: 'documentHash mismatch',
    plain: "this isn't the memo that was reviewed" },
  { label: 'A rejected finding accepted', file: 'tampered/ledger.json', exit: 3, says: 'candidateLedgerHash mismatch',
    plain: 'the record of rejected findings was changed' },
  { label: 'A stronger claim', file: 'tampered/claim-level.json', exit: 3, says: 'Root hash mismatch',
    plain: 'what the certificate claims is signed, too' },
  { label: 'Signed by someone else', file: 'tampered/re-signed.json', exit: 3, says: 'Signature verification failed',
    plain: "the trusted key didn't make this signature" },
  { label: 'The signature removed', file: 'tampered/no-signature.json', exit: 2, says: 'Certificate schema validation failed',
    plain: "without a signature it isn't a certificate" },
  { label: 'The key revoked', keys: 'tampered/keys-revoked.json', exit: 4, says: 'The signing key is revoked',
    plain: 'this key may no longer be used' },
];

const rows = [];
for (const { label, file = 'certificate.json', keys = 'keys.json', memo, exit, says, plain } of cases) {
  const args = ['dist/index.js', 'verify', 'examples/'+file, '--manifest', 'examples/'+keys];
  if (memo) args.push('--check-coherence','examples/'+memo);
  const {status, stdout, stderr, error} = spawnSync(process.execPath, args, {
    encoding:'utf8', cwd:root, env:{...process.env,NO_COLOR:'1', FORCE_COLOR:undefined},
  });
  if (error) throw error;
  const output = stdout + stderr;
  const renamed = file.endsWith('filename.json');
  // The new name has to stand below the heading "Not covered by the signature".
  const listed = !renamed || /document\.filename\s+board-approved-plan\.md/.test(output.split(says)[1] ?? '');
  if (status !== exit || !output.includes(says) || !listed) {
    throw new Error(`"${label}" gave an unexpected result (exit ${status}). Run npm run build first.\n${output}`);
  }
  rows.push({label, exit, reason: says, plain, args});
}

if (process.argv.includes('--json')) {
  console.log(JSON.stringify(rows,null,2));
} else {
  console.log('One signed certificate: as it is, compared with its memo, and after eight changes.\n');
  for (const row of rows) {
    console.log(row.label.padEnd(29) + (row.exit === 0 ? 'passes' : 'rejected').padEnd(10) + row.plain);
  }
  console.log('\n"Passes" means that the signed parts are unchanged. It doesn\'t mean that the findings are right.');
}
