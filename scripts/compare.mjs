// Run the built verifier on a set of invented, local examples. No implicit key lookup.
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const cases = [
  ['Original', 'certificate.json', 0, 'Certificate verification successful'],
  ['Source matches', 'certificate.json', 0, 'Certificate verification successful', 'document.md'],
  ['Finding edited', 'tampered/findings.json', 3, 'findingsDataHash mismatch'],
  ['Filename edited', 'tampered/filename.json', 0, 'board-approved-plan.md'],
  ['Source edited', 'certificate.json', 3, 'documentHash mismatch', 'tampered/document.md'],
  ['Ledger edited', 'tampered/ledger.json', 3, 'candidateLedgerHash mismatch'],
  ['Claim raised', 'tampered/claim-level.json', 3, 'Root hash mismatch'],
  ['Other signer', 'tampered/re-signed.json', 3, 'Signature verification failed'],
  ['Signature removed', 'tampered/no-signature.json', 2, 'Certificate schema validation failed'],
  ['Key revoked', 'certificate.json', 4, 'The signing key is revoked', null, 'tampered/keys-revoked.json'],
];

const rows = [];
for (const [label, file, expected, marker, source, keys='keys.json'] of cases) {
  const args = ['dist/index.js', 'verify', 'examples/'+file, '--manifest', 'examples/'+keys];
  if (source) args.push('--check-coherence','examples/'+source);
  const {status, stdout, stderr, error} = spawnSync(process.execPath, args, {
    encoding:'utf8', cwd:root, env:{...process.env,NO_COLOR:'1', FORCE_COLOR:undefined},
  });
  if (error) throw error;
  const output = stdout + stderr;
  const filename = file.endsWith('filename.json');
  const fieldShown = !filename ||
    /document\.filename\s+board-approved-plan\.md/.test(output.split('Not covered by the signature')[1] ?? '');
  if (status !== expected || !output.includes(marker) || !fieldShown) {
    throw new Error(`${label} was unexpected (exit ${status}). Build the CLI and check this fixture.\n${output}`);
  }
  const reason = filename ? 'document.filename is outside the signature' : marker;
  rows.push({label, exit: status, reason, args});
}

const oldName = JSON.parse(readFileSync(new URL('../examples/certificate.json',import.meta.url))).document.filename;
if (process.argv.includes('--json')) {
  console.log(JSON.stringify(rows,null,2));
} else {
  console.log('Example v3 certificate  /  local demonstration key\n');
  for (const row of rows) console.log(`${row.label.padEnd(20)} exit ${row.exit}    ${row.reason}`);
  console.log(`\nRenaming ${oldName} to board-approved-plan.md proves no approval.`);
  console.log('A valid signature also cannot tell you whether the analysis is right.');
}
