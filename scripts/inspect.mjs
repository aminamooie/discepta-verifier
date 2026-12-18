// Build the offline walkthrough from the same ten compiled CLI calls as npm run demo.
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join, resolve } from 'node:path';

const root = fileURLToPath(new URL('../', import.meta.url));
const read = path => readFileSync(join(root, path), 'utf8');
const destination = join(root, 'walkthrough', 'index.html');

const notes = new Map([
  ['Original', 'The signature verifies under the supplied example key. The input document was not supplied.'],
  ['Source matches', 'The text you supplied also passes the v3 coherence check. The example uses an invented bakery proposal.'],
  ['Finding edited', 'The finding is covered by a signed hash. The verifier recomputes it from the claims and detects the change.'],
  ['Filename edited', 'The filename is unsigned metadata. A name suggesting board approval gives no evidence of approval. The CLI calls out the unsigned field.'],
  ['Source edited', 'The certificate is unchanged. When you supply the altered source, the document hash fails the coherence check.'],
  ['Ledger edited', 'The ledger records which candidates became findings. Its signed hash covers this decision.'],
  ['Claim raised', 'The declared claim level is included in the root hash. Altering the level breaks that check.'],
  ['Other signer', 'Here the contents and hashes changed together. The new signature fails under the public key selected by the original identifier.'],
  ['Signature removed', 'An empty signature makes the certificate structurally invalid. The verifier stops before checking the signature.'],
  ['Key revoked', 'The certificate bytes stayed the same. The supplied manifest now marks the key as revoked. Default policy rejects that key.'],
]);

function escape(value) {
  return String(value).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;')
    .replaceAll('"','&quot;').replaceAll("'",'&#39;');
}

function fields(a, b, path='') {
  if (a === b) return [];
  if (a && b && typeof a === 'object' && typeof b === 'object') {
    const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
    return [...keys].flatMap(key => fields(a[key], b[key],
      Array.isArray(a) ? `${path}[${key}]` : [path, key].filter(Boolean).join('.')));
  }
  return [[path, a, b]];
}

function show(value) {
  return value === undefined ? '(absent)' : value === '' ? '(empty)' : escape(value);
}

function changes(args) {
  const from = args.find(name=>name.startsWith('examples/tampered/'));
  if (!from) return '<p class="same">No edits to the example files.</p>';
  const type = from.endsWith('.md') ? 'document.md' :
    from.endsWith('keys-revoked.json') ? 'keys.json' : 'certificate.json';
  const original = read('examples/'+type), altered = read(from);
  const diffs = type === 'document.md' ? fields(original.split('\n'), altered.split('\n'), 'lines') :
    fields(JSON.parse(original), JSON.parse(altered));
  if (diffs.length === 0) throw new Error('The example has no edits: '+from);
  return diffs.map(([key,before,after]) => {
    if (type === 'document.md') key = 'Document line ' + (1 + Number(key.match(/\d+/)[0]));
    const pair = `<div class="diff"><code>${escape(key)}</code>
<div><div><small>Original</small>${show(before)}</div><div><small>Changed</small>${show(after)}</div></div></div>`;
    return key.includes('Hash') || key.includes('signatureB64') ?
      '<details><summary>'+escape(key)+'</summary>'+pair+'</details>' : pair;
  }).join('\n');
}

export function render(rows) {
  if (rows.length !== notes.size || new Set(rows.map(row => row.label)).size !== notes.size) {
    throw new Error('Expected one result per scenario');
  }
  const order = ['Finding edited', 'Filename edited', 'Original', 'Source matches', 'Source edited',
    'Ledger edited', 'Claim raised', 'Other signer', 'Signature removed', 'Key revoked'];
  const parts = order.map((name,i) => {
    const row = rows.find(r=>r.label === name);
    if (!row) throw new Error('No CLI result for '+name);
    const {exit, reason, args} = row;
    const id = name.toLowerCase().replaceAll(' ','-');
    const links = args.filter(arg=>arg.startsWith('examples/')).map(file=>
      `<a href="../${escape(file)}">${escape(file.slice('examples/'.length))}</a>`).join(' ');
    return {
      button: `<a href="#${id}"><span>${String(i+1).padStart(2,'0')}</span>${escape(name)}</a>`,
      pane: `<article id="${id}" tabindex="-1">
<h2>${escape(name)}</h2>
${changes(args)}
<div class="outcome" data-exit="${exit}">
<div><b>Exit ${exit} · ${exit === 0 ? 'Verified' : 'Rejected'}</b><code>${escape(reason)}</code></div>
<p>${escape(notes.get(name))}</p></div>
<h3>Run from the repository root after npm run build</h3>
<pre>node ${escape(args.join(' '))}</pre>
<div class="files">${links}</div>
</article>`
    };
  });
  return read('scripts/inspect.template')
    .replace('@@NAV@@', ()=>parts.map(p=>p.button).join('\n'))
    .replace('@@CARDS@@', ()=>parts.map(p=>p.pane).join('\n'));
}

export function matches(file, expected) {
  return existsSync(file) && readFileSync(file, 'utf8') === expected;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const mode = process.argv[2];
  if (process.argv.length !== 3 || !['--write','--check'].includes(mode)) {
    throw new Error('Run node scripts/inspect.mjs --check or --write');
  }
  const rows = JSON.parse(execFileSync(process.execPath, ['scripts/compare.mjs','--json'],
    {cwd:root, encoding:'utf8'}));
  const content = render(rows);
  if (mode === '--write') {
    mkdirSync(join(root,'walkthrough'),{recursive:true});
    writeFileSync(destination, content);
  }
  if (!matches(destination, content)) {
    console.error('Stale walkthrough. Run node scripts/inspect.mjs --write after reviewing the changes.');
    process.exitCode = 1;
  } else {
    console.log('Walkthrough matches all ten verifier calls and the example files.');
  }
}
