// Build the page walkthrough/index.html from the same ten runs of the tool as npm run demo.
//
//   node scripts/inspect.mjs --write    writes the page
//   node scripts/inspect.mjs --check    fails if the committed page differs
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const root = fileURLToPath(new URL('../', import.meta.url));
const read = path => readFileSync(join(root, path), 'utf8');
const destination = join(root, 'walkthrough', 'index.html');

/** Each case in the order of the page: what somebody did, and why the tool does or doesn't notice. */
const notes = new Map([
  ['A finding reworded', [
    'Somebody made a risky claim in the review sound harmless.',
    'The findings are signed. The tool computes their fingerprint (hash) again, and it no longer matches the signed one.']],
  ['The memo renamed', [
    "Somebody changed the memo's name inside the certificate, so that it sounds approved.",
    "The name was never signed, so the signature can't show this. The tool lists it as not signed. Nobody approved that plan."]],
  ['Nothing changed', [
    'This is the certificate as it was signed.',
    "The signature and the fingerprints fit together, under the key in the example's key file. The tool wasn't given the memo here, so it hasn't compared the two."]],
  ['Compared with its memo', [
    'The same certificate, now checked together with the memo.',
    'This is the memo that the certificate was made for, and each quote with a recorded position is where the certificate says.']],
  ['A word changed in the memo', [
    'Somebody changed one word in the memo after the review.',
    'The certificate holds a signed fingerprint of the memo. The changed memo has a different one.']],
  ['A rejected finding accepted', [
    "The review had dropped one of its findings, because the quote behind it isn't in the memo. Somebody marked it as accepted.",
    'The certificate also records what was dropped and why, and that record is signed.']],
  ['A stronger claim', [
    'Somebody changed what the certificate claims to be: from the record of a review to an analysis that can be repeated.',
    'What a certificate claims about itself is signed, too.']],
  ['Signed by someone else', [
    'Somebody lowered the risk score, computed every fingerprint again, and signed the result with a key of their own.',
    "Inside, everything fits together. But the certificate still names the original key, and the new signature wasn't made with that one."]],
  ['The signature removed', [
    'Somebody took the signature out.',
    "Without a signature the file isn't a complete certificate, so the tool stops at once."]],
  ['The key revoked', [
    'The certificate is as it was, but the key file now says that the signing key was revoked.',
    'By default the tool accepts nothing from a revoked key. For an older certificate you can ask for an exception with --allow-revoked, and the result says so.']],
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
  if (!from) return '';
  const type = from.endsWith('.md') ? 'document.md' :
    from.endsWith('keys-revoked.json') ? 'keys.json' : 'certificate.json';
  const original = read('examples/'+type), altered = read(from);
  const diffs = type === 'document.md' ? fields(original.split('\n'), altered.split('\n'), 'lines') :
    fields(JSON.parse(original), JSON.parse(altered));
  if (diffs.length === 0) throw new Error('The example has no edits: '+from);
  return diffs.map(([key,before,after]) => {
    if (type === 'document.md') key = 'Document line ' + (1 + Number(key.match(/\d+/)[0]));
    const pair = `<div class="diff"><code>${escape(key)}</code>
<div><div><small>Was</small>${show(before)}</div><div><small>Now</small>${show(after)}</div></div></div>`;
    return key.includes('Hash') || key.includes('signatureB64') ?
      '<details><summary>'+escape(key)+'</summary>'+pair+'</details>' : pair;
  }).join('\n');
}

export function render(rows) {
  if (rows.length !== notes.size || new Set(rows.map(row => row.label)).size !== notes.size) {
    throw new Error('Expected one result per scenario');
  }
  const parts = [...notes].map(([name, [what, why]]) => {
    const row = rows.find(r=>r.label === name);
    if (!row) throw new Error('No CLI result for '+name);
    const {exit, reason, args} = row;
    const id = name.toLowerCase().replaceAll(' ','-');
    const edits = changes(args);
    const result = exit !== 0 ? 'noticed' : edits ? 'missed' : 'same';
    const [mark, spoken, outcome] = {
      noticed: ['✓', 'noticed', `Noticed: the tool rejects it (exit code ${exit})`],
      missed: ['✗', 'not noticed', `Not noticed: it still passes (exit code ${exit})`],
      same: ['–', 'nothing changed', `It passes (exit code ${exit})`],
    }[result];
    const links = args.filter(arg=>arg.startsWith('examples/')).map(file=>
      `<a href="../${escape(file)}">${escape(file.slice('examples/'.length))}</a>`).join(' ');
    return {
      button: `<a href="#${id}"><i data-result="${result}" aria-hidden="true">${mark}</i><span>${escape(name)}</span><span class="sr">, ${spoken}</span></a>`,
      pane: `<article id="${id}" tabindex="-1">
<h2>${escape(name)}</h2>
<p class="what">${escape(what)}</p>
${edits}
<div class="outcome" data-exit="${exit}" data-result="${result}">
<b>${outcome}</b>
<p>${escape(why)}</p>
<p class="says">The tool says: <code>${escape(reason)}</code></p></div>
<h3>Try it yourself, after npm run build</h3>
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

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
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
