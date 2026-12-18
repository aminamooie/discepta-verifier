import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { matches, render } from './inspect.mjs';

const cwd = fileURLToPath(new URL('../', import.meta.url));
const rows = JSON.parse(execFileSync(process.execPath, ['scripts/compare.mjs','--json'],
  {cwd, encoding:'utf8'}));
const file = new URL('../walkthrough/index.html', import.meta.url);
const html = render(rows);

test('the ten examples match the compiled CLI and committed page exactly', () => {
  assert.ok(matches(file,html));
  assert.equal((html.match(/<article /g) ?? []).length,10);
  for (const {args} of rows) assert.ok(html.includes('node '+args.join(' ')));
});

test('signed finding and unsigned filename give visibly distinct results', () => {
  const [finding,filename] = html.split('<article ').slice(1,3);
  assert.match(finding,/findingsCore\.claims\[0\]\.title/);
  assert.match(finding,/Revenue grows modestly/);
  assert.match(finding,/data-exit="3"/);
  assert.match(filename,/board-approved-plan\.md/);
  assert.match(filename,/data-exit="0"/);
  const original = readFileSync(new URL('../examples/document.md', import.meta.url),'utf8');
  const edited = readFileSync(new URL('../examples/tampered/document.md', import.meta.url),'utf8');
  const index = original.split('\n').findIndex((line,i) => line !== edited.split('\n')[i]);
  assert.ok(index >= 0);
  assert.ok(html.includes('Document line '+(index+1)));
  assert.match(html,/candidateLedger\[4\]\.contract_status/);
  assert.match(html,/revokedAt/);
});

test('missing, extra and duplicated cases fail before writing', () => {
  assert.throws(()=>render(rows.slice(1)), /one result/);
  assert.throws(()=>render([...rows, rows[0]]), /one result/);
  assert.throws(()=>render([rows[1], ...rows.slice(1)]), /one result/);
  assert.throws(()=>render([{...rows[0], label:'unknown'},...rows.slice(1)]), /No CLI result/);
});

test('changed output or missing page fails the freshness check', () => {
  const copy = structuredClone(rows);
  copy[0].reason = 'Updated reason';
  assert.equal(matches(file,render(copy)),false);
  assert.equal(matches(new URL('../walkthrough/absent.html', import.meta.url),html),false);
});

test('escape markup in a recorded reason', () => {
  const copy = structuredClone(rows);
  copy[0].reason = '<b>updated & reviewed</b>';
  assert.match(render(copy), /&lt;b&gt;updated &amp; reviewed&lt;\/b&gt;/);
  assert.equal(readFileSync(file,'utf8'),html);
});
