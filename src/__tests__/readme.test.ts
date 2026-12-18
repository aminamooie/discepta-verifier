/**
 * The README, checked against the built CLI.
 *
 * Every command block in "## Quick start" whose preceding paragraph says "Expect exit code N"
 * is run word for word through a shell from the package root, and must give that exit code and
 * the quoted message. The test also checks the README's heading and scope, its exit-code table, and
 * the example key fingerprint it quotes.
 */

import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join, relative } from 'node:path';
import { ROOT } from './helpers/cli.js';
import { EXIT_CODES } from '../lib/output.js';

/** Every TypeScript file of the CLI's source, tests left out. */
function sourceFiles(dir = join(ROOT, 'src')): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return entry.name === '__tests__' ? [] : sourceFiles(path);
    return entry.name.endsWith('.ts') ? [path] : [];
  });
}

const README = readFileSync(join(ROOT, 'README.md'), 'utf-8');

interface Block {
  paragraph: string;
  commands: string[];
}

interface Step {
  expectedExit: number;
  message?: string;
  command: string;
}

function section(heading: string): string {
  const start = README.indexOf(`\n## ${heading}\n`);
  if (start < 0) throw new Error(`README has no "## ${heading}" section`);
  const rest = README.slice(start + 1);
  const end = rest.indexOf('\n## ');
  return end < 0 ? rest : rest.slice(0, end);
}

/** Every ```sh block in a section, with the paragraph just before it. */
function shBlocks(text: string): Block[] {
  const lines = text.split('\n');
  const blocks: Block[] = [];
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i] !== '```sh') continue;
    const commands: string[] = [];
    let j = i + 1;
    for (; j < lines.length && lines[j] !== '```'; j += 1) commands.push(lines[j]);
    let k = i - 1;
    while (k >= 0 && lines[k].trim() === '') k -= 1;
    const paragraph: string[] = [];
    while (k >= 0 && lines[k].trim() !== '') paragraph.unshift(lines[k--]);
    blocks.push({ paragraph: paragraph.join(' '), commands });
    i = j;
  }
  return blocks;
}

const QUICK_START = shBlocks(section('Quick start'));
const STEPS: Step[] = QUICK_START.flatMap((block) => {
  const match = /Expect exit code (\d+)(?:, with "([^"]+)")?/.exec(block.paragraph);
  return match ? block.commands.map((command) => ({ expectedExit: Number(match[1]), message: match[2], command })) : [];
});

/** The shell finds the same node that runs the tests; the per-user cache starts empty. */
function shellEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    FORCE_COLOR: '0',
    XDG_CACHE_HOME: mkdtempSync(join(tmpdir(), 'discepta-verifier-readme-cache-')),
    PATH: dirname(process.execPath) + delimiter + (process.env.PATH ?? ''),
  };
  delete env.NO_COLOR;
  return env;
}

describe('README', () => {
  it('identifies the supported records and exclusions before the first figure', () => {
    expect(README.startsWith('# discepta-verifier\n\n')).toBe(true);
    const figure = README.indexOf('<picture>');
    expect(figure).toBeGreaterThan(0);
    const intro = README.slice(0, figure).replace(/\s+/g, ' ');
    expect(intro).toContain('checks the signature offline with a public key you trust');
    expect(intro).toContain('Supports Discepta analysis certificates (`analysis.cert` v1, v2 and v3).');
    expect(intro).toContain('Matter journals and delivery records use different formats and are outside its scope.');
  });

  it('warns that a signed finding and an unsigned filename cannot establish approval', () => {
    const intro = README.split('<picture>')[0].replace(/\s+/g, ' ');
    expect(intro).toContain('The filename is unsigned, so the second change passes.');
    expect(intro).toContain('Neither the filename nor the signature establishes approval.');
  });

  it('runs the ten-case comparison and checks the figure against the actual fixture edits', () => {
    const {status,stdout} = spawnSync(process.execPath, ['scripts/compare.mjs','--json'], {cwd:ROOT, encoding:'utf8'});
    expect(status).toBe(0);
    const rows = JSON.parse(stdout);
    expect(rows.map((r: {exit: number})=>r.exit)).toEqual([0,0,3,0,3,3,3,3,2,4]);
    expect(rows[3].reason).toContain('outside the signature');
    const figures = ['coverage.svg', 'coverage-small.svg'].map(name => {
      expect(README).toContain('docs/' + name);
      return readFileSync(join(ROOT, 'docs', name), 'utf8');
    });
    const source = (file: string)=>readFileSync(join(ROOT,'examples',file),'utf8');
    for (const [file,value] of [
      ['certificate.json','Revenue doubles within six months'],
      ['tampered/findings.json','Revenue grows modestly'],
      ['certificate.json','document.md'],
      ['tampered/filename.json','board-approved-plan.md'],
    ]) {
      for (const svg of figures) expect(svg).toContain(value);
      expect(source(file)).toContain(value);
    }
  });

  it('starts the quick start with the install, then gives at least 8 offline steps', () => {
    expect(QUICK_START[0].commands).toEqual(['npm ci', 'npm run build']);
    expect(STEPS.length).toBeGreaterThanOrEqual(8);
    for (const step of STEPS) {
      expect(step.command.startsWith('node dist/index.js ')).toBe(true);
      // Pasted into an interactive zsh, '#' is not a comment by default.
      expect(step.command).not.toContain('#');
    }
  });

  it.each(STEPS)('runs word for word: $command (exit $expectedExit)', ({ command, expectedExit, message }) => {
    const result = spawnSync(command, { shell: true, cwd: ROOT, encoding: 'utf-8', env: shellEnv() });
    expect(result.status, result.stderr).toBe(expectedExit);
    if (message) expect(result.stdout + result.stderr).toContain(message);
  });

  it('lists exactly the exit codes the CLI uses: the ones in the code', () => {
    const codes = [...section('Exit codes').matchAll(/^\| (\d+) \|/gm)].map((m) => Number(m[1]));
    expect(codes).toEqual([...EXIT_CODES]);
  });

  it('the code exits only through output.ts, whose exits take only those codes (the typecheck enforces it)', () => {
    const files = sourceFiles();
    expect(files.length).toBeGreaterThan(10);
    const exiting = files
      .filter((file) => /process\s*\.\s*exit/.test(readFileSync(file, 'utf-8')))
      .map((file) => relative(ROOT, file));
    expect(exiting).toEqual([join('src', 'lib', 'output.ts')]);
  });

  it('quotes the fingerprint of the key in examples/keys.json', () => {
    const manifest = JSON.parse(readFileSync(join(ROOT, 'examples', 'keys.json'), 'utf-8'));
    const raw = Buffer.from(manifest.keys[0].publicKeyBase64, 'base64');
    const fingerprint = 'sha256:' + createHash('sha256').update(raw).digest('hex');
    expect(README.split(fingerprint).length - 1).toBeGreaterThanOrEqual(2);
    expect(README).toContain('There are no official Discepta keys or\nfingerprints to pin yet.');
  });

  it('identifies the trust boundary of the demo and where its history starts', () => {
    const flat = README.replace(/\s+/g, ' ');
    expect(flat).toContain('Built with AI coding agents under my rules, reviewed by a second model.');
    expect(flat).toContain('independently of the service that issued the certificate');
    expect(flat).toContain('built command with a local manifest and disposable example keys');
    expect(flat).toContain('copied from a private monorepo at commit 5e295dc4');
  });

  it('links to the public film, explains its separate format and checks local links', () => {
    const intro = README.split('<picture>')[0].replace(/\s+/g, ' ');
    expect(intro).toContain('[Watch The Other Side (3:55)](https://discepta.com/)');
    expect(intro).toContain('The signed delivery record shown in the film uses a different format');
    for (const [, target] of README.matchAll(/\]\(([^)#]+)(?:#[^)]*)?\)/g)) {
      if (target === 'https://discepta.com/') continue;
      expect(existsSync(join(ROOT, target)), target).toBe(true);
    }
    const docs = readFileSync(join(ROOT, 'docs', 'certificates.md'), 'utf-8');
    expect(docs).toContain('\n### What the signature covers\n');
    expect(docs).toContain('\n## Recipes\n');
  });
});
