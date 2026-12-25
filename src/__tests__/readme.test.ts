/**
 * The README, the guide (docs/using-the-tool.md) and examples/README.md, checked against the
 * built CLI.
 *
 * Every command that follows a paragraph with "(exit code N)" is run word for word through a
 * shell from the package root, and must give that exit code and the message quoted after it.
 * What the README shows as output is compared with the real output, and the piece of a
 * certificate that it shows with the example file and with what the tool says is signed. The
 * test also checks the scope the README gives, the exit-code table, the table of changed
 * copies, and the example key's fingerprint. The starter has its own tests (starter.test.ts).
 */

import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readdirSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, join, relative } from 'node:path';
import { ROOT, runCli } from './helpers/cli.js';
import { EXIT_CODES } from '../lib/output.js';

/** Every TypeScript file of the CLI's source, tests left out. */
function sourceFiles(dir = join(ROOT, 'src')): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return entry.name === '__tests__' ? [] : sourceFiles(path);
    return entry.name.endsWith('.ts') ? [path] : [];
  });
}

const read = (path: string) => readFileSync(join(ROOT, path), 'utf-8');
const README = read('README.md');
const GUIDE = read('docs/using-the-tool.md');
const EXAMPLES = read('examples/README.md');
/** Text with every run of whitespace made one space, so line breaks do not matter. */
const flat = (text: string) => text.replace(/\s+/g, ' ');
const INTRO = flat(README.split('\n## ')[0]);

interface Block {
  paragraph: string;
  lines: string[];
}

interface Step {
  expectedExit: number;
  message: string;
  command: string;
}

function section(text: string, heading: string): string {
  const start = text.indexOf(`\n## ${heading}\n`);
  if (start < 0) throw new Error(`no "## ${heading}" section`);
  const rest = text.slice(start + 1);
  const end = rest.indexOf('\n## ');
  return end < 0 ? rest : rest.slice(0, end);
}

/** Every fenced block of one kind in a text, with the paragraph just before it. */
function blocks(text: string, kind: 'sh' | 'text' | 'jsonc'): Block[] {
  const lines = text.split('\n');
  const found: Block[] = [];
  for (let i = 0; i < lines.length; i += 1) {
    if (!lines[i].startsWith('```') || lines[i] === '```') continue;
    const content: string[] = [];
    let j = i + 1;
    for (; j < lines.length && lines[j] !== '```'; j += 1) content.push(lines[j]);
    let k = i - 1;
    while (k >= 0 && lines[k].trim() === '') k -= 1;
    const paragraph: string[] = [];
    while (k >= 0 && lines[k].trim() !== '') paragraph.unshift(lines[k--]);
    if (lines[i] === '```' + kind) found.push({ paragraph: paragraph.join(' '), lines: content });
    i = j;
  }
  return found;
}

const STEPS: Step[] = blocks(section(GUIDE, 'Eight commands to try'), 'sh').flatMap((block) => {
  const match = /\(exit code (\d+)\)[^`]*`([^`]+)`/.exec(block.paragraph);
  return match ? block.lines.map((command) => ({ expectedExit: Number(match[1]), message: match[2], command })) : [];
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

/** Run a command of a page through a shell, from the package root. */
const inShell = (command: string) =>
  spawnSync(command, { shell: true, cwd: ROOT, encoding: 'utf-8', env: shellEnv() });

describe('README', () => {
  it('says what the tool reads, and what it does not, before the first section', () => {
    expect(README.startsWith('# discepta-verifier\n\n')).toBe(true);
    expect(INTRO).toContain("anyone can check offline that a signed AI review hasn't been changed");
    expect(INTRO).toContain('You choose the public keys that you trust, and the `verify` command never uses the network.');
    expect(INTRO).toContain('It can sign a review of a text document as a certificate');
    expect(INTRO).toContain(
      'For now, discepta.com offers neither certificates nor public keys, so you can try the tool on the signed example here.'
    );
    expect(flat(section(README, 'What you get if you clone it'))).toContain(
      "checks Discepta's certificates (`analysis.cert` v1, v2 and v3) against the public keys that you choose"
    );
    expect(flat(section(GUIDE, 'Limits in detail'))).toContain(
      'Matter journals and delivery records use different formats and are outside its scope'
    );
  });

  it('says beside the figure that a passing certificate approves nothing', () => {
    const text = flat(section(README, 'A signature covers only what was signed'));
    expect(text).toContain("it still passed, because the name isn't signed. Nobody approved that plan.");
    expect(text).toContain('it lists every field that somebody could have changed later');
  });

  it('says that a pass speaks neither for the findings nor for the latest review', () => {
    expect(flat(section(README, 'What I learned'))).toContain(
      "The tool can't say whether the findings are good, or whether there is a newer review of the same document."
    );
  });

  it('shows the figure that the example files give, and says in words what it shows', () => {
    const check = spawnSync(process.execPath, ['scripts/figure.mjs', '--check'], { cwd: ROOT, encoding: 'utf-8' });
    expect(check.status, check.stderr).toBe(0);
    const figures = ['coverage.svg', 'coverage-dark.svg', 'coverage-small.svg', 'coverage-small-dark.svg'];
    for (const name of figures) expect(README).toContain(`docs/${name}"`);
    for (const [file, value] of [
      ['certificate.json', 'Revenue doubles within six months'],
      ['tampered/findings.json', 'Revenue grows modestly'],
      ['certificate.json', 'document.md'],
      ['tampered/filename.json', 'board-approved-plan.md'],
    ]) {
      expect(read(`examples/${file}`)).toContain(value);
      for (const name of figures) expect(read(`docs/${name}`), name).toContain(value);
    }
    const words = /<desc id="desc">(.+)<\/desc>/.exec(read('docs/coverage.svg'))?.[1];
    expect(words).toBeDefined();
    expect(README).toContain(`alt="${words}"`);
  });

  it('starts with the clone and the starter, which needs no installation', () => {
    const [first, ...more] = blocks(section(README, "Sign your own AI's output"), 'sh');
    expect(first.lines).toEqual([
      'git clone https://github.com/aminamooie/discepta-verifier && cd discepta-verifier',
      'node starter/try-it.mjs',
    ]);
    expect(more).toEqual([]);
    expect(README.indexOf('git clone')).toBeLessThan(README.indexOf('npm ci'));
  });

  it('then installs the tool, and shows what the ten cases and the one command really print', () => {
    const [install, one, ...more] = blocks(section(README, 'Check a certificate'), 'sh');
    expect(install.lines).toEqual(['npm ci', 'npm run build', 'npm run demo']);
    expect(more).toEqual([]);
    const [demo, firstLine] = blocks(section(README, 'Check a certificate'), 'text');
    const printed = inShell('npm run --silent demo');
    expect(printed.status, printed.stderr).toBe(0);
    expect(demo.lines.join('\n')).toBe(printed.stdout.trimEnd());
    // The one command after it, and the first line of its answer, which the README quotes.
    const answer = inShell(one.lines[0]);
    expect(answer.status, answer.stderr).toBe(0);
    expect(firstLine.lines).toEqual([answer.stdout.split('\n')[0]]);
  });

  it('shows a piece of the example certificate, and marks as signed what the tool says is signed', () => {
    const [{ lines }] = blocks(section(README, 'Check a certificate'), 'jsonc');
    const shown = JSON.parse(lines.map((line) => line.replace(/\s+\/\/ .*$/, '')).join('\n'));
    const certificate = JSON.parse(read('examples/certificate.json'));
    let compared = 0;
    const compare = (part: unknown, whole: unknown, path: string): void => {
      if (typeof part === 'string') {
        compared += 1;
        if (part.endsWith('...')) expect(String(whole).startsWith(part.slice(0, -3)), path).toBe(true);
        else expect(part, path).toBe(whole);
        return;
      }
      for (const [key, value] of Object.entries(part as object)) compare(value, (whole as Record<string, unknown>)[key], `${path}.${key}`);
    };
    compare(shown, certificate, 'certificate');
    expect(compared).toBe(8);

    const answer = inShell('node dist/index.js verify examples/certificate.json --manifest examples/keys.json --json');
    const { coveredBySignature, notCoveredBySignature } = JSON.parse(answer.stdout);
    const noteOn = (key: string) => /\/\/ (.*)$/.exec(lines.find((line) => line.includes(`"${key}"`)) ?? '')?.[1];
    expect(noteOn('issuedAt')).toBe('signed');
    expect(noteOn('documentHash')).toBe('signed: a fingerprint of the memo');
    expect(noteOn('findingsCore')).toBe('signed, every word of it');
    expect(noteOn('filename')).toBe('not signed');
    expect(Object.keys(coveredBySignature.fields)).toEqual(expect.arrayContaining(['issuedAt', 'document.documentHash']));
    expect(JSON.stringify(coveredBySignature.structures)).toContain('findingsCore');
    expect(Object.keys(notCoveredBySignature)).toContain('document.filename');
    expect(noteOn('publicKeyId')).toBe('the key to check it with');
  });

  it('gives each of the ten cases the expected exit code', () => {
    const { status, stdout } = spawnSync(process.execPath, ['scripts/compare.mjs', '--json'], { cwd: ROOT, encoding: 'utf8' });
    expect(status).toBe(0);
    const rows = JSON.parse(stdout) as Array<{ exit: number; reason: string; args: string[] }>;
    expect(rows.map((row) => row.exit)).toEqual([0, 0, 3, 0, 3, 3, 3, 3, 2, 4]);
    expect(rows[3].reason).toBe('Not covered by the signature');

    // examples/README.md names every changed copy, with the same exit code and message.
    const changed = readdirSync(join(ROOT, 'examples', 'tampered')).sort();
    const table = section(EXAMPLES, 'The changed copies').split('\n');
    for (const name of changed) {
      const row = rows.find(({ args }) => args.includes(`examples/tampered/${name}`));
      const line = table.find((text) => text.startsWith(`| [\`tampered/${name}\`]`));
      expect(row, name).toBeDefined();
      expect(line, name).toContain(`(exit code ${row!.exit})`);
      expect(line, name).toContain(`\`${row!.reason}\``);
    }
    expect(table.filter((text) => text.startsWith('| [`tampered/'))).toHaveLength(changed.length);
  });

  it('says how the code was made and where its history starts', () => {
    const text = flat(section(README, 'How I made it'));
    expect(text).toContain('I decided what a signature has to cover, what the tool must refuse, and what it must tell the reader.');
    expect(text).toContain('They wrote code and tests, reviewed the work and helped to draft these pages.');
    expect(text).toContain('independently of the service that issued the certificate');
    expect(text).toContain("I took this code out of Discepta's private repository");
    expect(text).toContain('The history starts with that copy');
  });

  it('links to the public film and explains its separate format', () => {
    expect(flat(README)).toContain('[Watch The Other Side (3:55)](https://discepta.com/)');
    expect(flat(README)).toContain("The signed delivery record in the film has a format of its own, which this tool doesn't read.");
  });
});

describe('the guide', () => {
  it('gives at least 8 offline steps', () => {
    expect(STEPS.length).toBeGreaterThanOrEqual(8);
    for (const step of STEPS) {
      expect(step.command.startsWith('node dist/index.js ')).toBe(true);
      // Pasted into an interactive zsh, '#' is not a comment by default.
      expect(step.command).not.toContain('#');
    }
  });

  it.each(STEPS)('runs word for word: $command (exit $expectedExit)', ({ command, expectedExit, message }) => {
    const result = inShell(command);
    expect(result.status, result.stderr).toBe(expectedExit);
    expect(result.stdout + result.stderr).toContain(message);
  });

  it('lists exactly the exit codes the CLI uses: the ones in the code', () => {
    const codes = [...section(GUIDE, 'Exit codes').matchAll(/^\| (\d+) \|/gm)].map((m) => Number(m[1]));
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

  it('names every command and option that --help names', () => {
    const commands = section(GUIDE, 'All commands');
    for (const args of [['--help'], ['verify', '--help'], ['keys', '--help'], ['keys', 'pull', '--help'], ['keys', 'list', '--help'], ['diff', '--help']]) {
      const { status, stdout } = runCli(args);
      expect(status, args.join(' ')).toBe(0);
      for (const [, option] of stdout.matchAll(/^\s+(?:-\w, )?(--[a-z-]+)/gm)) expect(commands, option).toContain(option);
    }
  });
});

describe('every page for readers', () => {
  it('quotes the fingerprint of the key in examples/keys.json, and says that it is not an official key', () => {
    const manifest = JSON.parse(read('examples/keys.json'));
    const raw = Buffer.from(manifest.keys[0].publicKeyBase64, 'base64');
    const fingerprint = 'sha256:' + createHash('sha256').update(raw).digest('hex');
    for (const text of [README, GUIDE]) {
      expect(text).toContain(fingerprint);
      expect(flat(text)).toContain('There are no official Discepta keys or fingerprints to pin yet.');
    }
  });

  it('has only links to headings that exist', () => {
    /** The anchors that GitHub gives a page's headings. A second heading of the same name gets "-1". */
    const anchors = (path: string) => {
      const seen = new Map<string, number>();
      return [...read(path).replace(/^```[\s\S]*?^```$/gm, '').matchAll(/^#{1,6} (.+)$/gm)].map(([, heading]) => {
        const slug = heading.toLowerCase().replace(/[^\p{L}\p{N}_ -]/gu, '').replace(/ /g, '-');
        const count = seen.get(slug) ?? 0;
        seen.set(slug, count + 1);
        return count ? `${slug}-${count}` : slug;
      });
    };
    let checked = 0;
    for (const page of ['README.md', 'docs/using-the-tool.md', 'docs/certificates.md', 'examples/README.md', 'starter/README.md']) {
      for (const [, target, anchor] of read(page).matchAll(/\]\(([^)#]*)#([^)]+)\)/g)) {
        const path = target ? join(dirname(page), target) : page;
        expect(anchors(path), `${page}: ${target}#${anchor}`).toContain(anchor);
        checked += 1;
      }
    }
    expect(checked).toBeGreaterThan(40);
  });

  it('has only links that work: the public pages, and files that exist', () => {
    let checked = 0;
    for (const page of ['README.md', 'docs/using-the-tool.md', 'docs/certificates.md', 'examples/README.md', 'starter/README.md']) {
      for (const [, target] of read(page).matchAll(/\]\(([^)#]+)(?:#[^)]*)?\)/g)) {
        if (target === 'https://discepta.com/') continue;
        expect(existsSync(join(ROOT, dirname(page), target)), `${page}: ${target}`).toBe(true);
        checked += 1;
      }
    }
    expect(checked).toBeGreaterThan(40);
    const docs = read('docs/certificates.md');
    expect(docs).toContain('\n### What the signature covers\n');
    expect(docs).toContain('\n## Recipes\n');
  });
});
