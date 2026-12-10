/**
 * Declared dependencies cover every import.
 *
 * Every package the CLI imports at run time must be in `dependencies`, because a user installs
 * nothing else. Every package the tests, the test config and any example script import must be
 * in this package's own `dependencies` or `devDependencies`, and installed in its own
 * node_modules.
 */

import { describe, it, expect } from 'vitest';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { builtinModules } from 'node:module';
import { join, relative } from 'node:path';
import { ROOT } from './helpers/cli.js';

const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf-8'));
const dependencies = Object.keys(pkg.dependencies ?? {});
const devDependencies = Object.keys(pkg.devDependencies ?? {});

// Specifiers in from-clauses, side-effect imports, dynamic import(), require() and
// require.resolve().
const SPECIFIER = /(?:\bfrom\s*|\bimport\s*\(?\s*|\brequire(?:\.resolve)?\s*\(\s*)['"]([^'"\n]+)['"]/g;

function filesUnder(dir: string, pattern: RegExp): string[] {
  if (!existsSync(dir)) return [];
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) out.push(...filesUnder(path, pattern));
    else if (pattern.test(name)) out.push(path);
  }
  return out;
}

/** The package an import specifier names, or null for relative paths and Node built-ins. */
function packageOf(specifier: string): string | null {
  if (specifier.startsWith('.') || specifier.startsWith('/') || specifier.startsWith('node:')) return null;
  const parts = specifier.split('/');
  const name = specifier.startsWith('@') ? parts.slice(0, 2).join('/') : parts[0];
  return builtinModules.includes(name) ? null : name;
}

function importedPackages(files: string[]): Map<string, string[]> {
  const found = new Map<string, string[]>();
  for (const file of files) {
    for (const match of readFileSync(file, 'utf-8').matchAll(SPECIFIER)) {
      const name = packageOf(match[1]);
      if (name) found.set(name, [...(found.get(name) ?? []), relative(ROOT, file)]);
    }
  }
  return found;
}

const runtimeFiles = filesUnder(join(ROOT, 'src'), /\.ts$/).filter((f) => !f.includes('__tests__'));
const testFiles = [
  ...filesUnder(join(ROOT, 'src', '__tests__'), /\.ts$/),
  join(ROOT, 'vitest.config.ts'),
  ...filesUnder(join(ROOT, 'examples'), /\.(m?js|ts)$/),
];

describe('declared dependencies', () => {
  it('finds the imports it is meant to check (the scanner can hit)', () => {
    expect([...importedPackages(runtimeFiles).keys()].sort()).toEqual(['chalk', 'commander', 'tweetnacl']);
    const testImports = [...importedPackages(testFiles).keys()];
    expect(testImports).toContain('vitest');
    expect(testImports).toContain('typescript');
  });

  it('the CLI imports only packages listed in dependencies', () => {
    const undeclared = [...importedPackages(runtimeFiles)].filter(([name]) => !dependencies.includes(name));
    expect(undeclared).toEqual([]);
  });

  it('tests, test config and examples import only this package’s own declared packages', () => {
    const declared = [...dependencies, ...devDependencies];
    const undeclared = [...importedPackages(testFiles)].filter(([name]) => !declared.includes(name));
    expect(undeclared).toEqual([]);
  });

  it('every declared package is installed in this package’s own node_modules', () => {
    const missing = [...dependencies, ...devDependencies].filter(
      (name) => !existsSync(join(ROOT, 'node_modules', name, 'package.json'))
    );
    expect(missing).toEqual([]);
  });
});
