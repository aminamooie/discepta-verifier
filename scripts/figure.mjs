// Draw the README's figure from the example files: two edits to one signed certificate, and whether
// the signature notices them. Light and dark, wide and small (for a phone).
//
//   node scripts/figure.mjs --write    writes docs/coverage*.svg
//   node scripts/figure.mjs --check    fails if a committed figure differs
import { existsSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';

const root = fileURLToPath(new URL('../', import.meta.url));
const example = (file) => JSON.parse(readFileSync(join(root, 'examples', file), 'utf8'));

const TITLE = 'Two edits to the same signed review. The signature notices one.';
const LESSON = 'A valid signature says nothing about the parts that were never signed.';

const COLORS = {
  light: { surface: '#ffffff', border: '#0b0b0b', ink: '#191919', secondary: '#666666', line: '#e7e7e7', good: '#0a8f1f', bad: '#dc3c3d' },
  dark: { surface: '#191919', border: '#ffffff', ink: '#efefef', secondary: '#9c9c9c', line: '#303030', good: '#0aac23', bad: '#dc3c3d' },
};

/** The two edits, read from the certificates themselves. */
function edits() {
  const original = example('certificate.json');
  return [
    {
      heading: 'I reworded a finding',
      was: original.findingsCore.claims[0].title,
      now: example('tampered/findings.json').findingsCore.claims[0].title,
      noticed: true,
      result: 'Noticed: the certificate is rejected',
      why: 'The findings are signed.',
    },
    {
      heading: "I changed the document's name",
      was: original.document.filename,
      now: example('tampered/filename.json').document.filename,
      noticed: false,
      result: 'Not noticed: it still passes',
      why: 'The tool lists the name as not signed.',
    },
  ];
}

/** The figure in words, for its description and for the README's alt text. */
export function inWords() {
  const parts = edits().map((e) => `${e.heading}, from "${e.was}" to "${e.now}". ${e.result}. ${e.why}`);
  return [TITLE, ...parts, LESSON].join(' ');
}

const escape = (text) =>
  text.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;');

export function draw(theme, small) {
  const c = COLORS[theme];
  const width = small ? 400 : 960;
  const margin = small ? 20 : 32;
  const cardWidth = small ? width - 2 * margin : 436;
  const cardHeight = 196;
  const top = small ? 88 : 72;
  const body = [];
  const text = (x, y, size, content, fill = c.ink, bold = false) =>
    body.push(`<text x="${x}" y="${y}" font-size="${size}"${bold ? ' font-weight="600"' : ''} fill="${fill}">${escape(content)}</text>`);

  if (small) {
    const [first, second] = TITLE.split('. ');
    text(margin, 38, 18, first + '.', c.ink, true);
    text(margin, 62, 18, second, c.ink, true);
  } else {
    text(margin, 44, 22, TITLE, c.ink, true);
  }

  edits().forEach((edit, i) => {
    const x = small ? margin : margin + i * (cardWidth + 24);
    const y = small ? top + i * (cardHeight + 16) : top;
    const inner = x + 18;
    const value = inner + 46;
    body.push(`<rect x="${x}" y="${y}" width="${cardWidth}" height="${cardHeight}" rx="12" fill="none" stroke="${c.border}" stroke-opacity="0.2"/>`);
    text(inner, y + 32, 16, edit.heading, c.ink, true);
    text(inner, y + 64, 14, 'Was', c.secondary);
    text(value, y + 64, 15, edit.was);
    text(inner, y + 90, 14, 'Now', c.secondary);
    text(value, y + 90, 15, edit.now, c.ink, true);
    body.push(`<path d="M${inner} ${y + 110}H${x + cardWidth - 18}" stroke="${c.line}"/>`);
    const color = edit.noticed ? c.good : c.bad;
    const mark = edit.noticed ? 'M-4 0.3L-1.2 3.2L4.2 -3' : 'M-3.2 -3.2L3.2 3.2M3.2 -3.2L-3.2 3.2';
    body.push(`<g transform="translate(${inner + 9} ${y + 136})"><circle r="9" fill="${color}"/><path d="${mark}" fill="none" stroke="#ffffff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></g>`);
    text(inner + 28, y + 141, 15, edit.result, c.ink, true);
    text(inner + 28, y + 168, 14, edit.why, c.secondary);
  });

  let end = small ? top + 2 * cardHeight + 16 : top + cardHeight;
  if (small) {
    const cut = LESSON.indexOf(' the parts');
    text(margin, end + 34, 14, LESSON.slice(0, cut), c.ink, true);
    text(margin, end + 54, 14, LESSON.slice(cut + 1), c.ink, true);
    end += 54;
  } else {
    text(margin, end + 38, 16, LESSON, c.ink, true);
    end += 38;
  }
  const height = end + 24;

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-labelledby="title desc">`,
    `<title id="title">${escape(TITLE)}</title>`,
    `<desc id="desc">${escape(inWords())}</desc>`,
    '<style>text{font-family:system-ui,-apple-system,"Segoe UI",sans-serif}</style>',
    `<rect x="0.5" y="0.5" width="${width - 1}" height="${height - 1}" rx="16" fill="${c.surface}" stroke="${c.border}" stroke-opacity="0.1"/>`,
    ...body,
    '</svg>',
    '',
  ].join('\n');
}

export const FIGURES = [
  ['coverage.svg', 'light', false],
  ['coverage-dark.svg', 'dark', false],
  ['coverage-small.svg', 'light', true],
  ['coverage-small-dark.svg', 'dark', true],
];

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const mode = process.argv[2];
  if (process.argv.length !== 3 || !['--write', '--check'].includes(mode)) {
    throw new Error('Run node scripts/figure.mjs --check or --write');
  }
  for (const [name, theme, small] of FIGURES) {
    const path = join(root, 'docs', name);
    if (mode === '--write') writeFileSync(path, draw(theme, small));
    if (!existsSync(path) || readFileSync(path, 'utf8') !== draw(theme, small)) {
      console.error(`docs/${name} is not what the examples give. Run node scripts/figure.mjs --write`);
      process.exitCode = 1;
    }
  }
  if (!process.exitCode) console.log('The four figures match the example files.');
}
