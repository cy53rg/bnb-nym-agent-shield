// Copies the pinned Nym browser build into docs/ so the page needs no CDN or bundler.
// The bare package import becomes a relative one and the source map link is dropped.
import fs from 'node:fs';

const root = new URL('../', import.meta.url);
const pkg = (name) => new URL(`node_modules/@nymproject/${name}/`, root);
export const FILES = [
  ['mix-fetch.js', new URL('dist/index.js', pkg('mix-fetch'))],
  ['request.js', new URL('dist/request.js', pkg('mix-fetch'))],
  ['mix-tunnel.js', new URL('dist/esm/index.js', pkg('mix-tunnel'))],
];
export const render = (src) =>
  fs
    .readFileSync(src, 'utf8')
    .replaceAll("'@nymproject/mix-tunnel'", "'./mix-tunnel.js'")
    .replace(/\n?\/\/# sourceMappingURL=.*\s*$/, '\n');

if (process.argv[1]?.endsWith('vendor-nym-browser.mjs')) {
  for (const [name, src] of FILES) fs.writeFileSync(new URL(`docs/vendor/nym/${name}`, root), render(src));
  const v = (n) => JSON.parse(fs.readFileSync(new URL('package.json', pkg(n)), 'utf8')).version;
  fs.writeFileSync(
    new URL('docs/vendor/nym/README.md', root),
    `Browser builds of @nymproject/mix-fetch ${v('mix-fetch')} and @nymproject/mix-tunnel ${v('mix-tunnel')} by Nym Technologies SA, Apache-2.0.\n` +
      'The import path was made relative and the source map link removed. Nothing else changed. Regenerate with `node scripts/vendor-nym-browser.mjs`.\n',
  );
}
