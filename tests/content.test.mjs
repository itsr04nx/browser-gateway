import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';

const sourceOnly = process.argv.includes('--source');
const pages = ['portal', 'gotos', 'status', 'offboarding'];
const read = (p) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const text = (html) => html
  .replace(/<script[\s\S]*?<\/script>/g, ' ')
  .replace(/<style[\s\S]*?<\/style>/g, ' ')
  .replace(/<[^>]+>/g, ' ')
  .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
  .replace(/\s+/g, ' ').trim();
const ids = (html) => [...html.matchAll(/ id="([^"]+)"/g)].map((m) => m[1]);

for (const page of pages) {
  const template = read(`templates/${page}.html`);
  const fragment = read(`src/pages/${page}.fragment.html`);
  const css = read(`src/pages/${page}.css`);
  const legacy = read(`src/pages/${page}.legacy.ts`);
  const entry = read(`ui/${page}.html`);
  const body = template.slice(template.indexOf('<body>') + 6, template.lastIndexOf('<script>'));
  const style = template.match(/<style>([\s\S]*?)<\/style>/)[1];
  const script = template.slice(template.lastIndexOf('<script>') + 8, template.lastIndexOf('</script>'));
  assert.equal(fragment, body, `${page}: fragment is verbatim body markup`);
  assert.equal(text(fragment), text(body), `${page}: extracted text identical`);
  assert.deepEqual(ids(fragment), ids(body), `${page}: DOM ids identical`);
  assert.ok(css.includes(style), `${page}: CSS verbatim`);
  assert.ok(legacy.includes(script), `${page}: legacy script verbatim`);
  assert.ok(entry.includes(template.match(/<title>[^<]*<\/title>/)[0]), `${page}: title preserved`);
  assert.equal((fragment.match(/__USER__/g) || []).length, (template.match(/__USER__/g) || []).length, `${page}: __USER__ placeholders`);
  if (!sourceOnly) {
    assert.ok(existsSync(new URL(`../dist/${page}.html`, import.meta.url)), `${page}: dist built`);
    const dist = read(`dist/${page}.html`);
    assert.ok(dist.includes('id="root"'), `${page}: React root in dist`);
    assert.ok(!/(?:src|href)="\/?assets\//.test(dist), `${page}: single-file, no local /assets dependency`);
    assert.equal((dist.match(/__USER__/g) || []).length, (template.match(/__USER__/g) || []).length, `${page}: dist __USER__ placeholders`);
    console.log(`${page}: text ${text(fragment).length} chars, ids ${ids(fragment).length}, dist ${dist.length} bytes`);
  }
}
// Selkies exclusion must remain enforced on every entry path.
assert.ok(read('gateway/config.py').includes('NO_SELKIES_GROUPS'), 'no-selkies config present');
assert.ok(read('gateway/sessions.py').includes('no-selkies-workspace'), 'ensure_session deny present');
assert.ok(read('gateway/routes_authz.py').includes('NO_SELKIES_GROUPS'), 'forward-auth deny present');
console.log('content tests ok');
