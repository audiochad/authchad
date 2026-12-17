import { base, site } from './navigation.mjs';
import sidebar from './.sidebar.json';

const index = ['# authchad', '> Design principles, primitives, recipes, and a Rust reference implementation for owning your own authentication.'];
const pages = [];
// Preserve bookmarks into mdBook and the two short-lived prototype routes.
const redirects = new Map([
  ['docs/recipes/index.html', 'recipes/'],
  ['docs/decisions/index.html', 'decisions/'],
  ['sqlite/index.html', 'recipes/start/'],
  ['browser/index.html', 'js-client/'],
]);
const documents = new Map<string, string>();
for (const group of sidebar) {
  const links = [];
  for (const slug of group.items) {
    const file = (slug || 'index') + '.md';
    const route = base + (slug ? slug + '/' : '');
    const html = await Bun.file('dist/' + slug + '/index.html').text();
    if (!html.includes('type="text/markdown" href="' + base + file + '"')) {
      throw Error('Missing Markdown alternate on ' + route);
    }
    documents.set(route, html);
    let oldPath = 'docs/wiki/' + (slug || 'index') + '.html';
    if (slug === 'threats') oldPath = 'THREATS.html';
    else if (slug === 'loco') oldPath = 'docs/loco.html';
    else if (slug === 'spec') oldPath = 'spec/README.html';
    else if (slug === 'decisions') oldPath = 'docs/decisions/README.html';
    else if (slug.startsWith('spec/')) oldPath = slug + '.html';
    else if (slug.includes('/')) oldPath = 'docs/' + slug + '.html';
    redirects.set(oldPath, route.slice(base.length));
    const markdown = await Bun.file('dist/' + file).text();
    const match = /^---\n([\s\S]+?)\n---\n/.exec(markdown);
    if (!match) throw new Error('Missing Markdown metadata in ' + file);
    const { title, description } = Bun.YAML.parse(match[1]);
    const url = new URL(base + file, site);
    links.push(`- [${title}](${url}): ${description}`);
    pages.push(`# ${title}\n\nSource: ${url}\n\n${markdown.slice(match[0].length).trim()}`);
  }
  index.push('## ' + group.label + '\n\n' + links.join('\n'));
}
// Historical releases retain their original anchor names and content.
if (!process.env.DOCS_REF) {
  for (const [route, html] of documents) {
    for (const [, href] of html.matchAll(/href="([/#][^"]*)"/g)) {
      const [path, hash] = href.split('#');
      if (path && !path.endsWith('/')) continue;
      const target = documents.get(path || route);
      if (!target || (hash && !target.includes('id="' + decodeURIComponent(hash) + '"'))) {
        throw Error('Broken link from ' + route + ' to ' + href);
      }
    }
  }
}

await Bun.write('dist/llms.txt', index.join('\n\n') + '\n');
await Bun.write('dist/llms-full.txt', pages.join('\n\n') + '\n');

// Use relative links so historical snapshots and the offline CLI work too.
for (const [from, to] of redirects) {
  if (!documents.has(base + to)) continue;
  const target = '../'.repeat(from.split('/').length - 1) + to + 'index.html';
  const redirect = `<!doctype html><html lang="en"><meta charset="utf-8">
<title>Documentation moved</title><meta http-equiv="refresh" content="0;url=${target}">
<link rel="canonical" href="${new URL(base + to, site)}">
<a href="${target}">Open the documentation</a></html>`;
  await Bun.write('dist/' + from, redirect);
}
