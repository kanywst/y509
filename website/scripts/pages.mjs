// The page list from site.config.mjs, resolved against the repository, and the
// sidebar built from it. Used by astro.config.mjs and scripts/sync-docs.mjs.
import { existsSync } from 'node:fs';
import path from 'node:path';
import site from '../site.config.mjs';

// Every entry point (npm scripts, CI) runs in website/. Not derived from
// import.meta.url, which points into dist/ once Astro has bundled this file.
export const root = path.resolve(process.cwd(), '..');

/** Pages whose source exists. A missing source fails the build unless the page is optional. */
export function pages() {
  const out = [];
  for (const p of site.pages) {
    if (existsSync(path.join(root, p.src))) out.push(p);
    else if (!p.optional) throw new Error(`site.config.mjs: ${p.src} does not exist`);
  }
  const slugs = new Set();
  for (const p of out) {
    if (slugs.has(p.slug)) throw new Error(`site.config.mjs: slug ${p.slug} is used twice`);
    slugs.add(p.slug);
  }
  if (!slugs.has('quickstart')) throw new Error('site.config.mjs: a page with slug "quickstart" is required');
  return out;
}

/** Ungrouped pages in order, then each group where its first page appears. */
export function sidebar() {
  const items = [];
  const groups = new Map();
  for (const p of pages()) {
    // Without a label Starlight uses the page title, which sync-docs takes from the `# Heading`.
    const label = p.label ?? p.title;
    const link = label ? { label, slug: p.slug } : { slug: p.slug };
    if (!p.group) {
      items.push(link);
      continue;
    }
    if (!groups.has(p.group)) {
      const g = { label: p.group, items: [], collapsed: Boolean(site.collapsed?.includes(p.group)) };
      groups.set(p.group, g);
      items.push(g);
    }
    groups.get(p.group).items.push(link);
  }
  return items;
}
