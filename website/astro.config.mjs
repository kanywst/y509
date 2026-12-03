// @ts-check
// Shared dyokto docs site. Everything project-specific lives in site.config.mjs;
// this file should be identical in every repository (see dyokto/.github/docs-site).
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import site from './site.config.mjs';
import { sidebar } from './scripts/pages.mjs';

const origin = `https://${site.owner}.github.io`;
// Served at /<name>/ unless the project keeps another page there (y509 keeps its landing page).
const base = site.base ?? `/${site.name}`;

export default defineConfig({
  site: origin,
  base,
  trailingSlash: 'always',
  // Keep the whitespace between inline elements and text that ends a line.
  compressHTML: false,
  // Off so `--` and quotes stay as written: heading anchors then match GitHub's.
  markdown: { smartypants: false },
  integrations: [
    starlight({
      title: site.name,
      description: site.description,
      logo: {
        light: './src/assets/mark-light.png',
        dark: './src/assets/mark-dark.png',
        alt: '',
        replacesTitle: false,
      },
      favicon: '/favicon.svg',
      head: [
        { tag: 'meta', attrs: { property: 'og:image', content: `${origin}${base}/og.png` } },
        { tag: 'meta', attrs: { name: 'twitter:card', content: 'summary' } },
        { tag: 'link', attrs: { rel: 'alternate', type: 'text/markdown', href: `${base}/llms.txt`, title: 'llms.txt' } },
        { tag: 'script', attrs: { src: `${base}/site.js`, defer: true } },
      ],
      social: [{ icon: 'github', label: 'GitHub', href: `https://github.com/${site.owner}/${site.name}` }],
      customCss: [
        '@fontsource-variable/schibsted-grotesk/index.css',
        '@fontsource/ibm-plex-mono/400.css',
        '@fontsource/ibm-plex-mono/500.css',
        './src/styles/theme.css',
        ...(site.css ? [site.css] : []),
      ],
      components: {
        Footer: './src/components/Footer.astro',
        Hero: './src/components/Hero.astro',
        PageTitle: './src/components/PageTitle.astro',
        SocialIcons: './src/components/SocialIcons.astro',
      },
      // src/content/docs/404.md replaces the built-in page.
      disable404Route: true,
      credits: false,
      lastUpdated: false,
      tableOfContents: { minHeadingLevel: 2, maxHeadingLevel: 3 },
      sidebar: sidebar(),
    }),
  ],
});
