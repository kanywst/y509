// Project-specific settings for the docs site. The rest of website/ is the shared
// template from dyokto/.github docs-site/; see site.config.example.mjs there.
export default {
  owner: 'dyokto',
  name: 'y509',
  // /y509/ is the hand-made landing page in docs/index.html; the docs live
  // under it. .github/workflows/pages.yml puts both in one Pages artifact.
  base: '/y509/docs',
  license: 'Apache-2.0',
  // The landing page's fonts and Catppuccin colours.
  css: './src/custom/y509.css',
  description:
    'A TUI and CLI for X.509 certificate chains: checks whether a chain verifies, and whether it was served correctly.',
  tagline: ['Verifies the chain.', 'Then checks how it was served.'],
  pitch:
    'y509 reads a chain from a file, a live TLS handshake or stdin. It reports whether the chain verifies, and separately whether it was served correctly: a missing intermediate, a redundant root, wrong order. That second check explains "works in the browser, breaks in curl". Use it as a TUI, from a script with validate --json, or as a GitHub Action.',
  facts: ['Go', 'one static binary', 'TUI, CLI and GitHub Action', 'Apache-2.0'],
  status: {
    label: 'v1.18.0.',
    text: 'From v1.18.0 the Go module path is github.com/dyokto/y509; releases up to v1.17.1 use github.com/kanywst/y509.',
  },
  primaryDoc: { slug: 'validate', label: 'Validating from a script' },
  verify:
    'Each release has a cosign-signed checksums.txt, an SPDX SBOM per archive and SLSA build provenance.',
  pages: [
    { src: 'docs/quickstart.md', slug: 'quickstart' },
    { src: 'README.md', slug: 'overview', title: 'Overview' },
    { src: 'docs/guide/install.md', slug: 'install', group: 'Guides' },
    { src: 'docs/guide/usage.md', slug: 'usage', group: 'Guides' },
    { src: 'docs/guide/validate.md', slug: 'validate', group: 'Guides' },
    { src: 'docs/guide/paths.md', slug: 'paths', group: 'Guides' },
    { src: 'docs/guide/json.md', slug: 'json', group: 'Guides' },
    { src: 'docs/guide/github-action.md', slug: 'github-action', group: 'Guides' },
    { src: 'docs/guide/tui.md', slug: 'tui', group: 'Guides' },
    { src: 'docs/guide/verify-releases.md', slug: 'verify-releases', group: 'Guides' },
    { src: 'ROADMAP.md', slug: 'roadmap', title: 'Roadmap', group: 'Project' },
    { src: 'SECURITY.md', slug: 'security', title: 'Security policy', group: 'Project' },
    { src: 'CONTRIBUTING.md', slug: 'contributing', title: 'Contributing', group: 'Project' },
    { src: 'RELEASING.md', slug: 'releasing', title: 'Releasing', group: 'Project' },
    { src: 'CODE_OF_CONDUCT.md', slug: 'code-of-conduct', title: 'Code of conduct', group: 'Project' },
  ],
  collapsed: ['Project'],
  quickstart: {
    setup: 'CGO_ENABLED=0 go build -o bin/ ./cmd/y509 && go run scripts/gen_quickstart_certs.go',
    path: ['bin'],
    // A release prints 1.18.0, a source build v1.18.0 or a pseudo-version;
    // the commit and build time differ per build.
    replace: [
      [/^Build: .*$/gm, 'Build: BUILD'],
      [/\bv?\d+\.\d+\.\d+\S*|\bdev\b/g, 'VERSION'],
    ],
  },
};
