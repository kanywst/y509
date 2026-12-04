// Runs the ```console blocks of the quick start and fails when a command's exit
// code or output differs from what the page shows, so the page cannot rot.
//
//   ```console
//   $ tool --version
//   tool v1.2.3
//   ```
//
// - Lines starting with `$ ` are commands; a command ending in `\` continues on
//   the next line. The lines after a command, up to the next `$ `, are its
//   expected output (stdout then stderr). An empty expectation is not checked.
// - In expected output, a line `...` matches any number of lines, and `[..]`
//   matches any text within a line.
// - Every command must exit 0. `<!-- test: exit=N -->` on the line before a
//   block expects N from the block's last command instead, and
//   `<!-- test: exit=nonzero -->` any failure (for codes that differ between
//   platforms or tool versions, such as curl's).
// - `<!-- test: skip -->` on the line before a block skips it (for example a
//   command that needs a cloud account).
// - `<!-- test: run -->` on the line before a ```sh block runs its commands too
//   (one per line, `\` continues, `#` comments ignored), each expected to exit 0
//   with no output check. For steps that print nothing, such as a build or a
//   server started with `&`, which markdownlint (MD014) keeps out of console blocks.
// - `site.config.mjs` `quickstart` sets the files, the PATH additions, a setup
//   command run first, and replacements applied to both sides before comparing.
//
// Commands run with bash from the repository root, one at a time. `cd DIR`
// changes the directory for the commands after it. Background processes
// (`cmd &`) are killed at the end.

import { spawnSync, spawn } from 'node:child_process';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import site from '../site.config.mjs';
import { root } from './pages.mjs';

const conf = site.quickstart ?? {};
const files = conf.files ?? ['docs/quickstart.md'];
const env = {
  ...process.env,
  PATH: [...(conf.path ?? []).map((p) => path.resolve(root, p)), process.env.PATH].join(path.delimiter),
  NO_COLOR: '1',
  TERM: 'dumb',
  ...(conf.env ?? {}),
};
const replace = (s) => (conf.replace ?? []).reduce((acc, [re, to]) => acc.replace(re, to), s);
const timeout = (conf.timeoutSeconds ?? 120) * 1000;

function blocks(md, file) {
  const out = [];
  const lines = md.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const open = /^(\s*)(`{3,})(console|sh|bash|shell)\b/.exec(lines[i]);
    if (!open) continue;
    const marker = (lines[i - 1] ?? '').match(/^<!--\s*test:\s*(.+?)\s*-->\s*$/)?.[1] ?? '';
    const plain = open[3] !== 'console';
    if (plain && !/^run\b/.test(marker)) continue;
    let body = [];
    let j = i + 1;
    for (; j < lines.length && !lines[j].startsWith(`${open[1]}${open[2]}`); j++) body.push(lines[j].slice(open[1].length));
    // A plain block is all commands: give each line the prompt a console block has.
    if (plain) body = body.filter((l) => l.trim() && !/^\s*#/.test(l)).map((l, k, a) => (k > 0 && a[k - 1].endsWith('\\') ? l : `$ ${l}`));
    out.push({ file, line: i + 1, marker, body });
    i = j;
  }
  return out;
}

function parse(body) {
  const cmds = [];
  for (let i = 0; i < body.length; i++) {
    const l = body[i];
    if (l.startsWith('$ ')) {
      let cmd = l.slice(2);
      while (cmd.endsWith('\\') && i + 1 < body.length) cmd = `${cmd.slice(0, -1).trimEnd()} ${body[++i].trim()}`;
      cmds.push({ cmd, expect: [] });
    } else if (cmds.length) {
      cmds.at(-1).expect.push(l);
    }
  }
  for (const c of cmds) while (c.expect.length && c.expect.at(-1).trim() === '') c.expect.pop();
  return cmds;
}

function matches(expect, actual) {
  const re = (line) =>
    new RegExp(`^${line.trimEnd().split('[..]').map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('.*')}$`);
  const go = (e, a) => {
    if (e === expect.length) return a === actual.length;
    if (expect[e].trim() === '...') {
      for (let k = a; k <= actual.length; k++) if (go(e + 1, k)) return true;
      return false;
    }
    return a < actual.length && re(expect[e]).test(actual[a].trimEnd()) && go(e + 1, a + 1);
  };
  return go(0, 0);
}

const background = [];
let cwd = root;
let failed = 0;
let ran = 0;

if (conf.setup) {
  console.log(`setup: ${conf.setup}`);
  const r = spawnSync('bash', ['-euo', 'pipefail', '-c', conf.setup], { cwd: root, env, stdio: 'inherit', timeout: 15 * 60 * 1000 });
  if (r.status !== 0) {
    console.error(`setup failed with ${r.status ?? r.signal}`);
    process.exit(1);
  }
}

try {
  for (const file of files) {
    const md = await readFile(path.join(root, file), 'utf8');
    for (const b of blocks(md, file)) {
      if (/^skip\b/.test(b.marker)) {
        console.log(`skip ${b.file}:${b.line}`);
        continue;
      }
      const exit = /exit=nonzero/.test(b.marker) ? 'nonzero' : Number(/exit=(\d+)/.exec(b.marker)?.[1] ?? 0);
      const cmds = parse(b.body);
      for (const [k, c] of cmds.entries()) {
        const want = k === cmds.length - 1 ? exit : 0;
        ran++;
        if (/^cd(\s|$)/.test(c.cmd.trim())) {
          // Let bash expand the target (`cd "$(mktemp -d)"`, `cd $DIR`, `cd ~`).
          const r = spawnSync('bash', ['-c', `${c.cmd} && pwd`], { cwd, env, encoding: 'utf8' });
          if (r.status !== 0) {
            failed++;
            console.log(`FAIL ${b.file}:${b.line} $ ${c.cmd}\n  ${r.stderr.trim()}`);
            continue;
          }
          cwd = r.stdout.trim().split('\n').at(-1);
          console.log(`ok   ${b.file}:${b.line} $ ${c.cmd}`);
          continue;
        }
        if (/&\s*$/.test(c.cmd.trim())) {
          const p = spawn('bash', ['-c', c.cmd.trim().replace(/&\s*$/, '')], { cwd, env, detached: true, stdio: 'ignore' });
          background.push(p);
          await new Promise((r) => setTimeout(r, (conf.backgroundWaitSeconds ?? 3) * 1000));
          console.log(`ok   ${b.file}:${b.line} $ ${c.cmd} (background)`);
          continue;
        }
        const r = spawnSync('bash', ['-o', 'pipefail', '-c', c.cmd], { cwd, env, encoding: 'utf8', timeout });
        const actual = replace(`${r.stdout ?? ''}${r.stderr ?? ''}`).replace(/\n+$/, '').split('\n');
        const expect = c.expect.map(replace);
        const okCode = want === 'nonzero' ? r.status !== 0 && r.status !== null : r.status === want;
        const okOut = expect.length === 0 || matches(expect, actual);
        if (okCode && okOut) {
          console.log(`ok   ${b.file}:${b.line} $ ${c.cmd.split('\n')[0]}`);
          continue;
        }
        failed++;
        console.log(`FAIL ${b.file}:${b.line} $ ${c.cmd}`);
        if (!okCode) console.log(`  exit: want ${want}, got ${r.status ?? r.signal}`);
        if (!okOut) {
          console.log('  --- want');
          for (const l of expect) console.log(`  ${l}`);
          console.log('  --- got');
          for (const l of actual) console.log(`  ${l}`);
        }
      }
    }
  }
} finally {
  for (const p of background) {
    try {
      process.kill(-p.pid, 'SIGTERM');
    } catch {}
  }
}

if (ran === 0) {
  console.error('quickstart-test: no ```console blocks found');
  process.exit(1);
}
console.log(`quickstart-test: ${ran - failed}/${ran} commands passed`);
process.exit(failed ? 1 : 0);
