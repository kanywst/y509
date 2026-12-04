// Site behaviour shared by every dyokto docs site.
//
// Turns each .dy-tabs block written by scripts/sync-docs.mjs into tabs. The
// choice is kept per group in localStorage, so picking Homebrew once picks it on
// every page and every dyokto site. Without JavaScript every option stays visible.
(() => {
  const KEY = (g) => `dyokto:tab:${g}`;
  const platform = (navigator.userAgentData?.platform || navigator.platform || '').toLowerCase();
  const os = platform.includes('mac') ? /mac|homebrew|brew/i : platform.includes('win') ? /windows|scoop|winget/i : /linux|binary/i;

  for (const box of document.querySelectorAll('.dy-tabs')) {
    const group = box.dataset.group || 'install';
    const panels = [];
    for (const node of [...box.children]) {
      if (node.matches('.dy-tab-label')) {
        const panel = document.createElement('div');
        panel.className = 'dy-tab-panel';
        panel.setAttribute('role', 'tabpanel');
        panels.push({ label: node.textContent.trim(), panel });
        node.replaceWith(panel);
      } else if (panels.length) {
        panels.at(-1).panel.append(node);
      }
    }
    if (panels.length < 2) continue;

    const list = document.createElement('div');
    list.className = 'dy-tablist';
    list.setAttribute('role', 'tablist');
    const buttons = panels.map(({ label, panel }, i) => {
      const id = `dy-${group}-${Math.random().toString(36).slice(2, 8)}-${i}`;
      const b = document.createElement('button');
      b.type = 'button';
      b.textContent = label;
      b.id = `${id}-tab`;
      b.setAttribute('role', 'tab');
      b.setAttribute('aria-controls', id);
      panel.id = id;
      panel.setAttribute('aria-labelledby', b.id);
      list.append(b);
      return b;
    });
    box.prepend(list);
    box.classList.add('dy-tabs-ready');

    const select = (i, save) => {
      buttons.forEach((b, j) => {
        b.setAttribute('aria-selected', String(i === j));
        b.tabIndex = i === j ? 0 : -1;
        panels[j].panel.hidden = i !== j;
      });
      if (save) {
        try {
          localStorage.setItem(KEY(group), panels[i].label);
        } catch {}
        document.dispatchEvent(new CustomEvent('dy-tab', { detail: { group, label: panels[i].label } }));
      }
    };
    let saved = null;
    try {
      saved = localStorage.getItem(KEY(group));
    } catch {}
    const byLabel = (l) => panels.findIndex((p) => p.label === l);
    const start = [byLabel(saved), panels.findIndex((p) => os.test(p.label)), 0].find((i) => i >= 0);
    select(start, false);

    buttons.forEach((b, i) => {
      b.addEventListener('click', () => select(i, true));
      b.addEventListener('keydown', (e) => {
        const n = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
        if (e.key === 'Home' || e.key === 'End' || n) {
          e.preventDefault();
          const next = e.key === 'Home' ? 0 : e.key === 'End' ? buttons.length - 1 : (i + n + buttons.length) % buttons.length;
          buttons[next].focus();
          select(next, true);
        }
      });
    });
    document.addEventListener('dy-tab', (e) => {
      if (e.detail.group !== group) return;
      const i = byLabel(e.detail.label);
      if (i >= 0) select(i, false);
    });
  }
})();

// The copy button of a ```console block copies only the commands: the lines
// after `$ `, with `\` continuations, not the prompt or the output.
(() => {
  for (const pre of document.querySelectorAll('pre[data-language="console"]')) {
    const button = pre.closest('.expressive-code')?.querySelector('.copy button');
    if (!button) continue;
    const lines = (button.dataset.code ?? '').split('\u007f');
    const cmds = [];
    for (let i = 0; i < lines.length; i++) {
      if (!lines[i].startsWith('$ ')) continue;
      cmds.push(lines[i].slice(2));
      while (cmds.at(-1).endsWith('\\') && i + 1 < lines.length) cmds.push(lines[++i]);
    }
    if (cmds.length) button.dataset.code = cmds.join('\u007f');
  }
})();
