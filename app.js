/*
 * app.js — Panoyu çizer, tek ekrana sığdırır, üzerine gelinen butonu genişletir;
 * tıklanınca değeri üretir, popup'ta gösterir ve panoya kopyalar.
 */
(function () {
  'use strict';

  const root = document.documentElement;
  const board = document.getElementById('board');
  const dialog = document.getElementById('result');
  const titleEl = document.getElementById('result-title');
  const reEl = document.getElementById('result-re');
  const partsEl = document.getElementById('result-parts');
  const statusEl = document.getElementById('result-status');
  const regenBtn = document.getElementById('btn-regen');
  const copyAllBtn = document.getElementById('btn-copy');
  const closeBtn = document.getElementById('btn-close');

  // Geniş ekran: tek ekrana sığdırma ve hover genişlemesi açık. Dar ekranda sayfa kaydırılır.
  const wide = window.matchMedia('(min-width: 860px)');

  let currentItem = null;
  let currentCopyText = '';
  let runId = 0;

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function normalize(result) {
    if (typeof result === 'string') {
      return { parts: [{ label: null, value: result }], copy: result };
    }
    const parts = result.parts;
    return { parts, copy: result.copy ?? parts.map((p) => p.value).join('\n\n') };
  }

  /** Butonda gösterilecek örnek: çıktının ilk satırı, kısaltılmış. */
  function exampleOf(item) {
    if (item.ex) return item.ex;
    try {
      const text = normalize(item.gen()).copy;
      const first = text.split('\n')[0];
      if (first.length > 32) return first.slice(0, 32) + '…';
      return text.includes('\n') ? first + ' …' : first;
    } catch (_) {
      return '';
    }
  }

  /* ---------------- Pano ---------------- */

  function makeButton(item) {
    const button = el('button', 'gen');
    button.type = 'button';
    button.setAttribute('aria-label', item.title);
    const line1 = el('span', 'l1');
    line1.append(el('span', 'nm', item.short), el('span', 'ex', exampleOf(item)));
    button.append(line1, el('span', 're', item.re));

    button.addEventListener('click', () => run(item));
    button.addEventListener('pointerenter', () => expand(button));
    button.addEventListener('pointerleave', () => {
      if (!button.matches(':focus-visible')) collapse(button);
    });
    button.addEventListener('focus', () => {
      if (button.matches(':focus-visible')) expand(button);
    });
    button.addEventListener('blur', () => collapse(button));
    return button;
  }

  function render() {
    for (const cat of window.SecretGen.CATEGORIES) {
      const section = el('section', 'cat');
      const single = cat.rows.length === 1 && !cat.rows[0].label;
      if (single) section.classList.add('single');

      const head = el('div', 'cat-head');
      head.title = `${cat.name} — ${cat.need}`;
      head.append(el('strong', 'cat-name', cat.name), el('span', 'cat-need', cat.need));

      const rows = el('div', 'cat-rows');
      for (const row of cat.rows) {
        const rowEl = el('div', row.label ? 'row' : 'row no-label');
        if (row.label) rowEl.append(el('div', 'row-label', row.label));
        const buttons = el('div', 'btns');
        for (const item of row.items) buttons.append(makeButton(item));
        rowEl.append(buttons);
        rows.append(rowEl);
      }

      section.append(head, rows);
      board.append(section);
    }
  }

  /* ---------------- Hover genişlemesi ---------------- */

  /*
   * Satırdaki tüm butonlar flex: 1 1 0 olduğundan genişlikler flex-grow ile orantılıdır.
   * Hedef genişlik T için gereken grow: g = T·(n−1) / (A − T)   (A = boşluklar hariç satır genişliği).
   * Hedef: en az %20 büyüme, içerik sığana kadar; en fazla 2,5 kat ve satırın %45'i.
   */
  function expand(button) {
    if (!wide.matches) return;
    const row = button.parentElement;
    const n = row.children.length;
    if (n < 2) return;
    const gap = parseFloat(getComputedStyle(row).columnGap) || 0;
    const available = row.clientWidth - gap * (n - 1);
    const normal = available / n;

    const name = button.querySelector('.nm');
    const example = button.querySelector('.ex');
    const regex = button.querySelector('.re');
    const innerGap = parseFloat(getComputedStyle(button.firstChild).columnGap) || 0;
    const chrome = button.offsetWidth - regex.offsetWidth; // padding + kenarlık
    const content = Math.max(name.scrollWidth + innerGap + example.scrollWidth, regex.scrollWidth) + chrome + 2;

    const target = Math.min(available * 0.45, normal * 2.5, Math.max(normal * 1.2, content));
    const grow = (target * (n - 1)) / (available - target);
    button.style.flexGrow = grow.toFixed(4);
    button.classList.add('expanded');
  }

  function collapse(button) {
    button.style.flexGrow = '';
    button.classList.remove('expanded');
  }

  /* ---------------- Tek ekrana sığdırma ---------------- */

  function fits() {
    return root.scrollHeight <= window.innerHeight && root.scrollWidth <= window.innerWidth;
  }

  function fit() {
    document.querySelectorAll('.gen.expanded').forEach(collapse);
    if (!wide.matches) {
      root.style.removeProperty('--fs');
      return;
    }
    const MIN = 6;
    const MAX = 15;
    root.style.setProperty('--fs', `${MAX}px`);
    if (fits()) return;
    let lo = MIN;
    let hi = MAX;
    for (let i = 0; i < 14; i++) {
      const mid = (lo + hi) / 2;
      root.style.setProperty('--fs', `${mid}px`);
      if (fits()) lo = mid;
      else hi = mid;
    }
    root.style.setProperty('--fs', `${lo}px`);
  }

  let fitFrame = 0;
  function scheduleFit() {
    cancelAnimationFrame(fitFrame);
    fitFrame = requestAnimationFrame(fit);
  }

  /* ---------------- Pano (clipboard) ---------------- */

  function legacyCopy(text) {
    // Modal açıkken dialog dışı inert olduğundan textarea dialog içine eklenir.
    const host = dialog.open ? dialog : document.body;
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '0';
    ta.style.left = '0';
    ta.style.opacity = '0';
    host.append(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch (_) {
      ok = false;
    }
    ta.remove();
    return ok;
  }

  async function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      try {
        await navigator.clipboard.writeText(text);
        return true;
      } catch (_) {
        /* yedek yönteme düş */
      }
    }
    return legacyCopy(text);
  }

  /* ---------------- Popup ---------------- */

  function setStatus(kind, text) {
    statusEl.className = kind;
    statusEl.textContent = text;
  }

  function renderParts(parts) {
    partsEl.replaceChildren();
    for (const part of parts) {
      const wrap = el('section');
      if (part.label !== null || parts.length > 1) {
        const head = el('div', 'part-head');
        const copyBtn = el('button', 'btn small', 'Kopyala');
        copyBtn.type = 'button';
        copyBtn.addEventListener('click', async () => {
          const ok = await copyText(part.value);
          setStatus(ok ? 'ok' : 'err', ok ? `✓ "${part.label}" panoya kopyalandı` : '✗ Kopyalanamadı — metni seçip Ctrl+C ile kopyalayın');
        });
        head.append(el('span', null, part.label ?? ''), copyBtn);
        wrap.append(head);
      }
      wrap.append(el('pre', 'value', part.value));
      partsEl.append(wrap);
    }
  }

  async function run(item) {
    const id = ++runId;
    currentItem = item;
    currentCopyText = '';
    titleEl.textContent = item.title;
    reEl.textContent = item.re;
    regenBtn.disabled = true;
    copyAllBtn.disabled = true;
    partsEl.replaceChildren(el('pre', 'value loading', 'Üretiliyor…'));
    setStatus('', '');
    if (!dialog.open) dialog.showModal();

    let result;
    try {
      result = normalize(await item.gen());
    } catch (err) {
      if (id !== runId) return;
      partsEl.replaceChildren();
      setStatus('err', `✗ Üretilemedi: ${err && err.message ? err.message : err}`);
      regenBtn.disabled = false;
      return;
    }
    if (id !== runId || !dialog.open) return;

    renderParts(result.parts);
    currentCopyText = result.copy;
    regenBtn.disabled = false;
    copyAllBtn.disabled = false;

    const ok = await copyText(result.copy);
    if (id !== runId) return;
    setStatus(
      ok ? 'ok' : 'warn',
      ok ? '✓ Panoya kopyalandı' : '⚠ Otomatik kopyalanamadı — "Tümünü kopyala" butonunu kullanın veya metni seçip Ctrl+C yapın'
    );
  }

  regenBtn.addEventListener('click', () => {
    if (currentItem) run(currentItem);
  });

  copyAllBtn.addEventListener('click', async () => {
    if (!currentCopyText) return;
    const ok = await copyText(currentCopyText);
    setStatus(ok ? 'ok' : 'err', ok ? '✓ Panoya kopyalandı' : '✗ Kopyalanamadı — metni seçip Ctrl+C ile kopyalayın');
  });

  closeBtn.addEventListener('click', () => dialog.close());

  // Arka plana (backdrop) tıklayınca kapat.
  dialog.addEventListener('click', (event) => {
    if (event.target === dialog) dialog.close();
  });

  // Kapanınca üretilen değeri DOM'dan ve bellekteki referanslardan temizle.
  dialog.addEventListener('close', () => {
    runId++;
    currentCopyText = '';
    partsEl.replaceChildren();
    setStatus('', '');
  });

  render();
  fit();
  window.addEventListener('resize', scheduleFit);
  wide.addEventListener('change', scheduleFit);
})();
