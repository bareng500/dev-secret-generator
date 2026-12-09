/*
 * app.js — Panoyu çizer, tek ekrana sığdırır, üzerine gelinen butonu genişletir;
 * tıklanınca değeri üretir, popup'ta gösterir ve panoya kopyalar. Dil: İngilizce (varsayılan) / Türkçe.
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

  /* ---------------- Dil ---------------- */

  const LANGS = ['en', 'tr'];
  const STORAGE_KEY = 'lang';

  const UI = {
    en: {
      pageTitle: 'Password & Token Generator',
      langName: 'English',
      regen: 'Regenerate',
      copyAll: 'Copy all',
      close: 'Close',
      copy: 'Copy',
      generating: 'Generating…',
      copied: '✓ Copied to clipboard',
      copiedPart: (label) => `✓ "${label}" copied to clipboard`,
      copyFailed: '✗ Could not copy — select the text and press Ctrl+C',
      autoCopyFailed: '⚠ Could not copy automatically — use "Copy all" or select the text and press Ctrl+C',
      genFailed: '✗ Could not generate: ',
    },
    tr: {
      pageTitle: 'Şifre & Token Üretici',
      langName: 'Türkçe',
      regen: 'Yeniden üret',
      copyAll: 'Tümünü kopyala',
      close: 'Kapat',
      copy: 'Kopyala',
      generating: 'Üretiliyor…',
      copied: '✓ Panoya kopyalandı',
      copiedPart: (label) => `✓ "${label}" panoya kopyalandı`,
      copyFailed: '✗ Kopyalanamadı — metni seçip Ctrl+C ile kopyalayın',
      autoCopyFailed: '⚠ Otomatik kopyalanamadı — "Tümünü kopyala" butonunu kullanın veya metni seçip Ctrl+C yapın',
      genFailed: '✗ Üretilemedi: ',
    },
  };

  // Küçük bayraklar (satır içi SVG; Windows emoji bayrak göstermediği için).
  const FLAGS = {
    en:
      '<svg viewBox="0 0 60 30" preserveAspectRatio="xMidYMid slice" aria-hidden="true">' +
      '<clipPath id="flag-uk-s"><path d="M0,0 v30 h60 v-30 z"/></clipPath>' +
      '<clipPath id="flag-uk-t"><path d="M30,15 h30 v15 z v15 h-30 z h-30 v-15 z v-15 h30 z"/></clipPath>' +
      '<g clip-path="url(#flag-uk-s)">' +
      '<path d="M0,0 v30 h60 v-30 z" fill="#012169"/>' +
      '<path d="M0,0 L60,30 M60,0 L0,30" stroke="#fff" stroke-width="6"/>' +
      '<path d="M0,0 L60,30 M60,0 L0,30" clip-path="url(#flag-uk-t)" stroke="#C8102E" stroke-width="4"/>' +
      '<path d="M30,0 v30 M0,15 h60" stroke="#fff" stroke-width="10"/>' +
      '<path d="M30,0 v30 M0,15 h60" stroke="#C8102E" stroke-width="6"/>' +
      '</g></svg>',
    tr:
      '<svg viewBox="0 -30000 90000 60000" preserveAspectRatio="xMidYMid slice" aria-hidden="true">' +
      '<path fill="#e30a17" d="m0-30000h90000v60000H0z"/>' +
      '<path fill="#fff" d="m41750 0 13568-4408-8386 11541V-7133l8386 11541zm925 8021a15000 15000 0 1 1 0-16042 12000 12000 0 1 0 0 16042z"/>' +
      '</svg>',
  };

  function readLang() {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (LANGS.includes(saved)) return saved;
    } catch (_) {
      /* depolama kapalı olabilir */
    }
    return 'en';
  }

  let lang = readLang();
  const ui = () => UI[lang];

  /** Metin çözümleyici: düz string veya { en, tr }. */
  function t(value) {
    if (value == null) return '';
    if (typeof value === 'string') return value;
    return value[lang] ?? value.en;
  }

  function setLang(next) {
    if (next === lang || !LANGS.includes(next)) return;
    lang = next;
    try {
      localStorage.setItem(STORAGE_KEY, lang);
    } catch (_) {
      /* yoksay */
    }
    applyStaticTexts();
    render();
    fit();
    const flag = board.querySelector(`.flag[data-lang="${lang}"]`);
    if (flag) flag.focus();
  }

  function applyStaticTexts() {
    root.lang = lang;
    document.title = ui().pageTitle;
    regenBtn.textContent = ui().regen;
    copyAllBtn.textContent = ui().copyAll;
    closeBtn.textContent = ui().close;
  }

  /* ---------------- Yardımcılar ---------------- */

  let currentItem = null;
  let currentCopyText = '';
  let runId = 0;
  const exampleCache = new Map(); // dil değişince örnekler değişmesin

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
    if (exampleCache.has(item.id)) return exampleCache.get(item.id);
    let example = '';
    try {
      const text = normalize(item.gen()).copy;
      const first = text.split('\n')[0];
      if (first.length > 32) example = first.slice(0, 32) + '…';
      else example = text.includes('\n') ? first + ' …' : first;
    } catch (_) {
      example = '';
    }
    exampleCache.set(item.id, example);
    return example;
  }

  /* ---------------- Pano ---------------- */

  function makeLangBar() {
    const bar = el('div', 'lang');
    for (const code of LANGS) {
      const flag = el('button', 'flag');
      flag.type = 'button';
      flag.dataset.lang = code;
      flag.title = UI[code].langName;
      flag.setAttribute('aria-label', UI[code].langName);
      flag.setAttribute('aria-pressed', String(code === lang));
      flag.innerHTML = FLAGS[code]; // sabit SVG; kullanıcı girdisi yok
      flag.addEventListener('click', () => setLang(code));
      bar.append(flag);
    }
    return bar;
  }

  function makeButton(item) {
    const button = el('button', 'gen');
    button.type = 'button';
    button.setAttribute('aria-label', t(item.title));
    const line1 = el('span', 'l1');
    line1.append(el('span', 'nm', t(item.short)), el('span', 'ex', exampleOf(item)));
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
    board.replaceChildren();
    window.SecretGen.CATEGORIES.forEach((cat, index) => {
      const section = el('section', 'cat');
      const single = cat.rows.length === 1 && !cat.rows[0].label;
      if (single) section.classList.add('single');

      const head = el('div', 'cat-head');
      head.title = `${t(cat.name)} — ${t(cat.need)}`;
      // Dil bayrakları yalnızca ilk kategorinin (Şifreler) başlık hücresinde, adın üstünde.
      if (index === 0) head.append(makeLangBar());
      head.append(el('strong', 'cat-name', t(cat.name)), el('span', 'cat-need', t(cat.need)));

      const rows = el('div', 'cat-rows');
      for (const row of cat.rows) {
        const rowEl = el('div', row.label ? 'row' : 'row no-label');
        if (row.label) rowEl.append(el('div', 'row-label', t(row.label)));
        const buttons = el('div', 'btns');
        for (const item of row.items) buttons.append(makeButton(item));
        rowEl.append(buttons);
        rows.append(rowEl);
      }

      section.append(head, rows);
      board.append(section);
    });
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
        const label = t(part.label);
        const head = el('div', 'part-head');
        const copyBtn = el('button', 'btn small', ui().copy);
        copyBtn.type = 'button';
        copyBtn.addEventListener('click', async () => {
          const ok = await copyText(part.value);
          setStatus(ok ? 'ok' : 'err', ok ? ui().copiedPart(label) : ui().copyFailed);
        });
        head.append(el('span', null, label), copyBtn);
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
    titleEl.textContent = t(item.title);
    reEl.textContent = item.re;
    regenBtn.disabled = true;
    copyAllBtn.disabled = true;
    partsEl.replaceChildren(el('pre', 'value loading', ui().generating));
    setStatus('', '');
    if (!dialog.open) dialog.showModal();

    let result;
    try {
      result = normalize(await item.gen());
    } catch (err) {
      if (id !== runId) return;
      partsEl.replaceChildren();
      const message = err && err.i18n ? t(err.i18n) : err && err.message ? err.message : String(err);
      setStatus('err', ui().genFailed + message);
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
    setStatus(ok ? 'ok' : 'warn', ok ? ui().copied : ui().autoCopyFailed);
  }

  regenBtn.addEventListener('click', () => {
    if (currentItem) run(currentItem);
  });

  copyAllBtn.addEventListener('click', async () => {
    if (!currentCopyText) return;
    const ok = await copyText(currentCopyText);
    setStatus(ok ? 'ok' : 'err', ok ? ui().copied : ui().copyFailed);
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

  applyStaticTexts();
  render();
  fit();
  window.addEventListener('resize', scheduleFit);
  wide.addEventListener('change', scheduleFit);
})();
