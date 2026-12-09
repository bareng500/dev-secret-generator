/*
 * app.js — Butonları çizer; tıklanınca değeri üretir, popup'ta gösterir ve panoya kopyalar.
 */
(function () {
  'use strict';

  const grid = document.getElementById('buttons');
  const dialog = document.getElementById('result');
  const titleEl = document.getElementById('result-title');
  const detailEl = document.getElementById('result-detail');
  const partsEl = document.getElementById('result-parts');
  const statusEl = document.getElementById('result-status');
  const regenBtn = document.getElementById('btn-regen');
  const copyAllBtn = document.getElementById('btn-copy');
  const closeBtn = document.getElementById('btn-close');

  let currentItem = null;
  let currentCopyText = '';
  let runId = 0;

  /* ---------------- Butonlar ---------------- */

  function render() {
    const { GROUPS } = window.SecretGen;
    let previousFamily = null;
    for (const group of GROUPS) {
      const section = document.createElement('div');
      section.className = 'group';
      section.dataset.family = group.family;
      if (previousFamily !== null && previousFamily !== group.family) {
        section.classList.add('family-start');
      }
      previousFamily = group.family;

      for (const item of group.items) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'gen';
        button.dataset.id = item.id;
        const title = document.createElement('span');
        title.className = 't';
        title.textContent = item.title;
        const detail = document.createElement('span');
        detail.className = 'd';
        detail.textContent = item.detail;
        button.append(title, detail);
        button.addEventListener('click', () => run(item));
        section.append(button);
      }
      grid.append(section);
    }
  }

  /* ---------------- Pano ---------------- */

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

  function normalize(result) {
    if (typeof result === 'string') {
      return { parts: [{ label: null, value: result }], copy: result };
    }
    const parts = result.parts;
    const copy = result.copy ?? parts.map((p) => p.value).join('\n\n');
    return { parts, copy };
  }

  function renderParts(parts) {
    partsEl.replaceChildren();
    for (const part of parts) {
      const wrap = document.createElement('section');
      if (part.label !== null || parts.length > 1) {
        const head = document.createElement('div');
        head.className = 'part-head';
        const label = document.createElement('span');
        label.textContent = part.label ?? '';
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn small';
        btn.textContent = 'Kopyala';
        btn.addEventListener('click', async () => {
          const ok = await copyText(part.value);
          setStatus(ok ? 'ok' : 'err', ok ? `✓ "${part.label}" panoya kopyalandı` : '✗ Kopyalanamadı — metni seçip Ctrl+C ile kopyalayın');
        });
        head.append(label, btn);
        wrap.append(head);
      }
      const pre = document.createElement('pre');
      pre.className = 'value';
      pre.textContent = part.value;
      wrap.append(pre);
      partsEl.append(wrap);
    }
  }

  function showLoading() {
    const pre = document.createElement('pre');
    pre.className = 'value loading';
    pre.textContent = 'Üretiliyor…';
    partsEl.replaceChildren(pre);
    setStatus('', '');
  }

  async function run(item) {
    const id = ++runId;
    currentItem = item;
    currentCopyText = '';
    titleEl.textContent = item.title;
    detailEl.textContent = item.detail;
    regenBtn.disabled = true;
    copyAllBtn.disabled = true;
    showLoading();
    if (!dialog.open) dialog.showModal();

    let normalized;
    try {
      normalized = normalize(await item.gen());
    } catch (err) {
      if (id !== runId) return;
      partsEl.replaceChildren();
      setStatus('err', `✗ Üretilemedi: ${err && err.message ? err.message : err}`);
      regenBtn.disabled = false;
      return;
    }
    if (id !== runId || !dialog.open) return;

    renderParts(normalized.parts);
    currentCopyText = normalized.copy;
    regenBtn.disabled = false;
    copyAllBtn.disabled = false;

    const ok = await copyText(normalized.copy);
    if (id !== runId) return;
    setStatus(
      ok ? 'ok' : 'warn',
      ok
        ? '✓ Panoya kopyalandı'
        : '⚠ Otomatik kopyalanamadı — "Tümünü kopyala" butonunu kullanın veya metni seçip Ctrl+C yapın'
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
})();
