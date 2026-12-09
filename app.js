/* app.js: antarmuka SigDoc. Semua operasi kripto dipanggil dari crypto-core.js (Web Crypto API). */
(() => {
  'use strict';
  const $ = (s) => document.querySelector(s);
  const $$ = (s) => Array.from(document.querySelectorAll(s));
  const C = window.Core;

  // ---------- util UI ----------
  const SIDE_KEY = 'sigdoc.sidebarTersembunyi';
  function setSidebarHidden(hide) {
    document.body.classList.toggle('side-hidden', hide);
    $('#menu-toggle').setAttribute('aria-expanded', String(!hide));
    try { localStorage.setItem(SIDE_KEY, hide ? '1' : '0'); } catch (e) { /* abaikan */ }
  }
  $('#menu-toggle').addEventListener('click', () => setSidebarHidden(!document.body.classList.contains('side-hidden')));
  try {
    const saved = localStorage.getItem(SIDE_KEY);
    // di layar kecil, menu otomatis diperkecil (hanya ikon) jika belum pernah diatur
    if (saved === '1' || (saved === null && window.matchMedia('(max-width: 760px)').matches)) setSidebarHidden(true);
  } catch (e) { /* abaikan */ }

  function showPanel(id) {
    $$('.panel').forEach((p) => { p.hidden = p.id !== id; });
    $$('.nav button').forEach((b) => b.setAttribute('aria-current', b.dataset.target === id ? 'page' : 'false'));
    window.scrollTo(0, 0);
  }
  $$('.nav button').forEach((b) => b.addEventListener('click', () => showPanel(b.dataset.target)));
  $$('.goto').forEach((b) => b.addEventListener('click', () => showPanel(b.dataset.go)));

  let toastTimer;
  function toast(msg) {
    const t = $('#toast');
    t.textContent = msg; t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { t.hidden = true; }, 3000);
  }
  function showError(id, msg) { const e = $(id); e.textContent = msg; e.hidden = !msg; }
  function download(name, text, type) {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], { type: type || 'application/json' }));
    a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }
  const slug = (s) => (s || 'kunci').trim().toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'kunci';
  const readBytes = async (file) => new Uint8Array(await file.arrayBuffer());
  function el(tag, cls, text) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  }
  function withBusy(btn, fn) {
    return async () => {
      btn.disabled = true;
      try { await fn(); } finally { btn.disabled = false; }
    };
  }

  // ---------- direktori kunci publik (localStorage) ----------
  const DIR_KEY = 'sigdoc.direktori';
  const loadDir = () => { try { return JSON.parse(localStorage.getItem(DIR_KEY) || '[]'); } catch (e) { return []; } };
  const saveDir = (list) => { try { localStorage.setItem(DIR_KEY, JSON.stringify(list)); } catch (e) { toast('Direktori tidak dapat disimpan di browser ini.'); } };

  function renderDir() {
    const list = loadDir();
    const ul = $('#dir-list');
    ul.replaceChildren();
    if (!list.length) {
      const li = el('li'); li.appendChild(el('span', 'empty', 'Kosong'));
      ul.appendChild(li);
    }
    list.forEach((k) => {
      const li = el('li');
      const info = el('div');
      info.appendChild(el('div', 'who', k.name));
      info.appendChild(el('code', '', k.fingerprint));
      const btns = el('div', 'btns');
      const dl = el('button', '', 'Unduh'); dl.type = 'button';
      dl.addEventListener('click', () => download('kunci-publik-' + slug(k.name) + '.json', JSON.stringify(k.publicKey, null, 2)));
      const rm = el('button', '', 'Hapus'); rm.type = 'button';
      rm.addEventListener('click', () => { saveDir(loadDir().filter((x) => x.id !== k.id)); renderDir(); });
      btns.append(dl, rm); li.append(info, btns); ul.appendChild(li);
    });
    const sel = $('#ver-dir');
    sel.replaceChildren();
    if (!list.length) sel.appendChild(new Option('(kosong)', ''));
    list.forEach((k) => sel.appendChild(new Option(k.name + ' (' + k.fingerprint.slice(0, 14) + '...)', k.id)));
  }
  function addToDir(name, publicKey, fingerprint) {
    const list = loadDir().filter((x) => x.id !== fingerprint);
    list.push({ id: fingerprint, name, publicKey, fingerprint, createdAt: new Date().toISOString() });
    saveDir(list); renderDir();
  }

  // ---------- direktori: ekspor / impor ----------
  // localStorage hanya berlaku di satu browser; ekspor/impor memungkinkan direktori dibagikan ke perangkat lain.
  $('#btn-dir-export').addEventListener('click', () => {
    const list = loadDir();
    if (!list.length) return toast('Direktori masih kosong.');
    download('direktori-kunci-publik.json', JSON.stringify({ format: 'sigdoc-public-key-directory/v1', keys: list }, null, 2));
  });
  $('#btn-dir-import').addEventListener('click', async () => {
    const f = $('#dir-import-file').files[0];
    if (!f) return toast('Pilih berkas direktori terlebih dahulu.');
    try {
      let data;
      try { data = JSON.parse(await f.text()); } catch (e) { throw new Error('bukan JSON yang valid'); }
      const items = Array.isArray(data) ? data : data.keys;
      if (!Array.isArray(items)) throw new Error('format direktori tidak dikenali');
      let added = 0;
      for (const item of items) {
        try {
          // validasi ulang setiap kunci dan hitung ulang sidik jarinya, jangan percaya nilai di berkas
          const { publicJwk } = await C.importPublicKey(JSON.stringify(item.publicKey || item));
          const fp = await C.fingerprint(publicJwk);
          const list = loadDir().filter((x) => x.id !== fp);
          list.push({ id: fp, name: String(item.name || 'Tanpa nama'), publicKey: publicJwk, fingerprint: fp, createdAt: item.createdAt || new Date().toISOString() });
          saveDir(list); added++;
        } catch (e) { /* lewati entri yang tidak valid */ }
      }
      renderDir();
      toast(added + ' kunci publik diimpor' + (added < items.length ? ' (' + (items.length - added) + ' dilewati karena tidak valid)' : ''));
    } catch (e) { toast('Gagal mengimpor direktori: ' + e.message); }
  });

  // ---------- Modul 1: pasangan kunci ----------
  let keys = null, keyOwner = '', privDownloaded = false;
  window.addEventListener('beforeunload', (ev) => {
    if (keys && !privDownloaded) { ev.preventDefault(); ev.returnValue = ''; }
  });
  $('#btn-gen').addEventListener('click', withBusy($('#btn-gen'), async () => {
    if (keys && !privDownloaded &&
        !window.confirm('Kunci privat sebelumnya belum diunduh dan akan hilang. Tetap buat pasangan kunci baru?')) return;
    try {
      keys = await C.generateKeyPair();
      privDownloaded = false;
      keyOwner = $('#owner').value.trim() || 'Tanpa nama';
      $('#gen-fp').textContent = await C.fingerprint(keys.publicJwk);
      $('#gen-warn').hidden = false;
      $('#gen-result').hidden = false;
    } catch (e) { toast('Gagal membuat kunci: ' + e.message); }
  }));
  const s = () => slug(keyOwner);
  function markPrivDownloaded() { privDownloaded = true; $('#gen-warn').hidden = true; }
  $('#dl-priv-jwk').addEventListener('click', () => { if (!keys) return; download('kunci-privat-' + s() + '.jwk.json', JSON.stringify(keys.privateJwk, null, 2)); markPrivDownloaded(); });
  $('#dl-priv-pem').addEventListener('click', () => { if (!keys) return; download('kunci-privat-' + s() + '.pem', keys.privatePem, 'text/plain'); markPrivDownloaded(); });
  $('#dl-pub-jwk').addEventListener('click', () => keys && download('kunci-publik-' + s() + '.jwk.json', JSON.stringify(keys.publicJwk, null, 2)));
  $('#dl-pub-pem').addEventListener('click', () => keys && download('kunci-publik-' + s() + '.pem', keys.publicPem, 'text/plain'));
  $('#btn-publish').addEventListener('click', async () => {
    if (!keys) return;
    addToDir(keyOwner, keys.publicJwk, await C.fingerprint(keys.publicJwk));
    toast(keyOwner + ' dipublikasikan');
  });
  $('#btn-import').addEventListener('click', async () => {
    const f = $('#import-pub').files[0];
    if (!f) return toast('Pilih berkas kunci publik terlebih dahulu.');
    try {
      const { publicJwk } = await C.importPublicKey(await f.text());
      const name = $('#import-name').value.trim() || f.name;
      addToDir(name, publicJwk, await C.fingerprint(publicJwk));
      toast(name + ' ditambahkan');
    } catch (e) { toast('Berkas kunci publik tidak valid: ' + e.message); }
  });

  // ---------- Modul 4: panel inspeksi ----------
  const lastInspect = { sign: null, verify: null };
  function block(parent, name, rows) {
    const b = el('div', 'inspect-block');
    b.appendChild(el('div', 'name', name));
    rows.forEach(([label, value]) => {
      b.appendChild(el('div', 'lbl', label));
      b.appendChild(el('code', '', value));
    });
    parent.appendChild(b);
  }
  function renderInspect() {
    [['sign', '#inspect-sign', 'Dari penandatanganan terakhir'], ['verify', '#inspect-verify', 'Dari verifikasi terakhir']].forEach(([k, sel, title]) => {
      const card = $(sel), d = lastInspect[k];
      card.replaceChildren();
      card.hidden = !d;
      if (!d) return;
      card.appendChild(el('h3', '', title));
      block(card, 'Message digest SHA-256 (e)', [['Hex', d.digest.hex], ['Base64', d.digest.b64]]);
      block(card, 'Komponen tanda tangan r', [['Hex', d.r.hex], ['Base64', d.r.b64]]);
      block(card, 'Komponen tanda tangan s', [['Hex', d.s.hex], ['Base64', d.s.b64]]);
      block(card, 'Kunci publik Q (titik kurva P-256)', [['x (hex)', d.Q.x], ['y (hex)', d.Q.y], ['Format uncompressed 04||x||y (hex)', d.Q.point]]);
    });
    $('#inspect-empty').hidden = !!(lastInspect.sign || lastInspect.verify);
  }

  // ---------- Modul 2: penandatanganan ----------
  let lastSigFile = null, lastSigName = 'tanda-tangan.sig.json';
  $('#btn-sign').addEventListener('click', withBusy($('#btn-sign'), async () => {
    showError('#sign-error', ''); $('#sign-result').hidden = true;
    const doc = $('#sign-doc').files[0], keyFile = $('#sign-key').files[0];
    if (!doc) return showError('#sign-error', 'Pilih dokumen yang akan ditandatangani.');
    if (!keyFile) return showError('#sign-error', 'Pilih berkas kunci privat Anda.');
    try {
      const bytes = await readBytes(doc);
      const { key, publicJwk } = await C.importPrivateKey(await keyFile.text());
      const out = await C.signDocument(bytes, key, publicJwk, { fileName: doc.name, signerName: $('#sign-name').value.trim() || 'Tanpa nama' });
      lastSigFile = out.signatureFile; lastSigName = doc.name + '.sig.json';
      lastInspect.sign = out.inspect; renderInspect();
      const dl = $('#sign-summary'); dl.replaceChildren();
      [['Dokumen', doc.name + ' (' + bytes.length + ' byte)'], ['Hash SHA-256', out.inspect.digest.hex], ['Nilai r', out.inspect.r.hex], ['Nilai s', out.inspect.s.hex],
        ['Waktu', out.signatureFile.timestamp], ['Penandatangan', out.signatureFile.signer.name + ' (' + out.signatureFile.signer.fingerprint + ')']].forEach(([a, b]) => {
        dl.appendChild(el('dt', '', a));
        const dd = el('dd'); dd.appendChild(el('code', '', b)); dl.appendChild(dd);
      });
      $('#sign-result').hidden = false;
    } catch (e) { showError('#sign-error', 'Gagal menandatangani: ' + e.message); }
  }));
  $('#dl-sig').addEventListener('click', () => lastSigFile && download(lastSigName, JSON.stringify(lastSigFile, null, 2)));

  // ---------- Modul 3: verifikasi ----------
  // tampilkan hex pembanding; karakter yang berbeda diberi tanda
  function fillDiff(target, a, b) {
    target.replaceChildren();
    for (let i = 0; i < a.length; i++) {
      if (a[i] === b[i]) target.append(a[i]);
      else target.appendChild(el('mark', '', a[i]));
    }
  }
  // memilih sumber kunci otomatis memindahkan radio, agar kunci yang dipakai selalu yang terakhir dipilih
  const pickKeySrc = (v) => { document.querySelector('input[name="keysrc"][value="' + v + '"]').checked = true; };
  $('#ver-pubfile').addEventListener('change', () => { if ($('#ver-pubfile').files.length) pickKeySrc('file'); });
  $('#ver-dir').addEventListener('change', () => pickKeySrc('dir'));

  $('#btn-verify').addEventListener('click', withBusy($('#btn-verify'), async () => {
    showError('#ver-error', ''); $('#ver-result').hidden = true;
    const doc = $('#ver-doc').files[0], sigF = $('#ver-sig').files[0];
    if (!doc) return showError('#ver-error', 'Pilih dokumen yang diterima.');
    if (!sigF) return showError('#ver-error', 'Pilih berkas tanda tangan (.json / .sig).');
    try {
      let sigFile;
      try { sigFile = JSON.parse(await sigF.text()); } catch (e) { throw new Error('Berkas tanda tangan bukan JSON yang valid.'); }

      let pubText;
      if (document.querySelector('input[name="keysrc"]:checked').value === 'dir') {
        const entry = loadDir().find((k) => k.id === $('#ver-dir').value);
        if (!entry) throw new Error('Pilih kunci publik dari direktori, atau pilih opsi unggah berkas.');
        pubText = JSON.stringify(entry.publicKey);
      } else {
        const pf = $('#ver-pubfile').files[0];
        if (!pf) throw new Error('Unggah berkas kunci publik pengirim.');
        pubText = await pf.text();
      }
      const { key, publicJwk } = await C.importPublicKey(pubText);
      const res = await C.verifyDocument(await readBytes(doc), sigFile, key, publicJwk);

      const stamp = $('#stamp');
      stamp.className = 'stamp ' + (res.valid ? 'ok' : 'bad');
      stamp.replaceChildren();
      stamp.append(res.valid ? 'VALID: Dokumen Asli & Utuh'
        : res.signatureOk ? 'TIDAK VALID: Metadata Tanda Tangan Telah Dimodifikasi'
        : 'TIDAK VALID: Dokumen Telah Dimodifikasi / Tanda Tangan Palsu');
      $('#ver-meta').textContent = {
        ok: 'Utuh (waktu, nama dokumen, dan penandatangan ikut ditandatangani)',
        bad: 'DIUBAH setelah ditandatangani, atau tidak cocok dengan kunci publik ini',
        missing: 'Tidak dilindungi (berkas tanda tangan versi lama)',
      }[res.metadataStatus];
      $('#ver-time').textContent = sigFile.timestamp || '(tidak ada)';
      fillDiff($('#h-expected'), res.expectedHex, res.digestHex);
      fillDiff($('#h-actual'), res.digestHex, res.expectedHex);
      $('#ver-reason').textContent = res.reason;
      const signer = sigFile.signer || {};
      $('#ver-signer').textContent = (signer.name || '(tanpa nama)') + (signer.fingerprint ? ' (' + signer.fingerprint + ')' : '');
      $('#ver-keycheck').textContent = (await C.fingerprint(publicJwk)) + (res.keyMatchesEmbedded
        ? ': sama dengan kunci penandatangan di berkas tanda tangan'
        : ': BERBEDA dari kunci penandatangan di berkas tanda tangan');
      $('#h-verdict').textContent = res.hashMatches ? 'Sama (256 dari 256 bit)' : 'Berbeda (' + res.bitsDifferent + ' dari 256 bit berubah)';
      lastInspect.verify = res.inspect; renderInspect();
      $('#ver-result').hidden = false;
    } catch (e) { showError('#ver-error', e.message); }
  }));

  // ---------- mulai ----------
  if (!window.crypto || !window.crypto.subtle) {
    document.querySelector('.main').prepend(Object.assign(el('div', 'msg error'), {
      textContent: 'Web Crypto API tidak tersedia. Buka aplikasi lewat https:// atau http://localhost (bukan alamat IP biasa).',
    }));
  }
  renderDir(); renderInspect();
})();
