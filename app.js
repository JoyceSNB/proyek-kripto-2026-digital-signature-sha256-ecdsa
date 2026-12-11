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

  // notifikasi mengambang. type: 'success' | 'error' | 'warn' | 'info'
  let toastTimer;
  const TOAST_ICON = { success: '\u2713', error: '\u2715', warn: '!', info: 'i' };
  function hideToast() { clearTimeout(toastTimer); $('#toast').classList.remove('show'); }
  function toast(msg, type) {
    type = TOAST_ICON[type] ? type : 'info';
    const t = $('#toast');
    const dur = type === 'error' ? 5000 : 3500;
    t.className = 'toast ' + type;
    const ico = el('span', 't-ico', TOAST_ICON[type]); ico.setAttribute('aria-hidden', 'true');
    t.replaceChildren(ico, el('span', 't-msg', msg));
    void t.offsetWidth; // mulai ulang animasi masuk
    t.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(hideToast, dur);
  }
  $('#toast').addEventListener('click', hideToast);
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
  const saveDir = (list) => { try { localStorage.setItem(DIR_KEY, JSON.stringify(list)); } catch (e) { toast('Direktori tidak dapat disimpan di browser ini.', 'error'); } };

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
  // sidik jari kini 256 bit penuh: hitung ulang entri lama (128 bit) dan buang duplikat kunci yang sama
  async function migrateDir() {
    const list = loadDir();
    if (!list.length) return;
    const out = [];
    for (const k of list) {
      try {
        const { publicJwk } = await C.importPublicKey(JSON.stringify(k.publicKey));
        const fp = await C.fingerprint(publicJwk);
        if (!out.some((x) => x.id === fp)) out.push({ ...k, id: fp, fingerprint: fp, publicKey: publicJwk });
      } catch (e) { out.push(k); }
    }
    if (JSON.stringify(out) !== JSON.stringify(list)) saveDir(out);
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
    if (!list.length) return toast('Direktori masih kosong.', 'warn');
    download('direktori-kunci-publik.json', JSON.stringify({ format: 'sigdoc-public-key-directory/v1', keys: list }, null, 2));
  });
  $('#btn-dir-import').addEventListener('click', async () => {
    const f = $('#dir-import-file').files[0];
    if (!f) return toast('Pilih berkas direktori terlebih dahulu.', 'warn');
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
      toast(added + ' kunci publik diimpor' + (added < items.length ? ' (' + (items.length - added) + ' dilewati karena tidak valid)' : ''),
        added === items.length ? 'success' : added ? 'warn' : 'error');
    } catch (e) { toast('Gagal mengimpor direktori: ' + e.message, 'error'); }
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
    } catch (e) { toast('Gagal membuat kunci: ' + e.message, 'error'); }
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
    toast(keyOwner + ' dipublikasikan ke direktori', 'success');
  });
  $('#btn-import').addEventListener('click', async () => {
    const f = $('#import-pub').files[0];
    if (!f) return toast('Pilih berkas kunci publik terlebih dahulu.', 'warn');
    try {
      const { publicJwk } = await C.importPublicKey(await f.text());
      const name = $('#import-name').value.trim() || f.name;
      addToDir(name, publicJwk, await C.fingerprint(publicJwk));
      toast(name + ' ditambahkan ke direktori', 'success');
    } catch (e) { toast('Berkas kunci publik tidak valid: ' + e.message, 'error'); }
  });

  // ---------- Modul 4: panel inspeksi + riwayat ----------
  // Setiap penandatanganan dan verifikasi (VALID maupun TIDAK VALID) dicatat di riwayat.
  // Satu entri dicentang = rinciannya; dua entri dicentang = dibandingkan, digit yang berbeda ditandai.
  // Riwayat hanya berisi nilai publik (e, r, s, Q), tidak pernah kunci privat.
  const HIST_KEY = 'sigdoc.riwayatInspeksi', HIST_MAX = 20;
  const STATUS_LABEL = { sign: 'TANDA TANGAN', valid: 'VALID', invalid: 'TIDAK VALID' };
  const KIND_LABEL = { sign: 'Tanda tangan', verify: 'Verifikasi' };
  let history = (() => { try { const v = JSON.parse(localStorage.getItem(HIST_KEY) || '[]'); return Array.isArray(v) ? v : []; } catch (e) { return []; } })();
  let selected = history.length ? [history[0].id] : [];
  const saveHist = () => { try { localStorage.setItem(HIST_KEY, JSON.stringify(history)); } catch (e) { /* abaikan */ } };
  const fmtTime = (iso) => { try { return new Date(iso).toLocaleString('id-ID', { dateStyle: 'medium', timeStyle: 'medium' }); } catch (e) { return iso; } };
  const entryTitle = (h) => '#' + h.no + ' ' + KIND_LABEL[h.kind] + ': ' + h.docName;

  function addHistory(entry) {
    entry.id = C.bytesToHex(crypto.getRandomValues(new Uint8Array(8)));
    entry.no = (history.length ? history[0].no : 0) + 1;
    entry.time = new Date().toISOString();
    history.unshift(entry);
    history = history.slice(0, HIST_MAX);
    selected = [entry.id];
    saveHist(); renderInspect();
  }
  function toggleSelected(id, on) {
    selected = selected.filter((x) => x !== id);
    if (on) selected.push(id);
    if (selected.length > 2) selected = selected.slice(-2); // paling banyak dua entri, yang terlama dilepas
    renderInspect();
  }
  $('#hist-clear').addEventListener('click', () => {
    if (!window.confirm('Hapus seluruh riwayat inspeksi?')) return;
    history = []; selected = []; saveHist(); renderInspect();
  });

  function block(parent, name, rows) {
    const b = el('div', 'inspect-block');
    b.appendChild(el('div', 'name', name));
    rows.forEach(([label, value]) => {
      b.appendChild(el('div', 'lbl', label));
      b.appendChild(el('code', '', value));
    });
    parent.appendChild(b);
  }
  function entryMeta(h) {
    const p = el('p', 'hist-meta');
    p.append(el('span', 'badge ' + h.status, STATUS_LABEL[h.status]), ' ' + fmtTime(h.time) + ' · kunci ' + h.keyFp);
    return p;
  }

  function showSingle(box, h) {
    const d = h.data;
    box.appendChild(el('h3', '', entryTitle(h)));
    box.appendChild(entryMeta(h));
    if (h.kind === 'verify') {
      block(box, "Message digest SHA-256 yang dihitung ulang (e′)", [['Hex', d.digest.hex], ['Base64', d.digest.b64]]);
      block(box, 'Message digest pada berkas tanda tangan (e saat ditandatangani)', [['Hex', h.expectedHex]]);
    } else {
      block(box, 'Message digest SHA-256 (e)', [['Hex', d.digest.hex], ['Base64', d.digest.b64]]);
    }
    block(box, 'Komponen tanda tangan r', [['Hex', d.r.hex], ['Base64', d.r.b64]]);
    block(box, 'Komponen tanda tangan s', [['Hex', d.s.hex], ['Base64', d.s.b64]]);
    block(box, 'Kunci publik Q (titik kurva P-256)', [['x (hex)', d.Q.x], ['y (hex)', d.Q.y], ['Format uncompressed 04||x||y (hex)', d.Q.point]]);
  }

  function showCompare(box, a, b) {
    box.appendChild(el('h3', '', 'Perbandingan #' + a.no + ' dan #' + b.no));
    const head = el('div', 'cmp-head');
    [['A', a], ['B', b]].forEach(([tag, h]) => {
      const side = el('div', 'cmp-side');
      const t = el('div', 'cmp-title'); t.append(el('span', 'tag', tag), entryTitle(h));
      side.append(t, entryMeta(h));
      head.appendChild(side);
    });
    box.appendChild(head);

    const fields = [
      ['Message digest SHA-256 (e / e′)', (h) => h.data.digest.hex],
      ['Komponen tanda tangan r', (h) => h.data.r.hex],
      ['Komponen tanda tangan s', (h) => h.data.s.hex],
      ['Kunci publik Q (04||x||y)', (h) => h.data.Q.point],
    ];
    const differ = [];
    const rows = fields.map(([name, get]) => {
      const va = get(a), vb = get(b), bits = C.bitDifference(va, vb), total = (va.length / 2) * 8;
      if (bits) differ.push(name.split(' (')[0]);
      const row = el('div', 'cmp-row');
      const n = el('div', 'name');
      n.append(name, el('span', 'badge ' + (bits ? 'diff' : 'same'), bits ? 'berbeda: ' + bits + ' dari ' + total + ' bit' : 'sama'));
      row.appendChild(n);
      [['A', va, vb], ['B', vb, va]].forEach(([tag, x, y]) => {
        const line = el('div', 'cmp-line'); const code = el('code');
        fillDiff(code, x, y);
        line.append(el('span', 'lbl', tag), code);
        row.appendChild(line);
      });
      return row;
    });
    const sum = el('p', 'summary', differ.length ? 'Yang berbeda: ' + differ.join(', ') + '.' : 'Semua nilai sama.');
    box.appendChild(sum);
    if (differ.some((x) => x.startsWith('Komponen')) && a.kind === 'sign' && b.kind === 'sign') {
      box.appendChild(el('p', 'hint', 'Catatan: (r, s) dari dua penandatanganan selalu berbeda walaupun dokumen dan kuncinya sama, karena nonce k dibangkitkan acak setiap kali.'));
    }
    rows.forEach((r) => box.appendChild(r));
  }

  function renderInspect() {
    selected = selected.filter((id) => history.some((h) => h.id === id));
    $('#inspect-empty').hidden = history.length > 0;
    $('#hist-card').hidden = !history.length;
    const ul = $('#hist-list'); ul.replaceChildren();
    history.forEach((h) => {
      const on = selected.includes(h.id);
      const li = el('li', on ? 'sel' : '');
      const lab = el('label');
      const cb = el('input'); cb.type = 'checkbox'; cb.checked = on;
      cb.setAttribute('aria-label', 'Pilih ' + entryTitle(h));
      cb.addEventListener('change', () => toggleSelected(h.id, cb.checked));
      lab.append(cb, el('span', 'badge ' + h.status, STATUS_LABEL[h.status]), el('span', 'hdoc', entryTitle(h)), el('span', 'htime', fmtTime(h.time)));
      li.appendChild(lab); ul.appendChild(li);
    });
    $('#hist-hint').textContent = selected.length === 2
      ? 'Dua entri dipilih: nilainya dibandingkan di bawah.'
      : 'Centang satu entri untuk melihat rinciannya, atau dua entri untuk membandingkan (misalnya VALID dan TIDAK VALID).';
    const box = $('#inspect-detail'); box.replaceChildren();
    const items = history.filter((h) => selected.includes(h.id)).sort((x, y) => x.no - y.no);
    box.hidden = !items.length;
    if (items.length === 1) showSingle(box, items[0]);
    else if (items.length === 2) showCompare(box, items[0], items[1]);
  }

  // ---------- Modul 2: penandatanganan ----------
  let lastSigFile = null, lastSigName = 'tanda-tangan.sig.json';
  $('#btn-sign').addEventListener('click', withBusy($('#btn-sign'), async () => {
    $('#sign-result').hidden = true;
    const doc = $('#sign-doc').files[0], keyFile = $('#sign-key').files[0];
    if (!doc) return toast('Pilih dokumen yang akan ditandatangani.', 'warn');
    if (!keyFile) return toast('Pilih berkas kunci privat Anda.', 'warn');
    try {
      const bytes = await readBytes(doc);
      const { key, publicJwk } = await C.importPrivateKey(await keyFile.text());
      const out = await C.signDocument(bytes, key, publicJwk, { fileName: doc.name, signerName: $('#sign-name').value.trim() || 'Tanpa nama' });
      lastSigFile = out.signatureFile; lastSigName = doc.name + '.sig.json';
      addHistory({ kind: 'sign', status: 'sign', docName: doc.name, keyFp: out.signatureFile.signer.fingerprint, data: out.inspect });
      const dl = $('#sign-summary'); dl.replaceChildren();
      [['Dokumen', doc.name + ' (' + bytes.length + ' byte)'], ['Hash SHA-256', out.inspect.digest.hex], ['Nilai r', out.inspect.r.hex], ['Nilai s', out.inspect.s.hex],
        ['Waktu', out.signatureFile.timestamp], ['Penandatangan', out.signatureFile.signer.name + ' (' + out.signatureFile.signer.fingerprint + ')']].forEach(([a, b]) => {
        dl.appendChild(el('dt', '', a));
        const dd = el('dd'); dd.appendChild(el('code', '', b)); dl.appendChild(dd);
      });
      $('#sign-result').hidden = false;
    } catch (e) { toast('Gagal menandatangani: ' + e.message, 'error'); }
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
    $('#ver-result').hidden = true;
    const doc = $('#ver-doc').files[0], sigF = $('#ver-sig').files[0];
    if (!doc) return toast('Pilih dokumen yang diterima.', 'warn');
    if (!sigF) return toast('Pilih berkas tanda tangan (.json / .sig).', 'warn');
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
      const HEADLINE = {
        signature: 'TIDAK VALID: Dokumen Telah Dimodifikasi / Tanda Tangan Palsu',
        record: 'TIDAK VALID: Data Dokumen pada Berkas Tanda Tangan Tidak Sesuai',
        metadata: 'TIDAK VALID: Metadata Tanda Tangan Dimodifikasi atau Hilang',
        fingerprint: 'TIDAK VALID: Identitas Penandatangan Tidak Konsisten',
        identity: 'TIDAK VALID: Identitas Penandatangan Tidak Konsisten',
      };
      stamp.append(res.valid ? 'VALID: Dokumen Asli & Utuh' : HEADLINE[res.failure]);
      $('#ver-meta').textContent = {
        ok: 'Utuh (waktu, nama dokumen, dan penandatangan ikut ditandatangani)',
        // jika tanda tangan dokumen cocok dengan kunci ini, kuncinya benar sehingga metadata yang gagal berarti diubah;
        // jika tidak, metadata hanya tidak bisa diverifikasi karena kunci yang dipilih bukan milik penandatangan
        bad: res.signatureOk
          ? 'DIUBAH setelah ditandatangani (tidak cocok dengan tanda tangan metadata)'
          : 'Tidak dapat diverifikasi dengan kunci publik ini',
        missing: 'HILANG: format v2 mewajibkan tanda tangan metadata (kemungkinan berkas dimodifikasi)',
      }[res.metadataStatus];
      $('#ver-time').textContent = sigFile.timestamp || '(tidak ada)';
      fillDiff($('#h-expected'), res.expectedHex, res.digestHex);
      fillDiff($('#h-actual'), res.digestHex, res.expectedHex);
      $('#ver-reason').textContent = res.reason;
      const signer = sigFile.signer || {};
      $('#ver-signer').textContent = (signer.name || '(tanpa nama)') + ' (' + res.embeddedFingerprint + ')' +
        (res.fingerprintOk ? '' : ' [PERINGATAN: sidik jari yang tertulis di berkas tidak sesuai kuncinya]');
      $('#ver-keycheck').textContent = (await C.fingerprint(publicJwk)) + (res.keyMatchesEmbedded
        ? ': sama dengan kunci penandatangan di berkas tanda tangan'
        : ': BERBEDA dari kunci penandatangan di berkas tanda tangan');
      $('#h-verdict').textContent = res.hashMatches ? 'Sama (256 dari 256 bit)' : 'Berbeda (' + res.bitsDifferent + ' dari 256 bit berubah)';
      addHistory({ kind: 'verify', status: res.valid ? 'valid' : 'invalid', docName: doc.name, keyFp: await C.fingerprint(publicJwk),
        data: res.inspect, expectedHex: res.expectedHex });
      $('#ver-result').hidden = false;
    } catch (e) { toast(e.message, /^(Pilih|Unggah)/.test(e.message) ? 'warn' : 'error'); }
  }));

  // ---------- mulai ----------
  if (!window.crypto || !window.crypto.subtle) {
    document.querySelector('.main').prepend(Object.assign(el('div', 'msg error'), {
      textContent: 'Web Crypto API tidak tersedia. Buka aplikasi lewat https:// atau http://localhost (bukan alamat IP biasa).',
    }));
  }
  renderDir(); renderInspect();
  migrateDir().then(renderDir, renderDir);
})();