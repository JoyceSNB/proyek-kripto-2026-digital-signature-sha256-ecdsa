/*
 * crypto-core.js
 * Logika kriptografi SigDoc: SHA-256 + ECDSA (NIST P-256) memakai Web Crypto API.
 * Tidak ada implementasi kripto buatan sendiri: hash, pembangkitan kunci, nonce (k),
 * penandatanganan, dan verifikasi semuanya dikerjakan crypto.subtle (pustaka teruji).
 * File yang sama dipakai di browser (window.Core) dan di Node.js (untuk test otomatis).
 */
(function () {
  'use strict';

  const ALG = { name: 'ECDSA', namedCurve: 'P-256' };   // pembangkitan / impor kunci
  const SIGN = { name: 'ECDSA', hash: 'SHA-256' };       // sign / verify
  const subtle = () => globalThis.crypto.subtle;

  // ---------- format berkas tanda tangan ----------
  const FORMAT = 'sigdoc-detached-signature/v2';
  const ENCODING = 'IEEE-P1363 (r||s)';
  const META_COVERS = 'document.name, document.size, document.sha256, timestamp, signer.name, signer.publicKey';
  const ISO_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;
  const B64U32 = /^[A-Za-z0-9_-]{43}$/;   // koordinat 32 byte dalam base64url
  const isObj = (o) => o !== null && typeof o === 'object' && !Array.isArray(o);
  const isHex64 = (v) => typeof v === 'string' && /^[0-9a-f]{64}$/i.test(v);

  // ---------- util encoding ----------
  const bytesToHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
  const hexToBytes = (h) => {
    if (!/^([0-9a-f]{2})*$/i.test(h)) throw new Error('Nilai hex tidak valid.');
    const out = new Uint8Array(h.length / 2);
    for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
    return out;
  };
  const bytesToB64 = (b) => { let s = ''; for (const x of b) s += String.fromCharCode(x); return btoa(s); };
  const b64ToBytes = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const b64uToBytes = (s) => {
    s = s.replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    return b64ToBytes(s);
  };
  const toPem = (bytes, label) =>
    `-----BEGIN ${label}-----\n${bytesToB64(bytes).match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;
  const fromPem = (text) => {
    const m = text.match(/-----BEGIN ([A-Z ]+)-----([\s\S]+?)-----END \1-----/);
    return m ? { label: m[1], bytes: b64ToBytes(m[2].replace(/\s+/g, '')) } : null;
  };

  // beda bit antara dua hex string (untuk menunjukkan avalanche effect)
  function bitDifference(hexA, hexB) {
    const a = hexToBytes(hexA), b = hexToBytes(hexB);
    let n = 0;
    for (let i = 0; i < Math.min(a.length, b.length); i++) {
      let x = a[i] ^ b[i];
      while (x) { n += x & 1; x >>= 1; }
    }
    return n;
  }

  // ---------- hash ----------
  async function sha256(bytes) {
    return new Uint8Array(await subtle().digest('SHA-256', bytes));
  }

  // ---------- kunci ----------
  const cleanPublicJwk = (j) => ({ kty: 'EC', crv: 'P-256', x: j.x, y: j.y });
  // Q = titik kurva format uncompressed: 04 || x || y (65 byte)
  const publicPoint = (jwk) =>
    '04' + bytesToHex(b64uToBytes(jwk.x)) + bytesToHex(b64uToBytes(jwk.y));

  // Sidik jari = SHA-256 dari titik Q (04||x||y), ditampilkan penuh 256 bit (64 hex, per 4 karakter).
  // Selalu dihitung ulang dari kunci publik; nilai yang tertulis di berkas tanda tangan tidak dipercaya.
  async function fingerprint(publicJwk) {
    const h = bytesToHex(await sha256(hexToBytes(publicPoint(publicJwk))));
    return h.match(/.{4}/g).join(':');
  }

  async function generateKeyPair() {
    // nonce k TIDAK dibuat di sini; k dibangkitkan internal oleh crypto.subtle.sign setiap kali menandatangani
    const kp = await subtle().generateKey(ALG, true, ['sign', 'verify']);
    const privateJwk = await subtle().exportKey('jwk', kp.privateKey);
    const publicJwk = cleanPublicJwk(await subtle().exportKey('jwk', kp.publicKey));
    const privatePem = toPem(new Uint8Array(await subtle().exportKey('pkcs8', kp.privateKey)), 'PRIVATE KEY');
    const publicPem = toPem(new Uint8Array(await subtle().exportKey('spki', kp.publicKey)), 'PUBLIC KEY');
    return { privateJwk, publicJwk, privatePem, publicPem };
  }

  // Kunci yang dipakai menandatangani diimpor NON-extractable: CryptoKey-nya tidak bisa diekspor lagi lewat
  // Web Crypto API. Bagian publik (x, y) diambil dari impor sementara yang extractable, lalu dibuang.
  async function importPrivateKey(text) {
    text = text.trim();
    let format, data, dataFinal;
    if (text.startsWith('{')) {
      const j = JSON.parse(text);
      if (!j.d) throw new Error('Berkas ini bukan kunci privat (tidak ada nilai d). Pilih berkas kunci privat.');
      const base = { kty: 'EC', crv: j.crv, x: j.x, y: j.y, d: j.d, key_ops: ['sign'] };
      format = 'jwk'; data = { ...base, ext: true }; dataFinal = { ...base, ext: false };
    } else {
      const pem = fromPem(text);
      if (!pem || pem.label !== 'PRIVATE KEY') throw new Error('Format kunci privat tidak dikenali. Gunakan JWK (.json) atau PEM (PRIVATE KEY).');
      format = 'pkcs8'; data = dataFinal = pem.bytes;
    }
    const temp = await subtle().importKey(format, data, ALG, true, ['sign']);      // hanya untuk membaca x, y
    const publicJwk = cleanPublicJwk(await subtle().exportKey('jwk', temp));
    const key = await subtle().importKey(format, dataFinal, ALG, false, ['sign']);  // kunci penandatangan
    return { key, publicJwk };
  }

  async function importPublicKey(text) {
    text = text.trim();
    let key, jwk;
    if (text.startsWith('{')) {
      const j = JSON.parse(text);
      const k = j.publicKey || j; // boleh JWK langsung atau objek { publicKey: JWK }
      jwk = { kty: 'EC', crv: k.crv, x: k.x, y: k.y, ext: true, key_ops: ['verify'] };
      key = await subtle().importKey('jwk', jwk, ALG, true, ['verify']);
    } else {
      const pem = fromPem(text);
      if (!pem || pem.label !== 'PUBLIC KEY') throw new Error('Format kunci publik tidak dikenali. Gunakan JWK (.json) atau PEM (PUBLIC KEY).');
      key = await subtle().importKey('spki', pem.bytes, ALG, true, ['verify']);
      jwk = await subtle().exportKey('jwk', key);
    }
    return { key, publicJwk: cleanPublicJwk(jwk) };
  }

  // ---------- inspeksi ----------
  function buildInspect(digest, rBytes, sBytes, publicJwk) {
    return {
      digest: { hex: bytesToHex(digest), b64: bytesToB64(digest) },
      r: { hex: bytesToHex(rBytes), b64: bytesToB64(rBytes) },
      s: { hex: bytesToHex(sBytes), b64: bytesToB64(sBytes) },
      Q: {
        x: bytesToHex(b64uToBytes(publicJwk.x)),
        y: bytesToHex(b64uToBytes(publicJwk.y)),
        point: publicPoint(publicJwk),
      },
    };
  }

  // ---------- metadata yang ikut ditandatangani ----------
  // Tanda tangan utama hanya menutupi isi dokumen. Agar timestamp, nama dokumen, dan identitas
  // penandatangan tidak bisa diubah pihak lain, metadata ini ditandatangani terpisah
  // (metadataSignature) dalam bentuk teks kanonik dengan urutan field yang tetap.
  function canonicalMetadata(f) {
    return JSON.stringify([
      'sigdoc-metadata/v1',
      f.document.name, f.document.size, f.document.sha256.toLowerCase(),
      f.timestamp,
      f.signer.name, f.signer.publicKey.x, f.signer.publicKey.y,
    ]);
  }
  const textBytes = (s) => new TextEncoder().encode(s);

  // ---------- tanda tangan ----------
  async function signDocument(fileBytes, privateKey, publicJwk, meta) {
    const digest = await sha256(fileBytes);
    // crypto.subtle.sign: hash SHA-256 -> ECDSA dengan nonce k acak internal -> keluaran IEEE P1363 (r || s, 64 byte)
    const sig = new Uint8Array(await subtle().sign(SIGN, privateKey, fileBytes));
    const r = sig.slice(0, 32), s = sig.slice(32, 64);
    const signatureFile = {
      format: FORMAT,
      algorithm: 'ECDSA',
      curve: 'P-256',
      hash: 'SHA-256',
      signatureEncoding: ENCODING,
      document: { name: meta.fileName, size: fileBytes.length, sha256: bytesToHex(digest) },
      signature: { r: bytesToHex(r), s: bytesToHex(s), base64: bytesToB64(sig) },
      timestamp: new Date().toISOString(),
      signer: { name: meta.signerName, publicKey: publicJwk, fingerprint: await fingerprint(publicJwk) },
    };
    const metaSig = new Uint8Array(await subtle().sign(SIGN, privateKey, textBytes(canonicalMetadata(signatureFile))));
    signatureFile.metadataSignature = {
      covers: META_COVERS,
      r: bytesToHex(metaSig.slice(0, 32)), s: bytesToHex(metaSig.slice(32, 64)),
    };
    return { signatureFile, inspect: buildInspect(digest, r, s, publicJwk) };
  }

  // ---------- verifikasi ----------
  // Kebijakan: berkas tanda tangan HARUS berformat persis FORMAT (v2). Tidak ada jalur "versi lama".
  //  - Kesalahan bentuk/konsistensi berkas (format asing, field wajib hilang, base64 != r||s, dst.)
  //    -> ditolak dengan Error oleh checkSignatureFile().
  //  - Pemeriksaan isi (tanda tangan, hash, ukuran, metadata, sidik jari, kunci) -> dikembalikan sebagai
  //    status terpisah, dan SEMUA harus lolos agar valid = true.
  function checkSignatureFile(f) {
    const bad = (msg) => { throw new Error('Berkas tanda tangan ditolak: ' + msg); };
    if (!isObj(f)) bad('isinya bukan objek JSON SigDoc.');
    if (f.format !== FORMAT) bad('format "' + String(f.format) + '" tidak dikenali (hanya ' + FORMAT + ').');
    if (f.algorithm !== 'ECDSA' || f.curve !== 'P-256' || f.hash !== 'SHA-256') bad('algoritma harus ECDSA, kurva P-256, dan hash SHA-256.');
    if (f.signatureEncoding !== ENCODING) bad('signatureEncoding harus "' + ENCODING + '".');

    if (!isObj(f.signature) || !isHex64(f.signature.r) || !isHex64(f.signature.s)) bad('nilai tanda tangan (r, s) tidak lengkap atau bukan hex 256-bit.');
    if (f.signature.base64 !== bytesToB64(hexToBytes(f.signature.r + f.signature.s))) bad('signature.base64 tidak sama dengan gabungan r || s.');

    if (!isObj(f.document) || typeof f.document.name !== 'string' || !isHex64(f.document.sha256) ||
        !Number.isSafeInteger(f.document.size) || f.document.size < 0) bad('data dokumen (name, size, sha256) tidak lengkap atau tidak valid.');

    if (typeof f.timestamp !== 'string' || !ISO_TIME.test(f.timestamp) || Number.isNaN(Date.parse(f.timestamp))) bad('timestamp tidak ada atau bukan format ISO 8601 UTC.');

    const sg = f.signer;
    if (!isObj(sg) || typeof sg.name !== 'string' || typeof sg.fingerprint !== 'string') bad('data penandatangan (name, fingerprint) tidak lengkap.');
    const k = sg.publicKey;
    if (!isObj(k) || k.kty !== 'EC' || k.crv !== 'P-256' || !B64U32.test(k.x) || !B64U32.test(k.y)) bad('kunci publik penandatangan bukan JWK EC P-256 yang valid.');

    // metadataSignature BOLEH tidak ada di sini (dilaporkan 'missing' dan menggagalkan verifikasi), tetapi bila ada harus berbentuk benar
    if (f.metadataSignature !== undefined && (!isObj(f.metadataSignature) || f.metadataSignature.covers !== META_COVERS)) bad('metadataSignature tidak berbentuk benar.');
  }

  async function verifyDocument(fileBytes, signatureFile, publicKey, publicJwk) {
    checkSignatureFile(signatureFile);
    const digest = await sha256(fileBytes);
    const digestHex = bytesToHex(digest);
    const expectedHex = signatureFile.document.sha256.toLowerCase();
    const sig = hexToBytes(signatureFile.signature.r + signatureFile.signature.s);

    // 1. tanda tangan ECDSA atas isi dokumen (hash dihitung ulang dari berkas yang diterima)
    let signatureOk = false;
    try { signatureOk = await subtle().verify(SIGN, publicKey, sig, fileBytes); } catch (e) { signatureOk = false; }

    // 2. hash dan ukuran yang tercatat harus sama dengan dokumen yang benar-benar diperiksa
    const hashMatches = digestHex === expectedHex;
    const sizeMatches = signatureFile.document.size === fileBytes.length;

    // 3. tanda tangan metadata: 'ok' | 'bad' | 'missing' (v2 WAJIB punya; 'missing' = dugaan downgrade, tidak pernah valid)
    let metadataStatus = 'missing';
    const ms = signatureFile.metadataSignature;
    if (ms !== undefined) {
      metadataStatus = 'bad';
      try {
        if (isHex64(ms.r) && isHex64(ms.s) &&
            await subtle().verify(SIGN, publicKey, hexToBytes(ms.r + ms.s), textBytes(canonicalMetadata(signatureFile)))) {
          metadataStatus = 'ok';
        }
      } catch (e) { metadataStatus = 'bad'; }
    }

    // 4. identitas: sidik jari dihitung ulang dari kunci publik di berkas (bukan dipercaya dari field),
    //    dan kunci itu harus sama dengan kunci publik yang dipilih untuk verifikasi
    const embedded = signatureFile.signer.publicKey;
    const embeddedFingerprint = await fingerprint(embedded);
    const recorded = signatureFile.signer.fingerprint.replace(/:/g, '').toLowerCase();
    // berkas buatan versi sebelumnya mencatat 128 bit pertama (32 hex); keduanya diterima asal cocok awalan hasil hitung ulang
    const fingerprintOk = (recorded.length === 64 || recorded.length === 32) && embeddedFingerprint.replace(/:/g, '').startsWith(recorded);
    const keyMatchesEmbedded = publicPoint(embedded) === publicPoint(publicJwk);

    const valid = signatureOk && hashMatches && sizeMatches && metadataStatus === 'ok' && fingerprintOk && keyMatchesEmbedded;

    // alasan ditentukan dari kombinasi SEMUA pemeriksaan (urutan prioritas), bukan hanya signatureOk
    let failure = null, reason;
    if (!signatureOk) {
      failure = 'signature';
      reason = !hashMatches
        ? 'Hash dokumen yang dihitung ulang berbeda dari hash saat ditandatangani: isi dokumen berubah, atau tanda tangan berasal dari dokumen lain.'
        : 'Hash dokumen sama, tetapi tanda tangan tidak cocok dengan kunci publik ini: kunci publik salah atau tanda tangan (r, s) dipalsukan.';
    } else if (!hashMatches || !sizeMatches) {
      failure = 'record';
      reason = 'Tanda tangan cocok dengan isi dokumen, tetapi ' + (!hashMatches ? 'hash SHA-256' : 'ukuran dokumen') +
        ' yang tercatat di berkas tanda tangan berbeda dari dokumen yang diperiksa: berkas tanda tangan telah dimodifikasi.';
    } else if (metadataStatus === 'missing') {
      failure = 'metadata';
      reason = 'Isi dokumen cocok dengan tanda tangan, tetapi tanda tangan metadata (metadataSignature) tidak ada. Format v2 mewajibkannya, sehingga waktu, nama dokumen, dan identitas penandatangan tidak terjamin (kemungkinan berkas diturunkan ke bentuk tanpa perlindungan).';
    } else if (metadataStatus === 'bad') {
      failure = 'metadata';
      reason = 'Isi dokumen asli, tetapi metadata pada berkas tanda tangan (waktu, nama dokumen, atau identitas penandatangan) telah diubah setelah ditandatangani.';
    } else if (!fingerprintOk) {
      failure = 'fingerprint';
      reason = 'Sidik jari penandatangan yang tertulis di berkas tidak sesuai dengan kunci publik yang tercantum di berkas itu.';
    } else if (!keyMatchesEmbedded) {
      failure = 'identity';
      reason = 'Kunci publik yang dipilih berbeda dari kunci publik penandatangan yang tercantum di berkas tanda tangan, sehingga identitas penandatangan tidak konsisten.';
    } else {
      reason = 'Hash dokumen, tanda tangan, metadata (waktu, nama dokumen, penandatangan), dan identitas kunci semuanya konsisten dengan kunci publik yang dipilih.';
    }

    return {
      valid, failure, signatureOk, hashMatches, sizeMatches, metadataStatus, fingerprintOk, keyMatchesEmbedded,
      embeddedFingerprint, reason, digestHex, expectedHex,
      bitsDifferent: bitDifference(digestHex, expectedHex),
      inspect: buildInspect(digest, sig.slice(0, 32), sig.slice(32, 64), publicJwk),
    };
  }

  const Core = {
    sha256, generateKeyPair, importPrivateKey, importPublicKey, fingerprint,
    signDocument, verifyDocument, bitDifference, bytesToHex, bytesToB64, toPem,
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = Core;
  else window.Core = Core;
})();