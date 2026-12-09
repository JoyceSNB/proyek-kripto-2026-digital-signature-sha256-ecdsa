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

  async function fingerprint(publicJwk) {
    const h = bytesToHex(await sha256(hexToBytes(publicPoint(publicJwk)))).slice(0, 32);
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

  async function importPrivateKey(text) {
    text = text.trim();
    let key, jwk;
    if (text.startsWith('{')) {
      const j = JSON.parse(text);
      if (!j.d) throw new Error('Berkas ini bukan kunci privat (tidak ada nilai d). Pilih berkas kunci privat.');
      jwk = { kty: 'EC', crv: j.crv, x: j.x, y: j.y, d: j.d, ext: true, key_ops: ['sign'] };
      key = await subtle().importKey('jwk', jwk, ALG, true, ['sign']);
    } else {
      const pem = fromPem(text);
      if (!pem || pem.label !== 'PRIVATE KEY') throw new Error('Format kunci privat tidak dikenali. Gunakan JWK (.json) atau PEM (PRIVATE KEY).');
      key = await subtle().importKey('pkcs8', pem.bytes, ALG, true, ['sign']);
      jwk = await subtle().exportKey('jwk', key);
    }
    return { key, publicJwk: cleanPublicJwk(jwk) };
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
      format: 'sigdoc-detached-signature/v2',
      algorithm: 'ECDSA',
      curve: 'P-256',
      hash: 'SHA-256',
      signatureEncoding: 'IEEE-P1363 (r||s)',
      document: { name: meta.fileName, size: fileBytes.length, sha256: bytesToHex(digest) },
      signature: { r: bytesToHex(r), s: bytesToHex(s), base64: bytesToB64(sig) },
      timestamp: new Date().toISOString(),
      signer: { name: meta.signerName, publicKey: publicJwk, fingerprint: await fingerprint(publicJwk) },
    };
    const metaSig = new Uint8Array(await subtle().sign(SIGN, privateKey, textBytes(canonicalMetadata(signatureFile))));
    signatureFile.metadataSignature = {
      covers: 'document.name, document.size, document.sha256, timestamp, signer.name, signer.publicKey',
      r: bytesToHex(metaSig.slice(0, 32)), s: bytesToHex(metaSig.slice(32, 64)),
    };
    return { signatureFile, inspect: buildInspect(digest, r, s, publicJwk) };
  }

  // ---------- verifikasi ----------
  function checkSignatureFile(f) {
    const ok = f && f.algorithm === 'ECDSA' && f.curve === 'P-256' && f.hash === 'SHA-256' &&
      f.signature && /^[0-9a-f]{64}$/i.test(f.signature.r || '') && /^[0-9a-f]{64}$/i.test(f.signature.s || '') &&
      f.document && /^[0-9a-f]{64}$/i.test(f.document.sha256 || '');
    if (!ok) throw new Error('Berkas tanda tangan tidak valid atau bukan berkas SigDoc (ECDSA P-256 / SHA-256).');
  }

  async function verifyDocument(fileBytes, signatureFile, publicKey, publicJwk) {
    checkSignatureFile(signatureFile);
    const digest = await sha256(fileBytes);
    const digestHex = bytesToHex(digest);
    const expectedHex = signatureFile.document.sha256.toLowerCase();
    const sig = hexToBytes(signatureFile.signature.r + signatureFile.signature.s);
    let signatureOk = false;
    try { signatureOk = await subtle().verify(SIGN, publicKey, sig, fileBytes); } catch (e) { signatureOk = false; }

    // cek tanda tangan metadata: 'ok' | 'bad' | 'missing' (berkas versi lama tanpa metadataSignature)
    let metadataStatus = 'missing';
    const ms = signatureFile.metadataSignature;
    if (ms) {
      metadataStatus = 'bad';
      try {
        if (/^[0-9a-f]{64}$/i.test(ms.r || '') && /^[0-9a-f]{64}$/i.test(ms.s || '') &&
            signatureFile.signer && signatureFile.signer.publicKey &&
            await subtle().verify(SIGN, publicKey, hexToBytes(ms.r + ms.s), textBytes(canonicalMetadata(signatureFile)))) {
          metadataStatus = 'ok';
        }
      } catch (e) { metadataStatus = 'bad'; }
    }

    const hashMatches = digestHex === expectedHex;
    let reason;
    if (signatureOk && metadataStatus === 'bad') reason = 'Isi dokumen asli, tetapi metadata pada berkas tanda tangan (waktu, nama dokumen, atau identitas penandatangan) telah diubah setelah ditandatangani.';
    else if (signatureOk && metadataStatus === 'missing') reason = 'Hash dokumen dan tanda tangan cocok dengan kunci publik yang dipilih. Catatan: berkas tanda tangan versi lama ini tidak melindungi metadata (waktu dan nama).';
    else if (signatureOk) reason = 'Hash dokumen dan tanda tangan cocok dengan kunci publik yang dipilih. Metadata (waktu, nama dokumen, penandatangan) juga utuh.';
    else if (!hashMatches) reason = 'Hash dokumen yang dihitung ulang berbeda dari hash saat ditandatangani: isi dokumen berubah, atau tanda tangan berasal dari dokumen lain.';
    else reason = 'Hash dokumen sama, tetapi tanda tangan tidak cocok dengan kunci publik ini: kunci publik salah atau tanda tangan (r, s) dipalsukan.';

    const embedded = signatureFile.signer && signatureFile.signer.publicKey;
    const keyMatchesEmbedded = !!embedded && embedded.x === publicJwk.x && embedded.y === publicJwk.y;
    return {
      valid: signatureOk && metadataStatus !== 'bad',
      signatureOk,
      metadataStatus,
      hashMatches,
      reason,
      digestHex,
      expectedHex,
      bitsDifferent: bitDifference(digestHex, expectedHex),
      keyMatchesEmbedded,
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
