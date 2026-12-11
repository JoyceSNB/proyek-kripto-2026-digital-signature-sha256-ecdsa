// Pengujian otomatis SigDoc: 3 skenario wajib + known-answer + manipulasi berkas tanda tangan. Jalankan: node test/test.js  (Node.js 18+)
const assert = require('node:assert');
if (!globalThis.crypto) globalThis.crypto = require('node:crypto').webcrypto;
const Core = require('../crypto-core.js');

const enc = (s) => new TextEncoder().encode(s);

async function signWith(keys, bytes, name) {
  const { key, publicJwk } = await Core.importPrivateKey(JSON.stringify(keys.privateJwk));
  return Core.signDocument(bytes, key, publicJwk, { fileName: name, signerName: 'Alice' });
}
async function verifyWith(keys, bytes, sigFile) {
  const { key, publicJwk } = await Core.importPublicKey(JSON.stringify(keys.publicJwk));
  return Core.verifyDocument(bytes, sigFile, key, publicJwk);
}

(async () => {
  const alice = await Core.generateKeyPair();
  const mallory = await Core.generateKeyPair();
  const doc = enc('Surat perjanjian kerja sama.\nTanggal: 3 Desember 2026.\n');

  // Skenario 1: normal
  const signed = await signWith(alice, doc, 'surat.txt');
  assert.strictEqual(signed.signatureFile.signature.r.length, 64);
  assert.strictEqual(signed.signatureFile.signature.s.length, 64);
  let res = await verifyWith(alice, doc, signed.signatureFile);
  assert.strictEqual(res.valid, true);
  console.log('Skenario 1  (normal)                   -> VALID        OK');

  // Skenario 2: dokumen diubah 1 karakter
  const tampered = enc('Surat perjanjian kerja sama.\nTanggal: 3 Desember 2027.\n');
  res = await verifyWith(alice, tampered, signed.signatureFile);
  assert.strictEqual(res.valid, false);
  assert.strictEqual(res.hashMatches, false);
  assert.ok(res.bitsDifferent > 90, 'avalanche effect: sekitar 128 dari 256 bit berubah');
  console.log(`Skenario 2  (dokumen diubah 1 karakter) -> TIDAK VALID  OK (${res.bitsDifferent}/256 bit hash berubah)`);

  // Skenario 3a: kunci publik orang lain
  res = await verifyWith(mallory, doc, signed.signatureFile);
  assert.strictEqual(res.valid, false);
  assert.strictEqual(res.hashMatches, true);
  console.log('Skenario 3a (kunci publik orang lain)  -> TIDAK VALID  OK');

  // Skenario 3b: tanda tangan dari dokumen lain
  const other = await signWith(alice, enc('dokumen lain'), 'lain.txt');
  res = await verifyWith(alice, doc, other.signatureFile);
  assert.strictEqual(res.valid, false);
  console.log('Skenario 3b (tanda tangan dokumen lain) -> TIDAK VALID  OK');

  // Tambahan: impor kunci format PEM
  const { key, publicJwk } = await Core.importPrivateKey(alice.privatePem);
  const s2 = await Core.signDocument(doc, key, publicJwk, { fileName: 'surat.txt', signerName: 'Alice' });
  const pub = await Core.importPublicKey(alice.publicPem);
  res = await Core.verifyDocument(doc, s2.signatureFile, pub.key, pub.publicJwk);
  assert.strictEqual(res.valid, true);
  console.log('Tambahan    (impor kunci format PEM)   -> VALID        OK');

  // Tambahan: dua tanda tangan atas dokumen sama harus beda (nonce k acak)
  assert.notStrictEqual(signed.signatureFile.signature.base64, s2.signatureFile.signature.base64);
  console.log('Tambahan    (nonce k acak)             -> tanda tangan berbeda tiap kali OK');

  // Tambahan: metadata (timestamp / nama) diubah setelah ditandatangani
  res = await verifyWith(alice, doc, signed.signatureFile);
  assert.strictEqual(res.metadataStatus, 'ok');
  for (const [label, edit] of [
    ['timestamp', (f) => { f.timestamp = '2020-01-01T00:00:00.000Z'; }],
    ['nama penandatangan', (f) => { f.signer.name = 'Mallory'; }],
    ['nama dokumen', (f) => { f.document.name = 'kontrak-palsu.txt'; }],
  ]) {
    const forged = JSON.parse(JSON.stringify(signed.signatureFile));
    edit(forged);
    res = await verifyWith(alice, doc, forged);
    assert.strictEqual(res.signatureOk, true);
    assert.strictEqual(res.metadataStatus, 'bad');
    assert.strictEqual(res.valid, false);
  }
  console.log('Tambahan    (metadata diubah)          -> TIDAK VALID  OK (timestamp, nama, dokumen)');

  // ======================================================================
  // Kebijakan format: HANYA sigdoc-detached-signature/v2; metadataSignature wajib. Tidak ada jalur "versi lama".
  // ======================================================================
  const clone = (o) => JSON.parse(JSON.stringify(o));
  const log = (m) => console.log('Keamanan    ' + m);
  const fullyValid = await verifyWith(alice, doc, signed.signatureFile);
  assert.strictEqual(fullyValid.valid, true);
  for (const k of ['signatureOk', 'hashMatches', 'sizeMatches', 'fingerprintOk', 'keyMatchesEmbedded']) assert.strictEqual(fullyValid[k], true, k);
  assert.strictEqual(fullyValid.metadataStatus, 'ok');
  assert.strictEqual(fullyValid.failure, null);
  log('(berkas normal: semua pemeriksaan true)       -> VALID        OK');

  // 1. metadataSignature dihapus dari berkas v2 (downgrade) -> TIDAK VALID
  let f = clone(signed.signatureFile); delete f.metadataSignature;
  res = await verifyWith(alice, doc, f);
  assert.strictEqual(res.valid, false);
  assert.strictEqual(res.signatureOk, true);          // isi dokumen sendiri tetap cocok...
  assert.strictEqual(res.metadataStatus, 'missing');  // ...tetapi metadata tak terjamin
  assert.strictEqual(res.failure, 'metadata');
  log('(metadataSignature dihapus, v2)               -> TIDAK VALID  OK');

  // 2. serangan gabungan: hapus metadataSignature + ganti hash tercatat + ganti waktu & nama
  f = clone(signed.signatureFile);
  delete f.metadataSignature; f.document.sha256 = '0'.repeat(64); f.timestamp = '2000-01-01T00:00:00.000Z'; f.signer.name = 'Mallory';
  res = await verifyWith(alice, doc, f);
  assert.strictEqual(res.valid, false);
  assert.strictEqual(res.hashMatches, false);
  assert.strictEqual(res.failure, 'record');
  assert.ok(!/semuanya konsisten/.test(res.reason) && /hash SHA-256/.test(res.reason), 'alasan harus sesuai hasil aktual');
  log('(hapus metadata + hash/waktu/nama dipalsukan) -> TIDAK VALID  OK (alasan sesuai hasil)');

  // 3. fingerprint diubah -> TIDAK VALID (dihitung ulang dari kunci publik di berkas)
  f = clone(signed.signatureFile); f.signer.fingerprint = 'dead:beef:dead:beef:dead:beef:dead:beef';
  res = await verifyWith(alice, doc, f);
  assert.strictEqual(res.valid, false);
  assert.strictEqual(res.fingerprintOk, false);
  assert.strictEqual(res.failure, 'fingerprint');
  assert.strictEqual(res.embeddedFingerprint, await Core.fingerprint(alice.publicJwk));
  log('(fingerprint diubah)                           -> TIDAK VALID  OK');

  // 4. fingerprint penuh 256 bit; berkas buatan versi sebelumnya (awalan 128 bit) tetap diterima
  assert.match(signed.signatureFile.signer.fingerprint, /^([0-9a-f]{4}:){15}[0-9a-f]{4}$/);
  f = clone(signed.signatureFile);
  f.signer.fingerprint = signed.signatureFile.signer.fingerprint.replace(/:/g, '').slice(0, 32).match(/.{4}/g).join(':');
  assert.strictEqual((await verifyWith(alice, doc, f)).valid, true);
  log('(fingerprint 256 bit; awalan 128 bit lama OK)  -> VALID        OK');

  // 5. ukuran dokumen tercatat diubah -> TIDAK VALID
  f = clone(signed.signatureFile); f.document.size += 1;
  res = await verifyWith(alice, doc, f);
  assert.strictEqual(res.valid, false);
  assert.strictEqual(res.sizeMatches, false);
  log('(document.size diubah)                         -> TIDAK VALID  OK');

  // 6. hash tercatat diubah (metadataSignature asli dipertahankan) -> TIDAK VALID
  f = clone(signed.signatureFile); f.document.sha256 = 'f'.repeat(64);
  res = await verifyWith(alice, doc, f);
  assert.strictEqual(res.valid, false);
  assert.strictEqual(res.hashMatches, false);
  assert.strictEqual(res.metadataStatus, 'bad');
  log('(hash tercatat diubah)                         -> TIDAK VALID  OK');

  // 7. metadataSignature palsu: nilai acak, atau milik berkas lain -> TIDAK VALID
  f = clone(signed.signatureFile); f.metadataSignature.r = 'a'.repeat(64); f.metadataSignature.s = 'b'.repeat(64);
  res = await verifyWith(alice, doc, f);
  assert.strictEqual(res.valid, false); assert.strictEqual(res.metadataStatus, 'bad');
  f = clone(signed.signatureFile); f.metadataSignature = clone(other.signatureFile.metadataSignature);
  res = await verifyWith(alice, doc, f);
  assert.strictEqual(res.valid, false); assert.strictEqual(res.metadataStatus, 'bad');
  log('(metadataSignature palsu / milik berkas lain)  -> TIDAK VALID  OK');

  // 8. kunci publik yang tercantum di berkas milik orang lain (Alice menandatangani, tetapi mencantumkan kunci Mallory)
  const { key: aliceKey } = await Core.importPrivateKey(JSON.stringify(alice.privateJwk));
  const contradictory = await Core.signDocument(doc, aliceKey, mallory.publicJwk, { fileName: 'surat.txt', signerName: 'Alice' });
  res = await verifyWith(alice, doc, contradictory.signatureFile);
  assert.strictEqual(res.signatureOk, true);
  assert.strictEqual(res.keyMatchesEmbedded, false);
  assert.strictEqual(res.valid, false);
  assert.strictEqual(res.failure, 'identity');
  log('(kunci publik tercantum != kunci terpilih)     -> TIDAK VALID  OK');

  // 9. bentuk berkas tidak sah -> DITOLAK (Error), tidak pernah menghasilkan VALID
  const mutate = (fn) => { const g = clone(signed.signatureFile); fn(g); return g; };
  const rejected = [
    ['format v1 / asing', mutate((g) => { g.format = 'sigdoc-detached-signature/v1'; })],
    ['format dihapus', mutate((g) => { delete g.format; })],
    ['signatureEncoding diubah', mutate((g) => { g.signatureEncoding = 'DER'; })],
    ['algoritma diubah', mutate((g) => { g.algorithm = 'RSA'; })],
    ['kurva diubah', mutate((g) => { g.curve = 'P-384'; })],
    ['signature.base64 tidak sama dengan r||s', mutate((g) => { g.signature.base64 = 'AAAA'; })],
    ['signature.base64 dihapus', mutate((g) => { delete g.signature.base64; })],
    ['r bukan hex', mutate((g) => { g.signature.r = 'zz'.repeat(32); })],
    ['blok signature hilang', mutate((g) => { delete g.signature; })],
    ['blok document hilang', mutate((g) => { delete g.document; })],
    ['document.size bukan angka', mutate((g) => { g.document.size = '10'; })],
    ['document.size negatif', mutate((g) => { g.document.size = -1; })],
    ['timestamp hilang', mutate((g) => { delete g.timestamp; })],
    ['timestamp bukan ISO', mutate((g) => { g.timestamp = 'kemarin'; })],
    ['blok signer hilang', mutate((g) => { delete g.signer; })],
    ['signer.fingerprint hilang', mutate((g) => { delete g.signer.fingerprint; })],
    ['signer.publicKey hilang', mutate((g) => { delete g.signer.publicKey; })],
    ['signer.publicKey bukan P-256', mutate((g) => { g.signer.publicKey.crv = 'P-384'; })],
    ['metadataSignature.covers diubah', mutate((g) => { g.metadataSignature.covers = 'document.name'; })],
    ['metadataSignature bukan objek', mutate((g) => { g.metadataSignature = 'x'; })],
    ['isi berkas null', null],
    ['isi berkas berupa array', []],
  ];
  for (const [label, bad] of rejected) {
    await assert.rejects(() => verifyWith(alice, doc, bad), /Berkas tanda tangan ditolak/, label);
  }
  log(`(${rejected.length} bentuk berkas tidak sah)                   -> DITOLAK      OK`);

  // 10. known-answer: SHA-256 (FIPS 180-4)
  const hex = (u8) => Core.bytesToHex(u8);
  assert.strictEqual(hex(await Core.sha256(enc('abc'))), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.strictEqual(hex(await Core.sha256(new Uint8Array(0))), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  console.log('Known-answer (SHA-256 "abc" dan string kosong)    -> cocok vektor standar OK');

  // 11. known-answer: ECDSA P-256 / SHA-256, pesan "sample" (RFC 6979 lampiran A.2.5), lewat verifyDocument
  const b64u = (h) => Buffer.from(h, 'hex').toString('base64url');
  const rfc = {
    d: 'C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721',
    x: '60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6',
    y: '7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299',
    r: 'EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716',
    s: 'F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8',
  };
  const rfcPriv = { kty: 'EC', crv: 'P-256', d: b64u(rfc.d), x: b64u(rfc.x), y: b64u(rfc.y) };
  const rfcPub = { kty: 'EC', crv: 'P-256', x: rfcPriv.x, y: rfcPriv.y };
  const sample = enc('sample');
  const rk = await Core.importPrivateKey(JSON.stringify(rfcPriv));
  assert.deepStrictEqual(rk.publicJwk, rfcPub);
  const rs = await Core.signDocument(sample, rk.key, rk.publicJwk, { fileName: 'sample.txt', signerName: 'RFC 6979' });
  const setSig = (file, rHex, sHex) => {   // metadataSignature tidak mencakup (r, s) dokumen, jadi tetap sah
    file.signature.r = rHex; file.signature.s = sHex;
    file.signature.base64 = Core.bytesToB64(Uint8Array.from(Buffer.from(rHex + sHex, 'hex')));
  };
  f = clone(rs.signatureFile); setSig(f, rfc.r.toLowerCase(), rfc.s.toLowerCase());
  const rfcPubKey = await Core.importPublicKey(JSON.stringify(rfcPub));
  res = await Core.verifyDocument(sample, f, rfcPubKey.key, rfcPubKey.publicJwk);
  assert.strictEqual(res.valid, true);
  f = clone(rs.signatureFile); setSig(f, rfc.r.toLowerCase().replace(/.$/, '0'), rfc.s.toLowerCase());  // 1 digit hex diubah
  res = await Core.verifyDocument(sample, f, rfcPubKey.key, rfcPubKey.publicJwk);
  assert.strictEqual(res.valid, false);
  console.log('Known-answer (ECDSA P-256 RFC 6979 "sample")      -> VALID; 1 digit r diubah -> TIDAK VALID OK');

  // 12. kunci privat hasil impor tidak dapat diekspor kembali; bagian publik tetap benar
  for (const [label, src] of [['JWK', JSON.stringify(alice.privateJwk)], ['PEM', alice.privatePem]]) {
    const imp = await Core.importPrivateKey(src);
    assert.strictEqual(imp.key.extractable, false, label);
    await assert.rejects(() => crypto.subtle.exportKey('jwk', imp.key), undefined, label);
    await assert.rejects(() => crypto.subtle.exportKey('pkcs8', imp.key), undefined, label);
    assert.deepStrictEqual(imp.publicJwk, alice.publicJwk, label);
    const sg = await Core.signDocument(doc, imp.key, imp.publicJwk, { fileName: 'surat.txt', signerName: 'Alice' });
    assert.strictEqual((await verifyWith(alice, doc, sg.signatureFile)).valid, true, label);
  }
  log('(kunci privat hasil impor non-extractable)     -> tidak bisa diekspor, tetap bisa menandatangani OK');

  // 13. impor kunci tidak sah
  await assert.rejects(() => Core.importPrivateKey(JSON.stringify(alice.publicJwk)), /bukan kunci privat/);
  await assert.rejects(() => Core.importPrivateKey(JSON.stringify({ ...alice.privateJwk, x: mallory.publicJwk.x, y: mallory.publicJwk.y })));
  log('(JWK publik / x,y tidak cocok dengan d)        -> DITOLAK      OK');

  console.log('\nSemua pengujian lulus.');
})().catch((e) => { console.error('GAGAL:', e); process.exit(1); });