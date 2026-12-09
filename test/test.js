// Pengujian otomatis 3 skenario wajib. Jalankan: node test/test.js  (Node.js 18+)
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

  // Tambahan: berkas tanda tangan versi lama (tanpa metadataSignature) tetap bisa diverifikasi
  const legacy = JSON.parse(JSON.stringify(signed.signatureFile));
  delete legacy.metadataSignature;
  res = await verifyWith(alice, doc, legacy);
  assert.strictEqual(res.valid, true);
  assert.strictEqual(res.metadataStatus, 'missing');
  console.log('Tambahan    (berkas versi lama)        -> VALID        OK (metadata ditandai tidak dilindungi)');
  console.log('\nSemua pengujian lulus.');
})().catch((e) => { console.error('GAGAL:', e); process.exit(1); });
