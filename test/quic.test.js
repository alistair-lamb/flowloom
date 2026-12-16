const assert = require('assert');
const crypto = require('crypto');
const Q = require('../src/quic.js');
const P = require('../src/parser.js');
const hex = (b) => Buffer.from(b).toString('hex');
const { u16, hello, ext, SNI, KEYSHARE, ECH } = require('./hellos.js');

// primitives against Node's own
for (const n of [0, 1, 55, 56, 64, 119, 1000]) {
  const m = crypto.randomBytes(n);
  assert.strictEqual(hex(Q.sha256(m)), crypto.createHash('sha256').update(m).digest('hex'), 'sha256 of ' + n + ' bytes');
}
for (let i = 0; i < 50; i++) {
  const k = crypto.randomBytes(16), m = crypto.randomBytes(16);
  const c = crypto.createCipheriv('aes-128-ecb', k, null).setAutoPadding(false);
  assert.strictEqual(hex(Q.encryptBlock(Q.expandKey(k), m)), hex(c.update(m)));
}
// key schedule against the worked example in RFC 9001, appendix A.1
const rfc = Q.keysFor(1, Buffer.from('8394c8f03e515708', 'hex'));
assert.strictEqual(hex(rfc.key.slice(0, 16)), '1f369613dd76d5467730efcbe3b1a22d');
assert.strictEqual(hex(rfc.iv), 'fa044b2f42a3fd3b46fb255c');
assert.strictEqual(hex(rfc.hp.slice(0, 16)), '9f50449e04a0e810283a1e9933adedd2');
// ... and RFC 9369, appendix A.1
assert.strictEqual(hex(Q.keysFor(0x6b3343cf, Buffer.from('8394c8f03e515708', 'hex')).key.slice(0, 16)), '8b1a0bc121284290a29e0971b5cd045d');

// seal an Initial packet with Node's crypto, the way a real client does
const varint = (n) => [0x80 | (n >>> 24), (n >> 16) & 255, (n >> 8) & 255, n & 255];
const crypt = (at, data) => [6, ...varint(at), ...varint(data.length), ...data];
function initial(dcid, keyDcid, pn, frames, version = 1) {
  const k = Q.keysFor(version, Buffer.from(keyDcid)), key = k.key.slice(0, 16), hp = k.hp.slice(0, 16);
  const plain = Buffer.from([...frames, ...Array(Math.max(0, 1100 - frames.length)).fill(0)]);
  const type = version === 1 ? 0xc1 : 0xd1;   // 2-byte packet number
  const head = Buffer.from([type, version >>> 24, (version >> 16) & 255, (version >> 8) & 255, version & 255, dcid.length, ...dcid, 0, 0, ...varint(plain.length + 18), ...u16(pn)]);
  const nonce = Buffer.from(k.iv); nonce[10] ^= pn >> 8; nonce[11] ^= pn & 255;
  const c = crypto.createCipheriv('aes-128-gcm', key, nonce); c.setAAD(head);
  const body = Buffer.concat([c.update(plain), c.final(), c.getAuthTag()]);
  const m = crypto.createCipheriv('aes-128-ecb', hp, null).update(body.subarray(2, 18));
  head[0] ^= m[0] & 0x0f; head[head.length - 2] ^= m[1]; head[head.length - 1] ^= m[2];
  return Buffer.concat([head, body]);
}
function parse(datagrams) {
  const parts = [Buffer.from('d4c3b2a1020004000000000000000000ffff000001000000', 'hex')];
  datagrams.forEach((d, i) => {
    const frame = Buffer.concat([Buffer.from([...Array(12).fill(2), 8, 0, 0x45, 0, ...u16(28 + d.length), 0, 0, 0, 0, 64, 17, 0, 0, 192, 168, 1, 5, 203, 0, 113, 9,
      ...u16(50000), ...u16(443), ...u16(8 + d.length), 0, 0]), d]);
    const h = Buffer.alloc(16);
    h.writeUInt32LE(1000 + i, 0); h.writeUInt32LE(frame.length, 8); h.writeUInt32LE(frame.length, 12);
    parts.push(h, frame);
  });
  const b = Buffer.concat(parts);
  const r = P.parse(b.buffer.slice(b.byteOffset, b.byteOffset + b.length));
  return [r.flows[0].tls, r.flows[0].sni, r.flows[0].start];
}

const id = [...Buffer.from('8394c8f03e515708', 'hex')], later = [9, 9, 9, 9];
const small = hello(SNI).slice(5), big = hello(ECH, KEYSHARE, SNI).slice(5);   // no TLS record header in QUIC
const seen = ['full', 'www.example.com', true];
assert.deepStrictEqual(parse([initial(id, id, 0, crypt(0, small))]), seen);
assert.deepStrictEqual(parse([initial(id, id, 0, crypt(0, small), 0x6b3343cf)]), seen, 'version 2');
const a = initial(id, id, 0, crypt(0, big.slice(0, 1000))), z = initial(id, id, 1, crypt(1000, big.slice(1000)));
assert.deepStrictEqual(parse([a, z]), seen, 'split over two packets');
assert.deepStrictEqual(parse([z, a]), seen, 'out of order');
assert.deepStrictEqual(parse([a, initial(later, id, 1, crypt(1000, big.slice(1000)))]), seen, 'connection ID changes, keys do not');
assert.deepStrictEqual(parse([initial(id, id, 0, [...crypt(3, small.slice(3)), ...crypt(0, small.slice(0, 2)), ...crypt(2, small.slice(2, 3))])]), seen, 'first piece only two bytes');
const mixed = [...crypt(60, small.slice(60)), 1, 0, 0, ...crypt(0, small.slice(0, 25)), ...crypt(25, small.slice(25, 60))];
assert.deepStrictEqual(parse([initial(id, id, 0, mixed)]), seen, 'frames shuffled, as Chrome does');
assert.deepStrictEqual(parse([a]), ['partial', null, true], 'second half missing');
assert.deepStrictEqual(parse([initial(id, id, 0, crypt(0, hello(ECH).slice(5)))]), ['full', null, true], 'really has no SNI');
assert.deepStrictEqual(parse([Buffer.from([0x40, ...Array(60).fill(5)])]), [null, null, false], 'joined midway');
assert.doesNotThrow(() => { for (let i = 0; i < 300; i++) { const j = Buffer.from(a); for (let n = 0; n < 5; n++) j[(Math.random() * j.length) | 0] ^= 1 << (i % 8); parse([j.subarray(0, 40 + ((Math.random() * j.length) | 0))]); } }, 'damaged packets');
console.log('all QUIC tests passed');
