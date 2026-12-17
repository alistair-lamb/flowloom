// ClientHellos that span packets. Modern browsers send a post-quantum key share of about 1.2 KB, so the
// SNI can land in the second packet.
const assert = require('assert');
const P = require('../src/parser.js');

const u16 = (n) => [(n >> 8) & 255, n & 255];
const u32 = (n) => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
const ext = (type, data) => [...u16(type), ...u16(data.length), ...data];
const name = [...Buffer.from('www.example.com')];
const SNI = ext(0, [...u16(name.length + 3), 0, ...u16(name.length), ...name]);
const KEYSHARE = ext(51, [...u16(1220), ...u16(0x11ec), ...u16(1216), ...Array(1216).fill(7)]);
const ECH = ext(0xfe0d, Array(250).fill(1));
function hello(...exts) {
  const e = exts.flat();
  const body = [3, 3, ...Array(32).fill(1), 32, ...Array(32).fill(2), ...u16(32), ...Array(32).fill(0x13), 1, 0, ...u16(e.length), ...e];
  return [0x16, 3, 1, ...u16(body.length + 4), 1, 0, ...u16(body.length), ...body];
}
function segments(bytes, seq, mss = 1400) {
  const out = [];
  for (let i = 0; i < bytes.length; i += mss) out.push({ seq: (seq + i) >>> 0, data: bytes.slice(i, i + mss) });
  return out;
}
function parse(segs) {
  const parts = [Buffer.from('d4c3b2a1020004000000000000000000ffff000001000000', 'hex')];
  segs.forEach(({ seq, data, cut }, i) => {
    const tcp = [...u16(50000), ...u16(443), ...u32(seq), 0, 0, 0, 1, 0x50, 0x18, 255, 255, 0, 0, 0, 0];
    const ip = [0x45, 0, ...u16(40 + data.length), 0, 0, 0, 0, 64, 6, 0, 0, 192, 168, 1, 5, 203, 0, 113, 9];
    const frame = Buffer.from([...Array(12).fill(2), 8, 0, ...ip, ...tcp, ...data]);
    const kept = cut ? frame.subarray(0, cut) : frame;
    const h = Buffer.alloc(16);
    h.writeUInt32LE(1000 + i, 0); h.writeUInt32LE(kept.length, 8); h.writeUInt32LE(frame.length, 12);
    parts.push(h, kept);
  });
  const b = Buffer.concat(parts);
  const r = P.parse(b.buffer.slice(b.byteOffset, b.byteOffset + b.length));
  assert.strictEqual(r.flows.length, 1);
  return [r.flows[0].tls, r.flows[0].sni];
}

const big = hello(ECH, KEYSHARE, SNI), seen = ['full', 'www.example.com'];
const two = segments(big, 5000);
assert.strictEqual(two.length, 2);
assert.deepStrictEqual(parse(segments(hello(SNI), 1)), seen, 'one packet');
assert.deepStrictEqual(parse(two), seen, 'SNI in the second packet');
assert.deepStrictEqual(parse([two[0], two[0], two[1]]), seen, 'retransmitted');
assert.deepStrictEqual(parse([two[1], two[0]]), seen, 'out of order');
assert.deepStrictEqual(parse(segments(big, 0xffffff00)), seen, 'sequence number wraps');
assert.deepStrictEqual(parse(segments(big, 1, 300)), seen, 'many small packets');
assert.deepStrictEqual(parse([two[0]]), ['partial', null], 'second half never captured');
assert.deepStrictEqual(parse([{ ...two[0], cut: 200 }, { ...two[1], cut: 200 }]), ['partial', null], 'snaplen cut it short');
assert.deepStrictEqual(parse(segments(hello(ECH, KEYSHARE), 1)), ['full', null], 'really has no SNI');
assert.deepStrictEqual(parse([{ seq: 1, data: [...Buffer.from('GET / HTTP/1.1\r\nHost: a.example\r\n\r\n')] }]), [null, null], 'not TLS');
console.log('all ClientHello tests passed');
