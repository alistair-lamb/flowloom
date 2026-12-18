// ClientHellos that span packets. Modern browsers send a post-quantum key share of about 1.2 KB, so the
// SNI can land in the second packet.
const assert = require('assert');
const P = require('../src/parser.js');

const { u16, hello, SNI, KEYSHARE, ECH } = require('./hellos.js');
const u32 = (n) => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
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

// how a connection opens, and when the client speaks up
function tcp(payloads, withSyn = true) {
  const pkts = withSyn ? [[0, 99, 0x02, []]] : [];
  let seq = 100;
  for (const [t, data] of payloads) { pkts.push([t, seq, 0x18, data]); seq += data.length; }
  const parts = [Buffer.from('d4c3b2a1020004000000000000000000ffff000001000000', 'hex')];
  for (const [t, q, flags, data] of pkts) {
    const frame = Buffer.from([...Array(12).fill(2), 8, 0, 0x45, 0, ...u16(40 + data.length), 0, 0, 0, 0, 64, 6, 0, 0, 192, 168, 1, 5, 203, 0, 113, 9,
      ...u16(50000), ...u16(443), ...u32(q), 0, 0, 0, 0, 0x50, flags, 255, 255, 0, 0, 0, 0, ...data]);
    const h = Buffer.alloc(16);
    h.writeUInt32LE(1000 + t, 0); h.writeUInt32LE(frame.length, 8); h.writeUInt32LE(frame.length, 12);
    parts.push(h, frame);
  }
  const b = Buffer.concat(parts);
  return P.parse(b.buffer.slice(b.byteOffset, b.byteOffset + b.length)).flows[0];
}
const text = [...Buffer.from('CMD=POLL')];
assert.strictEqual(tcp([[1, text]]).opens, 'other');
assert.strictEqual(tcp([[1, hello(SNI)]]).opens, 'tls');
assert.strictEqual(tcp([[1, text]], false).opens, null, 'no SYN, so no telling what came first');
assert.deepStrictEqual(tcp(Array.from({ length: 10 }, (_, i) => [i * 5, text])).beats.length, 10);
assert.strictEqual(tcp(Array.from({ length: 10 }, (_, i) => [i * 5, [0]])).beats, null, 'TCP keep-alives do not count');
assert.strictEqual(tcp(Array.from({ length: 5 }, (_, i) => [i * 5, text])).beats, null, 'too few to keep');

// QUIC: the client speaking up on a timer, but not when it only answers the server
function udp(pkts) {   // [time, from client?, size]
  const parts = [Buffer.from('d4c3b2a1020004000000000000000000ffff000001000000', 'hex')];
  for (const [t, up, size] of pkts) {
    const ends = up ? [192, 168, 1, 5, 203, 0, 113, 9] : [203, 0, 113, 9, 192, 168, 1, 5];
    const ports = up ? [...u16(50000), ...u16(443)] : [...u16(443), ...u16(50000)];
    const frame = Buffer.from([...Array(12).fill(2), 8, 0, 0x45, 0, ...u16(28 + size), 0, 0, 0, 0, 64, 17, 0, 0, ...ends,
      ...ports, ...u16(8 + size), 0, 0, ...Array(size).fill(0x40)]);
    const h = Buffer.alloc(16);
    h.writeUInt32LE(1000 + Math.floor(t), 0); h.writeUInt32LE(Math.round((t % 1) * 1e6), 4); h.writeUInt32LE(frame.length, 8); h.writeUInt32LE(frame.length, 12);
    parts.push(h, frame);
  }
  const b = Buffer.concat(parts);
  return P.parse(b.buffer.slice(b.byteOffset, b.byteOffset + b.length)).flows.find((f) => f.sp === 443);
}
const pings = Array.from({ length: 10 }, (_, i) => [[i * 15, true, 25], [i * 15 + 0.1, false, 29]]).flat();
assert.strictEqual(udp(pings).beats.length, 10, 'a ping every 15 s, each answered');
const pushed = Array.from({ length: 10 }, (_, i) => [[i * 15, false, 900], [i * 15 + 0.02, true, 30]]).flat();
assert.strictEqual(udp(pushed).beats, null, 'the server sets this pace; the client only acknowledges');

// sign-ins sent in the clear, and HTTP headers cut off by the end of a packet
const say = (...lines) => tcp(lines.map((l, i) => [i, [...Buffer.from(l + '\r\n')]]));
assert.strictEqual(say('EHLO pc', 'AUTH login c2hpcHBpbmc=').login, 'SMTP');
assert.strictEqual(say('USER husband@example.com', 'PASS hunter2', 'STOR loot.html').login, 'FTP');
assert.strictEqual(say('a001 LOGIN me hunter2').login, 'IMAP');
assert.strictEqual(say('USER anonymous', 'PASS guest').login, null, 'anonymous FTP');
assert.strictEqual(say('EHLO pc', 'STARTTLS').login, null, 'switched to TLS first');
assert.strictEqual(say('PASS hunter2').login, null, 'no USER before it');
assert.strictEqual(tcp([[1, hello(SNI)]]).login, null);
const req = (h) => tcp([[1, [...Buffer.from(h)]]]).http[0];
assert.deepStrictEqual([req('GET / HTTP/1.1\r\nHost: a.example\r\n\r\n').ua, req('GET / HTTP/1.1\r\nHost: a.example\r\n\r\n').cut], [null, false], 'a whole request with no user agent');
assert.strictEqual(req('GET / HTTP/1.1\r\nHost: a.example\r\nAccept: */*\r\n').cut, true, 'the rest is in the next packet');
assert.strictEqual(req('GET / HTTP/1.1\r\nHost: a.example\r\nUser-Agent: curl/8.4.0\r\n\r\n').ua, 'curl/8.4.0');
console.log('all ClientHello tests passed');
