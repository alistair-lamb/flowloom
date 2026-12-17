const assert = require('assert');
const P = require('../src/parser.js');
const { parseCert } = require('../src/cert.js');
const { u16, hello, SNI } = require('./hellos.js');

// made with openssl for this test: one self-signed, one issued by a test authority
const SELF = Buffer.from('MIIDFzCCAf+gAwIBAgIUAyXnTnkZ2YFcGL223fc6TAMiU20wDQYJKoZIhvcNAQELBQAwGjEYMBYGA1UEAwwPQXN5bmNSQVQgU2VydmVyMCAXDTI2MTIxNjEzMjYxOFoYDzIxMjYxMTIyMTMyNjE4WjAaMRgwFgYDVQQDDA9Bc3luY1JBVCBTZXJ2ZXIwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDUYSUPHgfCCxvJuJ8asetcx3Pp6fDgJCQPsS5YjXzG6o//WxDf63bdo1vgRlQlbXLXEYKa2ceK5GyX3KzHilcVZgekNynXP5FzvDFF0d1j3kfGENvEKbxfor6SKVn4DptRJ+mOTLNDxUkmw0Z1DYOEsYM2SLj3zMbGBS5Z4lq8wZhw5mzFSmaugYfvma/Tvlj9tqqjRTMqwaD6HvC3wSalSHuib2Gq0CCPNqOUPF0ggmDIM8Q6te48iKErlTlY0huq6ikIDscFJSqitYzHudp0TiGxIWYp38DvxFsXzabrqCAm5PbBRgg506+fEg8pelD61nRduFjPhyB9P1YI4+TPAgMBAAGjUzBRMB0GA1UdDgQWBBSPO8a52/62PU6PuCUxs/uu7WqmQDAfBgNVHSMEGDAWgBSPO8a52/62PU6PuCUxs/uu7WqmQDAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQB1GGAoRaS6fTmulVRZJlAUZP4ff166zX2GYFFpiR3r3QOG7fosNpz1AGK/Rpjr/WlIycOnN6ZYRCtGCrAQ4CuxoSuT+WPgGQHJd1UOQvVkO5d54lAolHSDw9366lbKdbCaBkKBHeb+mdoGN0VNQ0o1IWM98LEkAFPTgdm4cSQUb8Zz1zMtfrTgTLTVQugyb0BKfdKwEsQ7O/WelsTdlnfnHHzBQRA7WSWqeL/6OgeMKy1t/I5N+SL0EjzdDq1FKvfjhhFDUfA1sFbhtzeWKHXnPBpbAkilBDrKfiLYO72w3DgXdkLgDeBlC4ZkfaPsSwyzHFcBq9X6gA88sE02iqi5', 'base64');
const LEAF = Buffer.from('MIICnTCCAYWgAwIBAgIUWO2pPbbBGbvEpU3kudQT785SDjcwDQYJKoZIhvcNAQELBQAwPTELMAkGA1UEBhMCVVMxFDASBgNVBAoMC1Rlc3QgQ0EgSW5jMRgwFgYDVQQDDA9UZXN0IElzc3VpbmcgQ0EwHhcNMjYxMjE2MTMyNjE4WhcNMjcwMzE2MTMyNjE4WjAsMRgwFgYDVQQDDA93d3cuZXhhbXBsZS5jb20xEDAOBgNVBAoMB0V4YW1wbGUwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQDKX5uGsmX1NUXz4Npqycx9QO+37j/Ii8oEigm/3pxg4bld/jBVWBulbPOE7iZXF0QmtCnxsdTQ6I/hcA5f61jo3EwbzAtBgNVHREEJjAkgg93d3cuZXhhbXBsZS5jb22CC2V4YW1wbGUuY29thwTLAHEJMB0GA1UdDgQWBBQIscsGLnmIvFxCc7QWrq33CvOZfDAfBgNVHSMEGDAWgBThlrOWvkBYA2+UeuWlPAI683X7bDANBgkqhkiG9w0BAQsFAAOCAQEAcMo3X+46YVNGpY4tNCOtKzTdqm34vTLgxFYC69y+IaaPFCoQReXMgjUFhnPFYRnupnKLaDTaWtby3mNh8kkaWSKHquSa/AaoNIKU88t4qBpoLmcxsj/0RGadw3jR0NEyHGpw3ipjZJRZaaL3krV7wpaMQUFz55g45Zzrd/UBMb6b37sNhmdCydmTjkEFcw2ONax53hTPkDo2yAnHc0NOvLQbUJpO5ZrYDCDDvKz00kwCPMRUbX/v5V5Cx9CVMxyt9Ppi29lDfri+iAZvrKesyYNMb+vwmZBOjXSwZxfRzpBFmRGFAqrdCeE8nP4Vj6sepfZgvsh7g2ID6L29FPpx4A==', 'base64');

const s = parseCert(new Uint8Array(SELF)), l = parseCert(new Uint8Array(LEAF));
assert.deepStrictEqual([s.self, s.subject, s.issuer], [true, 'CN=AsyncRAT Server', 'CN=AsyncRAT Server']);
assert.strictEqual(Math.round((s.to - s.from) / 86400), 36500, 'dates past 2049 use another format');
assert.strictEqual(s.sha256, '1201a3439f4564193ce62f537473749f27b4fa33ff9bb91354e013ac9e6ca6d1', 'same as openssl');
assert.deepStrictEqual([l.self, l.subject, l.issuer, l.names], [false, 'CN=www.example.com, O=Example', 'CN=Test Issuing CA, O=Test CA Inc', ['www.example.com', 'example.com']]);
assert.strictEqual(l.sha256, '9684b6167bf8488b0b1b446fdc53e0f2b538ed5fcf97646fb091e5c6a0073050');
assert.strictEqual(Math.round((l.to - l.from) / 86400), 90);

const u24 = (n) => [(n >> 16) & 255, (n >> 8) & 255, n & 255];
const u32 = (n) => [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255];
const record = (data) => [0x16, 3, 3, ...u16(data.length), ...data];
const serverHello = (ver13) => { const x = ver13 ? [...u16(6), ...u16(43), ...u16(2), 3, 4] : []; const b = [3, 3, ...Array(32).fill(4), 0, 0xc0, 0x2f, 0, ...x]; return [2, ...u24(b.length), ...b]; };
const certificate = (...ders) => { const list = ders.flatMap((d) => [...u24(d.length), ...d]); return [11, ...u24(list.length + 3), ...u24(list.length), ...list]; };
function talk(server, { mss = 1400, order = (x) => x, synack = true } = {}) {
  const pkts = [[0, 0x02, 99, 0, []], ...(synack ? [[1, 0x12, 4999, 100, []]] : []), [0, 0x18, 100, 5000, hello(SNI)]];
  const segs = [];
  for (let i = 0; i < server.length; i += mss) segs.push([1, 0x18, 5000 + i, 100, server.slice(i, i + mss)]);
  pkts.push(...order(segs));
  const parts = [Buffer.from('d4c3b2a1020004000000000000000000ffff000001000000', 'hex')];
  pkts.forEach(([dir, flags, seq, ack, data], i) => {
    const me = [192, 168, 1, 5], you = [203, 0, 113, 9];
    const f = Buffer.from([...Array(12).fill(2), 8, 0, 0x45, 0, ...u16(40 + data.length), 0, 0, 0, 0, 64, 6, 0, 0, ...(dir ? you : me), ...(dir ? me : you),
      ...u16(dir ? 443 : 50000), ...u16(dir ? 50000 : 443), ...u32(seq), ...u32(ack), 0x50, flags, 255, 255, 0, 0, 0, 0, ...data]);
    const h = Buffer.alloc(16);
    h.writeUInt32LE(1000 + i, 0); h.writeUInt32LE(f.length, 8); h.writeUInt32LE(f.length, 12);
    parts.push(h, f);
  });
  const b = Buffer.concat(parts);
  const f = P.parse(b.buffer.slice(b.byteOffset, b.byteOffset + b.length)).flows[0];
  return [f.tlsv, f.cert && f.cert.subject];
}
const one = [...record(serverHello()), ...record(certificate(SELF)), ...record([14, 0, 0, 0])];
const packed = record([...serverHello(), ...certificate(LEAF, SELF), 14, 0, 0, 0]);
const want = [0x0303, 'CN=AsyncRAT Server'];
assert.deepStrictEqual(talk(one), want);
assert.deepStrictEqual(talk(one, { mss: 200 }), want, 'many small packets');
assert.deepStrictEqual(talk(one, { mss: 200, order: (x) => x.slice().reverse() }), want, 'out of order');
assert.deepStrictEqual(talk(one, { mss: 300, order: (x) => x.flatMap((y) => [y, y]) }), want, 'sent twice');
assert.deepStrictEqual(talk(one, { synack: false }), want, 'SYN-ACK missing');
assert.deepStrictEqual(talk(packed), [0x0303, 'CN=www.example.com, O=Example'], 'one record, and the first certificate belongs to the server');
assert.deepStrictEqual(talk(one, { mss: 300, order: (x) => x.filter((_, i) => i !== 2) }), [null, null], 'a hole in the middle');
assert.deepStrictEqual(talk([...record(serverHello(true)), 0x14, 3, 3, 0, 1, 1]), [0x0304, null], 'TLS 1.3 hides it');
assert.deepStrictEqual(talk([...record(serverHello()), 0x14, 3, 3, 0, 1, 1]), [0x0303, null], 'resumed, so none is sent');
for (let i = 0; i < 400; i++) { const j = Buffer.from(SELF); for (let n = 0; n < 4; n++) j[(i * 37 + n * 101) % j.length] ^= 1 << (i % 8); assert.doesNotThrow(() => talk([...record(serverHello()), ...record(certificate(j))]), 'damaged certificate'); }
console.log('all certificate tests passed');
