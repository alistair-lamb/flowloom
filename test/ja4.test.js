// The examples in FoxIO's description of JA4: https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md
const assert = require('assert');
const { ja4, alpnChars } = require('../src/ja4.js');
const { u16, ext } = require('./hellos.js');

const list = (s) => s.split(',').flatMap((x) => u16(parseInt(x, 16)));
const ALGS = '0403,0804,0401,0503,0805,0501,0806,0601';
function record({ version = 0x0303, ciphers = [], exts = [] }) {
  const e = exts.flat();
  const body = [...u16(version), ...Array(32).fill(1), 0, ...u16(ciphers.length), ...ciphers, 1, 0, ...u16(e.length), ...e];
  return Uint8Array.from([0x16, 3, 1, ...u16(body.length + 4), 1, 0, ...u16(body.length), ...body]);
}
const run = (o, t = 't') => { const b = record(o); return ja4(b, 0, b.length, t); };

const body = {
  0x0010: [0, 3, 2, 0x68, 0x32], 0x000d: [...u16(16), ...list(ALGS)], 0x002b: [7, ...list('0a0a,0304,0303')],
};
const chrome = {
  ciphers: list('1a1a,1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035'),
  exts: ['3a3a', '001b', '0000', '0033', '0010', '4469', '0017', '002d', '000d', '0005', '0023', '0012', '002b', 'ff01', '000b', '000a', '0015', 'dada']
    .map((t) => parseInt(t, 16)).map((t) => ext(t, body[t] || [])),
};
assert.strictEqual(run(chrome), 't13d1516h2_8daaf6152771_e5627efa2ab1', 'the worked example, with GREASE mixed in');
assert.strictEqual(run(chrome, 'q')[0], 'q');
const shuffled = { ciphers: chrome.ciphers.slice().reverse().reduce((a, x, i, all) => (i % 2 ? a : a.concat(all[i + 1], x)), []), exts: chrome.exts.slice().reverse() };
assert.strictEqual(run(shuffled), run(chrome), 'order does not matter');
assert.strictEqual(run({ ciphers: chrome.ciphers, exts: chrome.exts.map((e) => (e[0] === 0 && e[1] === 13 ? ext(13, []) : e)) }).split('_')[2], '6d807ffa2a79', 'no signature algorithms');
assert.strictEqual(run({ version: 0x0301 }), 't10i000000_000000000000_000000000000', 'nothing offered');

for (const [bytes, want] of [['h2', 'h2'], ['http/1.1', 'h1'], ['a', 'aa'], [[0xab], 'ab'], [[0x20], '20'], [[0xab, 0xcd], 'ad'], [[0x20, 0x61], '21'],
  [[0x30, 0xab], '3b'], [[0x61, 0x20], '60'], [[0x30, 0x31, 0xab, 0xcd], '3d'], [[0x30, 0xab, 0xcd, 0x31], '01'], ['', '00']]) {
  assert.strictEqual(alpnChars(Buffer.from(bytes)), want);
}
console.log('all JA4 tests passed');
