// builds ClientHellos for the tests
const u16 = (n) => [(n >> 8) & 255, n & 255];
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
module.exports = { u16, ext, hello, SNI, KEYSHARE, ECH };
