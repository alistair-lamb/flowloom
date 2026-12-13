const fs = require('fs');
const P = require('../src/parser.js');
const assert = require('assert');
function load(p){ const b = fs.readFileSync(p); return P.parse(b.buffer.slice(b.byteOffset, b.byteOffset+b.length)); }
const a = load(__dirname + '/../demo/demo.pcap');
const b = load(__dirname + '/demo.pcapng');
for (const [label, r] of [['pcap', a], ['pcapng', b]]) {
  console.log(label, r.meta.format, 'packets', r.meta.packets, 'parsed', r.meta.parsed, 'unsupported', r.meta.unsupported, 'flows', r.flows.length, 'dur', (r.meta.end - r.meta.start).toFixed(1), 'sorted', r.meta.sorted);
}
assert.strictEqual(a.meta.packets, b.meta.packets);
assert.strictEqual(a.flows.length, b.flows.length);
assert.strictEqual(a.meta.unsupported, 0);
assert(Math.abs(a.meta.start - b.meta.start) < 1e-5, 'timestamps agree');
console.log('names sample', Object.entries(a.names).slice(0, 4));
assert.deepStrictEqual(a.names['198.51.100.21'][0], 'rr4---sn-a5mekn7s.googlevideo.com');
const beacon = a.flows.filter(f => f.s === '203.0.113.66');
console.log('beacon sessions', beacon.length, 'client', beacon[0].c, beacon[0].sp, 'sni', beacon[0].sni);
assert(beacon.length > 15 && beacon.every(f => f.c === '192.168.1.23' && f.sp === 8443 && !f.sni));
assert(!a.names['203.0.113.66'], 'no DNS for the C2');
const gh = a.flows.find(f => f.sni === 'github.com'); assert(gh && gh.alpn === 'h2,http/1.1');
const wu = a.flows.find(f => f.http && f.http[0].host === 'download.windowsupdate.com'); assert(wu && wu.bs > 14e6);
const dnsf = a.flows.filter(f => f.dns && f.sp === 53); assert(dnsf.length > 10 && dnsf.every(f => f.dns[0].done && f.dns[0].answers.length));
const ntp = a.flows.find(f => f.sp === 123); console.log('ntp', ntp.c, '->', ntp.s);
const ssdp = a.flows.find(f => f.s === '239.255.255.250'); assert(ssdp && ssdp.c === '192.168.1.49');
const zoom = a.flows.find(f => f.s === '203.0.113.81'); assert(zoom && zoom.c === '192.168.1.40' && zoom.sp === 8801);
console.log('macs', Object.keys(a.macs).length, a.macs['192.168.1.23']);
console.log('total MB', (a.meta.bytes/1e6).toFixed(1));
// IP literals in Host headers must not become names
for (const [ip, ns] of Object.entries(a.names)) for (const n of ns) assert(!/^[\d.]+$/.test(n), 'ip literal learned as name: ' + n);
// layer 2 + ARP
console.log('l2', a.meta.l2, 'arp', a.arp.requests, a.arp.replies, 'conflicts', a.arp.conflicts.map(c => c.ip + ' ' + c.macs.map(m => m.mac).join(',')));
assert(a.meta.l2.ARP > 50 && a.meta.l2.LLDP > 10 && a.meta.l2['LLC / 802.3'] > 10);
assert(a.arp.conflicts.length === 1 && a.arp.conflicts[0].ip === '192.168.1.1' && a.arp.conflicts[0].macs.length === 2);
const nb = a.flows.find(f => f.s === '192.168.1.255'); assert(nb && nb.mcast && nb.l2);
assert(!a.flows.find(f => f.sni === 'github.com').mcast);
console.log('all parser tests passed');
