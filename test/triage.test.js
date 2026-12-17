const fs = require('fs');
const assert = require('assert');
const P = require('../src/parser.js');
const T = require('../src/triage.js');

// a minimal session, as the viewer hands them to triage
const flow = (o) => Object.assign({ c: '10.0.0.5', s: '203.0.113.9', sp: 443, proto: 6, svc: '443/tcp', grp: false, first: 0, bc: 500, bs: 500, sni: null, http: null }, o);
const every = (gap, n, o) => Array.from({ length: n }, (_, i) => flow(Object.assign({ first: i * gap }, o)));
const ids = (flows, ctx) => {
  const r = T.analyze(flows, Object.assign({ names: {}, dnsSeen: true }, ctx));
  assert.strictEqual(r.size, 1, 'expected one conversation');
  return Array.from(r.values())[0].tags.map((t) => t.id);
};
const named = { names: { '203.0.113.9': ['example.com'] } };

// periodic
assert.deepStrictEqual(ids(every(60, 5), named), ['periodic']);
assert.deepStrictEqual(ids(every(60, 4), named), [], 'four sessions are too few');
assert.deepStrictEqual(ids(every(1, 20), named), [], 'gaps under two seconds are bursts, not beacons');
assert.deepStrictEqual(ids(every(60, 10, { grp: true }), named), [], 'broadcast is periodic by design');
assert.strictEqual(T.periodicity([0, 60, 300, 310, 900, 905]), null, 'irregular');
assert.strictEqual(T.periodicity([240, 0, 180, 60, 120]).med, 60, 'order of sessions does not matter');
const p = T.periodicity([0, 60, 120, 180, 240, 300, 360, 420, 480, 1000]);
assert.deepStrictEqual([p.med, p.within, p.of], [60, 8, 9], 'one missed check-in is tolerated');

// no DNS lookup
assert.deepStrictEqual(ids([flow()]), ['no-dns']);
assert.deepStrictEqual(ids([flow()], named), []);
assert.deepStrictEqual(ids([flow()], { dnsSeen: false }), [], 'no DNS in the capture proves nothing');
assert.deepStrictEqual(ids([flow({ sni: 'example.com' })]), []);
assert.deepStrictEqual(ids([flow({ s: '192.168.1.9' })]), [], 'private address');
assert.deepStrictEqual(ids([flow({ sp: 53, svc: '53/udp', proto: 17 })]), [], 'DNS itself');
assert.deepStrictEqual(ids([flow({ proto: 1, svc: 'icmp' })]), [], 'ICMP');

// upload heavy and cleartext HTTP
assert.deepStrictEqual(ids([flow({ bc: 2e6, bs: 1e5 })], named), ['upload']);
assert.deepStrictEqual(ids([flow({ bc: 2e6, bs: 1e6 })], named), []);
assert.deepStrictEqual(ids([flow({ bc: 6e5 }), flow({ bc: 6e5 })], named), ['upload'], 'sessions add up');
assert.deepStrictEqual(ids([flow({ http: [{ method: 'GET' }] })], named), ['http']);

// conversations split on source, destination and service
assert.strictEqual(T.analyze([flow(), flow({ c: '10.0.0.6' }), flow({ s: '203.0.113.10' }), flow({ svc: '80/tcp', sp: 80 })], { names: {}, dnsSeen: true }).size, 4);

// the demo capture: the beacon trips every warning, and nothing else public does
const b = fs.readFileSync(__dirname + '/../demo/demo.pcap');
const r = P.parse(b.buffer.slice(b.byteOffset, b.byteOffset + b.length));
for (const f of r.flows) { f.svc = f.sp + '/' + f.proto; f.grp = f.mcast; }
const t = T.analyze(r.flows, { names: r.names, dnsSeen: r.meta.dnsSeen });
const tags = (key) => t.get(key).tags.map((x) => x.id);
assert.deepStrictEqual(tags('192.168.1.23|203.0.113.66|8443/6'), ['periodic', 'no-dns', 'upload']);
assert.deepStrictEqual(tags('192.168.1.195|203.0.113.151|443/6'), ['periodic', 'upload'], 'the IP camera');
assert.strictEqual(Array.from(t.values()).filter((x) => x.tags.filter((g) => g.warn).length >= 3).length, 1);
console.log('all triage tests passed');
