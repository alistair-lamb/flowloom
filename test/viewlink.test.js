const assert = require('assert');
const { encode, decode } = require('../src/viewlink.js');

const full = { query: 'src:192.168.1.0/24 host:*a b* bytes>1M !tag:http & # %', metric: 'sent', scale: 'log', colorBy: 'svc', win: [12.5, 300], hideGroup: true, hideList: true };
assert.deepStrictEqual(decode('#' + encode(full)), full);
assert.deepStrictEqual(decode(encode({ query: 'dport:443' })), { query: 'dport:443' });
assert.strictEqual(decode(''), null);
assert.strictEqual(decode('#section-2'), null);
assert.strictEqual(decode('#metric=evil&scale=__proto__&t=5-1'), null, 'only known values, and time runs forward');
assert.strictEqual(decode('#q=' + 'x'.repeat(9000)).query.length, 2000);
console.log('all view link tests passed');
