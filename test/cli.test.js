const fs = require('fs');
const os = require('os');
const path = require('path');
const zlib = require('zlib');
const assert = require('assert');
const { spawnSync } = require('child_process');
const S = require('../src/session.js');

const run = (args, input) => spawnSync(process.execPath, [path.join(__dirname, '../tools/flowloom.mjs'), ...args], { input, encoding: 'utf8', maxBuffer: 1e8 });
const demo = path.join(__dirname, '../demo/demo.pcap');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'flowloom-'));
try {
  const out = path.join(dir, 'demo.flowloom.gz');
  const a = run([demo, '-o', out, '-n', '1']);
  assert.strictEqual(a.status, 0, a.stderr);
  assert.match(a.stdout, /7,460 packets/);
  assert.match(a.stdout, /100 {2}192\.168\.1\.23 -> 203\.0\.113\.66 8443\/tcp/);
  assert.match(a.stdout, /claimed by 2 MAC/);
  assert(!/192\.168\.1\.195 ->/.test(a.stdout), 'one line was asked for');
  const r = S.read(new Uint8Array(zlib.gunzipSync(fs.readFileSync(out))));
  assert.deepStrictEqual([r.name, r.flows.length, r.meta.packets], ['demo.pcap', 269, 7460]);
  assert(fs.statSync(out).size < 100e3);

  assert.strictEqual(run(['-', '-n', '1'], zlib.gzipSync(fs.readFileSync(demo))).stdout, run([demo, '-n', '1']).stdout, 'from standard input, gzipped');
  for (const [args, why] of [[['nope.pcap'], /no such file/], [[demo, '-o', demo], /overwrite/], [[demo, '--bin', 'x'], /--bin/], [[__filename], /Not a pcap/], [[demo, '--what'], /what/]]) {
    const e = run(args);
    assert.strictEqual(e.status, 1); assert.match(e.stderr, why); assert(!/ at .*\.mjs/.test(e.stderr), 'no stack traces');
  }
  assert.match(run(['--help']).stdout, /Usage/);
} finally { fs.rmSync(dir, { recursive: true, force: true }); }
console.log('all command-line tests passed');
