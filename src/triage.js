/* flowloom triage — decides which conversations look worth a closer look. No dependencies, no DOM.
 * Runs in the browser and under Node.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/flowloom */
(function (root) {
  'use strict';

  function isPrivate(ip) {
    return /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|127\.|169\.254\.|fe80:|fc|fd|::1$)/i.test(ip);
  }

  function median(values) {
    if (!values.length) return undefined;
    const a = Float64Array.from(values).sort();
    const m = a.length >> 1;
    return a.length % 2 ? a[m] : (a[m - 1] + a[m]) / 2;
  }
  function deviation(values) {
    const mean = values.reduce((s, x) => s + x, 0) / values.length;
    return Math.sqrt(values.reduce((s, x) => s + (x - mean) ** 2, 0) / (values.length - 1));
  }

  // Sessions that start on a regular interval: at least 80% of the gaps within 10% of the median gap.
  function periodicity(starts) {
    if (starts.length < 5) return null;
    const t = Float64Array.from(starts).sort();
    const gaps = [];
    for (let i = 1; i < t.length; i++) gaps.push(t[i] - t[i - 1]);
    const med = median(gaps);
    if (med < 2) return null;
    const close = gaps.filter((x) => Math.abs(x - med) <= med * 0.1);
    const jitter = close.length > 1 ? deviation(close) / med : 0;
    if (close.length / gaps.length < 0.8 || jitter > 0.05) return null;
    return { med, within: close.length, of: gaps.length, jitter };
  }

  function convKey(f) { return f.c + '|' + f.s + '|' + f.svc; }

  // A public address contacted without resolving a name first. Says nothing if the capture holds no DNS at all.
  function noDns(c, ctx) {
    return ctx.dnsSeen && (c.proto === 6 || c.proto === 17) && !isPrivate(c.s) && !c.grp && !ctx.names[c.s] &&
      c.sp !== 53 && c.sp !== 123 && !c.flows.some((f) => f.sni);
  }

  function triage(c, ctx) {
    const periodic = periodicity(c.flows.map((f) => f.first));
    const tags = [];
    if (periodic && !c.grp) tags.push({ id: 'periodic', warn: true });   // broadcast and multicast are periodic by design
    if (noDns(c, ctx)) tags.push({ id: 'no-dns', warn: true });
    if (c.bc >= 1e6 && c.bc > 3 * c.bs) tags.push({ id: 'upload', warn: true });
    if (c.flows.some((f) => f.http)) tags.push({ id: 'http', warn: false });
    return { periodic, tags };
  }

  // Judge every conversation once, over the whole capture, so a filter or time window can't change the verdict.
  // ctx: { names: { ip: [name, …] }, dnsSeen: boolean }. Returns a Map of convKey -> { periodic, tags }.
  function analyze(flows, ctx) {
    const convs = new Map();
    for (const f of flows) {
      const key = convKey(f);
      let c = convs.get(key);
      if (!c) { c = { s: f.s, sp: f.sp, proto: f.proto, grp: f.grp, flows: [], bc: 0, bs: 0 }; convs.set(key, c); }
      c.flows.push(f);
      c.bc += f.bc; c.bs += f.bs;
    }
    const out = new Map();
    for (const [key, c] of convs) out.set(key, triage(c, ctx));
    return out;
  }

  const api = { analyze, convKey, periodicity, isPrivate };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.FlowloomTriage = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
