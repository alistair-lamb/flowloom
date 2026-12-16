/* flowloom triage — decides which conversations look worth a closer look. No dependencies, no DOM.
 * Runs in the browser and under Node.
 * Copyright (c) 2026 Alistair Lamb · MIT License · https://github.com/alistair-lamb/flowloom */
(function (root) {
  'use strict';

  // What each tag adds to a conversation's score. No single tag reaches 60 ("high"): it takes signals stacking up.
  const POINTS = {
    'no-dns': 40, periodic: 25, jittered: 20, 'no-sni': 20, 'dyn-dns': 20, 'tls-port': 15, upload: 15, 'same-size': 10, http: 10,
  };
  const HIGH = 60, MEDIUM = 40;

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

  // Sessions that start on a regular interval. Two ways to qualify:
  //   steady    5+ sessions, 80% of the gaps within 10% of the median gap
  //   jittered  8+ sessions, half the gaps within 28% of the median and 80% within 60%. Holds up to about
  //             +/-50% of random jitter; random (Poisson) traffic passes under 2% of the time.
  // spread is how far a typical gap sits from the median, as a fraction of it.
  function periodicity(starts) {
    if (starts.length < 5) return null;
    const t = Float64Array.from(starts).sort();
    const gaps = [];
    for (let i = 1; i < t.length; i++) gaps.push(t[i] - t[i - 1]);
    const med = median(gaps);
    if (med < 2) return null;
    const within = (share) => gaps.filter((x) => Math.abs(x - med) <= med * share);
    const spread = median(gaps.map((x) => Math.abs(x - med))) / med;
    const close = within(0.1);
    const jitter = close.length > 1 ? deviation(close) / med : 0;
    if (close.length / gaps.length >= 0.8 && jitter <= 0.05) return { steady: true, med, within: close.length, of: gaps.length, jitter, spread };
    const near = within(0.6);
    if (starts.length >= 8 && spread <= 0.28 && near.length / gaps.length >= 0.8) return { steady: false, med, within: near.length, of: gaps.length, jitter: null, spread };
    return null;
  }

  // Ports where TLS is expected. 3389 is there because RDP wraps itself in TLS.
  const TLS_PORTS = new Set([25, 110, 143, 443, 465, 563, 587, 636, 853, 989, 990, 993, 995, 1433, 2376, 3269, 3306, 3389, 5061, 5222, 5223,
    5228, 5229, 5230, 5269, 5432, 5671, 6443, 6514, 8443, 8883, 9443]);
  const MAIL_PORTS = new Set([25, 465, 587]);   // mail servers often skip SNI

  // True if the name, or any parent of it, is in the set: "a.b.example.com" matches "example.com".
  function inDomains(name, set) {
    for (let d = name; d;) {
      if (set.has(d)) return true;
      const dot = d.indexOf('.');
      if (dot < 0) return false;
      d = d.slice(dot + 1);
    }
    return false;
  }
  function parseDomains(text) {
    return new Set(text.split('\n').map((l) => l.trim().toLowerCase()).filter((l) => l && l[0] !== '#'));
  }

  function convKey(f) { return f.c + '|' + f.s + '|' + f.svc; }

  // A public address contacted without resolving a name first. Says nothing if the capture holds no DNS at all,
  // if the connection was already open when the capture began (its lookup would have come before), or if only part
  // of its ClientHello was captured (the name may be in the rest).
  function noDns(c, ctx) {
    return ctx.dnsSeen && (c.proto === 6 || c.proto === 17) && !isPrivate(c.s) && !c.grp && !ctx.names[c.s] &&
      c.sp !== 53 && c.sp !== 123 && !c.flows.some((f) => f.sni) && c.flows.some((f) => f.start) && !c.flows.some((f) => f.tls === 'partial');
  }

  const SMALL = 50e3;   // a check-in moves little data; video players also fetch on a loose rhythm, but in big pieces

  // Check-ins from one implant tend to be nearly the same size: 80% of sessions within 10% of the median sent.
  function sameSize(c) {
    if (c.flows.length < 5 || c.sp === 53 || c.sp === 123) return false;
    const sent = c.flows.map((f) => f.bc);
    const med = median(sent);
    return med < 5000 && sent.filter((x) => Math.abs(x - med) <= med * 0.1).length / sent.length >= 0.8;
  }

  function triage(c, ctx) {
    let periodic = periodicity(c.flows.map((f) => f.first));
    if (periodic && !periodic.steady && median(c.flows.map((f) => f.bc + f.bs)) > SMALL) periodic = null;
    const tags = [];
    if (periodic && !c.grp) tags.push({ id: periodic.steady ? 'periodic' : 'jittered', warn: true });   // broadcast and multicast are periodic by design
    if (noDns(c, ctx)) tags.push({ id: 'no-dns', warn: true });
    if (!c.grp && !isPrivate(c.s)) {
      const tls = c.flows.filter((f) => f.tls);
      // only a complete hello proves the name is missing rather than cut off
      if (tls.some((f) => f.tls === 'full') && !tls.some((f) => f.sni) && !MAIL_PORTS.has(c.sp)) tags.push({ id: 'no-sni', warn: true });
      if (tls.length && !TLS_PORTS.has(c.sp)) tags.push({ id: 'tls-port', warn: true });
      if (ctx.dynDns && (ctx.names[c.s] || []).some((n) => inDomains(n, ctx.dynDns))) tags.push({ id: 'dyn-dns', warn: true });
    }
    if (c.bc >= 1e6 && c.bc > 3 * c.bs) tags.push({ id: 'upload', warn: true });
    if (!c.grp && sameSize(c)) tags.push({ id: 'same-size', warn: false });
    if (c.flows.some((f) => f.http)) tags.push({ id: 'http', warn: false });
    for (const t of tags) t.points = POINTS[t.id];
    const score = Math.min(100, tags.reduce((s, t) => s + t.points, 0));
    return { periodic, tags, score, level: score >= HIGH ? 'high' : score >= MEDIUM ? 'medium' : 'low' };
  }

  // Judge every conversation once, over the whole capture, so a filter or time window can't change the verdict.
  // ctx: { names: { ip: [name, …] }, dnsSeen: boolean, dynDns: Set of domains }. Returns a Map of convKey -> { periodic, tags, score, level }.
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

  const api = { POINTS, HIGH, analyze, convKey, periodicity, isPrivate, inDomains, parseDomains };
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  root.FlowloomTriage = api;
})(typeof self !== 'undefined' ? self : typeof globalThis !== 'undefined' ? globalThis : this);
