'use strict';
// Reconstructs register and memory state at any step, and traces a byte to its
// source. The trace is an undo log: move either way by applying or undoing writes.

const LOC_FLAGS = 0x80, LOC_VEC = 0x200, LOC_END = 0x400;
const GPR_NAMES = ['rax','rcx','rdx','rbx','rsp','rbp','rsi','rdi','r8','r9','r10','r11','r12','r13','r14','r15'];

class Model {
  constructor(t) {
    this.t = t;
    this.mem = new Map();                 // page number -> Uint8Array (live state)
    this.origin = new Map();              // the same, at step 0, for cheap resets
    for (const b of t.base) { this.mem.set(b.page, b.data.slice()); this.origin.set(b.page, b.data); }

    // Replay once to learn the byte each write replaced, so we can undo.
    const w = t.writes;
    this.undo = new Uint8Array(w.data.length);
    let off = 0;
    for (let i = 0; i < w.n; i++) {
      const addr = w.addr[i], len = w.len[i];
      for (let j = 0; j < len; j++) {
        const a = addr + j, pg = Math.floor(a / PAGE);
        let p = this.mem.get(pg);
        if (!p) { p = new Uint8Array(PAGE); this.mem.set(pg, p); }
        this.undo[off + j] = p[a % PAGE];
        p[a % PAGE] = w.data[off + j];
      }
      off += len;
    }
    this.woff = new Float64Array(w.n + 1);  // start of each write's data
    for (let i = 0; i < w.n; i++) this.woff[i + 1] = this.woff[i] + w.len[i];
    this.applied = w.n;                       // memory now holds the final state
    this.pos = t.steps.length;
  }

  // First write index whose step is >= s (how many writes happened before step s).
  writesBefore(s) {
    const st = this.t.writes.step;
    let lo = 0, hi = this.t.writes.n;
    while (lo < hi) { const m = (lo + hi) >> 1; if (st[m] < s) lo = m + 1; else hi = m; }
    return lo;
  }

  seek(step) {
    const target = this.writesBefore(step);
    const w = this.t.writes;
    while (this.applied < target) {         // redo
      const i = this.applied, addr = w.addr[i], o = this.woff[i];
      for (let j = 0; j < w.len[i]; j++) this.poke(addr + j, w.data[o + j]);
      this.applied++;
    }
    while (this.applied > target) {         // undo
      const i = this.applied - 1, addr = w.addr[i], o = this.woff[i];
      for (let j = 0; j < w.len[i]; j++) this.poke(addr + j, this.undo[o + j]);
      this.applied--;
    }
    this.pos = step;
  }

  poke(a, v) {
    const pg = Math.floor(a / PAGE);
    let p = this.mem.get(pg);
    if (!p) { p = new Uint8Array(PAGE); this.mem.set(pg, p); }
    p[a % PAGE] = v;
  }
  peek(a) { const p = this.mem.get(Math.floor(a / PAGE)); return p ? p[a % PAGE] : null; }
  mapped(a) { return this.mem.has(Math.floor(a / PAGE)); }

  readReg(r) {                              // r in 0..15, little endian to a BigInt
    let v = 0n;
    for (let i = 7; i >= 0; i--) v = (v << 8n) | BigInt(this.peek(r * 8 + i) ?? 0);
    return v;
  }
  flags() { let v = 0; for (let i = 0; i < 4; i++) v |= (this.peek(LOC_FLAGS + i) ?? 0) << (8 * i); return v >>> 0; }

  // Which input the byte at `addr` carried in the state just before `step`.
  labelAt(addr, step) {
    const tn = this.t.taints;
    let lo = 0, hi = tn.n;
    while (lo < hi) { const m = (lo + hi) >> 1; if (tn.step[m] < step) lo = m + 1; else hi = m; }
    for (let i = lo - 1; i >= 0; i--)
      if (addr >= tn.addr[i] && addr < tn.addr[i] + tn.len[i]) return tn.label[i];
    return 0;
  }

  // Follow one byte back through the moves to the input index it came from.
  // Returns { input, hops:[{step,addr}] } or null.
  traceBack(step, addr, limit = 400) {
    const f = this.t.flows, hops = [];
    let at = step, a = addr;
    for (let i = f.length - 1; i >= 0; i--) {
      const fl = f[i];
      if (fl.step >= at || a < fl.dst || a >= fl.dst + fl.len) continue;
      if (hops.length < limit) hops.push({ step: fl.step, addr: a });
      at = fl.step;
      const k = a - fl.dst;
      if (fl.kind === 3) {                  // F_SOURCE: look up the input index
        const idx = this.sourceIndex(fl.step, a);
        return { input: idx, hops };
      }
      if (fl.kind === 0) a = fl.src[0][0] + Math.min(k, fl.src[0][1] - 1);  // copy
      else if (fl.kind === 2) a = fl.src[0][0] + (fl.len - 1 - k);          // reverse
      else {                                                                 // mix
        let next = -1;
        for (const [sa, sl] of fl.src) if (k < sl && this.labelAt(sa + k, at)) { next = sa + k; break; }
        if (next < 0) for (const [sa, sl] of fl.src) { for (let b = 0; b < sl; b++) if (this.labelAt(sa + b, at)) { next = sa + b; break; } if (next >= 0) break; }
        if (next < 0) return { input: -1, hops };
        a = next;
      }
      if (!at) return { input: -1, hops };
    }
    return { input: -1, hops };
  }

  sourceIndex(step, addr) {
    for (const c of this.t.chunks)
      if (c.step === step && addr >= c.addr && addr < c.addr + c.len) return c.base + (addr - c.addr);
    return -1;
  }
}

// An input offset -> {source name, offset within it} using the chunk table.
function inputWhere(t, idx) {
  for (const c of t.chunks)
    if (idx >= c.base && idx < c.base + c.len)
      return { source: t.sources[c.src], off: idx - c.base + c.srcoff };
  return null;
}
