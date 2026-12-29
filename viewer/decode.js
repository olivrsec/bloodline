'use strict';
// Reads the trace the C side packed: base64 -> LZ -> columns. Mirrors report.c.

function fromBase64(s) {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// The ten-line LZ77 decoder the packer promised.
function lzDecompress(src, hint) {
  const out = new Uint8Array(hint);
  let ip = 0, op = 0;
  const varint = () => {
    let v = 0, sh = 0, b;
    do { b = src[ip++]; v += (b & 0x7f) * 2 ** sh; sh += 7; } while (b & 0x80);
    return v;
  };
  for (;;) {
    let n = varint();
    while (n--) out[op++] = src[ip++];
    const len = varint();
    if (!len) break;
    let from = op - varint();
    for (let k = 0; k < len; k++) out[op++] = out[from++];
  }
  return out.subarray(0, op);
}

// A cursor over the unpacked bytes, reading the same varints the packer wrote.
class Reader {
  constructor(buf) { this.b = buf; this.p = 0; }
  varint() {
    let v = 0, sh = 0, b;
    do { b = this.b[this.p++]; v += (b & 0x7f) * 2 ** sh; sh += 7; } while (b & 0x80);
    return v;
  }
  svarint() { const v = this.varint(); return (v % 2 ? -(v + 1) / 2 : v / 2); }
  bytes(n) { const r = this.b.subarray(this.p, this.p + n); this.p += n; return r; }
  // A column of n values stored as deltas of a running total.
  column(n) {
    const out = new Float64Array(n);
    let prev = 0;
    for (let i = 0; i < n; i++) { prev += this.svarint(); out[i] = prev; }
    return out;
  }
}

const PAGE = 4096;

function unpack(b64, rawSize) {
  const r = new Reader(lzDecompress(fromBase64(b64), rawSize));

  const nsteps = r.varint();
  const steps = new Uint32Array(nsteps);
  { let prev = 0; for (let i = 0; i < nsteps; i++) { prev += r.svarint(); steps[i] = prev; } }

  const nbase = r.varint();
  const base = [];
  for (let i = 0; i < nbase; i++) base.push({ page: r.varint(), data: r.bytes(PAGE).slice() });

  const nw = r.varint();
  const wStep = r.column(nw), wAddr = r.column(nw), wLen = r.column(nw);
  let total = 0;
  for (let i = 0; i < nw; i++) total += wLen[i];
  const wData = r.bytes(total).slice();

  const nt = r.varint();
  const tStep = r.column(nt), tAddr = r.column(nt), tLen = r.column(nt), tLabel = r.column(nt);

  const nl = r.varint();
  const labels = [];
  for (let i = 0; i < nl; i++) {
    const n = r.varint(), ranges = [];
    for (let k = 0; k < n; k++) { const lo = r.varint(); ranges.push([lo, lo + r.varint()]); }
    labels.push(ranges);
  }

  const nf = r.varint();
  const fStep = r.column(nf), fDst = r.column(nf), fLen = r.column(nf), fKind = r.column(nf), fNsrc = r.column(nf);
  const flows = [];
  let aprev = 0;
  for (let i = 0; i < nf; i++) {
    const src = [];
    for (let k = 0; k < fNsrc[i]; k++) { aprev += r.svarint(); src.push([aprev, r.varint()]); }
    flows.push({ step: fStep[i], dst: fDst[i], len: fLen[i], kind: fKind[i], src });
  }

  return { steps, base, writes: { step: wStep, addr: wAddr, len: wLen, data: wData, n: nw },
           taints: { step: tStep, addr: tAddr, len: tLen, label: tLabel, n: nt }, labels, flows };
}
