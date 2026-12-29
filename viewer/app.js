'use strict';
// The viewer. Scrub through every instruction; click any byte to see which
// input bytes it came from and the path it took.

const META = JSON.parse(document.getElementById('meta').textContent);
const RAW = document.getElementById('data').textContent.trim();

const T = unpack(RAW, META.rawSize);
T.chunks = META.chunks.map(c => ({ addr: c[0], src: c[1], srcoff: c[2], base: c[3], len: c[4], step: c[5] }));
T.sources = META.sources;
T.code = META.code;        // [pc, text, where, inProgram, kind]
T.regions = META.regions;  // [lo, hi, perm, name]
T.input = META.input;      // string, charCodeAt == byte
T.output = META.output;
T.names = META.names;
T.calls = META.calls;      // [step, end, depth, nameId, hijacked]
T.syscalls = META.syscalls;
T.heap = META.heap;        // [ptr, size, step, freed, site]
const M = new Model(T);

const N = T.steps.length;
let cur = 0;               // current step
let sel = null;            // { addr, size }
let hotInput = null;       // an input offset to highlight everywhere it reached
let changed = new Set();   // addresses written on the current step
let originInput = new Set(); // input offsets the selected byte came from
const $ = s => document.querySelector(s);
const el = (tag, cls, txt) => { const e = document.createElement(tag); if (cls) e.className = cls; if (txt != null) e.textContent = txt; return e; };
const hex = (v, w = 0) => v.toString(16).padStart(w, '0');

// ---- taint colour: a stable hue per input offset ----------------------------
function hueOf(off) { return (off * 47) % 360; }
function labelColor(label) {
  if (!label) return null;
  const ranges = T.labels[label];
  if (!ranges || !ranges.length) return null;
  const h = hueOf(ranges[0][0]);
  const many = ranges.length > 1 || ranges[0][1] - ranges[0][0] > 1;
  return `hsl(${h} 85% ${many ? 60 : 68}%)`;
}
function byteLabel(addr) { return M.labelAt(addr, cur); }
function labelHas(label, off) {
  if (!label) return false;
  for (const [lo, hi] of T.labels[label]) if (off >= lo && off < hi) return true;
  return false;
}
function changedThisStep() {
  const w = T.writes, out = new Set();
  let lo = 0, hi = w.n;
  while (lo < hi) { const m = (lo + hi) >> 1; if (w.step[m] < cur) lo = m + 1; else hi = m; }
  for (let i = lo; i < w.n && w.step[i] === cur; i++)
    for (let j = 0; j < w.len[i]; j++) out.add(w.addr[i] + j);
  return out;
}

// ---- the top bar ------------------------------------------------------------
function header() {
  const c = META.check;
  const ok = c.wrong === 0 && c.registers === 0 && c.unknown === 0;
  const badge = ok
    ? `<span class="ok">verified · ${(c.bytes).toLocaleString()} bytes match the real process</span>`
    : `<span class="warn">${c.wrong} bytes, ${c.registers} registers, ${c.unknown} instructions off model</span>`;
  $('#head').innerHTML =
    `<div class="title">bloodline</div>
     <div class="cmd">${esc(META.cmdline)}</div>
     <div class="meta">${N.toLocaleString()} instructions · ${META.inputBytes} input bytes · ${esc(META.ended)}</div>
     <div class="check">${badge}</div>`;
}
const esc = s => (s ?? '').replace(/[&<>]/g, m => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[m]));

// ---- findings ---------------------------------------------------------------
function tabForFinding(kind) {
  if (/hijack|overwrite|canary/.test(kind)) return 'p-stack';
  if (/heap|free|arbitrary|crash|index|integer/.test(kind)) return 'p-mem';
  if (/format|command|comparison|leak/.test(kind)) return 'p-io';
  return 'p-regs';
}
function gotoFinding(f) {
  setStep(f.at);
  if (f.loc >= 0x1000) select(f.loc, f.len || 8);
  openTab(tabForFinding(f.kind));
  showLineage(f.at, f.loc);
  document.querySelectorAll('.finding').forEach((e, i) => e.classList.toggle('active', META.findings[i] === f));
}
function findings() {
  const box = $('#findings');
  box.innerHTML = '';
  if (!META.findings.length) { box.append(el('div', 'empty', 'No findings.')); return; }
  for (const f of META.findings) {
    const d = el('div', 'finding sev-' + f.severity);
    d.append(el('div', 'fkind', f.kind));
    d.append(el('div', 'ftitle', f.title));
    d.append(el('div', 'fdetail', f.detail));
    if (f.input) d.append(el('div', 'forigin', '← ' + f.input));
    d.onclick = () => gotoFinding(f);
    box.append(d);
  }
}

// ---- the timeline scrubber --------------------------------------------------
function buildTimeline() {
  const canvas = $('#spark'), ctx = canvas.getContext('2d');
  const W = canvas.width = canvas.clientWidth * devicePixelRatio;
  const H = canvas.height = 44 * devicePixelRatio;
  // depth of the call stack over time, so the shape of the run is visible
  const depth = new Float64Array(W);
  let max = 1;
  for (const c of T.calls) {
    const x = Math.floor(c[0] / N * W);
    if (x < W) { depth[x] = Math.max(depth[x], c[2] + 1); max = Math.max(max, c[2] + 1); }
  }
  let run = 0;
  for (let x = 0; x < W; x++) { run = depth[x] || run; depth[x] = run; }
  ctx.fillStyle = '#1b2330';
  ctx.fillRect(0, 0, W, H);
  ctx.fillStyle = '#2d6cdf';
  for (let x = 0; x < W; x++) ctx.fillRect(x, H - depth[x] / max * H, 1, depth[x] / max * H);
  // marks for findings
  for (const f of META.findings) {
    ctx.fillStyle = f.severity === 'critical' ? '#ff5468' : f.severity === 'high' ? '#ffb454' : '#7a8499';
    ctx.fillRect(f.step / N * W - devicePixelRatio, 0, 2 * devicePixelRatio, H);
  }
  canvas.onclick = e => setStep(Math.round(e.offsetX / canvas.clientWidth * (N - 1)));
}
function timelineCursor() { $('#cursor').style.left = (cur / (N - 1) * 100) + '%'; }

// ---- disassembly trace ------------------------------------------------------
function disasm() {
  const box = $('#disasm');
  box.innerHTML = '';
  const from = Math.max(0, cur - 60), to = Math.min(N, cur + 140);
  for (let s = from; s < to; s++) {
    const code = T.code[T.steps[s]];
    const row = el('div', 'ins' + (s === cur ? ' now' : '') + (code[3] ? ' own' : ''));
    row.append(el('span', 'snum', s));
    row.append(el('span', 'swhere', code[2]));
    row.append(el('span', 'stext', code[1]));
    row.onclick = () => setStep(s);
    if (s === cur) row.id = 'nowrow';
    box.append(row);
  }
  const now = $('#nowrow');
  if (now) now.scrollIntoView({ block: 'center' });
}

// ---- registers --------------------------------------------------------------
function regs() {
  const box = $('#regs');
  box.innerHTML = '';
  const code = T.code[T.steps[cur]];
  const add = (name, addr, val) => {
    const r = el('div', 'reg');
    r.append(el('span', 'rname', name));
    const v = el('span', 'rval', val);
    const lab = byteLabelSpan(addr, 8);
    if (lab) { v.style.color = lab; v.classList.add('tainted'); }
    if (addr >= 0 && hotInput != null) for (let i = 0; i < 8; i++) if (labelHas(byteLabel(addr + i), hotInput)) { r.classList.add('hot'); break; }
    if (addr >= 0) for (let i = 0; i < 8; i++) if (changed.has(addr + i)) { r.classList.add('changed'); break; }
    r.append(v);
    r.onclick = () => { select(addr, 8); showLineage(cur, addr); };
    box.append(r);
  };
  for (let i = 0; i < 16; i++) add(GPR_NAMES[i], i * 8, '0x' + hex(M.readReg(i)));
  add('rip', -1, '0x' + hex(BigInt(code[0])));
  box.lastChild.onclick = null;
  const fl = M.flags(), names = ['cf', , 'pf', , 'af', , 'zf', 'sf', , , 'df', 'of'];
  const set = [];
  names.forEach((n, i) => { if (n && (fl >> i & 1)) set.push(n); });
  const r = el('div', 'reg'); r.append(el('span', 'rname', 'flags')); r.append(el('span', 'rval', set.join(' ') || '-')); box.append(r);
}
function byteLabelSpan(addr, n) {
  if (addr < 0) return null;
  for (let i = 0; i < n; i++) { const l = byteLabel(addr + i); if (l) return labelColor(l); }
  return null;
}

// ---- a hex panel shared by stack and memory ---------------------------------
function hexDump(box, start, rows, highlightSp) {
  box.innerHTML = '';
  const sp = M.readReg(4);
  for (let r = 0; r < rows; r++) {
    const addr = start + BigInt(r * 16);
    const line = el('div', 'hexrow');
    line.append(el('span', 'haddr', '0x' + hex(addr, 12)));
    const bytesEl = el('span', 'hbytes'), asc = el('span', 'hasc');
    for (let i = 0; i < 16; i++) {
      const a = Number(addr) + i;
      const v = M.peek(a);
      const b = el('span', 'hb');
      if (v == null) { b.textContent = '··'; b.classList.add('unmapped'); }
      else {
        b.textContent = hex(v, 2);
        const lab = byteLabel(a);
        if (lab) { b.style.background = labelColor(lab); b.classList.add('t'); }
        if (hotInput != null && labelHas(lab, hotInput)) b.classList.add('hot');
        if (changed.has(a)) b.classList.add('changed');
        if (sel && a >= sel.addr && a < sel.addr + sel.size) b.classList.add('sel');
        if (highlightSp && BigInt(a) === sp) b.classList.add('sp');
        b.onclick = () => { select(a, 1); showLineage(cur, a); };
      }
      bytesEl.append(b);
      const ch = v == null ? ' ' : (v >= 32 && v < 127 ? String.fromCharCode(v) : '.');
      asc.append(el('span', 'ac', ch));
    }
    line.append(bytesEl); line.append(asc);
    box.append(line);
  }
}
function stack() { hexDump($('#stack'), M.readReg(4) & ~15n, 20, true); }
function memory() {
  const base = sel ? BigInt(sel.addr) & ~15n : M.readReg(5) & ~15n;
  hexDump($('#mem'), base - 32n, 24);
}

// ---- input and output, coloured by where each byte flowed -------------------
function io() {
  const inBox = $('#input'); inBox.innerHTML = '';
  for (let i = 0; i < T.input.length; i++) {
    const b = T.input.charCodeAt(i);
    const span = el('span', 'ib', b >= 32 && b < 127 ? T.input[i] : '·');
    span.style.background = `hsl(${hueOf(i)} 85% 65%)`;
    span.title = `input[${i}] = 0x${hex(b, 2)} — click to trace it forward`;
    if (hotInput === i) span.classList.add('pin');
    if (originInput.has(i)) span.classList.add('origin');
    span.onclick = () => { hotInput = hotInput === i ? null : i; io(); render(); };
    inBox.append(span);
  }
  const outBox = $('#output');
  outBox.textContent = T.output || '(no output captured)';
}

// ---- comparisons: what the program checked the input against ----------------
function compares() {
  const box = $('#compares'); box.innerHTML = '';
  if (!META.comparisons.length) { box.append(el('div', 'empty', 'No input-dependent comparisons.')); return; }
  for (const c of META.comparisons) {
    const d = el('div', 'cmp' + (c.equal ? ' eq' : ''));
    const txt = c.fn ? `${esc(c.a)}  ${c.equal ? '==' : '≠'}  ${esc(c.b)}`
                     : `${c.a} ${c.equal ? '==' : '≠'} ${c.b}`;
    d.append(el('span', 'cstep', 'step ' + c.step));
    d.append(el('span', 'ctext', txt));
    d.onclick = () => setStep(c.step);
    box.append(d);
  }
}

// ---- calls: the live backtrace at the current step ----------------------------
function calls() {
  const box = $('#calls'); box.innerHTML = '';
  // the stack right now: calls that have started but not returned, by depth
  const live = [];
  for (const c of T.calls) if (c[0] <= cur && c[1] > cur) live.push(c);
  live.sort((a, b) => a[2] - b[2]);
  box.append(el('div', 'lhead', 'Call stack at this step'));
  if (!live.length) box.append(el('div', 'empty', 'Below the first recorded call.'));
  for (const c of live) {
    const r = el('div', 'callrow' + (c[4] ? ' hijacked' : ''));
    r.style.paddingLeft = (6 + Math.min(c[2], 12) * 12) + 'px';
    r.append(el('span', 'cnm', T.names[c[3]]));
    r.append(el('span', 'crange', `${c[0]}–${c[1]}`));
    r.onclick = () => setStep(c[0]);
    box.append(r);
  }
  // calls that start within the visible disasm window, to click into
  box.append(el('div', 'lhead', 'Nearby calls'));
  const near = T.calls.filter(c => c[0] >= cur - 40 && c[0] <= cur + 300).slice(0, 80);
  for (const c of near) {
    const r = el('div', 'callrow' + (c[0] === cur ? ' now' : '') + (c[4] ? ' hijacked' : ''));
    r.append(el('span', 'cstep', c[0]));
    r.append(el('span', 'cnm', T.names[c[3]]));
    r.onclick = () => setStep(c[0]);
    box.append(r);
  }
}

// ---- lineage panel ----------------------------------------------------------
function showLineage(step, addr) {
  const box = $('#lineage'); box.innerHTML = '';
  if (addr < 0x1000) { box.append(el('div', 'empty', 'Pick a memory byte.')); return; }
  const anyLabel = (() => { for (let i = 0; i < (sel ? sel.size : 1); i++) if (M.labelAt(addr + i, step)) return addr + i; return -1; })();
  if (anyLabel < 0) { box.append(el('div', 'empty', 'This byte does not depend on the input.')); return; }
  const { input, hops } = M.traceBack(step, anyLabel);
  box.append(el('div', 'lhead', 'How this byte got here'));
  if (input >= 0) {
    const w = inputWhere(T, input);
    const v = T.input.charCodeAt(input);
    const line = el('div', 'lorigin');
    line.innerHTML = `<b>${w ? esc(w.source) : '?'}[${w ? w.off : input}]</b> = 0x${hex(v, 2)}` + (v >= 32 && v < 127 ? ` '${esc(String.fromCharCode(v))}'` : '');
    line.style.borderColor = `hsl(${hueOf(input)} 85% 60%)`;
    box.append(line);
  }
  const list = el('div', 'lhops');
  const show = hops.slice().reverse();
  for (const h of show) {
    const code = T.code[T.steps[h.step]];
    const row = el('div', 'lhop');
    row.append(el('span', 'lstep', h.step));
    row.append(el('span', 'ltext', code[1]));
    row.onclick = () => { setStep(h.step); select(h.addr, 1); };
    list.append(row);
  }
  box.append(list);
}

// ---- driving ----------------------------------------------------------------
function select(addr, size) {
  sel = { addr: Number(addr), size };
  originInput = new Set();
  if (sel.addr >= 0x1000)
    for (let i = 0; i < size; i++) {
      if (!M.labelAt(sel.addr + i, cur)) continue;
      const { input } = M.traceBack(cur, sel.addr + i);
      if (input >= 0) originInput.add(input);
    }
  io();
}
function setStep(s) {
  cur = Math.max(0, Math.min(N - 1, s | 0));
  M.seek(cur);
  render();
}
function render() {
  $('#stepno').textContent = cur.toLocaleString();
  changed = changedThisStep();
  timelineCursor();
  disasm(); regs(); stack(); memory(); calls();
  if (sel) showLineage(cur, sel.addr);
}

function keys(e) {
  if (e.target.tagName === 'INPUT') return;
  const step = e.shiftKey ? 100 : 1;
  if (e.key === 'ArrowRight' || e.key === 'l') setStep(cur + step);
  else if (e.key === 'ArrowLeft' || e.key === 'h') setStep(cur - step);
  else if (e.key === 'Home' || e.key === 'g') setStep(0);
  else if (e.key === 'End' || e.key === 'G') setStep(N - 1);
  else if ((e.key === 'n' || e.key === 'p') && META.findings.length) {
    const fs = META.findings.map(f => f.at).sort((a, b) => a - b);
    const next = e.key === 'n' ? fs.find(a => a > cur) : [...fs].reverse().find(a => a < cur);
    const f = META.findings.find(x => x.at === (next ?? fs[0]));
    if (f) gotoFinding(f);
  }
  else return;
  e.preventDefault();
}

function openTab(pane) {
  const tab = document.querySelector(`.tab[data-pane="${pane}"]`);
  if (!tab) return;
  document.querySelectorAll('.tab').forEach(x => x.classList.remove('on'));
  document.querySelectorAll('.pane').forEach(x => x.classList.remove('on'));
  tab.classList.add('on');
  $('#' + pane).classList.add('on');
}
function tabs() { document.querySelectorAll('.tab').forEach(t => t.onclick = () => openTab(t.dataset.pane)); }

// Deep links: #step=1234 jumps there, #tab=cmp opens a panel. Shareable.
function applyHash() {
  const h = new URLSearchParams(location.hash.slice(1));
  if (h.has('tab')) openTab('p-' + h.get('tab'));
  if (h.has('input')) { hotInput = +h.get('input'); io(); }
  if (h.has('step')) setStep(+h.get('step'));
}

header(); findings(); buildTimeline(); io(); compares(); tabs();
$('#slider').max = N - 1;
$('#slider').oninput = e => setStep(+e.target.value);
document.addEventListener('keydown', keys);
window.addEventListener('resize', buildTimeline);
// Open on the first critical finding if there is one, else the start.
const first = META.findings.find(f => f.severity === 'critical') || META.findings[0];
if (first) { setStep(first.at); if (first.loc >= 0x1000) { select(first.loc, first.len || 8); } }
render();
applyHash();
window.addEventListener('hashchange', applyHash);
