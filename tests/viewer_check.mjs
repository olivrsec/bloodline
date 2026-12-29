// Runs the embedded viewer against a real report under a tiny DOM shim and
// exercises time-travel, selection, every panel and every deep-link form.
// Fails on any exception. Catches JS runtime bugs without a browser.
//   usage: node tests/viewer_check.mjs report.html
import fs from 'fs';

function makeEl(tag = 'div') {
  const children = [];
  const e = {
    tagName: (tag || 'div').toUpperCase(), className: '', _text: '', children, dataset: {},
    classList: { _s: new Set(), add(...c){c.forEach(x=>this._s.add(x))}, remove(...c){c.forEach(x=>this._s.delete(x))}, contains(c){return this._s.has(c)} },
    set textContent(v){this._text=String(v); children.length=0;}, get textContent(){return this._text;},
    set innerHTML(v){this._text=v; children.length=0;}, get innerHTML(){return this._text;},
    append(...n){n.forEach(x=>children.push(x)); return e;}, appendChild(n){children.push(n); return n;},
    get lastChild(){return children[children.length-1];}, get firstChild(){return children[0];},
    set onclick(f){this._c=f;}, get onclick(){return this._c;},
    addEventListener(){}, scrollIntoView(){}, remove(){}, focus(){},
    querySelector(){return makeEl();}, querySelectorAll(){return [];},
    getContext(){return new Proxy({},{get(){return ()=>{};},set(){return true;}});},
    getBoundingClientRect(){return {width:1000,height:44,left:0};},
    set width(v){this._w=v;}, get width(){return this._w||1000;},
    set height(v){this._h=v;}, get height(){return this._h||44;},
    clientWidth:1000, clientHeight:44, set value(v){this._v=v;}, get value(){return this._v;},
    set max(v){}, set oninput(f){}, set id(v){this._id=v;}, get id(){return this._id||'';},
    style: new Proxy({}, { set(){return true;}, get(){return '';} }),
  };
  return e;
}
const ids = ['head','findings','spark','cursor','slider','stepno','disasm','regs','stack','mem',
             'input','output','compares','calls','lineage','meta','data'];
const byId = {}; ids.forEach(i => byId[i] = makeEl());

const html = fs.readFileSync(process.argv[2], 'utf8');
byId.meta.textContent = /id="meta"[^>]*>([\s\S]*?)<\/script>/.exec(html)[1];
byId.data.textContent = /id="data"[^>]*>([\s\S]*?)<\/script>/.exec(html)[1].trim();

global.document = {
  getElementById: id => byId[id] || makeEl(),
  querySelector: s => { const m = s.match(/#(\w[\w-]*)/); return m && byId[m[1]] ? byId[m[1]] : makeEl(); },
  querySelectorAll: () => [], createElement: t => makeEl(t), addEventListener(){}, body: makeEl(),
};
global.window = { addEventListener(){}, devicePixelRatio: 1 };
global.devicePixelRatio = 1;
global.location = { hash: '' };
global.requestAnimationFrame = f => f();

const src = ['viewer/decode.js','viewer/model.js','viewer/app.js']
  .map(f => fs.readFileSync(f, 'utf8')).join('\n;\n');
// Append a scripted exercise that reuses the viewer's own functions.
const exercise = `
;(() => {
  const n = N;
  for (const s of [0, 1, (n/2)|0, n-1, n-2, 0]) setStep(s);
  for (const p of ['p-regs','p-stack','p-mem','p-io','p-cmp','p-calls']) openTab(p);
  for (const f of META.findings) gotoFinding(f);   // smart-tab + lineage per finding
  // selecting a stack byte must compute lineage without throwing
  const sp = Number(M.readReg(4));
  if (sp > 0x1000) { select(sp, 8); showLineage(cur, sp); }
  for (const h of ['tab=calls&step=' + ((n/3)|0), 'tab=stack&input=0', 'step=' + (n-1)]) {
    location.hash = '#' + h; applyHash();
  }
  console.log('viewer OK: ' + n + ' steps exercised, all panels and deep links ran');
})();
`;
eval(src + exercise);
