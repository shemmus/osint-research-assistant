// Page scanner and bulk triage.
// One of the content/*.js files injected together into the page's isolated
// world, in the order listed in background.js (CONTENT_FILES). They share one
// global scope and are injected only once per page.

// ── Page Scanner ──────────────────────────────────────────────────────────
let scanActive = false;
let scanIndex  = -1;
let scanCapped = false;
const SCAN_CLS = '__osint_ioc__';
const SCAN_BAR = '__osint_bar__';

// Ceilings measured against a synthetic 4,000-paragraph page, where the
// uncapped scan injected 16,000 spans and froze the tab for 1.4s.
const MAX_MARKS  = 1500;   // spans injected into the page
const MAX_TRIAGE = 400;    // unique indicators graded in one batch
const MAX_ROWS   = 250;    // rows rendered in the triage list

// Octet-validated so version strings (1.2.3.4) and invalid addresses
// (999.1.1.1) no longer get highlighted as IOCs.
const OCTET = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';

// Threat reports almost never print a live indicator: 185.220.101[.]45,
// evil(.)com, hxxps://x[.]y/z, user[at]mail[.]com. Every pattern below
// accepts those spellings and refang() turns the match back into the real
// value; the page keeps showing what the author wrote.
const DOT = '(?:\\.|\\[\\.\\]|\\(\\.\\)|\\{\\.\\}|\\[dot\\]|\\(dot\\))';

// Common and commonly abused TLDs. A whitelist, not "any 2+ letters", so
// file names (report.pdf, setup.exe) and code (obj.value) stay unmarked.
// .zip and .mov are left out on purpose: they are far more often file names.
const TLDS = [
  'com','net','org','info','biz','io','co','me','tv','cc','ws','pw','su',
  'gov','edu','mil','int','onion',
  'uk','de','ru','cn','fr','jp','br','it','ca','au','nl','in','es','ch','at','be','dk','no','se','fi',
  'pl','cz','ro','hu','gr','pt','ie','il','tr','ua','kz','by','ir','kr','tw','hk','sg','my','id','th',
  'vn','ph','pk','bd','lk','mx','ar','cl','pe','za','ng','ke','eg','sa','ae','nz','us','eu','to','ly',
  'tk','ml','ga','cf','gq','cn','top','xyz','site','shop','store','online','live','club','tech','space',
  'website','icu','cyou','buzz','rest','fun','life','world','today','click','link','work','email',
  'services','support','cloud','host','page','lol','monster','sbs','bond','cfd','quest','homes','app',
  'dev','best','vip','win','bid','loan','men','date','download','stream','review','trade','party',
  'science','racing','cricket','accountant','faith','gdn','mobi','pro','name','asia','digital','network'
];
const TLD_RE = `(?:${[...new Set(TLDS)].join('|')})`;

const SCAN_PATTERNS = [
  // http, hxxp, hXXps, with :// or [://] or [:]//; runs until whitespace or a
  // quote/bracket that cannot be part of it, then sheds trailing punctuation.
  { type: 'url',    re: /\b(?:h(?:tt|xx|XX|\*\*)ps?|fxp|meow)(?::\/\/|\[:\/\/\]|\[:\]\/\/)[^\s<>"'`]+/gi },
  // Trailing "." is allowed (sentence end) but ".<digit>" is not (version strings).
  { type: 'ip',     re: new RegExp(`(?<![\\w.\\]])${OCTET}(?:${DOT}${OCTET}){3}(?![\\w])(?!\\.\\d)`, 'g') },
  { type: 'cve',    re: /\bCVE-\d{4}-\d{4,7}\b/gi },
  { type: 'sha256', re: /(?<![a-fA-F0-9])[a-fA-F0-9]{64}(?![a-fA-F0-9])/g },
  { type: 'sha1',   re: /(?<![a-fA-F0-9])[a-fA-F0-9]{40}(?![a-fA-F0-9])/g },
  { type: 'md5',    re: /(?<![a-fA-F0-9])[a-fA-F0-9]{32}(?![a-fA-F0-9])/g },
  { type: 'email',  re: new RegExp(`\\b[a-zA-Z0-9._%+\\-]+(?:@|\\[@\\]|\\(@\\)|\\[at\\]|\\(at\\))(?:[a-zA-Z0-9\\-]+${DOT})+[a-zA-Z]{2,}\\b`, 'g') },
  { type: 'domain', re: new RegExp(`\\b(?:[a-z0-9](?:[a-z0-9\\-]{0,61}[a-z0-9])?${DOT})+${TLD_RE}\\b(?![\\-.]\\w)`, 'gi') }
];

// Same rules as the background's refang(), for text found on the page.
function refang(s) {
  return String(s).trim()
    .replace(/\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)/gi, '.')
    .replace(/\[:\/\/\]/g, '://')
    .replace(/\[:\]/g, ':')
    .replace(/\[\/\]/g, '/')
    .replace(/\[at\]|\(at\)|\[@\]|\(@\)/gi, '@')
    .replace(/^h(?:xx|XX|\*\*)p/i, 'http')
    .replace(/^fxp/i, 'ftp')
    .replace(/^meow/i, 'http');
}

// A URL match swallows sentence punctuation and the closing half of a
// bracket pair the author put around it; give those back.
function trimUrl(raw) {
  let u = raw.replace(/[.,;:!?]+$/, '');
  for (const [o, c] of [['(', ')'], ['[', ']']]) {
    while (u.endsWith(c) && u.split(o).length < u.split(c).length) u = u.slice(0, -1);
  }
  return u.replace(/[.,;:!?]+$/, '');
}

// Shared by the page scanner (per text node) and by pasted-text triage
// (one big string) — collect every pattern's matches, then resolve
// overlaps: earliest wins, and on a tie the longer match wins, so
// admin@evil.com stays one email rather than becoming a stray domain.
function extractHits(text) {
  const hits = [];
  for (const pat of SCAN_PATTERNS) {
    pat.re.lastIndex = 0;
    let m;
    while ((m = pat.re.exec(text)) !== null) {
      if (!m[0]) { pat.re.lastIndex++; continue; }
      const raw = pat.type === 'url' ? trimUrl(m[0]) : m[0];
      // `raw` is what the page says; `val` is the indicator it stands for.
      hits.push({ start: m.index, end: m.index + raw.length, raw, val: refang(raw), type: pat.type });
    }
  }
  if (!hits.length) return [];
  hits.sort((a, b) => (a.start - b.start) || ((b.end - b.start) - (a.end - a.start)));
  const kept = [];
  let cursor = 0;
  for (const h of hits) {
    if (h.start < cursor) continue;
    kept.push(h);
    cursor = h.end;
  }
  return kept;
}

function scanPage() {
  if (scanActive) {
    document.querySelectorAll('.' + SCAN_CLS).forEach(el => {
      el.replaceWith(document.createTextNode(el.textContent));
    });
    document.removeEventListener('click', onScanClick, true);
    const bar = document.getElementById(SCAN_BAR);
    if (bar) bar.remove();
    closeTriageList();
    scanActive = false;
    scanIndex  = -1;
    state.triage = null;
    return;
  }

  // Inject page-level styles for highlights
  if (!document.getElementById('__osint_scan_styles__')) {
    const s = document.createElement('style');
    s.id = '__osint_scan_styles__';
    s.textContent =
      `.${SCAN_CLS}{border-bottom:2px solid #6fa8d4;cursor:pointer;border-radius:2px;` +
      `transition:background .15s,border-color .15s}` +
      `.${SCAN_CLS}:hover{background:rgba(111,168,212,.18)}` +
      `.${SCAN_CLS}[data-v="malicious"]{border-bottom-color:#e0403a;background:rgba(224,64,58,.15)}` +
      `.${SCAN_CLS}[data-v="suspicious"]{border-bottom-color:#c47a12;background:rgba(196,122,18,.15)}` +
      `.${SCAN_CLS}[data-v="unknown"]{border-bottom-color:#9aa2b1}` +
      `.${SCAN_CLS}.__osint_focus__{outline:2px solid #6fa8d4;outline-offset:2px}`;
    document.head.appendChild(s);
  }

  scanActive = true;
  let found = 0;
  let capped = false;

  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
    acceptNode(node) {
      const tag = node.parentElement?.tagName?.toLowerCase();
      if (!tag) return NodeFilter.FILTER_REJECT;
      // <code> and <pre> are scanned: reports put their IOC lists exactly there.
      if (['script','style','noscript','textarea','input','select','svg'].includes(tag)) return NodeFilter.FILTER_REJECT;
      if (node.parentElement?.classList?.contains(SCAN_CLS)) return NodeFilter.FILTER_REJECT;
      if (node.parentElement?.closest?.('#' + SCAN_BAR)) return NodeFilter.FILTER_REJECT;
      return node.textContent.trim() ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT;
    }
  });

  const nodes = [];
  let node;
  while ((node = walker.nextNode())) nodes.push(node);

  // Marking a text node is cheap; marking sixteen thousand of them is a
  // frozen tab. Work in slices, yielding between them, and stop at a cap.
  const markNode = (textNode) => {
    if (found >= MAX_MARKS) { capped = true; return; }
    const text = textNode.textContent;
    const kept = extractHits(text);
    if (!kept.length) return;

    const frag = document.createDocumentFragment();
    let last = 0;
    for (const h of kept) {
      if (found >= MAX_MARKS) { capped = true; break; }
      if (h.start > last) frag.appendChild(document.createTextNode(text.slice(last, h.start)));
      const span = document.createElement('span');
      span.className = SCAN_CLS;
      span.dataset.type = h.type;
      span.dataset.val  = h.val;
      span.textContent  = h.raw;
      frag.appendChild(span);
      found++;
      last = h.end;
    }
    if (last < text.length) frag.appendChild(document.createTextNode(text.slice(last)));
    textNode.parentNode?.replaceChild(frag, textNode);
  };

  const SLICE = 120;
  let i = 0;
  const step = () => {
    const end = Math.min(i + SLICE, nodes.length);
    for (; i < end; i++) markNode(nodes[i]);
    if (i < nodes.length && found < MAX_MARKS) {
      // Hand the frame back so the page keeps responding while we work.
      (window.requestIdleCallback || window.requestAnimationFrame || setTimeout)(step);
      return;
    }
    document.addEventListener('click', onScanClick, true);
    showScanBar(found, capped);
    runTriage();
  };
  step();
}

// ── Bulk triage ───────────────────────────────────────────────────────────
// Every indicator on the page graded in one pass, against sources that cost
// nothing per item — so a 200-IOC threat report is as cheap as a single one.
function pageIOCs() {
  const seen = new Map();
  document.querySelectorAll('.' + SCAN_CLS).forEach(el => {
    const k = `${el.dataset.type}:${el.dataset.val}`;
    if (!seen.has(k)) seen.set(k, { value: el.dataset.val, type: el.dataset.type, els: [] });
    seen.get(k).els.push(el);
  });
  return [...seen.values()];
}

function runTriage() {
  const all = pageIOCs();
  if (!all.length) {
    // Otherwise the bar sits on "checking…" forever on a page with nothing
    // to grade, which reads as a hang.
    state.triage = { loading: false, items: [], total: 0, omitted: 0, empty: true };
    paintScanBar();
    return;
  }
  // A 443KB message and a 12,000-entry response is not a useful triage —
  // grade the first batch and say how many were left out.
  const items = all.slice(0, MAX_TRIAGE);
  const omitted = all.length - items.length;
  state.triage = { loading: true, items: [], total: items.length, omitted };
  paintScanBar();

  chrome.runtime.sendMessage(
    { action: 'triage', iocs: items.map(i => ({ value: i.value, type: i.type })) },
    (res) => {
      if (chrome.runtime.lastError || !res || res.error) {
        state.triage = { loading: false, items: [], total: items.length, omitted, failed: true };
        paintScanBar();
        return;
      }
      const byKey = new Map(res.results.map(r => [`${r.type}:${r.value}`, r]));
      items.forEach(it => {
        const r = byKey.get(`${it.type}:${it.value}`);
        if (!r) return;
        it.verdict = r.verdict;
        it.note = r.note;
        it.malware = r.malware;
        it.els.forEach(el => { el.dataset.v = r.verdict; });
      });
      const order = { malicious: 0, suspicious: 1, unknown: 2, clean: 3 };
      items.sort((a, b) => (order[a.verdict] ?? 9) - (order[b.verdict] ?? 9) ||
                           a.value.localeCompare(b.value));
      state.triage = { loading: false, items, total: items.length, omitted, indexedAt: res.indexedAt };
      paintScanBar();
    }
  );
}

function triageCounts() {
  const c = { malicious: 0, suspicious: 0, unknown: 0 };
  (state.triage?.items || []).forEach(i => { if (c[i.verdict] !== undefined) c[i.verdict]++; });
  return c;
}

function buildTriageReport() {
  const items = state.triage?.items || [];
  const c = triageCounts();
  const out = [];
  out.push(`## IOC triage — ${location.hostname}`);
  out.push('');
  out.push(`${items.length} indicators · ${c.malicious} malicious · ${c.suspicious} suspicious`);
  out.push('');
  out.push('| Verdict | Indicator | Type | Source |');
  out.push('|---------|-----------|------|--------|');
  items.forEach(i => {
    const src = [i.note, i.malware].filter(Boolean).join(' · ') || '—';
    out.push(`| ${i.verdict || 'unknown'} | \`${i.value}\` | ${i.type} | ${src.replace(/\|/g, '\\|')} |`);
  });
  out.push('');
  out.push(`_${location.href}_`);
  out.push(`_OSINT Research Assistant · ${new Date().toISOString().split('T')[0]}_`);
  return out.join('\n');
}

function navigateScan(dir) {
  const iocs = Array.from(document.querySelectorAll('.' + SCAN_CLS));
  if (!iocs.length) return;

  // Remove active styling from previous
  if (scanIndex >= 0 && iocs[scanIndex]) {
    iocs[scanIndex].style.outline = '';
    iocs[scanIndex].style.backgroundColor = '';
  }

  scanIndex = (scanIndex + dir + iocs.length) % iocs.length;
  const el = iocs[scanIndex];
  el.scrollIntoView({ behavior: 'smooth', block: 'center' });
  el.style.outline = '2px solid #6366f1';
  el.style.backgroundColor = 'rgba(99,102,241,.25)';

  const counter = document.getElementById('__osint_nav_ctr__');
  if (counter) counter.textContent = `${scanIndex + 1} / ${iocs.length}`;
}

function onScanClick(e) {
  const span = e.target.closest?.('.' + SCAN_CLS);
  if (!span) return;
  // Highlights often sit inside an <a>; without preventDefault the browser
  // follows the link instead of showing the lookup.
  e.preventDefault();
  e.stopPropagation();
  lookup(span.dataset.val, span.dataset.type);
}

function lookup(query, type) {
  state.results  = {};
  state.query    = query;
  state.original = query;
  state.type     = type;
  state.defanged = false;
  buildPanel(query, type);
  addHistory({ q: query, type, at: Date.now() });
}

function showScanBar(count, capped) {
  const existing = document.getElementById(SCAN_BAR);
  if (existing) existing.remove();
  scanIndex = -1;
  scanCapped = !!capped;

  const bar = document.createElement('div');
  bar.id = SCAN_BAR;
  Object.assign(bar.style, {
    position: 'fixed', bottom: '20px', left: '50%', transform: 'translateX(-50%)',
    background: '#0a0b0d', border: '1px solid #1e222b',
    boxShadow: '0 1px 2px rgba(0,0,0,.3), 0 12px 32px -6px rgba(0,0,0,.55)',
    borderRadius: '10px',
    padding: '7px 8px 7px 14px', display: 'flex', alignItems: 'center', gap: '9px',
    zIndex: '2147483646',
    fontFamily: '"Segoe UI Variable Text","Segoe UI",system-ui,sans-serif',
    fontSize: '12px', color: '#e9ebef', whiteSpace: 'nowrap', userSelect: 'none'
  });
  bar.dataset.count = String(count);
  document.body.appendChild(bar);
  paintScanBar();
}

function scanBtn(label, onClick, opts = {}) {
  const b = document.createElement('button');
  b.textContent = label;
  Object.assign(b.style, {
    background: opts.solid ? '#1c2029' : 'transparent',
    border: '1px solid ' + (opts.solid ? '#2a3038' : '#1e222b'),
    color: '#969ead', cursor: 'pointer', fontSize: '11.5px', fontWeight: '500',
    borderRadius: '7px', padding: '4px 10px', lineHeight: '1.5',
    fontFamily: 'inherit', transition: 'color .14s, border-color .14s'
  });
  b.addEventListener('mouseover', () => { b.style.color = '#e9ebef'; b.style.borderColor = '#3a4250'; });
  b.addEventListener('mouseout',  () => { b.style.color = '#969ead'; b.style.borderColor = opts.solid ? '#2a3038' : '#1e222b'; });
  b.addEventListener('click', e => { e.stopPropagation(); onClick(e); });
  return b;
}

function paintScanBar() {
  const bar = document.getElementById(SCAN_BAR);
  if (!bar) return;
  const total = Number(bar.dataset.count || 0);
  const tr = state.triage;
  bar.textContent = '';

  const dot = document.createElement('span');
  Object.assign(dot.style, {
    width: '7px', height: '7px', borderRadius: '50%', flexShrink: '0',
    display: 'inline-block', background: '#6fa8d4'
  });

  const label = document.createElement('span');
  label.style.color = '#969ead';

  if (tr && tr.empty) {
    dot.style.background = '#596170';
    label.textContent = t('noIndicators');
    bar.append(dot, label);
  } else if (tr && tr.failed) {
    dot.style.background = '#ec7a76';
    label.textContent = t('triageFailed');
    bar.append(dot, label);
  } else if (!tr || tr.loading) {
    dot.style.background = '#6fa8d4';
    label.innerHTML = `<strong style="color:#e9ebef">${total}</strong> ${t('indicators')} · ${esc(t('checking'))}`;
    bar.append(dot, label);
  } else {
    const c = triageCounts();
    dot.style.background = c.malicious ? '#e0403a' : c.suspicious ? '#e0a45c' : '#5cc98d';
    const parts = [`<strong style="color:#e9ebef">${total}</strong> ${t('indicators')}`];
    if (c.malicious)  parts.push(`<strong style="color:#ec7a76">${c.malicious}</strong> ${t('malicious2')}`);
    if (c.suspicious) parts.push(`<strong style="color:#e0a45c">${c.suspicious}</strong> ${t('suspicious2')}`);
    if (!c.malicious && !c.suspicious) parts.push(esc(t('nothingFlagged')));
    const left = (tr.omitted || 0) + (scanCapped ? 1 : 0);
    if (left > 0) parts.push(`<span style="color:#596170">${esc(t('capped', tr.omitted || 0))}</span>`);
    label.innerHTML = parts.join(' · ');

    const sep = document.createElement('span');
    sep.textContent = '';
    sep.style.cssText = 'width:1px;height:16px;background:#1e222b;margin:0 1px';

    bar.append(dot, label, sep,
      scanBtn(t('showList'), () => showTriageList(), { solid: true }),
      scanBtn(t('addAll'), async (e) => {
        const flagged = (state.triage?.items || []).filter(i => i.verdict === 'malicious' || i.verdict === 'suspicious');
        const pick = flagged.length ? flagged : (state.triage?.items || []);
        if (!pick.length) { toast(t('noIndicators'), 'info'); return; }
        let c;
        for (const i of pick) {
          c = await addToCase({
            value: i.value, type: i.type, verdict: i.verdict || 'unknown',
            sources: i.note ? [i.note] : [], malware: i.malware || null,
            campaign: null, attack: [], added: Date.now()
          });
        }
        e.target.textContent = t('addedToCase');
        setTimeout(() => { e.target.textContent = t('addAll'); }, 1600);
        toast(t('caseAddedMany', pick.length, c ? c.items.length : pick.length), 'ok');
      }),
      scanBtn(t('report'), (e) => {
        const n = (state.triage?.items || []).length;
        copyText(buildTriageReport(), t('reportCopiedN', n)).then(ok => {
          if (ok) { e.target.textContent = t('copied'); setTimeout(() => { e.target.textContent = t('report'); }, 1500); }
        });
      })
    );
  }

  const close = scanBtn('×', () => scanPage());
  close.style.padding = '4px 8px';
  close.style.fontSize = '14px';
  close.style.border = '1px solid transparent';
  bar.append(close);
}

// ── Triage list ───────────────────────────────────────────────────────────
let triageHost = null;

function closeTriageList() {
  if (triageHost) { triageHost.remove(); triageHost = null; }
}

function showTriageList() {
  closeTriageList();
  const items = state.triage?.items || [];
  if (!items.length) return;

  triageHost = document.createElement('div');
  if (resolveTheme() === 'light') triageHost.classList.add('light');
  const sh = triageHost.attachShadow({ mode: 'open' });
  document.body.appendChild(triageHost);

  const style = document.createElement('style');
  style.textContent = CSS + `
    #panel { left: 18px; right: auto; width: 380px; }
    .tri-row {
      display: flex; align-items: center; gap: 9px;
      padding: 8px 14px; cursor: pointer;
      border-bottom: 1px solid var(--hair2);
      transition: background .13s;
    }
    .tri-row:hover { background: var(--surface); }
    .tri-row:focus-visible { outline: 1px solid var(--accent); outline-offset: -2px; }
    .tri-val {
      font-family: var(--mono); font-size: 11.5px; color: var(--text);
      flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis;
      white-space: nowrap; letter-spacing: -.01em;
    }
    .tri-src { font-size: 10px; color: var(--text3); flex-shrink: 0; max-width: 42%;
               overflow: hidden; text-overflow: ellipsis; white-space: nowrap; text-align: right; }
    .tri-head {
      display: flex; align-items: center; gap: 8px;
      padding: 10px 14px; border-bottom: 1px solid var(--hair);
      font-size: 11px; color: var(--text2);
    }
    .tri-legend { display: flex; gap: 12px; margin-left: auto; }
    .tri-f {
      display: flex; align-items: center; gap: 4px;
      background: none; border: none; padding: 0; cursor: pointer;
      font-family: var(--font); font-size: 11px; color: var(--text3);
    }
    .tri-f:hover { color: var(--text2); }
    .tri-f.on { color: var(--text); text-decoration: underline; text-underline-offset: 3px; }
    .tri-f:focus-visible { outline: 1px solid var(--accent); outline-offset: 2px; }
    .tri-n { font-size: 10.5px; color: var(--text3); flex-shrink: 0; font-variant-numeric: tabular-nums; }
  `;
  sh.appendChild(style);

  const c = triageCounts();
  const wrap = document.createElement('div');
  wrap.id = 'panel';
  wrap.innerHTML = `
    <div id="header">
      <span id="logo">OSINT</span>
      <span class="type-pill">${esc(t('triage'))}</span>
      <button class="hbtn" id="tri-close">×</button>
    </div>
    <div class="tri-head">
      <span class="tri-legend" style="margin-left:0" role="group" aria-label="${esc(t('filter'))}">
        <button class="tri-f on" data-f="all">${esc(t('all'))} ${items.length}</button>
        <button class="tri-f" data-f="malicious"><i class="chip-dot malicious"></i>${c.malicious}</button>
        <button class="tri-f" data-f="suspicious"><i class="chip-dot suspicious"></i>${c.suspicious}</button>
        <button class="tri-f" data-f="unknown"><i class="chip-dot unknown"></i>${c.unknown}</button>
      </span>
    </div>
    <div id="content"></div>
    <div id="resize"></div>
  `;
  sh.appendChild(wrap);

  wrap.querySelector('#tri-close').onclick = closeTriageList;

  // Rows keep their index into `items`, so a filtered row still jumps to the
  // right place on the page. The count shows how often it occurs there.
  const list = wrap.querySelector('#content');
  const paintRows = (f) => {
    const shown = items.map((it, n) => ({ it, n }))
      .filter(({ it }) => f === 'all' || (it.verdict || 'unknown') === f);
    list.innerHTML = shown.slice(0, MAX_ROWS).map(({ it, n }) => `
        <div class="tri-row" role="button" tabindex="0" data-n="${n}">
          <span class="chip-dot ${esc(it.verdict || 'unknown')}"></span>
          <span class="tri-val" title="${esc(it.value)}">${esc(it.value)}</span>
          <span class="tri-src">${esc([it.note, it.malware].filter(Boolean).join(' · '))}</span>
          ${it.els?.length > 1 ? `<span class="tri-n" title="${esc(t('occurrences', it.els.length))}">×${it.els.length}</span>` : ''}
        </div>`).join('') +
      (shown.length > MAX_ROWS
        ? `<div class="tri-row" style="cursor:default;color:var(--text3);font-size:11px">${esc(t('moreRows', shown.length - MAX_ROWS))}</div>`
        : '') +
      (!shown.length ? `<div style="padding:14px">${msg(t('noneInFilter'))}</div>` : '');
    list.querySelectorAll('.chip-dot').forEach(d => { d.style.display = 'inline-block'; });
    list.querySelectorAll('.tri-row[data-n]').forEach(rowEl => {
      const go = () => {
        const it = items[Number(rowEl.dataset.n)];
        if (!it) return;
        focusIOC(it);
        lookup(it.value, it.type);
      };
      rowEl.addEventListener('click', go);
      rowEl.addEventListener('keydown', e => {
        if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); }
      });
    });
  };
  wrap.querySelectorAll('.tri-f').forEach(b => {
    b.onclick = () => {
      wrap.querySelectorAll('.tri-f').forEach(x => x.classList.toggle('on', x === b));
      paintRows(b.dataset.f);
    };
  });
  wrap.querySelectorAll('.tri-head .chip-dot').forEach(d => { d.style.display = 'inline-block'; });
  paintRows('all');

  makeDraggable(wrap, wrap.querySelector('#header'));
  makeResizable(wrap, wrap.querySelector('#resize'));
}
