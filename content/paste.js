// Email header analysis, paste-to-triage, toasts and clipboard.
// One of the content/*.js files injected together into the page's isolated
// world, in the order listed in background.js (CONTENT_FILES). They share one
// global scope and are injected only once per page.

// ── Email header analysis ───────────────────────────────────────────────────
// SPF/DKIM/DMARC and "where did this actually come from" are the first two
// things asked in any phishing/BEC triage, and today that means pasting the
// same header block into two or three different external tools. This reuses
// the paste box, and the exact same IP/domain lookups the rest of the
// extension already has — one live IP lookup for the true origin, one RDAP
// lookup for the From: domain, and the free local index for every hop.
function unfoldHeaders(raw) {
  // RFC 5322 continuation: a line starting with space/tab belongs to the
  // header above it, not a new header of its own.
  return String(raw).replace(/\r\n/g, '\n').split('\n').reduce((lines, line) => {
    if (/^[ \t]/.test(line) && lines.length) lines[lines.length - 1] += ' ' + line.trim();
    else lines.push(line);
    return lines;
  }, []);
}

const PRIVATE_IP_RE = /^(?:10\.|127\.|192\.168\.|169\.254\.)|^172\.(?:1[6-9]|2\d|3[01])\./;

// Big senders route bounces through a subdomain of their own domain
// (scoutcamp.bounces.google.com for mail From: google.com) — completely
// normal VERP practice, not spoofing. Comparing registrable domains instead
// of full hostnames is what tells that apart from an actually unrelated
// Return-Path domain.
const TWO_LABEL_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'net.uk', 'sch.uk', 'nhs.uk', 'police.uk',
  'co.jp', 'ne.jp', 'or.jp', 'ac.jp', 'go.jp',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'id.au',
  'co.nz', 'net.nz', 'org.nz', 'govt.nz',
  'co.in', 'net.in', 'org.in', 'firm.in', 'gen.in', 'ind.in',
  'com.tr', 'net.tr', 'org.tr', 'gov.tr', 'edu.tr',
  'com.br', 'net.br', 'org.br', 'gov.br',
  'co.za', 'net.za', 'org.za', 'gov.za', 'web.za',
  'com.mx', 'net.mx', 'org.mx', 'gob.mx',
  'co.il', 'net.il', 'org.il', 'gov.il',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn',
  'co.kr', 'ne.kr', 'or.kr', 'go.kr',
  'com.sg', 'net.sg', 'org.sg', 'gov.sg',
  'com.hk', 'net.hk', 'org.hk', 'gov.hk',
  'com.tw', 'net.tw', 'org.tw', 'gov.tw',
  'com.ar', 'net.ar', 'org.ar', 'gob.ar',
  'co.id', 'net.id', 'org.id', 'go.id',
  'com.my', 'net.my', 'org.my', 'gov.my'
]);

function registrableDomain(host) {
  const labels = String(host).toLowerCase().split('.').filter(Boolean);
  if (labels.length <= 2) return labels.join('.');
  const lastTwo = labels.slice(-2).join('.');
  const take = TWO_LABEL_SUFFIXES.has(lastTwo) ? 3 : 2;
  return labels.slice(-take).join('.');
}

function parseEmailHeaders(raw) {
  const lines = unfoldHeaders(raw);
  const hasHeaders = lines.some(l => /^(Received|From|Authentication-Results|Return-Path)\s*:/i.test(l));
  if (!hasHeaders) return null;

  const get = (name) => lines
    .filter(l => new RegExp(`^${name}\\s*:`, 'i').test(l))
    .map(l => l.replace(new RegExp(`^${name}\\s*:`, 'i'), '').trim());

  // Authentication-Results can appear once per receiving hop; the topmost
  // one is the one the final inbox actually trusted.
  const authLine = get('Authentication-Results')[0] || '';
  const pick = (k) => (authLine.match(new RegExp(`\\b${k}=(\\w+)`, 'i')) || [])[1]?.toLowerCase() || null;
  const auth = { spf: pick('spf'), dkim: pick('dkim'), dmarc: pick('dmarc') };

  const hops = get('Received').map(line => {
    // MTAs record the connecting peer as "[x.x.x.x]" or "(x.x.x.x)"; a bare
    // hostname earlier in the same line is the claimed name, not the peer.
    const bracketed = [...line.matchAll(/[\[(]((?:\d{1,3}\.){3}\d{1,3})[\])]/g)].map(m => m[1]);
    const any = [...line.matchAll(/(?:\d{1,3}\.){3}\d{1,3}/g)].map(m => m[0]);
    const ip = bracketed[0] || any[0] || null;
    return { ip, private: ip ? PRIVATE_IP_RE.test(ip) : false };
  });
  // Received headers are prepended by each hop as a message travels, so the
  // topmost is the newest — the true origin is the last one still carrying
  // a public IP.
  const originating = hops.slice().reverse().find(h => h.ip && !h.private) || null;

  const fromLine = get('From')[0] || '';
  const fromEmail = (fromLine.match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/) || [])[0] || null;
  const fromDomain = fromEmail ? fromEmail.split('@')[1].toLowerCase() : null;

  const returnPath = (get('Return-Path')[0] || '').match(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/)?.[0] || null;
  const returnDomain = returnPath ? returnPath.split('@')[1].toLowerCase() : null;

  return {
    auth, hops, originating, fromEmail, fromDomain, returnPath, returnDomain,
    mismatch: !!(fromDomain && returnDomain &&
      registrableDomain(fromDomain) !== registrableDomain(returnDomain))
  };
}

let emailHost = null;

function closeEmailResults() {
  if (emailHost) { emailHost.remove(); emailHost = null; }
}

function showEmailResults(parsed) {
  closeEmailResults();

  emailHost = document.createElement('div');
  if (resolveTheme() === 'light') emailHost.classList.add('light');
  const sh = emailHost.attachShadow({ mode: 'open' });
  document.body.appendChild(emailHost);

  const style = document.createElement('style');
  style.textContent = CSS + `
    #panel { left: 18px; right: auto; width: 440px; }
    .auth-row { display: flex; gap: 8px; padding: 12px 14px; border-bottom: 1px solid var(--hair2); }
    .auth-badge {
      flex: 1; text-align: center; padding: 8px 6px; border-radius: var(--r-s);
      font-size: 11px; font-weight: 600; letter-spacing: .02em; text-transform: uppercase;
      background: var(--surface2); color: var(--text3); border: 1px solid var(--hair);
    }
    .auth-badge.pass { background: var(--clean-bg); color: var(--clean); border-color: color-mix(in srgb, var(--clean) 30%, transparent); }
    .auth-badge.fail { background: var(--mal-bg); color: var(--mal); border-color: color-mix(in srgb, var(--mal) 30%, transparent); }
    .hop-row { display: flex; align-items: center; gap: 9px; padding: 7px 14px; border-bottom: 1px solid var(--hair2); font-size: 11.5px; }
    .hop-ip { font-family: var(--mono); color: var(--text); flex: 1; }
    .e-body { padding: 6px 14px 0; }
    .e-body > .msg { margin: 8px 0 10px; }
    .hop-tag { font-size: 9.5px; color: var(--text3); text-transform: uppercase; letter-spacing: .06em; }
  `;
  sh.appendChild(style);

  const authBadge = (label, v) => {
    const cls = v === 'pass' ? 'pass' : (v && v !== 'none') ? 'fail' : '';
    return `<div class="auth-badge ${cls}">${esc(label)}: ${esc(v || '—')}</div>`;
  };

  const wrap = document.createElement('div');
  wrap.id = 'panel';
  wrap.innerHTML = `
    <div id="header">
      <span id="logo">OSINT</span>
      <span class="type-pill">${esc(t('emailTitle'))}</span>
      <button class="hbtn" id="e-close">×</button>
    </div>
    <div class="auth-row">
      ${authBadge('SPF', parsed.auth.spf)}
      ${authBadge('DKIM', parsed.auth.dkim)}
      ${authBadge('DMARC', parsed.auth.dmarc)}
    </div>
    <div id="content">
      <div class="e-body">
      ${parsed.fromEmail ? `<div class="row"><span class="row-key">${esc(t('emailFrom'))}</span><span class="row-val">${esc(parsed.fromEmail)}</span></div>` : ''}
      ${parsed.mismatch ? `<div class="msg error">${esc(t('emailMismatch', parsed.fromDomain, parsed.returnDomain))}</div>` : ''}
      <div id="e-origin"></div>
      <div id="e-domain"></div>
      ${parsed.hops.length ? `<div class="section">${esc(t('emailHops'))} (${parsed.hops.length})</div>` : ''}
      </div>
      ${parsed.hops.length ? `
        <div id="e-hoplist">
          ${parsed.hops.map((h, i) => `
            <div class="hop-row">
              <span class="chip-dot" id="hop-dot-${i}"></span>
              <span class="hop-ip">${esc(h.ip || t('emailNoIp'))}</span>
              <span class="hop-tag">${h.private ? esc(t('emailPrivate')) : ''}</span>
            </div>`).join('')}
        </div>` : ''}
    </div>
  `;
  sh.appendChild(wrap);

  wrap.querySelectorAll('.chip-dot').forEach(d => { d.style.display = 'inline-block'; });
  wrap.querySelector('#e-close').onclick = closeEmailResults;

  // Grade every public hop IP for free against the local index.
  const publicHops = parsed.hops.map((h, i) => ({ ...h, i })).filter(h => h.ip && !h.private);
  if (publicHops.length) {
    chrome.runtime.sendMessage(
      { action: 'triage', iocs: publicHops.map(h => ({ value: h.ip, type: 'ip' })) },
      (res) => {
        if (chrome.runtime.lastError || !res || res.error) return;
        const byVal = new Map(res.results.map(r => [r.value, r]));
        publicHops.forEach(h => {
          const r = byVal.get(h.ip);
          const dot = wrap.querySelector(`#hop-dot-${h.i}`);
          if (dot && r) dot.className = `chip-dot ${r.verdict}`;
        });
      }
    );
  }

  // One live lookup for the actual origin — geolocation is worth an API
  // call per email, not per hop.
  if (parsed.originating) {
    const originEl = wrap.querySelector('#e-origin');
    originEl.innerHTML = loadingEl(parsed.originating.ip);
    chrome.runtime.sendMessage(
      { action: 'fetchAPI', service: 'geo', query: parsed.originating.ip, type: 'ip' },
      (res) => {
        if (chrome.runtime.lastError || !res || res._na || res.error) { originEl.innerHTML = ''; return; }
        originEl.innerHTML =
          section(`${t('emailOrigin')}: ${esc(parsed.originating.ip)}`) +
          row(t('location'), [res.city, res.region, res.country].filter(Boolean).join(', ')) +
          row(t('network'), [res.org, res.as].filter(Boolean).join(' · ')) +
          (res.flags?.length ? row(t('flags'), res.flags.join(', ')) : '');
      }
    );
  }

  if (parsed.fromDomain) {
    const domainEl = wrap.querySelector('#e-domain');
    domainEl.innerHTML = loadingEl(parsed.fromDomain);
    chrome.runtime.sendMessage(
      { action: 'fetchAPI', service: 'rdap', query: parsed.fromDomain, type: 'domain' },
      (res) => {
        if (chrome.runtime.lastError || !res || res._na || res.error) { domainEl.innerHTML = ''; return; }
        const days = res.registered ? Math.floor((Date.now() - new Date(res.registered)) / 86400000) : null;
        domainEl.innerHTML =
          section(`${t('emailSenderDomain')}: ${esc(parsed.fromDomain)}`) +
          (res.registrar ? row(t('registrar'), res.registrar) : '') +
          (days != null ? row(t('domainAgeK'), t('daysOld', days) + (days < 30 ? ' ⚠' : '')) : '');
      }
    );
  }

  makeDraggable(wrap, wrap.querySelector('#header'));
}

// ── Paste-to-triage ─────────────────────────────────────────────────────────
// Page triage only reaches indicators that are already on a page you can
// inject a content script into. A report pasted from Slack, an email body,
// or a PDF you can only copy text out of has nowhere to land — this gives
// it one, running the exact same zero-cost local-index triage.
let pasteHost = null;

function closePasteBox() {
  if (pasteHost) { pasteHost.remove(); pasteHost = null; }
}

function showPasteBox() {
  closePasteBox();

  pasteHost = document.createElement('div');
  if (resolveTheme() === 'light') pasteHost.classList.add('light');
  const sh = pasteHost.attachShadow({ mode: 'open' });
  document.body.appendChild(pasteHost);

  const style = document.createElement('style');
  style.textContent = CSS + `
    #panel { left: 18px; right: auto; width: 420px; }
    #p-text {
      width: 100%; height: 200px; resize: vertical;
      background: var(--surface); color: var(--text);
      border: 1px solid var(--hair); border-radius: var(--r-s);
      padding: 10px; font-family: var(--mono); font-size: 12px;
      line-height: 1.5; outline: none;
    }
    #p-text:focus { border-color: var(--accent); }
    #p-text::placeholder { color: var(--text3); font-family: var(--font); }
    .cbar { display: flex; gap: 6px; flex-wrap: wrap; padding: 12px 14px;
            border-top: 1px solid var(--hair); flex-shrink: 0; }
    .cbtn {
      font-family: var(--font); font-size: 11.5px; font-weight: 500;
      padding: 6px 11px; border-radius: 7px; cursor: pointer;
      background: var(--surface2); border: 1px solid var(--hair); color: var(--text2);
      transition: .14s;
    }
    .cbtn:hover { color: var(--text); border-color: var(--raise); }
    .cbtn:focus-visible { outline: 1px solid var(--accent); outline-offset: 1px; }
    .cbtn.primary { background: var(--accent-d); color: var(--accent); border-color: color-mix(in srgb, var(--accent) 35%, transparent); }
    .cbtn.primary:hover { border-color: var(--accent); }
  `;
  sh.appendChild(style);

  const wrap = document.createElement('div');
  wrap.id = 'panel';
  wrap.innerHTML = `
    <div id="header">
      <span id="logo">OSINT</span>
      <span class="type-pill">${esc(t('pasteTitle'))}</span>
      <button class="hbtn" id="p-close">×</button>
    </div>
    <div style="padding:14px 14px 0">
      <textarea id="p-text" placeholder="${esc(t('pastePlaceholder'))}" spellcheck="false"></textarea>
    </div>
    <div class="cbar">
      <button class="cbtn primary" id="p-run">${esc(t('pasteRun'))}</button>
      <button class="cbtn" id="p-email">${esc(t('emailAnalyze'))}</button>
    </div>
  `;
  sh.appendChild(wrap);

  const textEl = wrap.querySelector('#p-text');
  wrap.querySelector('#p-close').onclick = closePasteBox;
  wrap.querySelector('#p-email').onclick = () => {
    const parsed = parseEmailHeaders(textEl.value);
    if (!parsed) { toast(t('emailNotHeaders'), 'error'); return; }
    closePasteBox();
    showEmailResults(parsed);
  };
  wrap.querySelector('#p-run').onclick = () => {
    const hits = extractHits(textEl.value);
    if (!hits.length) { toast(t('pasteNoIOCs'), 'error'); return; }

    const seen = new Map();
    hits.forEach(h => {
      const k = `${h.type}:${h.val.toLowerCase()}`;
      if (!seen.has(k)) seen.set(k, { value: h.val, type: h.type });
    });
    const all = [...seen.values()];
    const items = all.slice(0, MAX_TRIAGE);
    const omitted = all.length - items.length;

    chrome.runtime.sendMessage(
      { action: 'triage', iocs: items.map(i => ({ value: i.value, type: i.type })) },
      (res) => {
        if (chrome.runtime.lastError || !res || res.error) { toast(t('pasteFailed'), 'error'); return; }
        const byKey = new Map(res.results.map(r => [`${r.type}:${r.value}`, r]));
        items.forEach(it => {
          const r = byKey.get(`${it.type}:${it.value}`);
          if (!r) return;
          it.verdict = r.verdict; it.note = r.note; it.malware = r.malware;
        });
        const order = { malicious: 0, suspicious: 1, unknown: 2, clean: 3 };
        items.sort((a, b) => (order[a.verdict] ?? 9) - (order[b.verdict] ?? 9) || a.value.localeCompare(b.value));
        state.triage = { loading: false, items, total: items.length, omitted, indexedAt: res.indexedAt };
        closePasteBox();
        showTriageList();
      }
    );
  };

  textEl.focus();
  makeDraggable(wrap, wrap.querySelector('#header'));
}

function focusIOC(it) {
  document.querySelectorAll('.__osint_focus__').forEach(e => e.classList.remove('__osint_focus__'));
  const el = it.els && it.els[0];
  if (!el) return;
  el.scrollIntoView({ behavior: 'smooth', block: 'center' });
  el.classList.add('__osint_focus__');
}

// ── Toast ─────────────────────────────────────────────────────────────────
// Every action that changes something or leaves the page — copying, saving to
// the case, downloading an export — says so. A button that silently succeeds
// is indistinguishable from one that silently failed.
let toastHost = null;

function toast(message, kind = 'ok') {
  if (!toastHost) {
    toastHost = document.createElement('div');
    const sh = toastHost.attachShadow({ mode: 'open' });
    const st = document.createElement('style');
    st.textContent = `
      :host { all: initial; }
      *, *::before, *::after { box-sizing: border-box; }
      .wrap {
        position: fixed; right: 18px; bottom: 18px;
        display: flex; flex-direction: column; gap: 8px;
        z-index: 2147483647; pointer-events: none;
        font-family: "Segoe UI Variable Text","Segoe UI",system-ui,sans-serif;
      }
      /* Entrance is a CSS animation, not a JS-toggled class: rAF does not
         fire in a background or non-compositing tab, and a toast that never
         becomes visible is worse than no toast. */
      .t {
        display: flex; align-items: center; gap: 9px;
        min-width: 200px; max-width: 380px;
        padding: 11px 14px; border-radius: 9px;
        background: #0a0b0d; border: 1px solid #1e222b;
        box-shadow: 0 1px 2px rgba(0,0,0,.3), 0 10px 28px -8px rgba(0,0,0,.6);
        color: #e9ebef; font-size: 12.5px; line-height: 1.45;
        /* Opacity is never animated. If the tab is not compositing, an
           animation can stall on its first keyframe — and a feedback message
           that is permanently invisible is worse than one with no entrance.
           Only transform moves; a stalled 6px offset is still readable. */
        opacity: 1;
        animation: toast-in .16s ease;
      }
      .t.out { opacity: 0; transition: opacity .18s; }
      @keyframes toast-in {
        from { transform: translateY(6px); }
        to   { transform: none; }
      }
      .t i {
        width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0;
        background: #5cc98d;
      }
      .t.error i { background: #ec7a76; }
      .t.info  i { background: #6fa8d4; }
      .t.error { border-color: #4a2422; }
      @media (prefers-reduced-motion: reduce) {
        .t { animation: none; }
        .t.out { transition: none; }
      }
    `;
    const wrap = document.createElement('div');
    wrap.className = 'wrap';
    wrap.setAttribute('role', 'status');
    wrap.setAttribute('aria-live', 'polite');
    sh.append(st, wrap);
    document.body.appendChild(toastHost);
  }

  const wrap = toastHost.shadowRoot.querySelector('.wrap');
  const el = document.createElement('div');
  el.className = `t ${kind}`;
  const dot = document.createElement('i');
  const txt = document.createElement('span');
  txt.textContent = message;
  el.append(dot, txt);
  wrap.appendChild(el);

  while (wrap.children.length > 3) wrap.firstChild.remove();

  const life = kind === 'error' ? 4200 : 2600;
  setTimeout(() => {
    el.classList.add('out');
    setTimeout(() => {
      el.remove();
      if (!wrap.children.length && toastHost) { toastHost.remove(); toastHost = null; }
    }, 220);
  }, life);
}

// Clipboard writes fail silently in a lot of real situations — an insecure
// origin, a page that grabbed focus, a locked-down policy. Say so.
function copyText(text, okMsg) {
  return navigator.clipboard.writeText(text)
    .then(() => { toast(okMsg, 'ok'); return true; })
    .catch(() => { toast(t('copyFailed'), 'error'); return false; });
}
