// Results panel, and the message listener that wires everything up. Loaded last.
// One of the content/*.js files injected together into the page's isolated
// world, in the order listed in background.js (CONTENT_FILES). They share one
// global scope and are injected only once per page.

// ── Panel ─────────────────────────────────────────────────────────────────
let host = null, shadow = null, activeTab = null;

function resolveTheme() {
  const th = state.settings.theme;
  if (th === 'light') return 'light';
  if (th === 'dark')  return 'dark';
  return window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
}

function buildPanel(query, type) {
  if (host) host.remove();
  host = document.createElement('div');
  if (resolveTheme() === 'light') host.classList.add('light');
  shadow = host.attachShadow({ mode: 'open' });
  document.body.appendChild(host);

  const style = document.createElement('style');
  style.textContent = CSS;
  shadow.appendChild(style);

  const services = activeServices(type);
  const summaryTab = { ...SUMMARY, label: t('summary') };
  const relevant = [summaryTab, ...services];
  const typeLabel = t('types')[type] || type.toUpperCase();

  const wrap = document.createElement('div');
  wrap.id = 'panel';
  wrap.innerHTML = `
    <div id="header">
      <span id="logo">OSINT</span>
      <span id="htitle">${esc(t('subtitle'))}</span>
      <span class="type-pill pill-${esc(type)}">${esc(typeLabel)}</span>
      <button class="hbtn" id="min-btn">${t('minimize')}</button>
      <button class="hbtn" id="close-btn">${t('close')}</button>
    </div>
    <div id="qbar">
      <span id="qtext" title="${esc(query)}">${esc(query)}</span>
      ${GRAPHABLE.includes(type) ? `<button id="graph-btn"><svg width="10" height="10" viewBox="0 0 24 24" fill="none" aria-hidden="true"><circle cx="5" cy="6" r="3" fill="currentColor"/><circle cx="19" cy="6" r="3" fill="currentColor"/><circle cx="12" cy="19" r="3" fill="currentColor"/><path d="M7.5 7.5L10 16M16.5 7.5L14 16" stroke="currentColor" stroke-width="1.6"/></svg>${esc(t('graphBtn'))}</button>` : ''}
      ${type !== 'cve' ? `<button id="case-btn">${esc(t('addToCase'))}</button>` : ''}
      <button id="report-btn">${esc(t('report'))}</button>
      <button id="copy-btn">${esc(t('copy'))}</button>
    </div>
    ${state.defanged ? `<div class="defang-note">${esc(t('defangedFrom', state.original))}</div>` : ''}
    <div id="overall" class="overall waiting">
      <span class="overall-label">${esc(t('overallWaiting', services.length))}</span>
    </div>
    <div id="body">
      <div id="tabs">
        ${relevant.map(s => `
          <button class="tab${s.virtual ? ' tab-summary' : ''}" data-svc="${esc(s.id)}">
            ${s.virtual ? '' : `<span class="chip-dot pending" id="tdot-${esc(s.id)}"></span>`}<span class="tab-label${s.virtual ? '' : ' loading'}" id="tlabel-${esc(s.id)}">${esc(s.label)}</span>
          </button>`).join('')}
      </div>
      <div id="content">
        ${relevant.map(s => `<div class="pane" id="pane-${s.id}">${
          s.virtual ? renderSummary(null, type) : loadingEl(s.label)
        }</div>`).join('')}
      </div>
    </div>
    <div id="resize"></div>
  `;
  shadow.appendChild(wrap);

  // Restore the position and size the user last dragged it to
  if (state.settings.rememberPanel && state.box) {
    const b = state.box;
    if (b.left != null && b.left < window.innerWidth - 80) {
      wrap.style.left = b.left + 'px';
      wrap.style.top = Math.max(0, Math.min(b.top ?? 20, window.innerHeight - 60)) + 'px';
      wrap.style.right = 'auto';
    }
    if (b.height) wrap.style.maxHeight = b.height + 'px';
  }

  // Activate first tab
  const first = relevant[0];
  if (first) setActive(wrap, first.id);

  // Header controls
  wrap.querySelector('#close-btn').onclick = () => host.remove();
  wrap.querySelector('#min-btn').onclick = () => {
    const min = wrap.classList.toggle('minimized');
    wrap.querySelector('#min-btn').textContent = min ? t('restore') : t('minimize');
  };
  wrap.querySelector('#copy-btn').onclick = (e) => {
    copyText(query, t('copiedIndicator')).then(ok => {
      if (ok) flash(e.target, t('copied'), t('copy'));
    });
  };
  const gBtn = wrap.querySelector('#graph-btn');
  if (gBtn) gBtn.onclick = () => openGraph(query, type);
  const caseBtn = wrap.querySelector('#case-btn');
  if (caseBtn) caseBtn.onclick = (e) => {
    addToCase(caseEntry(query, type, state.results)).then(c => {
      flash(e.target, t('addedToCase'), t('addToCase'));
      toast(t('caseAdded', query, c.items.length), 'ok');
    });
  };
  wrap.querySelector('#report-btn').onclick = (e) => {
    const done = Object.keys(state.results).length;
    copyText(buildReport(), t('reportCopiedN', done)).then(ok => {
      if (ok) flash(e.target, t('reportCopied'), t('report'));
    });
  };

  wrap.querySelectorAll('.tab').forEach(el => {
    el.onclick = () => setActive(wrap, el.dataset.svc);
  });

  // Any underlined value in a result starts a fresh lookup — this is what
  // turns the panel from a readout into something you can investigate with.
  wrap.querySelector('#content').addEventListener('click', (e) => {
    const rb = e.target.closest('.retry');
    if (rb) {
      const svc = services.find(s => s.id === rb.dataset.retry);
      if (!svc) return;
      delete state.results[svc.id];
      const pane = wrap.querySelector(`#pane-${svc.id}`);
      if (pane) pane.innerHTML = loadingEl(svc.label);
      const tdot = wrap.querySelector(`#tdot-${svc.id}`);
      if (tdot) tdot.className = 'chip-dot pending';
      const tl = wrap.querySelector(`#tlabel-${svc.id}`);
      if (tl) tl.classList.add('loading');
      paintOverall(wrap, type);
      fetchService(wrap, svc, query, type);
      return;
    }
    const p = e.target.closest('.pv');
    if (!p || !p.dataset.pv) return;
    e.preventDefault();
    lookup(p.dataset.pv, p.dataset.pvt);
  });

  makeDraggable(wrap, wrap.querySelector('#header'));
  makeResizable(wrap, wrap.querySelector('#resize'));

  // `relevant` carries the virtual Summary tab; only real services get queried.
  services.forEach(s => fetchService(wrap, s, query, type));
}

function flash(btn, msgText, restore) {
  btn.textContent = msgText;
  btn.style.color = 'var(--accent)';
  btn.style.borderColor = 'var(--accent)';
  setTimeout(() => {
    btn.textContent = restore;
    btn.style.color = '';
    btn.style.borderColor = '';
  }, 1600);
}

function savePanelBox(wrap) {
  if (!state.settings.rememberPanel) return;
  const r = wrap.getBoundingClientRect();
  state.box = { left: Math.round(r.left), top: Math.round(r.top), height: Math.round(r.height) };
  try { chrome.storage.local.set({ osint_box: state.box }); } catch (_) {}
}

function setActive(wrap, svcId) {
  activeTab = svcId;
  wrap.querySelectorAll('.tab').forEach(el => el.classList.toggle('active', el.dataset.svc === svcId));
  wrap.querySelectorAll('.pane').forEach(p => p.classList.toggle('active', p.id === `pane-${svcId}`));
}

function fetchService(wrap, svc, query, type) {
  chrome.runtime.sendMessage({ action: 'fetchAPI', service: svc.id, query, type }, result => {
    if (chrome.runtime.lastError) result = { error: chrome.runtime.lastError.message };
    if (!result) result = { error: 'No response.' };
    state.results[svc.id] = result;
    applyResult(wrap, svc, result, type);
  });
}

function applyResult(wrap, svc, result, type) {
  const pane = wrap.querySelector(`#pane-${svc.id}`);
  const tdot = wrap.querySelector(`#tdot-${svc.id}`);
  const tlabel = wrap.querySelector(`#tlabel-${svc.id}`);
  if (pane) {
    pane.innerHTML = (result.error ? errorEl(svc, result.error) : svc.render(result, type)) +
      (result._cached ? `<div style="margin-top:14px"><span class="cached-badge">${esc(t('cached'))}</span></div>` : '');
  }
  const cls = result._na ? 'na' : result.error ? 'error' : (result.verdict || 'unknown');
  if (tdot) tdot.className = `chip-dot ${cls}`;
  if (tlabel) tlabel.classList.remove('loading');
  paintOverall(wrap, type);

  const sum = wrap.querySelector('#pane-summary');
  if (sum) sum.innerHTML = renderSummary(null, type);
}

// ── Drag ──────────────────────────────────────────────────────────────────
function makeDraggable(panel, handle) {
  let ox, oy, sx, sy;
  handle.addEventListener('mousedown', e => {
    if (e.target.closest('.hbtn')) return;
    ox = e.clientX; oy = e.clientY;
    const r = panel.getBoundingClientRect();
    sx = r.left; sy = r.top;
    // The graph panel starts centered via `left:50%; transform:translate(-50%,-50%)`.
    // getBoundingClientRect() already accounts for that transform, but the
    // transform itself is still in the stylesheet — so pinning left/top to
    // the rect without clearing it applies the -50%/-50% shift a second
    // time, throwing the panel toward the top-left corner. Freeze the
    // transform away up front so left/top become the only source of truth.
    panel.style.transform = 'none';
    panel.style.left  = sx + 'px';
    panel.style.top   = sy + 'px';
    panel.style.right = 'auto';
    const mv = m => {
      panel.style.left  = (sx + m.clientX - ox) + 'px';
      panel.style.top   = (sy + m.clientY - oy) + 'px';
      panel.style.right = 'auto';
    };
    const up = () => {
      document.removeEventListener('mousemove', mv);
      document.removeEventListener('mouseup', up);
      savePanelBox(panel);
    };
    document.addEventListener('mousemove', mv);
    document.addEventListener('mouseup', up);
  });
}

// ── Resize ────────────────────────────────────────────────────────────────
function makeResizable(panel, handle) {
  handle.addEventListener('mousedown', e => {
    const sy = e.clientY, sh = panel.getBoundingClientRect().height;
    const mv = m => { panel.style.maxHeight = Math.max(200, sh + m.clientY - sy) + 'px'; };
    const up = () => {
      document.removeEventListener('mousemove', mv);
      document.removeEventListener('mouseup', up);
      savePanelBox(panel);
    };
    document.addEventListener('mousemove', mv);
    document.addEventListener('mouseup', up);
  });
}

// ── Message listener ──────────────────────────────────────────────────────
chrome.runtime.onMessage.addListener(msg => {
  if (msg.action === 'showPanel') {
    ready.then(refreshSettings).then(() => {
      state.results  = {};
      state.query    = msg.query;
      state.original = msg.original || msg.query;
      state.type     = msg.type;
      state.defanged = !!msg.defanged;
      buildPanel(msg.query, msg.type);
      addHistory({ q: msg.query, type: msg.type, at: Date.now() });
    });
  }
  if (msg.action === 'toggleScan') {
    ready.then(refreshSettings).then(scanPage);
  }
  if (msg.action === 'showCase') {
    ready.then(refreshSettings).then(showCase);
  }
  if (msg.action === 'showPaste') {
    ready.then(refreshSettings).then(showPasteBox);
  }
});

// Esc closes whatever was opened last: graph, then the side panels, then the
// lookup panel. It never steals Esc from a field the user is typing in on
// the page, and only acts when one of our surfaces is open.
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Escape' || e.defaultPrevented) return;
  const a = document.activeElement;
  const inOurs = a && [host, gHost, caseHost, pasteHost, triageHost, emailHost].includes(a);
  if (!inOurs && a && (a.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(a.tagName))) return;
  if (gHost) { closeGraph(); return; }
  if (emailHost) { closeEmailResults(); return; }
  if (pasteHost) { closePasteBox(); return; }
  if (caseHost) { closeCase(); return; }
  if (host && host.isConnected) { host.remove(); return; }
  if (triageHost) { closeTriageList(); return; }
}, true);

window.__osintLoaded = true;
