// Stylesheet for the results panel (lives in its shadow root).
// One of the content/*.js files injected together into the page's isolated
// world, in the order listed in background.js (CONTENT_FILES). They share one
// global scope and are injected only once per page.

// ── CSS ──────────────────────────────────────────────────────────────────
const CSS = `
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

  :host {
    /* Ground: cold near-black. Colour is reserved for verdicts only. */
    --bg:       #0a0b0d;
    --surface:  #101217;
    --surface2: #161920;
    --raise:    #1c2029;
    --hair:     #1e222b;
    --hair2:    #171b22;

    --text:     #e9ebef;
    --text2:    #969ead;
    --text3:    #596170;

    /* Steel blue — sits clear of the red/amber/green semantics. */
    --accent:   #6fa8d4;
    --accent-d: #1a2833;

    --clean:    #5cc98d;
    --susp:     #e0a45c;
    --mal:      #ec7a76;

    --clean-bg: #0f2018;
    --susp-bg:  #241b0f;
    --mal-bg:   #241414;

    --font: "Segoe UI Variable Text", "SF Pro Text", -apple-system,
            BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
    --mono: "SF Mono", "Cascadia Code", "JetBrains Mono", ui-monospace,
            Consolas, monospace;

    --r:   12px;
    --r-s: 7px;
  }

  :host(.light) {
    --bg:       #ffffff;
    --surface:  #f7f8fa;
    --surface2: #f1f3f6;
    --raise:    #e9ecf1;
    --hair:     #e2e6ec;
    --hair2:    #eef1f5;

    --text:     #12151a;
    --text2:    #5a6474;
    --text3:    #8b95a5;

    --accent:   #2f6f9e;
    --accent-d: #e8f1f8;

    --clean:    #1d8a55;
    --susp:     #a76a12;
    --mal:      #c0433f;

    --clean-bg: #eaf6ef;
    --susp-bg:  #fbf2e4;
    --mal-bg:   #fdeceb;
  }

  /* ── Shell ───────────────────────────────────────────────────────────── */
  #panel {
    position: fixed; top: 18px; right: 18px;
    width: 404px; max-height: 86vh;
    background: var(--bg);
    border: 1px solid var(--hair);
    border-radius: var(--r);
    box-shadow: 0 1px 2px rgba(0,0,0,.28),
                0 12px 28px -6px rgba(0,0,0,.5),
                0 32px 64px -12px rgba(0,0,0,.55);
    z-index: 2147483647;
    display: flex; flex-direction: column;
    font-family: var(--font);
    font-size: 13px; color: var(--text);
    overflow: hidden;
    -webkit-font-smoothing: antialiased;
  }
  :host(.light) #panel {
    box-shadow: 0 1px 2px rgba(16,24,40,.05),
                0 12px 28px -6px rgba(16,24,40,.12),
                0 32px 64px -12px rgba(16,24,40,.14);
  }
  #panel.minimized #body,
  #panel.minimized #overall,
  #panel.minimized .defang-note { display: none; }

  /* ── Header ──────────────────────────────────────────────────────────── */
  #header {
    display: flex; align-items: center; gap: 9px;
    padding: 0 8px 0 14px; height: 38px;
    cursor: move; user-select: none; flex-shrink: 0;
    border-bottom: 1px solid var(--hair2);
  }
  #logo { font-size: 12px; font-weight: 600; color: var(--text2); }
  #htitle { display: none; }

  .type-pill { margin-left: auto; font-size: 11.5px; color: var(--text3); }

  .hbtn {
    background: none; border: none; cursor: pointer;
    color: var(--text3); font-size: 13px; line-height: 1;
    width: 24px; height: 24px; border-radius: 6px;
    display: flex; align-items: center; justify-content: center;
    transition: color .14s, background .14s;
    font-family: var(--font);
  }
  .hbtn:hover { color: var(--text); background: var(--surface2); }
  .hbtn:focus-visible { outline: 1px solid var(--accent); outline-offset: -1px; }

  /* ── Query ───────────────────────────────────────────────────────────── */
  #qbar {
    display: flex; align-items: center; gap: 6px;
    padding: 13px 14px 12px;
    flex-shrink: 0;
  }
  #qtext {
    flex: 1; min-width: 0;
    font-family: var(--mono); font-size: 14px; letter-spacing: -.01em;
    color: var(--text); font-variant-numeric: tabular-nums;
    overflow: hidden; text-overflow: ellipsis; white-space: nowrap;
  }
  #copy-btn, #report-btn, #graph-btn, #case-btn {
    font-size: 10.5px; font-weight: 500;
    padding: 4px 9px; border-radius: 6px; white-space: nowrap;
    background: none; border: 1px solid transparent;
    color: var(--text3); cursor: pointer; transition: all .14s;
    font-family: var(--font);
  }
  #copy-btn:hover, #report-btn:hover, #graph-btn:hover, #case-btn:hover {
    color: var(--text); background: var(--surface2); border-color: var(--hair);
  }
  #copy-btn:focus-visible, #report-btn:focus-visible,
  #graph-btn:focus-visible, #case-btn:focus-visible {
    outline: 1px solid var(--accent); outline-offset: 1px;
  }
  /* Graph opens a whole view rather than acting on the text, so it gets the
     accent colour and an icon; no fill, so it does not shout. */
  #graph-btn { display: inline-flex; align-items: center; gap: 5px; color: var(--accent); }
  #graph-btn:hover { color: var(--accent); }
  #graph-btn svg { flex-shrink: 0; display: block; }

  /* ── Defang note ─────────────────────────────────────────────────────── */
  .defang-note {
    margin: -6px 14px 10px;
    color: var(--text3); font-size: 11px;
    flex-shrink: 0; word-break: break-all; line-height: 1.45;
  }

  /* ── Overall verdict: the headline answer, set as text ────────────────── */
  .overall {
    display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap;
    padding: 0 14px 12px; flex-shrink: 0;
  }
  .overall:empty { display: none; }
  .overall-label { font-weight: 600; font-size: 15px; letter-spacing: -.01em; color: var(--text); }
  .overall-detail { color: var(--text2); font-size: 12px; }
  .overall.waiting    .overall-label { font-size: 12px; font-weight: 400; color: var(--text3); }
  .overall.clean      .overall-label { color: var(--clean); }
  .overall.suspicious .overall-label { color: var(--susp); }
  .overall.malicious  .overall-label { color: var(--mal); }
  .overall.unknown    .overall-label { color: var(--text2); }

  /* ── Tabs (status dots live here now — the chip row is gone) ─────────── */
  #body { display: flex; flex-direction: column; overflow: hidden; flex: 1; min-height: 0; }
  #tabs {
    display: flex; overflow-x: auto; overflow-y: hidden; flex-shrink: 0;
    border-bottom: 1px solid var(--hair);
    padding: 0 8px;
    scrollbar-width: none;
  }
  #tabs::-webkit-scrollbar { display: none; }
  .tab {
    display: flex; align-items: center; gap: 6px;
    /* Height is pinned rather than left to font metrics: the row briefly
       measures much taller than this right after a lookup opens (the
       browser settling on final glyph metrics for the fallback font list),
       and an explicit height is the only thing that can't be affected by
       that — padding/line-height alone still leave the box at the mercy
       of whatever metrics are in play at that instant. */
    height: 33px; padding: 0 9px; white-space: nowrap;
    background: none; border: none;
    border-bottom: 1.5px solid transparent;
    margin-bottom: -1px;
    color: var(--text3); cursor: pointer;
    font-size: 11.5px; font-weight: 500; letter-spacing: -.003em;
    transition: color .14s; font-family: var(--font);
  }
  .tab:hover { color: var(--text2); }
  .tab.active { color: var(--text); border-bottom-color: var(--text); }
  .tab:focus-visible { outline: 1px solid var(--accent); outline-offset: -2px; border-radius: 4px; }

  .chip-dot {
    width: 5px; height: 5px; border-radius: 50%; flex-shrink: 0;
    background: var(--text3); transition: background .2s;
  }
  .chip-dot.pending    { visibility: hidden; }
  .chip-dot.clean      { background: var(--clean); }
  .chip-dot.suspicious { background: var(--susp); }
  .chip-dot.malicious  { background: var(--mal); }
  .chip-dot.error, .chip-dot.na, .chip-dot.unknown { background: var(--text3); opacity: .5; }
  @keyframes pulse { 0%,100% { opacity: 1 } 50% { opacity: .35 } }
  /* Nothing to render, nothing to render wrong — the label itself breathes
     while its result is in flight, instead of a separate loading shape. */
  .tab-label.loading, .finding-name.loading { animation: pulse 1.15s ease-in-out infinite; }

  /* ── Content ─────────────────────────────────────────────────────────── */
  #content {
    overflow-y: auto; flex: 1;
    scrollbar-width: thin; scrollbar-color: var(--raise) transparent;
  }
  #content::-webkit-scrollbar { width: 8px; }
  #content::-webkit-scrollbar-track { background: transparent; }
  #content::-webkit-scrollbar-thumb {
    background: var(--raise); border-radius: 4px;
    border: 2px solid var(--bg); background-clip: padding-box;
  }
  .pane { padding: 14px; display: none; }
  .pane.active { display: block; }

  /* ── Per-service verdict — light, since .overall carries the headline ── */
  .verdict { display: flex; align-items: baseline; gap: 8px; margin-bottom: 14px; }
  .verdict-bar { display: none; }
  .verdict-body { display: flex; align-items: baseline; gap: 8px; flex: 1; min-width: 0; }
  .verdict-label { font-size: 13px; font-weight: 600; }
  .verdict.clean      .verdict-label { color: var(--clean); }
  .verdict.malicious  .verdict-label { color: var(--mal); }
  .verdict.suspicious .verdict-label { color: var(--susp); }
  .verdict.unknown    .verdict-label { color: var(--text2); }
  .verdict-detail {
    font-size: 11px; color: var(--text2);
    margin-left: auto; text-align: right; flex-shrink: 0;
  }

  /* ── Data rows ───────────────────────────────────────────────────────── */
  .row {
    display: flex; gap: 14px; padding: 5px 0;
    font-size: 12.5px; align-items: baseline;
  }
  .row-key {
    color: var(--text3); min-width: 106px; flex-shrink: 0;
    font-size: 11px; letter-spacing: .005em;
  }
  .row-val {
    color: var(--text); word-break: break-word; flex: 1;
    line-height: 1.5; font-variant-numeric: tabular-nums;
  }
  .mono { font-family: var(--mono); font-size: 11.5px; letter-spacing: -.01em; }

  /* ── Section label ───────────────────────────────────────────────────── */
  .section {
    font-size: 11.5px; font-weight: 600; color: var(--text2);
    margin: 18px 0 6px;
  }
  .pane > .section:first-child { margin-top: 0; }

  /* ── Lists: plain text runs, no chips ─────────────────────────────────── */
  .tags { display: flex; flex-wrap: wrap; gap: 2px 14px; font-size: 12px; line-height: 1.6; }
  .tag  { color: var(--text); word-break: break-word; }
  .tags.mono .tag { font-family: var(--mono); font-size: 11.5px; letter-spacing: -.01em; }
  .tags.lines { flex-direction: column; gap: 2px; }

  /* ── Subdomains ──────────────────────────────────────────────────────── */
  .subdomain-list {
    display: flex; flex-direction: column; gap: 1px;
    max-height: 190px; overflow-y: auto;
    scrollbar-width: thin; scrollbar-color: var(--raise) transparent;
  }
  .subdomain-list::-webkit-scrollbar { width: 6px; }
  .subdomain-list::-webkit-scrollbar-thumb { background: var(--raise); border-radius: 3px; }
  .sub {
    font-family: var(--mono); font-size: 11px; color: var(--text2);
    padding: 2px 0; align-self: flex-start;
  }

  /* ── DNS ─────────────────────────────────────────────────────────────── */
  .dns-group { margin-bottom: 12px; }
  .dns-type { font-size: 11.5px; font-weight: 600; color: var(--text2); margin-bottom: 3px; }
  .dns-val {
    font-family: var(--mono); font-size: 11px; color: var(--text);
    padding: 2px 0; word-break: break-all; line-height: 1.45;
    width: fit-content; max-width: 100%;
  }

  /* ── Entries (certs, scans, CVEs, reports): flat, hairline-separated ──── */
  .cert-card, .cve-card { padding: 7px 0; }
  .cert-card + .cert-card, .cve-card + .cve-card { border-top: 1px solid var(--hair2); }
  .cert-cn {
    font-size: 11.5px; color: var(--text); margin-bottom: 3px;
    font-family: var(--mono); word-break: break-all; line-height: 1.4;
  }
  .cert-meta {
    font-size: 11px; color: var(--text3);
    display: flex; gap: 10px; align-items: baseline; flex-wrap: wrap;
  }
  .cve-head { display: flex; align-items: baseline; gap: 10px; margin-bottom: 3px; flex-wrap: wrap; }
  .cve-id {
    font-family: var(--mono); font-size: 11.5px; color: var(--text);
    font-weight: 500; font-variant-numeric: tabular-nums;
  }
  .cve-score {
    font-family: var(--mono); font-size: 11px; color: var(--text3);
    font-variant-numeric: tabular-nums;
  }
  .cve-card.sev-critical .cve-score { color: var(--mal); }
  .cve-card.sev-high     .cve-score { color: var(--susp); }
  .cve-score.kev { color: var(--mal); font-weight: 600; }
  .cve-summary { font-size: 11.5px; color: var(--text2); line-height: 1.5; }
  .cve-card .row { padding: 2px 0; }
  .cve-card .row-key { min-width: 96px; }
  .cve-id.prose { font-family: var(--font); font-size: 12.5px; letter-spacing: 0; }

  /* ── External link ───────────────────────────────────────────────────── */
  .ext-link {
    display: inline-block; margin-top: 16px;
    color: var(--accent); text-decoration: none; font-size: 12px;
  }
  .ext-link:hover { text-decoration: underline; }
  .ext-inline { color: var(--accent); text-decoration: none; font-size: 12px; }
  .ext-inline:hover { text-decoration: underline; }
  .ext-inline:focus-visible { outline: 1px solid var(--accent); outline-offset: 2px; }
  .ext-link:focus-visible { outline: 1px solid var(--accent); outline-offset: 1px; }

  /* ── States ──────────────────────────────────────────────────────────── */
  .loading {
    display: flex; flex-direction: column; align-items: center;
    justify-content: center; gap: 11px; padding: 40px 16px;
    color: var(--text3); font-size: 11.5px;
  }
  .spinner {
    display: flex; align-items: center; gap: 5px;
  }
  .spinner span {
    width: 5px; height: 5px; border-radius: 50%;
    background: var(--text3);
    animation: pulse 1.15s ease-in-out infinite;
  }
  .spinner span:nth-child(2) { animation-delay: .15s; }
  .spinner span:nth-child(3) { animation-delay: .3s; }

  .msg { font-size: 12px; line-height: 1.55; color: var(--text2); }
  .msg + .msg, .verdict + .msg { margin-top: 6px; }
  .msg.error { color: var(--text2); }
  .err-actions { margin-top: 8px; }
  .retry {
    font-family: var(--font); font-size: 12px; color: var(--accent);
    background: none; border: none; padding: 0; cursor: pointer;
  }
  .retry:hover { text-decoration: underline; }
  .retry:focus-visible { outline: 1px solid var(--accent); outline-offset: 2px; }

  /* Warnings: a coloured sentence, not a coloured box. */
  .warn-banner { font-size: 12px; line-height: 1.5; color: var(--susp); margin-bottom: 12px; }
  .warn-banner.mal { color: var(--mal); }

  /* ── Pivot targets ───────────────────────────────────────────────────── */
  .pv {
    cursor: pointer;
    border-bottom: 1px dashed color-mix(in srgb, var(--accent) 45%, transparent);
    transition: color .13s, border-color .13s, background .13s;
  }
  .pv:hover { color: var(--accent); border-bottom-color: var(--accent); }

  .pivot-hint { margin-top: 16px; font-size: 11px; color: var(--text3); }

  /* ── Summary findings ────────────────────────────────────────────────── */
  .tab-summary { font-weight: 600; }
  .finding {
    display: flex; align-items: baseline; gap: 8px;
    padding: 6px 0; font-size: 12px;
  }
  .finding-name {
    color: var(--text2); min-width: 82px; flex-shrink: 0;
    font-size: 11px; font-weight: 500;
  }
  .finding-txt { color: var(--text); flex: 1; line-height: 1.45; word-break: break-word; }
  .finding .chip-dot { align-self: center; }

  /* ── Cached badge ────────────────────────────────────────────────────── */
  .cached-badge { font-size: 11px; color: var(--text3); }

  /* ── Resize ──────────────────────────────────────────────────────────── */
  #resize { position: absolute; bottom: 0; left: 0; right: 0; height: 6px; cursor: ns-resize; }

  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after { animation-duration: .01ms !important; transition-duration: .01ms !important; }
  }
`;
