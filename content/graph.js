// Pivot graph.
// One of the content/*.js files injected together into the page's isolated
// world, in the order listed in background.js (CONTENT_FILES). They share one
// global scope and are injected only once per page.

// ── Pivot graph ───────────────────────────────────────────────────────────
// Each lookup is an island until you can walk between them. Nodes expand on
// demand so a wide fan-out never stalls the view, and the layout is a small
// spring simulation rather than a library.
let gHost = null, gState = null, gRaf = 0;

const GRAPHABLE = ['ip', 'ipv6', 'domain', 'url', 'asn'];

const NODE_COLOR = {
  ip: '#6fa8d4', ipv6: '#6fa8d4', domain: '#5cc98d', url: '#5cc98d',
  email: '#67e8f9', asn: '#c9a3e8', prefix: '#9aa5b4',
  md5: '#e0a45c', sha1: '#e0a45c', sha256: '#e0a45c'
};

function closeGraph() {
  if (gRaf) { cancelAnimationFrame(gRaf); gRaf = 0; }
  if (gHost) { gHost.remove(); gHost = null; }
  gState = null;
}

function openGraph(value, type) {
  closeGraph();

  gHost = document.createElement('div');
  if (resolveTheme() === 'light') gHost.classList.add('light');
  const sh = gHost.attachShadow({ mode: 'open' });
  document.body.appendChild(gHost);

  const style = document.createElement('style');
  style.textContent = CSS + `
    #panel { left: 50%; top: 50%; transform: translate(-50%,-50%);
             right: auto; width: min(860px, 92vw); height: min(620px, 84vh);
             max-height: none; }
    #gwrap { flex: 1; position: relative; min-height: 0; overflow: hidden; }
    canvas { display: block; width: 100%; height: 100%; cursor: grab; }
    canvas.dragging { cursor: grabbing; }
    #gsel {
      position: absolute; left: 12px; right: 12px; bottom: 12px;
      background: var(--surface); border: 1px solid var(--hair);
      border-radius: var(--r-s); padding: 10px 12px;
      display: flex; align-items: center; gap: 10px;
      box-shadow: 0 6px 20px -6px rgba(0,0,0,.45);
    }
    #gsel.hidden { display: none; }
    #gsel .v { font-family: var(--mono); font-size: 12px; color: var(--text);
               flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis;
               white-space: nowrap; }
    #gsel .k { font-size: 9.5px; letter-spacing: .12em; text-transform: uppercase;
               color: var(--text3); font-family: var(--mono); }
    .gbtn {
      font-family: var(--font); font-size: 11.5px; font-weight: 500;
      padding: 5px 11px; border-radius: 6px; cursor: pointer; white-space: nowrap;
      background: var(--surface2); border: 1px solid var(--hair); color: var(--text2);
      transition: .14s;
    }
    .gbtn:hover { color: var(--text); border-color: var(--raise); }
    .gbtn:focus-visible { outline: 1px solid var(--accent); outline-offset: 1px; }
    #glegend {
      display: flex; gap: 12px; flex-wrap: wrap;
      padding: 8px 14px; border-bottom: 1px solid var(--hair2);
      font-size: 10px; color: var(--text3); flex-shrink: 0;
    }
    #glegend span { display: flex; align-items: center; gap: 5px; }
    #glegend i { width: 7px; height: 7px; border-radius: 50%; display: inline-block; }
    #ghint { margin-left: auto; }
  `;
  sh.appendChild(style);

  const wrap = document.createElement('div');
  wrap.id = 'panel';
  wrap.innerHTML = `
    <div id="header">
      <span id="logo">OSINT</span>
      <span class="type-pill">${esc(t('graph'))}</span>
      <button class="hbtn" id="g-fit" title="${esc(t('fit'))}">⤢</button>
      <button class="hbtn" id="g-close">×</button>
    </div>
    <div id="glegend">
      <span><i style="background:${NODE_COLOR.ip}"></i>IP</span>
      <span><i style="background:${NODE_COLOR.domain}"></i>Domain</span>
      <span><i style="background:${NODE_COLOR.asn}"></i>ASN</span>
      <span><i style="background:${NODE_COLOR.prefix}"></i>Prefix</span>
      <span><i style="background:var(--mal)"></i>${esc(t('flagged'))}</span>
      <span id="ghint">${esc(t('graphHint'))}</span>
    </div>
    <div id="gwrap">
      <canvas id="gcanvas"></canvas>
      <div id="gsel" class="hidden">
        <span class="k" id="gsel-k"></span>
        <span class="v" id="gsel-v"></span>
        <button class="gbtn" id="gsel-expand"></button>
        <button class="gbtn" id="gsel-lookup"></button>
      </div>
    </div>
    <div id="resize"></div>
  `;
  sh.appendChild(wrap);

  const canvas = wrap.querySelector('#gcanvas');
  gState = {
    sh, wrap, canvas,
    ctx: (() => { try { return canvas.getContext('2d'); } catch (_) { return null; } })(),
    nodes: [], edges: [], sel: null,
    cam: { x: 0, y: 0, k: 1 }, drag: null, dpr: window.devicePixelRatio || 1
  };

  addNode(value, type, 0, null, false);
  gState.nodes[0].x = 0; gState.nodes[0].y = 0;

  wrap.querySelector('#g-close').onclick = closeGraph;
  wrap.querySelector('#g-fit').onclick = fitGraph;
  wrap.querySelector('#gsel-expand').onclick = () => { if (gState.sel) expandGraphNode(gState.sel); };
  wrap.querySelector('#gsel-lookup').onclick = () => {
    if (gState.sel) lookup(gState.sel.value, gState.sel.type);
  };

  bindGraphInput();
  makeDraggable(wrap, wrap.querySelector('#header'));
  resizeCanvas();
  window.addEventListener('resize', resizeCanvas);

  expandGraphNode(gState.nodes[0]);
  tickGraph();
}

function addNode(value, type, depth, from, flagged, rel, label) {
  const id = `${type}:${String(value).toLowerCase()}`;
  let n = gState.nodes.find(x => x.id === id);
  if (!n) {
    const seed = gState.nodes.length;
    const ang = seed * 2.399;                      // golden angle keeps new nodes apart
    const rad = 60 + seed * 9;
    n = {
      id, value, type, depth, flagged: !!flagged, label: label || null,
      x: Math.cos(ang) * rad, y: Math.sin(ang) * rad, vx: 0, vy: 0,
      expanded: false, loading: false
    };
    gState.nodes.push(n);
  }
  if (from && from.id !== n.id) {
    const ek = [from.id, n.id].sort().join('|');
    if (!gState.edges.some(e => e.k === ek)) {
      gState.edges.push({ k: ek, a: from, b: n, rel: rel || '' });
    }
  }
  return n;
}

function expandGraphNode(node) {
  if (!node || node.loading || node.expanded) return;
  node.loading = true;
  paintSel();
  chrome.runtime.sendMessage({ action: 'expand', value: node.value, type: node.type }, (res) => {
    node.loading = false;
    node.expanded = true;
    if (!chrome.runtime.lastError && res && res.flagged) node.flagged = true;
    if (!chrome.runtime.lastError && res && res.neighbours) {
      res.neighbours.forEach(nb => {
        const child = addNode(nb.value, nb.type, node.depth + 1, node, nb.flagged, nb.rel, nb.label);
        // start children near the parent so the simulation settles quickly
        if (child.vx === 0 && child.vy === 0 && !child.expanded) {
          child.x = node.x + (Math.random() - .5) * 90;
          child.y = node.y + (Math.random() - .5) * 90;
        }
      });
    }
    paintSel();
    kickGraph();
  });
}

function stepGraph() {
  const N = gState.nodes, E = gState.edges;
  // repulsion
  for (let i = 0; i < N.length; i++) {
    for (let j = i + 1; j < N.length; j++) {
      const a = N[i], b = N[j];
      let dx = b.x - a.x, dy = b.y - a.y;
      let d2 = dx * dx + dy * dy;
      if (d2 < 1) { dx = (Math.random() - .5); dy = (Math.random() - .5); d2 = 1; }
      const d = Math.sqrt(d2);
      const f = 5200 / d2;
      const fx = (dx / d) * f, fy = (dy / d) * f;
      a.vx -= fx; a.vy -= fy; b.vx += fx; b.vy += fy;
    }
  }
  // springs
  for (const e of E) {
    const dx = e.b.x - e.a.x, dy = e.b.y - e.a.y;
    const d = Math.max(1, Math.hypot(dx, dy));
    const f = (d - 118) * 0.012;
    const fx = (dx / d) * f, fy = (dy / d) * f;
    e.a.vx += fx; e.a.vy += fy; e.b.vx -= fx; e.b.vy -= fy;
  }
  // centring + damping
  let energy = 0;
  for (const n of N) {
    n.vx -= n.x * 0.0016;
    n.vy -= n.y * 0.0016;
    n.vx *= 0.86; n.vy *= 0.86;
    if (gState.drag && gState.drag.node === n) continue;
    n.x += n.vx; n.y += n.vy;
    energy += n.vx * n.vx + n.vy * n.vy;
  }
  return energy;
}

function drawGraph() {
  const { ctx, canvas, cam, nodes, edges, dpr } = gState;
  if (!ctx) return;   // no 2d context: keep the model alive, just don't paint
  const w = canvas.width / dpr, h = canvas.height / dpr;
  const cs = getComputedStyle(gState.wrap);
  const bg    = cs.getPropertyValue('--bg').trim() || '#0a0b0d';
  const hair  = cs.getPropertyValue('--hair').trim() || '#1e222b';
  const text  = cs.getPropertyValue('--text').trim() || '#e9ebef';
  const text3 = cs.getPropertyValue('--text3').trim() || '#596170';
  const mal   = cs.getPropertyValue('--mal').trim() || '#ec7a76';

  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, w, h);
  ctx.translate(w / 2 + cam.x, h / 2 + cam.y);
  ctx.scale(cam.k, cam.k);

  ctx.lineWidth = 1 / cam.k;
  ctx.strokeStyle = hair;
  for (const e of edges) {
    ctx.beginPath();
    ctx.moveTo(e.a.x, e.a.y);
    ctx.lineTo(e.b.x, e.b.y);
    ctx.stroke();
  }

  ctx.font = `${11 / cam.k}px ui-monospace, "Cascadia Code", Consolas, monospace`;
  ctx.textAlign = 'center';
  ctx.textBaseline = 'top';

  for (const n of nodes) {
    const r = (n.depth === 0 ? 9 : 6.5);
    ctx.beginPath();
    ctx.arc(n.x, n.y, r, 0, Math.PI * 2);
    ctx.fillStyle = n.flagged ? mal : (NODE_COLOR[n.type] || text3);
    ctx.fill();

    if (n === gState.sel) {
      ctx.beginPath();
      ctx.arc(n.x, n.y, r + 4.5, 0, Math.PI * 2);
      ctx.strokeStyle = text;
      ctx.lineWidth = 1.5 / cam.k;
      ctx.stroke();
      ctx.lineWidth = 1 / cam.k;
    } else if (!n.expanded && !n.loading) {
      ctx.beginPath();
      ctx.arc(n.x, n.y, r + 3, 0, Math.PI * 2);
      ctx.strokeStyle = hair;
      ctx.stroke();
    }

    const label = n.value.length > 26 ? n.value.slice(0, 24) + '…' : n.value;
    ctx.fillStyle = n.flagged ? mal : text3;
    ctx.fillText(label, n.x, n.y + r + 4 / cam.k);
  }
}

// The layout settles, so park the loop instead of burning a frame budget
// forever. Anything that disturbs the graph calls kickGraph() to wake it.
function tickGraph() {
  gRaf = 0;
  if (!gState) return;
  const energy = stepGraph();
  drawGraph();
  if (energy > 0.05 || gState.drag) gRaf = requestAnimationFrame(tickGraph);
}

function kickGraph() {
  if (!gState) return;
  drawGraph();                       // never leave a stale frame on screen
  if (!gRaf) gRaf = requestAnimationFrame(tickGraph);
}

function resizeCanvas() {
  if (!gState) return;
  const { canvas, dpr } = gState;
  const r = canvas.getBoundingClientRect();
  canvas.width  = Math.max(1, Math.round(r.width  * dpr));
  canvas.height = Math.max(1, Math.round(r.height * dpr));
}

function fitGraph() {
  if (!gState || !gState.nodes.length) return;
  const xs = gState.nodes.map(n => n.x), ys = gState.nodes.map(n => n.y);
  const minX = Math.min(...xs), maxX = Math.max(...xs);
  const minY = Math.min(...ys), maxY = Math.max(...ys);
  const r = gState.canvas.getBoundingClientRect();
  const k = Math.min(3, Math.max(0.25,
    Math.min((r.width - 90) / Math.max(60, maxX - minX),
             (r.height - 90) / Math.max(60, maxY - minY))));
  gState.cam.k = k;
  gState.cam.x = -((minX + maxX) / 2) * k;
  gState.cam.y = -((minY + maxY) / 2) * k;
}

function nodeAt(clientX, clientY) {
  const { canvas, cam } = gState;
  const r = canvas.getBoundingClientRect();
  const x = (clientX - r.left - r.width / 2 - cam.x) / cam.k;
  const y = (clientY - r.top - r.height / 2 - cam.y) / cam.k;
  let best = null, bestD = 16;
  for (const n of gState.nodes) {
    const d = Math.hypot(n.x - x, n.y - y);
    if (d < bestD) { bestD = d; best = n; }
  }
  return { node: best, x, y };
}

function paintSel() {
  if (!gState) return;
  const box = gState.wrap.querySelector('#gsel');
  const n = gState.sel;
  if (!n) { box.classList.add('hidden'); return; }
  box.classList.remove('hidden');
  gState.wrap.querySelector('#gsel-k').textContent = n.type;
  gState.wrap.querySelector('#gsel-v').textContent = n.label ? `${n.value} · ${n.label}` : n.value;
  const ex = gState.wrap.querySelector('#gsel-expand');
  ex.textContent = n.loading ? t('expanding') : n.expanded ? t('expanded') : t('expand');
  ex.disabled = n.loading || n.expanded;
  ex.style.opacity = (n.loading || n.expanded) ? '.5' : '1';
  gState.wrap.querySelector('#gsel-lookup').textContent = t('lookupBtn');
}

function bindGraphInput() {
  const { canvas } = gState;

  canvas.addEventListener('mousedown', e => {
    const hit = nodeAt(e.clientX, e.clientY);
    gState.drag = hit.node
      ? { node: hit.node, ox: hit.x - hit.node.x, oy: hit.y - hit.node.y, moved: false }
      : { pan: true, sx: e.clientX, sy: e.clientY, cx: gState.cam.x, cy: gState.cam.y, moved: false };
    canvas.classList.add('dragging');
  });

  window.addEventListener('mousemove', e => {
    if (!gState || !gState.drag) return;
    gState.drag.moved = true;
    if (gState.drag.pan) {
      gState.cam.x = gState.drag.cx + (e.clientX - gState.drag.sx);
      gState.cam.y = gState.drag.cy + (e.clientY - gState.drag.sy);
    } else {
      const p = nodeAt(e.clientX, e.clientY);
      gState.drag.node.x = p.x - gState.drag.ox;
      gState.drag.node.y = p.y - gState.drag.oy;
      gState.drag.node.vx = gState.drag.node.vy = 0;
    }
    kickGraph();
  });

  window.addEventListener('mouseup', () => {
    if (!gState || !gState.drag) return;
    const d = gState.drag;
    gState.drag = null;
    gState.canvas.classList.remove('dragging');
    kickGraph();
    if (!d.moved && d.node) { gState.sel = d.node; paintSel(); }
    else if (!d.moved && d.pan) { gState.sel = null; paintSel(); }
  });

  canvas.addEventListener('dblclick', e => {
    const hit = nodeAt(e.clientX, e.clientY);
    if (hit.node) { gState.sel = hit.node; paintSel(); expandGraphNode(hit.node); }
  });

  canvas.addEventListener('wheel', e => {
    e.preventDefault();
    const f = e.deltaY < 0 ? 1.12 : 1 / 1.12;
    gState.cam.k = Math.min(3, Math.max(0.2, gState.cam.k * f));
    kickGraph();
  }, { passive: false });
}
