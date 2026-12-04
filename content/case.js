// Case file and its exports (STIX 2.1, MISP, CSV, Markdown).
// One of the content/*.js files injected together into the page's isolated
// world, in the order listed in background.js (CONTENT_FILES). They share one
// global scope and are injected only once per page.

// ── Case file ─────────────────────────────────────────────────────────────
// Findings accumulate across lookups and pages, then leave as something a
// real pipeline can ingest — not just a Markdown blob.
const CASE_KEY = 'osint_case';

async function loadCase() {
  try {
    const o = await chrome.storage.local.get(CASE_KEY);
    return o[CASE_KEY] || { name: '', created: Date.now(), items: [] };
  } catch (_) { return { name: '', created: Date.now(), items: [] }; }
}

async function saveCase(c) {
  try { await chrome.storage.local.set({ [CASE_KEY]: c }); } catch (_) {}
}

function caseEntry(value, type, results) {
  const R = results || {};
  const good = id => { const r = R[id]; return r && !r._na && !r.error ? r : null; };
  const fd = good('feeds'), ox = good('otx'), mh = good('mhr');

  const sources = [];
  let malware = null, campaign = null;
  const attack = [];

  if (fd?.hits?.length) {
    fd.hits.forEach(h => {
      sources.push(h.src);
      if (!malware && h.malware) malware = h.malware;
    });
  }
  if (ox?.solidCount ?? (ox?.verdict === 'malicious' || ox?.verdict === 'suspicious')) {
    sources.push('AlienVault OTX');
    if (!campaign && ox.pulses?.[0]) campaign = ox.pulses[0].name;
    if (!malware && ox.families?.length) malware = ox.families[0];
    (ox.attack || []).forEach(a => { if (!attack.includes(a)) attack.push(a); });
  }
  if (mh?.known) sources.push('Team Cymru MHR');
  const mb = good('bazaar');
  if (mb && !mb.notFound) {
    sources.push('MalwareBazaar');
    if (!malware && mb.signature) malware = mb.signature;
  }

  const ranked = Object.values(R)
    .filter(r => r && !r._na && !r.error && r.verdict)
    .map(r => r.verdict);
  const worst = ['malicious', 'suspicious', 'clean', 'unknown']
    .find(v => ranked.includes(v)) || 'unknown';

  return {
    value, type, verdict: worst,
    sources: [...new Set(sources)],
    malware, campaign, attack,
    added: Date.now()
  };
}

async function addToCase(entry) {
  const c = await loadCase();
  const k = `${entry.type}:${entry.value}`;
  const prev = c.items.find(i => `${i.type}:${i.value}` === k);
  if (prev?.note && !entry.note) entry.note = prev.note;
  c.items = c.items.filter(i => `${i.type}:${i.value}` !== k);
  c.items.push(entry);
  await saveCase(c);
  return c;
}

// ── TLP ───────────────────────────────────────────────────────────────────
// The UI offers TLP 2.0. MISP's tlp taxonomy carries all five as tags. STIX
// 2.1 only predefines TLP 1.0 marking definitions (white/green/amber/red),
// so CLEAR maps to WHITE and AMBER+STRICT to AMBER there; the exact TLP 2.0
// level is kept in the bundle's identity description so nothing is lost.
const TLP_LEVELS = ['clear', 'green', 'amber', 'amber+strict', 'red'];
const DEFAULT_TLP = 'amber';

const STIX_TLP = {
  white: 'marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9',
  green: 'marking-definition--34098fce-860f-48ae-8e50-ebd3cc5e41da',
  amber: 'marking-definition--f88d31f6-486f-44da-b317-01333bde0b82',
  red:   'marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed'
};
const STIX_TLP_OF = { clear: 'white', green: 'green', amber: 'amber', 'amber+strict': 'amber', red: 'red' };

function caseTLP(c) { return TLP_LEVELS.includes(c.tlp) ? c.tlp : DEFAULT_TLP; }
function tlpLabel(level) { return `TLP:${level.toUpperCase()}`; }

// ── Exports ───────────────────────────────────────────────────────────────
const STIX_PATTERN = {
  ip:     v => `[ipv4-addr:value = '${v}']`,
  ipv6:   v => `[ipv6-addr:value = '${v}']`,
  domain: v => `[domain-name:value = '${v}']`,
  url:    v => `[url:value = '${v}']`,
  email:  v => `[email-addr:value = '${v}']`,
  md5:    v => `[file:hashes.'MD5' = '${v}']`,
  sha1:   v => `[file:hashes.'SHA-1' = '${v}']`,
  sha256: v => `[file:hashes.'SHA-256' = '${v}']`
};

const MISP_TYPE = {
  ip: 'ip-dst', ipv6: 'ip-dst', domain: 'domain', url: 'url',
  email: 'email-src', md5: 'md5', sha1: 'sha1', sha256: 'sha256'
};
const MISP_CATEGORY = {
  ip: 'Network activity', ipv6: 'Network activity', domain: 'Network activity',
  url: 'Network activity', email: 'Payload delivery',
  md5: 'Payload delivery', sha1: 'Payload delivery', sha256: 'Payload delivery'
};

function uuid() {
  if (crypto.randomUUID) return crypto.randomUUID();
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, ch => {
    const r = crypto.getRandomValues(new Uint8Array(1))[0] % 16;
    return (ch === 'x' ? r : (r & 0x3 | 0x8)).toString(16);
  });
}

function stixTime(ms) { return new Date(ms).toISOString().replace(/\.\d{3}Z$/, '.000Z'); }

function buildSTIX(c) {
  const now = stixTime(Date.now());
  const objects = [];
  const malwareRefs = new Map();

  const tlp = caseTLP(c);
  const stixLevel = STIX_TLP_OF[tlp];
  const marking = STIX_TLP[stixLevel];
  objects.push({
    type: 'marking-definition', spec_version: '2.1',
    id: marking, created: '2017-01-20T00:00:00.000Z',
    definition_type: 'tlp', name: `TLP:${stixLevel.toUpperCase()}`,
    definition: { tlp: stixLevel }
  });

  const identity = {
    type: 'identity', spec_version: '2.1',
    id: `identity--${uuid()}`,
    created: now, modified: now,
    name: 'OSINT Research Assistant',
    description: `Exported under ${tlpLabel(tlp)}.`,
    identity_class: 'system',
    object_marking_refs: [marking]
  };
  objects.push(identity);

  for (const it of c.items) {
    const pat = STIX_PATTERN[it.type];
    if (!pat) continue;
    const created = stixTime(it.added || Date.now());
    const ind = {
      type: 'indicator', spec_version: '2.1',
      id: `indicator--${uuid()}`,
      created_by_ref: identity.id,
      created, modified: created,
      name: `${it.type} ${it.value}`,
      pattern: pat(it.value),
      pattern_type: 'stix',
      valid_from: created,
      labels: [it.verdict === 'malicious' ? 'malicious-activity'
             : it.verdict === 'suspicious' ? 'anomalous-activity'
             : 'unknown'],
      confidence: it.verdict === 'malicious' ? 85 : it.verdict === 'suspicious' ? 50 : 15,
      object_marking_refs: [marking]
    };
    if (it.note) ind.description = it.note;
    if (it.sources?.length) ind.external_references = it.sources.map(s => ({ source_name: s }));
    objects.push(ind);

    if (it.malware) {
      let mref = malwareRefs.get(it.malware);
      if (!mref) {
        mref = `malware--${uuid()}`;
        malwareRefs.set(it.malware, mref);
        objects.push({
          type: 'malware', spec_version: '2.1',
          id: mref, created: now, modified: now,
          name: it.malware, is_family: true,
          object_marking_refs: [marking]
        });
      }
      objects.push({
        type: 'relationship', spec_version: '2.1',
        id: `relationship--${uuid()}`,
        created: now, modified: now,
        relationship_type: 'indicates',
        source_ref: ind.id, target_ref: mref,
        object_marking_refs: [marking]
      });
    }
  }

  return JSON.stringify({ type: 'bundle', id: `bundle--${uuid()}`, objects }, null, 2);
}

function buildMISP(c) {
  const d = new Date();
  return JSON.stringify({
    Event: {
      info: c.name || `OSINT Assistant export ${d.toISOString().split('T')[0]}`,
      date: d.toISOString().split('T')[0],
      threat_level_id: c.items.some(i => i.verdict === 'malicious') ? '1' : '3',
      analysis: '1',
      distribution: '0',
      Tag: [{ name: `tlp:${caseTLP(c)}` }],
      Attribute: c.items.filter(i => MISP_TYPE[i.type]).map(i => ({
        type: MISP_TYPE[i.type],
        category: MISP_CATEGORY[i.type] || 'Other',
        value: i.value,
        to_ids: i.verdict === 'malicious',
        comment: [i.note, i.malware, i.campaign, i.sources?.join(', ')].filter(Boolean).join(' | ')
      }))
    }
  }, null, 2);
}

function buildCSV(c) {
  // Malware family names and sources come from third-party feeds. A field
  // starting with =, +, -, @ or a tab is interpreted as a formula by Excel
  // and Sheets on open — prefix with an apostrophe to force plain text.
  const esc2 = s => {
    let v = String(s ?? '');
    if (/^[=+\-@\t]/.test(v)) v = `'${v}`;
    return `"${v.replace(/"/g, '""')}"`;
  };
  const tlp = tlpLabel(caseTLP(c));
  const rows = [['value', 'type', 'verdict', 'malware', 'campaign', 'attack', 'sources', 'note', 'tlp', 'added']];
  c.items.forEach(i => rows.push([
    i.value, i.type, i.verdict, i.malware || '', i.campaign || '',
    (i.attack || []).join(' '), (i.sources || []).join(' '), i.note || '', tlp,
    new Date(i.added).toISOString()
  ]));
  return rows.map(r => r.map(esc2).join(',')).join('\n');
}

function buildCaseMarkdown(c) {
  const out = [];
  const cell = v => String(v || '').replace(/\|/g, '\\|').replace(/\s+/g, ' ') || '-';
  out.push(`## ${c.name || 'OSINT case'}`);
  out.push('');
  out.push(`**${tlpLabel(caseTLP(c))}** · ${c.items.length} indicators`);
  out.push('');
  out.push('| Verdict | Indicator | Type | Malware | Sources | Note |');
  out.push('|---------|-----------|------|---------|---------|------|');
  c.items.forEach(i => out.push(
    `| ${i.verdict} | \`${defang(i.value, i.type)}\` | ${i.type} | ${cell(i.malware)} | ${cell((i.sources || []).join(', '))} | ${cell(i.note)} |`
  ));
  out.push('');
  out.push(`_OSINT Research Assistant · ${new Date().toISOString().split('T')[0]}_`);
  return out.join('\n');
}

function downloadText(filename, text, mime) {
  const blob = new Blob([text], { type: mime || 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}

// ── Case panel ────────────────────────────────────────────────────────────
let caseHost = null;

function closeCase() { if (caseHost) { caseHost.remove(); caseHost = null; } }

async function showCase() {
  closeCase();
  const c = await loadCase();

  caseHost = document.createElement('div');
  if (resolveTheme() === 'light') caseHost.classList.add('light');
  const sh = caseHost.attachShadow({ mode: 'open' });
  document.body.appendChild(caseHost);

  const style = document.createElement('style');
  style.textContent = CSS + `
    #panel { left: 18px; right: auto; width: 420px; }
    #cname {
      width: 100%; background: var(--surface); color: var(--text);
      border: 1px solid var(--hair); border-radius: var(--r-s);
      padding: 7px 10px; font-family: var(--font); font-size: 12px; outline: none;
    }
    #cname:focus { border-color: var(--accent); }
    .crow {
      display: flex; align-items: center; gap: 9px;
      padding: 8px 14px; border-bottom: 1px solid var(--hair2);
    }
    .cval { font-family: var(--mono); font-size: 11.5px; color: var(--text);
            flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .cmeta { font-size: 10px; color: var(--text3); flex-shrink: 0; max-width: 40%;
             overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .citem { border-bottom: 1px solid var(--hair2); }
    .citem .crow { border-bottom: none; padding-bottom: 2px; }
    .cnote {
      display: block; width: calc(100% - 28px); margin: 0 14px 8px 28px;
      background: none; border: none; border-bottom: 1px solid transparent;
      color: var(--text2); font-family: var(--font); font-size: 11.5px;
      padding: 2px 0; outline: none;
    }
    .cnote::placeholder { color: var(--text3); }
    .cnote:hover { border-bottom-color: var(--hair); }
    .cnote:focus { border-bottom-color: var(--accent); color: var(--text); }
    .ctlp { display: flex; align-items: center; gap: 8px; padding: 0 14px 10px; font-size: 11.5px; color: var(--text2); }
    .ctlp select {
      font-family: var(--font); font-size: 11.5px; color: var(--text);
      background: var(--surface); border: 1px solid var(--hair); border-radius: 4px; padding: 3px 6px;
    }
    .crm { background: none; border: none; color: var(--text3); cursor: pointer;
           font-size: 15px; line-height: 1; padding: 0 3px; }
    .crm:hover { color: var(--mal); }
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
    .cbtn.danger:hover { color: var(--mal); border-color: var(--mal); }
  `;
  sh.appendChild(style);

  const wrap = document.createElement('div');
  wrap.id = 'panel';
  wrap.innerHTML = `
    <div id="header">
      <span id="logo">OSINT</span>
      <span class="type-pill">${esc(t('caseFile'))}</span>
      <button class="hbtn" id="c-close">×</button>
    </div>
    <div style="padding:12px 14px 10px">
      <input id="cname" type="text" placeholder="${esc(t('caseNamePh'))}" value="${esc(c.name || '')}">
    </div>
    <div class="ctlp">
      <label for="ctlp">${esc(t('tlpLabel'))}</label>
      <select id="ctlp">${TLP_LEVELS.map(l =>
        `<option value="${l}"${caseTLP(c) === l ? ' selected' : ''}>${tlpLabel(l)}</option>`).join('')}</select>
      <span style="margin-left:auto">${esc(t('caseCount', c.items.length))}</span>
    </div>
    <div id="content">
      ${c.items.length ? c.items.slice().reverse().map((i, n) => `
        <div class="citem" data-k="${esc(i.type + ':' + i.value)}">
          <div class="crow">
            <span class="chip-dot ${esc(i.verdict || 'unknown')}"></span>
            <span class="cval" title="${esc(i.value)}">${esc(i.value)}</span>
            <span class="cmeta">${esc(i.malware || (i.sources || []).join(', ') || i.type)}</span>
            <button class="crm" title="${esc(t('removeItem'))}">×</button>
          </div>
          <input class="cnote" type="text" maxlength="500" placeholder="${esc(t('notePh'))}" value="${esc(i.note || '')}" aria-label="${esc(t('notePh'))}">
        </div>`).join('')
      : `<div style="padding:16px 14px">${msg(t('caseEmpty'), 'neutral')}</div>`}
    </div>
    <div class="cbar">
      <button class="cbtn" data-x="stix">${esc(t('dlStix'))}</button>
      <button class="cbtn" data-x="misp">${esc(t('dlMisp'))}</button>
      <button class="cbtn" data-x="csv">${esc(t('dlCsv'))}</button>
      <button class="cbtn" data-x="md">${esc(t('dlMd'))}</button>
      <button class="cbtn danger" id="c-clear" style="margin-left:auto">${esc(t('clearCase'))}</button>
    </div>
    <div id="resize"></div>
  `;
  sh.appendChild(wrap);

  wrap.querySelectorAll('.chip-dot').forEach(d => { d.style.display = 'inline-block'; });
  wrap.querySelector('#c-close').onclick = closeCase;

  const nameInput = wrap.querySelector('#cname');
  nameInput.addEventListener('change', async () => {
    const cur = await loadCase();
    cur.name = nameInput.value.trim();
    await saveCase(cur);
  });

  // Read the element, not the event: inside a shadow root the event's target
  // is cleared once dispatch ends, which is before the await resolves.
  const tlpSel = wrap.querySelector('#ctlp');
  tlpSel.addEventListener('change', async () => {
    const cur = await loadCase();
    cur.tlp = tlpSel.value;
    await saveCase(cur);
  });

  wrap.querySelectorAll('.citem .cnote').forEach(inp => {
    inp.addEventListener('change', async () => {
      const k = inp.closest('.citem').dataset.k;
      const cur = await loadCase();
      const it = cur.items.find(i => `${i.type}:${i.value}` === k);
      if (!it) return;
      it.note = inp.value.trim();
      await saveCase(cur);
    });
  });

  wrap.querySelectorAll('.crow .crm').forEach(btn => {
    btn.onclick = async () => {
      const k = btn.closest('.citem').dataset.k;
      const cur = await loadCase();
      cur.items = cur.items.filter(i => `${i.type}:${i.value}` !== k);
      await saveCase(cur);
      showCase();
    };
  });

  wrap.querySelector('#c-clear').onclick = async () => {
    const cur = await loadCase();
    if (!cur.items.length) { toast(t('caseNothing'), 'info'); return; }
    await saveCase({ name: '', created: Date.now(), items: [], tlp: caseTLP(cur) });
    toast(t('caseCleared', cur.items.length), 'ok');
    showCase();
  };

  wrap.querySelectorAll('.cbtn[data-x]').forEach(btn => {
    btn.onclick = async () => {
      const cur = await loadCase();
      if (!cur.items.length) { toast(t('caseNothing'), 'info'); return; }

      const stamp = new Date().toISOString().split('T')[0];
      const base = (cur.name || 'osint-case').replace(/[^\w\-]+/g, '-').toLowerCase();
      const kind = btn.dataset.x;
      const spec = {
        stix: [`${base}-${stamp}.stix.json`, () => buildSTIX(cur),         'application/json'],
        misp: [`${base}-${stamp}.misp.json`, () => buildMISP(cur),         'application/json'],
        csv:  [`${base}-${stamp}.csv`,       () => buildCSV(cur),          'text/csv'],
        md:   [`${base}-${stamp}.md`,        () => buildCaseMarkdown(cur), 'text/markdown']
      }[kind];
      if (!spec) return;

      // A download that just happens, with no confirmation, reads as a
      // button that did nothing.
      try {
        downloadText(spec[0], spec[1](), spec[2]);
        toast(t('exported', spec[0], cur.items.length), 'ok');
      } catch (_) {
        toast(t('exportFailed'), 'error');
      }
    };
  });

  makeDraggable(wrap, wrap.querySelector('#header'));
  makeResizable(wrap, wrap.querySelector('#resize'));
}
