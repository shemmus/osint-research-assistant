const fs = require('fs');
const { JSDOM } = require('jsdom');

const EXT = require('path').join(__dirname, '..') + require('path').sep;

// Read the injection order from background.js so the test loads exactly what ships.
const CONTENT_FILES = JSON.parse(
  fs.readFileSync(require('path').join(__dirname, '..', 'background.js'), 'utf8')
    .match(/const CONTENT_FILES = (\[[\s\S]*?\]);/)[1].replace(/'/g, '"')
);

let pass = 0, fail = 0;
const ok  = (l) => { pass++; console.log(`  ok    ${l}`); };
const bad = (l, d) => { fail++; console.log(`  FAIL  ${l}${d ? `\n          ${d}` : ''}`); };
function eq(l, got, want) { got === want ? ok(l) : bad(l, `got ${JSON.stringify(got)} want ${JSON.stringify(want)}`); }
function truthy(l, v) { v ? ok(l) : bad(l, `got ${JSON.stringify(v)}`); }

// ── Fake chrome + page ─────────────────────────────────────────────────────
function makeEnv(pageHtml, opts = {}) {
  const dom = new JSDOM(pageHtml, {
    url: 'https://report.example/threat',
    pretendToBeVisual: true,
    runScripts: 'outside-only'
  });
  const { window } = dom;

  const syncStore  = { ...(opts.sync  || {}) };
  const localStore = { ...(opts.local || {}) };
  const changeListeners = [];
  const msgListeners = [];
  const sent = [];

  const area = (store) => ({
    get: async (k) => {
      if (k == null) return { ...store };
      const out = {};
      for (const key of (Array.isArray(k) ? k : [k])) if (store[key] !== undefined) out[key] = store[key];
      return out;
    },
    set: async (o) => {
      const changes = {};
      for (const [k, v] of Object.entries(o)) { changes[k] = { oldValue: store[k], newValue: v }; store[k] = v; }
      changeListeners.forEach(fn => fn(changes, store === syncStore ? 'sync' : 'local'));
    },
    remove: async (k) => { delete store[k]; },
    clear: async () => { for (const k of Object.keys(store)) delete store[k]; }
  });

  const chrome = {
    runtime: {
      lastError: null,
      onMessage: { addListener: (fn) => msgListeners.push(fn) },
      sendMessage: (msg, cb) => {
        sent.push(msg);
        let reply;
        if (msg.action === 'expand') {
          const key = `${msg.type}:${msg.value}`;
          reply = { neighbours: (opts.expand && opts.expand[key]) || [] };
        } else if (msg.action === 'triage') {
          reply = {
            results: (msg.iocs || []).map(i => (opts.triage && opts.triage[i.value]) ||
              { value: i.value, type: i.type, verdict: 'unknown', note: '', malware: '' }),
            indexedAt: Date.now(), indexSize: 4000
          };
        } else {
          // Default to 'unknown', never 'clean' — a stub that invents clean
          // verdicts hides exactly the bug class we are testing for.
          reply = (opts.replies && opts.replies[msg.service]) || { verdict: 'unknown' };
        }
        setTimeout(() => cb && cb(reply), 0);
      },
      openOptionsPage: () => {}
    },
    storage: {
      sync:  area(syncStore),
      local: area(localStore),
      onChanged: { addListener: (fn) => changeListeners.push(fn) }
    }
  };

  window.chrome = chrome;
  // The extension injects these into one shared global scope. Indirect eval
  // scopes top-level const/let per call, so concatenate and eval once.
  const src = CONTENT_FILES.map(f => fs.readFileSync(require('path').join(__dirname, '..', f), 'utf8')).join('\n');
  window.eval(src);

  return {
    window, doc: window.document, chrome, sent, syncStore, localStore,
    fire: (msg) => msgListeners.forEach(fn => fn(msg)),
    panel: () => {
      for (const el of window.document.body.children) if (el.shadowRoot) return el.shadowRoot;
      return null;
    },
    host: () => {
      for (const el of window.document.body.children) if (el.shadowRoot) return el;
      return null;
    }
  };
}

const wait = (ms = 30) => new Promise(r => setTimeout(r, ms));

(async () => {
  // ── 1. Scan mode must not follow links ───────────────────────────────────
  console.log('\n[scan mode]');
  {
    const env = makeEnv(`<body><p>Contact <a href="https://elsewhere.test/go" id="lnk">
      abuse at 185.220.101.45 or mail admin@evil.com</a></p></body>`);
    env.fire({ action: 'toggleScan' });
    await wait();

    const marks = env.doc.querySelectorAll('.__osint_ioc__');
    eq('IOCs highlighted inside anchor', marks.length, 2);

    let navigated = false;
    env.window.addEventListener('click', (e) => { if (!e.defaultPrevented) navigated = true; }, false);

    const ip = [...marks].find(m => m.dataset.type === 'ip');
    const ev = new env.window.MouseEvent('click', { bubbles: true, cancelable: true });
    ip.dispatchEvent(ev);
    await wait();

    eq('click is preventDefault()ed (no navigation)', ev.defaultPrevented, true);
    truthy('panel opened from scan click', !!env.panel());
  }

  // ── 2. Settings must apply without reloading the page ────────────────────
  console.log('\n[settings propagation]');
  {
    const env = makeEnv('<body><p>8.8.8.8</p></body>', {
      sync: { osint_settings: { lang: 'en', theme: 'dark', disabled: {}, rememberPanel: true, historyOn: true } }
    });
    env.fire({ action: 'showPanel', query: '8.8.8.8', type: 'ip' });
    await wait();
    const before = env.panel().querySelectorAll('.tab').length;
    truthy('panel has tabs initially', before > 0);

    // user turns off two services + switches to TR in the options page
    await env.chrome.storage.sync.set({
      osint_settings: { lang: 'tr', theme: 'light', disabled: { ipapi: true, greynoise: true }, rememberPanel: true, historyOn: true }
    });
    await wait();

    env.fire({ action: 'showPanel', query: '8.8.8.8', type: 'ip' });
    await wait();

    const after = env.panel().querySelectorAll('.tab').length;
    eq('disabled services removed from tabs', after, before - 2);
    truthy('theme change applied to host', env.host().classList.contains('light'));
    // The in-panel language toggle is gone — language is Settings-only now,
    // and takes effect the next time a panel opens. Confirm it actually did:
    // The headline only renders in Turkish as one of these.
    truthy('language switched to TR on next open',
      /kaynak|Temiz|Tehlikeli|Şüpheli|Bilinmiyor/.test(env.panel().querySelector('#overall').textContent));
  }

  // ── 4. History ───────────────────────────────────────────────────────────
  console.log('\n[history]');
  {
    const env = makeEnv('<body><p>x</p></body>');
    env.fire({ action: 'showPanel', query: '1.2.3.4', type: 'ip' });
    await wait();
    const h = env.localStore.osint_history || [];
    eq('history recorded', h.length, 1);
    eq('history entry value', h[0] && h[0].q, '1.2.3.4');
  }

  // ── 5. History disabled must be honoured ─────────────────────────────────
  console.log('\n[history off]');
  {
    const env = makeEnv('<body><p>x</p></body>', {
      sync: { osint_settings: { lang: 'en', theme: 'dark', disabled: {}, rememberPanel: true, historyOn: false } }
    });
    env.fire({ action: 'showPanel', query: '9.9.9.9', type: 'ip' });
    await wait();
    eq('nothing written when history is off', (env.localStore.osint_history || []).length, 0);
  }

  // ── 6. Aggregate verdict ─────────────────────────────────────────────────
  console.log('\n[aggregate verdict]');
  {
    const env = makeEnv('<body><p>x</p></body>', {
      replies: {
        ipapi:      { verdict: 'clean' },
        internetdb: { verdict: 'malicious', ports: [22], vulns: ['CVE-1'] },
        greynoise:  { verdict: 'suspicious' },
        tor:        { verdict: 'clean', isExit: false },
        rdap:       { handle: 'X' }
      }
    });
    env.fire({ action: 'showPanel', query: '5.5.5.5', type: 'ip' });
    await wait(60);
    const ov = env.panel().querySelector('#overall');
    truthy('overall marked malicious', ov.className.includes('malicious'));
    truthy('overall shows a count', /\d+/.test(ov.textContent));
  }

  // ── 7. Summary tab ───────────────────────────────────────────────────────
  console.log('\n[summary tab]');
  {
    const env = makeEnv('<body><p>x</p></body>', {
      replies: {
        geo: { verdict: 'unknown', country: 'DE', city: 'Munich', org: 'Hetzner Online GmbH',
               as: 'AS24940', hostname: 'exit.tor-network.net' },
        internetdb: { verdict: 'malicious', ports: [22, 443], vulns: ['CVE-2021-44228'],
                      cveDetails: [{ id: 'CVE-2021-44228', score: 10, kev: true }], maxScore: 10, kevCount: 1 },
        greynoise: { verdict: 'malicious', classification: 'malicious', lastSeen: '2026-08-01' },
        tor: { verdict: 'suspicious', isExit: true, listSize: 1380 },
        rdap: { handle: 'H1', name: 'Hetzner' }
      }
    });
    env.fire({ action: 'showPanel', query: '185.220.101.45', type: 'ip' });
    await wait(60);
    const p = env.panel();

    const first = p.querySelector('.tab');
    eq('summary is the first tab', first.dataset.svc, 'summary');
    truthy('summary tab is active by default', first.classList.contains('active'));

    const sum = p.querySelector('#pane-summary');
    truthy('summary shows location', /Munich/.test(sum.textContent));
    truthy('summary shows worst CVE with KEV', /CVE-2021-44228/.test(sum.textContent) && /KEV/.test(sum.textContent));
    truthy('summary shows Tor exit', /Tor/i.test(sum.textContent));
    eq('one finding line per service', sum.querySelectorAll('.finding').length, 8);
    truthy('plain-HTTP ip-api is off by default', !p.querySelector('.tab[data-svc="ipapi"]'));
    truthy('HTTPS location source is on by default', !!p.querySelector('.tab[data-svc="geo"]'));
  }

  // ── 8. Pivots ────────────────────────────────────────────────────────────
  console.log('\n[pivots]');
  {
    const env = makeEnv('<body><p>x</p></body>', {
      replies: {
        geo: { verdict: 'unknown', country: 'DE', hostname: 'mail.evil.com' },
        internetdb: { verdict: 'clean', ports: [], vulns: [], hostnames: [] },
        greynoise: { verdict: 'clean', unseen: true },
        tor: { verdict: 'clean', isExit: false },
        rdap: { handle: 'H' }
      }
    });
    env.fire({ action: 'showPanel', query: '9.9.9.9', type: 'ip' });
    await wait(60);
    const p = env.panel();

    const target = p.querySelector('.pv[data-pv="mail.evil.com"]');
    truthy('hostname rendered as a pivot', !!target);

    const before = env.sent.length;
    target.dispatchEvent(new env.window.MouseEvent('click', { bubbles: true, cancelable: true }));
    await wait(60);

    eq('pivot switched the query', env.panel().querySelector('#qtext').textContent.trim(), 'mail.evil.com');
    truthy('pivot triggered new lookups', env.sent.length > before);
    const domainSvcs = env.sent.slice(before).map(m => m.service);
    truthy('pivot queried domain services', domainSvcs.includes('crtsh') || domainSvcs.includes('dns'));
  }

  // ── 9. DNS records pivot with correct types ──────────────────────────────
  console.log('\n[dns pivots]');
  {
    const env = makeEnv('<body><p>x</p></body>', {
      replies: {
        dns: { records: { A: ['93.184.216.34'], MX: ['10 mail.example.com.'], NS: ['a.iana-servers.net.'] } },
        rdap: { domainName: 'example.com' }, crtsh: { certCount: 0, uniqueSubdomains: [] },
        urlscan: { total: 0, results: [] }
      }
    });
    env.fire({ action: 'showPanel', query: 'example.com', type: 'domain' });
    await wait(60);
    const p = env.panel();
    const a  = p.querySelector('#pane-dns .pv[data-pvt="ip"]');
    const mx = p.querySelector('#pane-dns .pv[data-pv="mail.example.com"]');
    const ns = p.querySelector('#pane-dns .pv[data-pv="a.iana-servers.net"]');
    eq('A record pivots as ip', a && a.dataset.pv, '93.184.216.34');
    truthy('MX priority stripped for pivot', !!mx);
    truthy('NS trailing dot stripped', !!ns);
  }

  // ── 10. A malicious hash must actually read as malicious ─────────────────
  console.log('\n[malicious hash]');
  {
    const env = makeEnv('<body><p>x</p></body>', {
      replies: {
        mhr:   { verdict: 'malicious', known: true, detectionRate: 93, lastSeen: '2026-08-01' },
        circl: { verdict: 'clean', found: true, fileName: 'eicar.com', knownMalicious: 'malshare.com' }
      }
    });
    env.fire({ action: 'showPanel', query: '44d88612fea8a8f36de82e1278abb02f', type: 'md5' });
    await wait(60);
    const p = env.panel();

    const ov = p.querySelector('#overall');
    truthy('overall verdict is malicious', ov.className.includes('malicious'));

    const sum = p.querySelector('#pane-summary');
    truthy('summary states it is known malware', /93/.test(sum.textContent));
    truthy('malware DB tab present for md5', !!p.querySelector('.tab[data-svc="mhr"]'));
  }

  // ── 11. Unknown hash must not be dressed up as clean ─────────────────────
  console.log('\n[unknown hash]');
  {
    const env = makeEnv('<body><p>x</p></body>', {
      replies: {
        mhr:   { verdict: 'unknown', known: false },
        circl: { verdict: 'unknown', found: false }
      }
    });
    env.fire({ action: 'showPanel', query: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', type: 'md5' });
    await wait(60);
    const p = env.panel();
    const ov = p.querySelector('#overall');
    truthy('overall is not claimed clean', !ov.className.includes('clean'));
    truthy('pane warns absence is not proof of safety',
      /not proof|kanıtı değil/i.test(p.querySelector('#pane-mhr').textContent));
  }

  // ── 12. SHA-256 has no malware registry — say so ─────────────────────────
  console.log('\n[sha256 coverage]');
  {
    const env = makeEnv('<body><p>x</p></body>', { replies: { circl: { verdict: 'unknown', found: false } } });
    env.fire({ action: 'showPanel', query: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', type: 'sha256' });
    await wait(60);
    const p = env.panel();
    eq('no malware-DB tab for sha256', p.querySelectorAll('.tab[data-svc="mhr"]').length, 0);
    truthy('summary explains the gap',
      /MD5 and SHA-1|MD5 ve SHA-1/i.test(p.querySelector('#pane-summary').textContent));
  }

  // ── 13. Page triage ──────────────────────────────────────────────────────
  console.log('\n[page triage]');
  {
    const page = `<body><article>
      <p>C2 at 47.95.207.79 and 121.37.255.60 served the loader.</p>
      <p>Staging domain evil-cdn.xyz, contact billing@paypa1.com.</p>
      <p>Benign infrastructure: 8.8.8.8 and google.com.</p>
      <p>Sample 44d88612fea8a8f36de82e1278abb02f was dropped.</p>
      <p>Repeated mention of 47.95.207.79 later in the report.</p>
    </article></body>`;
    const env = makeEnv(page, {
      triage: {
        '47.95.207.79':   { value: '47.95.207.79', type: 'ip', verdict: 'malicious', note: 'ThreatFox', malware: 'Cobalt Strike' },
        '121.37.255.60':  { value: '121.37.255.60', type: 'ip', verdict: 'malicious', note: 'ThreatFox', malware: 'Cobalt Strike' },
        'evil-cdn.xyz':   { value: 'evil-cdn.xyz', type: 'domain', verdict: 'malicious', note: 'URLhaus', malware: '' },
        '44d88612fea8a8f36de82e1278abb02f': { value: '44d88612fea8a8f36de82e1278abb02f', type: 'md5', verdict: 'malicious', note: 'Team Cymru MHR', malware: '93% AV' }
      }
    });

    env.fire({ action: 'toggleScan' });
    await wait(80);

    const triageMsg = env.sent.find(m => m.action === 'triage');
    truthy('triage request sent', !!triageMsg);

    const values = triageMsg.iocs.map(i => i.value);
    eq('repeated indicator deduplicated', values.filter(v => v === '47.95.207.79').length, 1);
    truthy('hash picked up', values.includes('44d88612fea8a8f36de82e1278abb02f'));
    truthy('email picked up', values.includes('billing@paypa1.com'));

    const marks = [...env.doc.querySelectorAll('.__osint_ioc__')];
    const bad = marks.filter(m => m.dataset.v === 'malicious');
    eq('both mentions of the C2 coloured', bad.filter(m => m.dataset.val === '47.95.207.79').length, 2);
    truthy('clean IP not coloured malicious',
      marks.filter(m => m.dataset.val === '8.8.8.8').every(m => m.dataset.v !== 'malicious'));

    const bar = env.doc.getElementById('__osint_bar__');
    truthy('bar reports the malicious count', /4/.test(bar.textContent));

    // open the sorted list
    const showBtn = [...bar.querySelectorAll('button')].find(b => /list|liste/i.test(b.textContent));
    truthy('list button present', !!showBtn);
    showBtn.dispatchEvent(new env.window.MouseEvent('click', { bubbles: true, cancelable: true }));
    await wait(40);

    let listShadow = null;
    for (const el of env.doc.body.children) {
      if (el.shadowRoot && el.shadowRoot.querySelector('.tri-row')) listShadow = el.shadowRoot;
    }
    truthy('triage list rendered', !!listShadow);
    const rows = [...listShadow.querySelectorAll('.tri-row')];
    eq('one row per unique indicator', rows.length, values.length);
    truthy('worst verdict sorted first',
      rows[0].querySelector('.chip-dot').className.includes('malicious'));
    truthy('malware family shown in list', /Cobalt Strike/.test(listShadow.textContent));
    truthy('repeat count shown for an indicator that occurs twice',
      rows.some(r => /47\.95\.207\.79/.test(r.textContent) && /×2/.test(r.textContent)));

    // Filter to unknown: only the ungraded ones remain, and clicking still works.
    listShadow.querySelector('.tri-f[data-f="unknown"]').click();
    const unk = [...listShadow.querySelectorAll('.tri-row[data-n]')];
    truthy('filter keeps only that verdict',
      unk.length > 0 && unk.every(r => r.querySelector('.chip-dot').className.includes('unknown')));
    listShadow.querySelector('.tri-f[data-f="malicious"]').click();
    eq('malicious filter shows the four hits', listShadow.querySelectorAll('.tri-row[data-n]').length, 4);
  }

  // ── MalwareBazaar appears only with an abuse.ch key ──────────────────────
  console.log('\n[malwarebazaar]');
  {
    const hash = '094fd325049b8a9cf6d3e5ef2a6d4cc6a567d7d49c35f8bb8dd9e3c6acf3d78d';
    const without = makeEnv('<body><p>x</p></body>');
    without.fire({ action: 'showPanel', query: hash, type: 'sha256' });
    await wait(60);
    truthy('no MalwareBazaar tab without a key', !without.panel().querySelector('.tab[data-svc="bazaar"]'));

    const env = makeEnv('<body><p>x</p></body>', {
      local: { osint_keys: { bazaar: 'k' } },
      replies: { bazaar: { verdict: 'malicious', signature: 'AgentTesla', fileName: 'invoice.exe', fileType: 'exe' } }
    });
    env.fire({ action: 'showPanel', query: hash, type: 'sha256' });
    await wait(80);
    const p = env.panel();
    truthy('MalwareBazaar tab with a key', !!p.querySelector('.tab[data-svc="bazaar"]'));
    truthy('summary names the family for a SHA-256', /AgentTesla/.test(p.querySelector('#pane-summary').textContent));
    truthy('overall is malicious', p.querySelector('#overall').className.includes('malicious'));
  }

  console.log('\n[abuse.ch key notice in feeds]');
  {
    const env = makeEnv('<body><p>x</p></body>', {
      replies: { feeds: { verdict: 'unknown', hits: [], indexSize: 900, needKey: ['threatfox', 'urlhaus'] } }
    });
    env.fire({ action: 'showPanel', query: '203.0.113.9', type: 'ip' });
    await wait(80);
    const pane = env.panel().querySelector('#pane-feeds');
    truthy('feeds pane says ThreatFox and URLhaus were not checked',
      !!pane && /ThreatFox and URLhaus were not checked/.test(pane.textContent));

    const keyed = makeEnv('<body><p>x</p></body>', {
      replies: { feeds: { verdict: 'unknown', hits: [], indexSize: 3000, needKey: [] } }
    });
    keyed.fire({ action: 'showPanel', query: '203.0.113.9', type: 'ip' });
    await wait(80);
    const pane2 = keyed.panel().querySelector('#pane-feeds');
    truthy('no key notice once the feeds are keyed', !!pane2 && !/not checked/.test(pane2.textContent));
  }

  console.log('\n[otx bulk pulses]');
  {
    const env = makeEnv('<body><p>x</p></body>', {
      replies: { otx: { verdict: 'clean', whitelisted: true, pulseCount: 50, solidCount: 0, bulkCount: 50,
                        pulses: [], families: [], attack: [], validation: ['Whitelisted domain'] } }
    });
    env.fire({ action: 'showPanel', query: 'world-nuclear.org', type: 'domain' });
    await wait(80);
    const pane = env.panel().querySelector('#pane-otx');
    truthy('whitelisted domain shown as known-good, not malicious',
      !!pane && /known-good/.test(pane.textContent) && !/Malicious/.test(pane.textContent));
    truthy('overall is not malicious', !env.panel().querySelector('#overall').className.includes('malicious'));

    const b = makeEnv('<body><p>x</p></body>', {
      replies: { otx: { verdict: 'unknown', pulseCount: 50, solidCount: 0, bulkCount: 50, pulses: [], families: [], attack: [] } }
    });
    b.fire({ action: 'showPanel', query: 'example.org', type: 'domain' });
    await wait(80);
    truthy('bulk-only pulses explained', /bulk list/.test(b.panel().querySelector('#pane-otx').textContent));
  }

  // ── 14. Pivot graph ──────────────────────────────────────────────────────
  console.log('\n[pivot graph]');
  {
    const env = makeEnv('<body><p>x</p></body>', {
      expand: {
        'ip:185.220.101.45': [
          { value: 'AS60729', type: 'asn', rel: 'announced by', label: 'TORSERVERS-NET', flagged: false },
          { value: '185.220.101.0/24', type: 'prefix', rel: 'in prefix', flagged: false },
          { value: 'tor-exit-45.for-privacy.net', type: 'domain', rel: 'reverse DNS', flagged: true }
        ],
        'asn:AS60729': [
          { value: '185.220.101.0/24', type: 'prefix', rel: 'announces', flagged: false },
          { value: 'AS1299', type: 'asn', rel: 'peer', flagged: false }
        ]
      }
    });

    env.fire({ action: 'showPanel', query: '185.220.101.45', type: 'ip' });
    await wait(60);

    const gBtn = env.panel().querySelector('#graph-btn');
    truthy('graph button offered for an IP', !!gBtn);
    gBtn.click();
    await wait(80);

    let gsh = null;
    for (const el of env.doc.body.children) {
      if (el.shadowRoot && el.shadowRoot.querySelector('#gcanvas')) gsh = el.shadowRoot;
    }
    truthy('graph panel opened', !!gsh);

    const expandCalls = env.sent.filter(m => m.action === 'expand');
    eq('root expanded automatically', expandCalls.length, 1);
    eq('root is the queried indicator', expandCalls[0].value, '185.220.101.45');

    // The simulation lives on canvas, so assert against the model the UI drives.
    const st = env.window.eval('null');   // model is closure-private; probe via UI instead
    const sel = gsh.querySelector('#gsel');
    truthy('selection strip starts hidden', sel.classList.contains('hidden'));

    const legend = gsh.querySelector('#glegend');
    truthy('legend explains the node colours', /ASN/.test(legend.textContent));
    truthy('legend explains the flagged colour', /threat feed|feed/i.test(legend.textContent));

    const canvas = gsh.querySelector('#gcanvas');
    truthy('canvas present and sized', canvas.width > 0 && canvas.height > 0);

    // Far-from-any-node double-click must not expand anything.
    canvas.dispatchEvent(new env.window.MouseEvent('dblclick', { bubbles: true, clientX: 9000, clientY: 9000 }));
    await wait(30);
    eq('empty-space double-click expands nothing', env.sent.filter(m => m.action === 'expand').length, 1);

    // The render loop must survive a canvas with no 2d context (jsdom has none)
    // rather than throwing on every frame.
    await wait(60);
    truthy('render loop survives a null 2d context', !!gsh.querySelector('#gcanvas'));

    gsh.querySelector('#g-close').click();
    await wait(20);
    let stillOpen = false;
    for (const el of env.doc.body.children) if (el.shadowRoot && el.shadowRoot.querySelector('#gcanvas')) stillOpen = true;
    truthy('graph closes cleanly', !stillOpen);
  }

  // ── 15. Case file and standards-compliant export ─────────────────────────
  console.log('\n[case file / exports]');
  {
    const env = makeEnv('<body><p>x</p></body>', {
      replies: {
        feeds: { verdict: 'malicious', hits: [{ src: 'ThreatFox', malware: 'Cobalt Strike', threat: 'botnet_cc' }] },
        otx:   { verdict: 'malicious', pulseCount: 4, pulses: [{ name: 'Cobalt Strike infra', created: '2026-07-01' }],
                 families: ['Cobalt Strike'], attack: ['T1071', 'T1105'] },
        geo:   { verdict: 'unknown', country: 'CN' }
      }
    });
    env.fire({ action: 'showPanel', query: '47.95.207.79', type: 'ip' });
    await wait(80);

    const caseBtn = env.panel().querySelector('#case-btn');
    truthy('case button present', !!caseBtn);
    caseBtn.click();
    await wait(60);

    const stored = env.localStore.osint_case;
    truthy('indicator written to the case', !!stored && stored.items.length === 1);
    const it = stored.items[0];
    eq('verdict captured',  it.verdict, 'malicious');
    eq('malware captured',  it.malware, 'Cobalt Strike');
    truthy('sources captured', it.sources.includes('ThreatFox') && it.sources.includes('AlienVault OTX'));
    truthy('ATT&CK captured', it.attack.includes('T1071'));

    // open the case panel and pull the exports out of it
    env.fire({ action: 'showCase' });
    await wait(80);
    let csh = null;
    for (const el of env.doc.body.children) {
      if (el.shadowRoot && el.shadowRoot.querySelector('.cbtn[data-x="stix"]')) csh = el.shadowRoot;
    }
    truthy('case panel rendered', !!csh);

    // A note and a sharing level, set the way a person would.
    const note = csh.querySelector('.cnote');
    note.value = 'seen in phishing wave | 2026-12';
    note.dispatchEvent(new env.window.Event('change'));
    const tlpSel = csh.querySelector('#ctlp');
    eq('case defaults to TLP:AMBER', tlpSel.value, 'amber');
    tlpSel.value = 'amber+strict';
    tlpSel.dispatchEvent(new env.window.Event('change'));
    await wait(40);
    eq('note stored on the item', env.localStore.osint_case.items[0].note, 'seen in phishing wave | 2026-12');
    eq('sharing level stored on the case', env.localStore.osint_case.tlp, 'amber+strict');

    // capture what a download would contain
    const downloads = [];
    const realCreate = env.window.URL.createObjectURL;
    env.window.URL.createObjectURL = () => 'blob:stub';
    env.window.URL.revokeObjectURL = () => {};
    const origClick = env.window.HTMLAnchorElement.prototype.click;
    env.window.HTMLAnchorElement.prototype.click = function () { downloads.push(this.download); };
    // read the payloads directly through the same builders the buttons use
    const blobs = [];
    const RealBlob = env.window.Blob;
    env.window.Blob = function (parts, opts) { blobs.push(String(parts[0])); return new RealBlob(parts, opts); };

    csh.querySelector('.cbtn[data-x="stix"]').click();
    csh.querySelector('.cbtn[data-x="misp"]').click();
    csh.querySelector('.cbtn[data-x="csv"]').click();
    await wait(60);
    env.window.HTMLAnchorElement.prototype.click = origClick;
    env.window.URL.createObjectURL = realCreate;

    eq('three files offered', downloads.length, 3);
    truthy('stix filename', /\.stix\.json$/.test(downloads[0]));

    // ── STIX 2.1 shape ──
    const bundle = JSON.parse(blobs[0]);
    eq('bundle type', bundle.type, 'bundle');
    truthy('bundle id is a uuid', /^bundle--[0-9a-f-]{36}$/.test(bundle.id));
    const ind = bundle.objects.find(o => o.type === 'indicator');
    truthy('indicator present', !!ind);
    eq('spec version', ind.spec_version, '2.1');
    eq('pattern type', ind.pattern_type, 'stix');
    eq('ipv4 pattern', ind.pattern, "[ipv4-addr:value = '47.95.207.79']");
    truthy('malicious label', ind.labels.includes('malicious-activity'));
    truthy('timestamps are STIX format', /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.000Z$/.test(ind.created));
    const mal = bundle.objects.find(o => o.type === 'malware');
    truthy('malware SDO emitted', mal && mal.name === 'Cobalt Strike' && mal.is_family === true);
    const rel = bundle.objects.find(o => o.type === 'relationship');
    truthy('indicator indicates malware',
      rel && rel.relationship_type === 'indicates' && rel.source_ref === ind.id && rel.target_ref === mal.id);
    const mark = bundle.objects.find(o => o.type === 'marking-definition');
    truthy('STIX carries the TLP 1.0 amber marking (closest to AMBER+STRICT)',
      mark && mark.id === 'marking-definition--f88d31f6-486f-44da-b317-01333bde0b82' && mark.definition.tlp === 'amber');
    truthy('indicator references the marking', ind.object_marking_refs?.includes(mark.id));
    eq('note becomes the indicator description', ind.description, 'seen in phishing wave | 2026-12');

    // ── MISP shape ──
    const misp = JSON.parse(blobs[1]);
    truthy('MISP event wrapper', !!misp.Event);
    const attr = misp.Event.Attribute[0];
    eq('MISP attribute type', attr.type, 'ip-dst');
    eq('MISP category', attr.category, 'Network activity');
    eq('to_ids set for malicious', attr.to_ids, true);
    truthy('MISP event tagged with the TLP 2.0 level', misp.Event.Tag?.some(t => t.name === 'tlp:amber+strict'));
    truthy('MISP comment carries the note', /phishing wave/.test(attr.comment));

    // ── CSV shape ──
    const csv = blobs[2].split('\n');
    truthy('CSV header', /^"value","type","verdict"/.test(csv[0]));
    truthy('CSV row quoted', csv[1].startsWith('"47.95.207.79"'));
    truthy('CSV has note and TLP columns', /"note","tlp"/.test(csv[0]) && /"TLP:AMBER\+STRICT"/.test(csv[1]));
  }

  // ── 16. Large pages must not freeze the tab ──────────────────────────────
  console.log('\n[large page limits]');
  {
    const paras = [];
    for (let i = 0; i < 3000; i++) {
      paras.push(`<p>Host ${i} at 10.${i % 250}.${(i * 7) % 250}.${(i * 13) % 250} and cdn${i}.ex${i % 40}.com</p>`);
    }
    const env = makeEnv(`<body><article>${paras.join('')}</article></body>`);
    env.fire({ action: 'toggleScan' });

    // the scan yields between slices, so wait for it to settle
    let prev = -1, marks = 0;
    for (let i = 0; i < 60; i++) {
      await wait(30);
      marks = env.doc.querySelectorAll('.__osint_ioc__').length;
      if (marks === prev && marks > 0) break;
      prev = marks;
    }

    truthy('marks are capped', marks > 0 && marks <= 1500);
    const tri = env.sent.find(m => m.action === 'triage');
    truthy('triage request sent', !!tri);
    truthy('batch is capped', tri.iocs.length <= 400);

    const payload = JSON.stringify(tri).length / 1024;
    truthy(`message stays small (${payload.toFixed(0)}KB)`, payload < 60);

    const bar = env.doc.getElementById('__osint_bar__');
    truthy('bar admits the page was truncated',
      /more not graded|değerlendirilmedi|truncated|kırpıldı/i.test(bar.textContent));
  }

  // ── 17. Every action tells the user what happened ────────────────────────
  console.log('\n[action feedback]');
  {
    const toastText = (env) => {
      for (const el of env.doc.body.children) {
        const w = el.shadowRoot && el.shadowRoot.querySelector('.wrap');
        if (w) return w.textContent;
      }
      return '';
    };

    // clipboard success
    {
      const env = makeEnv('<body><p>x</p></body>');
      let written = null;
      env.window.navigator.clipboard = { writeText: (s) => { written = s; return Promise.resolve(); } };
      env.fire({ action: 'showPanel', query: '1.2.3.4', type: 'ip' });
      await wait(60);
      env.panel().querySelector('#copy-btn').click();
      await wait(40);
      eq('copy writes the indicator', written, '1.2.3.4');
      truthy('copy is confirmed', /copied|kopyaland/i.test(toastText(env)));
    }

    // clipboard failure must not be swallowed
    {
      const env = makeEnv('<body><p>x</p></body>');
      env.window.navigator.clipboard = { writeText: () => Promise.reject(new Error('denied')) };
      env.fire({ action: 'showPanel', query: '1.2.3.4', type: 'ip' });
      await wait(60);
      env.panel().querySelector('#report-btn').click();
      await wait(40);
      truthy('clipboard failure is reported', /clipboard|panoya/i.test(toastText(env)));
    }

    // adding to the case
    {
      const env = makeEnv('<body><p>x</p></body>');
      env.window.navigator.clipboard = { writeText: () => Promise.resolve() };
      env.fire({ action: 'showPanel', query: '9.9.9.9', type: 'ip' });
      await wait(60);
      env.panel().querySelector('#case-btn').click();
      await wait(60);
      truthy('case add is confirmed with a count', /9\.9\.9\.9.*1|1.*9\.9\.9\.9/.test(toastText(env)));
    }

    // exporting from an empty case
    {
      const env = makeEnv('<body><p>x</p></body>');
      env.fire({ action: 'showCase' });
      await wait(60);
      let csh = null;
      for (const el of env.doc.body.children) {
        if (el.shadowRoot && el.shadowRoot.querySelector('.cbtn[data-x="stix"]')) csh = el.shadowRoot;
      }
      csh.querySelector('.cbtn[data-x="stix"]').click();
      await wait(60);
      truthy('empty export says so', /empty|boş/i.test(toastText(env)));
    }

    // a page with nothing to grade must not sit on "checking…"
    {
      const env = makeEnv('<body><article><p>Just prose, no indicators at all.</p></article></body>');
      env.fire({ action: 'toggleScan' });
      await wait(150);
      const bar = env.doc.getElementById('__osint_bar__');
      truthy('bar exists', !!bar);
      truthy('bar does not hang on "checking"', !/checking|kontrol edil/i.test(bar.textContent));
      truthy('bar states nothing was found', /no indicators|bulunamadı/i.test(bar.textContent));
    }
  }

  // ── 18. XSS: third-party API fields must never become live markup ────────
  // WHOIS/registrar fields, certificate CN/O fields and feed metadata are
  // attacker-influenceable — a domain owner controls their own WHOIS text,
  // and free CAs will issue certs with near-arbitrary CN/O content. Any of
  // these rendered as raw HTML is a stored XSS against the analyst.
  console.log('\n[xss: api fields are rendered as text, not markup]');
  {
    const PAYLOAD = '<img src=x onerror=window.__xss=1>';
    const PAYLOAD2 = '"><svg onload=window.__xss2=1>';

    const env = makeEnv('<body><p>x</p></body>', {
      replies: {
        ipapi: { verdict: 'suspicious', isp: PAYLOAD, org: PAYLOAD2, country: 'DE', hostname: 'ok.example.com' },
        feeds: { verdict: 'malicious', hits: [{ src: 'ThreatFox', malware: PAYLOAD, threat: 'botnet_cc' }] },
        rdap:  { handle: PAYLOAD, name: PAYLOAD2, country: 'DE' }
      }
    });
    env.fire({ action: 'showPanel', query: '1.2.3.4', type: 'ip' });
    await wait(80);

    const panelHTML = env.panel().querySelector('#content').innerHTML;
    // Scoped to #content — that's where untrusted API fields render. The
    // panel chrome itself (e.g. the graph button) legitimately contains a
    // static, hardcoded <svg> icon that has nothing to do with API data.
    const content = env.panel().querySelector('#content');
    truthy('no <img> tag materialised from an ISP field', !content.querySelector('img'));
    truthy('no <svg> tag materialised from an org field', !content.querySelector('svg'));
    truthy('payload text is present, but inert (as text)', panelHTML.includes('onerror=window.__xss'));
    truthy('the injected handler never actually ran', env.window.__xss !== 1 && env.window.__xss2 !== 1);
    truthy('malware family from a feed hit is escaped', !env.panel().querySelector('.cve-card img'));
  }

  // Certificate fields (crt.sh) and scanned URLs (URLScan) are the clearest
  // attacker-controlled surface — a domain owner requests their own cert.
  {
    const PAYLOAD = '<img src=x onerror=window.__xss3=1>';
    const env = makeEnv('<body><p>x</p></body>', {
      replies: {
        crtsh: {
          certCount: 1, uniqueSubdomains: [],
          recentCerts: [{ cn: PAYLOAD, issuer: PAYLOAD, notBefore: '2026-01-01', notAfter: '2026-06-01' }]
        },
        urlscan: {
          verdict: 'malicious', total: 1,
          recentScans: [{ url: PAYLOAD, time: '2026-01-01', country: 'RU', malicious: true, link: PAYLOAD }]
        }
      }
    });
    env.fire({ action: 'showPanel', query: 'evil-cdn.xyz', type: 'domain' });
    await wait(80);

    truthy('cert CN/issuer fields produce no live element', !env.panel().querySelector('img'));
    truthy('scanned URL field produces no live element',
      !env.panel().querySelector('.cert-cn img'));
    truthy('window was never touched by the cert or scan payload',
      env.window.__xss3 !== 1);
  }

  // ── 19. CSV export neutralises formula injection ─────────────────────────
  // Excel/Sheets treats a cell starting with =, +, -, @ as a formula on open.
  // A malware family name pulled from a feed is attacker-influenceable text.
  console.log('\n[csv export: formula injection is neutralised]');
  {
    const env = makeEnv('<body><p>x</p></body>');
    env.window.localStorage.setItem('__probe__', '1');
    // Reach the exporter through the case panel, with a case item whose
    // fields start with formula trigger characters.
    env.fire({ action: 'showPanel', query: '5.5.5.5', type: 'ip' });
    await wait(60);
    await env.chrome.storage.local.set({
      osint_case: {
        name: 'test', created: Date.now(),
        items: [{
          value: '=cmd|"/c calc"!A1', type: 'ip', verdict: 'malicious',
          sources: ['@SUM(1+1)'], malware: '+HYPERLINK("http://evil.test")',
          campaign: null, attack: [], added: Date.now()
        }]
      }
    });
    env.fire({ action: 'showCase' });
    await wait(80);

    let csh = null;
    for (const el of env.doc.body.children) {
      if (el.shadowRoot && el.shadowRoot.querySelector('.cbtn[data-x="csv"]')) csh = el.shadowRoot;
    }

    const blobs = [];
    const RealBlob = env.window.Blob;
    env.window.Blob = function (parts, opts2) { blobs.push(String(parts[0])); return new RealBlob(parts, opts2); };
    const origClick = env.window.HTMLAnchorElement.prototype.click;
    env.window.HTMLAnchorElement.prototype.click = function () {};
    csh.querySelector('.cbtn[data-x="csv"]').click();
    await wait(40);
    env.window.HTMLAnchorElement.prototype.click = origClick;

    const csv = blobs[0] || '';
    truthy('csv generated', csv.length > 0);
    truthy('leading = is neutralised', !/(^|\n)"=cmd/.test(csv) && csv.includes('"\'=cmd'));
    truthy('leading @ is neutralised', csv.includes("\"'@SUM"));
    truthy('leading + is neutralised', csv.includes("\"'+HYPERLINK"));
  }

  // ── CVE lookup ─────────────────────────────────────────────────────────────
  console.log('\n[cve lookup]');
  {
    const env = makeEnv('<body><p>x</p></body>', {
      replies: {
        cve: {
          verdict: 'malicious', id: 'CVE-2021-44228', score: 10, severity: 'CRITICAL',
          kev: true, summary: 'Apache Log4j2 JNDI features do not protect against attacker controlled LDAP.',
          link: 'https://cve.circl.lu/cve/CVE-2021-44228'
        }
      }
    });
    env.fire({ action: 'showPanel', query: 'CVE-2021-44228', type: 'cve' });
    await wait(80);

    const p = env.panel();
    truthy('panel opens for a CVE id', !!p);
    truthy('CVE tab renders the CVSS score', /10/.test(p.querySelector('#pane-cve')?.textContent || ''));
    truthy('CVE tab flags KEV', /KEV/.test(p.querySelector('#pane-cve')?.textContent || ''));
    truthy('summary tab shows the description', /Log4j2/.test(p.querySelector('#pane-summary')?.textContent || ''));
    truthy('graph button is absent for a CVE (nothing to pivot)', !p.querySelector('#graph-btn'));
    truthy('add-to-case button is absent for a CVE (not an IOC/indicator)', !p.querySelector('#case-btn'));
  }

  // ── Defanged indicators on a page are found and looked up refanged ───────
  console.log('\n[defanged scanning]');
  {
    const env = makeEnv(`<body>
      <p>C2: 185.220.101[.]45 and 45.9.148(.)108, dropper at hxxps://cdn-update[.]top/a/b.php?x=1.</p>
      <pre>evil[dot]ru
billing[at]paypa1[.]com
(see hxxp[://]login-micros0ft[.]app/)</pre>
      <p>Attached: report.pdf, setup.exe, readme.md, invoice.zip. Version 2.4.1 shipped.</p>
    </body>`);
    env.fire({ action: 'toggleScan' });
    await wait(80);
    const marks = [...env.doc.querySelectorAll('.__osint_ioc__')];
    const by = v => marks.find(m => m.dataset.val === v);
    truthy('[.] IP found and refanged', by('185.220.101.45')?.textContent === '185.220.101[.]45');
    truthy('(.) IP found', !!by('45.9.148.108'));
    const url = by('https://cdn-update.top/a/b.php?x=1');
    truthy('hxxps URL found, trailing full stop left out', !!url && url.dataset.type === 'url');
    truthy('indicators inside <pre> are scanned', !!by('evil.ru'));
    truthy('[at] email found', by('billing@paypa1.com')?.dataset.type === 'email');
    truthy('[://] URL found, closing paren left out', !!by('http://login-micros0ft.app/'));
    truthy('file names are not domains',
      !marks.some(m => /report\.pdf|setup\.exe|readme\.md|invoice\.zip/.test(m.dataset.val)));
    const tri = env.sent.find(m => m.action === 'triage');
    truthy('triage receives real values, not defanged text',
      tri.iocs.some(i => i.value === '185.220.101.45') && !tri.iocs.some(i => /\[/.test(i.value)));
  }

  // ── Open elsewhere, defanged report, Esc ─────────────────────────────────
  console.log('\n[open in / report / esc]');
  {
    const env = makeEnv('<body><input id="pagefield"><p>x</p></body>', {
      replies: { feeds: { verdict: 'malicious', hits: [{ src: 'ThreatFox', malware: 'AsyncRAT' }] } }
    });
    env.fire({ action: 'showPanel', query: 'evil-cdn.xyz', type: 'domain' });
    await wait(60);
    const p = env.panel();
    const links = [...p.querySelectorAll('#pane-summary a.ext-inline')];
    truthy('summary links out to VirusTotal for a domain',
      links.some(a => a.href === 'https://www.virustotal.com/gui/domain/evil-cdn.xyz'));
    truthy('outbound links open without opener', links.every(a => /noopener/.test(a.rel)));

    let copied = null;
    env.window.navigator.clipboard = { writeText: async (x) => { copied = x; } };
    p.querySelector('#report-btn').click();
    await wait(30);
    truthy('report writes the indicator defanged', copied && copied.includes('evil-cdn[.]xyz') && !/evil-cdn\.xyz/.test(copied));

    // Esc in a page field belongs to the page.
    const field = env.doc.getElementById('pagefield');
    field.focus();
    field.dispatchEvent(new env.window.KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    const panelHost = p.host;
    truthy('Esc while typing on the page leaves the panel open', panelHost.isConnected);
    field.blur();
    env.doc.dispatchEvent(new env.window.KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    truthy('Esc closes the panel', !panelHost.isConnected);
  }

  // ── Source errors read as sentences and can be retried ───────────────────
  console.log('\n[source errors]');
  {
    const env = makeEnv('<body><p>x</p></body>', {
      replies: { crtsh: { error: 'timeout:30000' }, urlscan: { error: 'HTTP 503' } }
    });
    env.fire({ action: 'showPanel', query: 'example.com', type: 'domain' });
    await wait(80);

    const p = env.panel();
    const crt = p.querySelector('#pane-crtsh').textContent;
    truthy('timeout names the source and the wait', /crt\.sh did not answer within 30 seconds/.test(crt));
    truthy('raw timeout code never reaches the page', !/timeout:30000|Timed out/.test(p.textContent));
    truthy('failed sources are counted, not read as "no record"', /did not answer/.test(p.querySelector('#overall').textContent));
    truthy('5xx is explained as the source\'s problem', /URLScan\.io is having trouble on its end \(HTTP 503\)/.test(p.querySelector('#pane-urlscan').textContent));

    const sentBefore = env.sent.filter(m => m.service === 'crtsh').length;
    p.querySelector('#pane-crtsh .retry').click();
    await wait(40);
    eq('retry asks the source again', env.sent.filter(m => m.service === 'crtsh').length, sentBefore + 1);
  }

  // ── Paste-to-triage ──────────────────────────────────────────────────────
  console.log('\n[paste-to-triage]');
  {
    const env = makeEnv('<body><p>x</p></body>', {
      triage: {
        '185.220.101.45': { value: '185.220.101.45', type: 'ip', verdict: 'malicious', note: 'ThreatFox', malware: 'Cobalt Strike' },
        'evil-cdn.xyz':   { value: 'evil-cdn.xyz', type: 'domain', verdict: 'malicious', note: 'URLhaus', malware: '' }
      }
    });

    env.fire({ action: 'showPaste' });
    await wait(80);

    const p = env.panel();
    truthy('paste box opens', !!p);
    const textarea = p.querySelector('#p-text');
    truthy('has a textarea to paste into', !!textarea);

    textarea.value = 'C2 observed at 185.220.101.45, staging on evil-cdn.xyz, and a clean host 8.8.8.8.';
    p.querySelector('#p-run').click();
    await wait(80);

    const triageMsg = env.sent.find(m => m.action === 'triage');
    truthy('triage request sent for pasted text', !!triageMsg);
    const values = triageMsg.iocs.map(i => i.value);
    truthy('IP extracted from pasted text', values.includes('185.220.101.45'));
    truthy('domain extracted from pasted text', values.includes('evil-cdn.xyz'));

    const list = env.panel(); // paste box closes, triage list takes over as the (only) shadow host
    truthy('paste box closed and triage list opened', !list.querySelector('#p-text'));
    truthy('triage list shows the malicious IP', /185\.220\.101\.45/.test(list.textContent));
    truthy('triage list shows the malicious domain', /evil-cdn\.xyz/.test(list.textContent));
  }
  {
    const env = makeEnv('<body><p>x</p></body>');
    env.fire({ action: 'showPaste' });
    await wait(80);

    const p = env.panel();
    p.querySelector('#p-text').value = 'no indicators in this sentence at all';
    p.querySelector('#p-run').click();
    await wait(20);

    truthy('no triage request sent when nothing was found', !env.sent.some(m => m.action === 'triage'));
    truthy('paste box stays open so the text can be edited', !!env.panel().querySelector('#p-text'));
  }

  // ── Email header analysis ────────────────────────────────────────────────
  console.log('\n[email header analysis]');
  {
    const headers = [
      'Authentication-Results: mx.google.com;',
      '       dkim=pass header.i=@example.com header.s=default header.b=abcd;',
      '       spf=fail (google.com: domain of spoof@evil-sender.test does not designate 45.33.32.156 as permitted sender) smtp.mailfrom=spoof@evil-sender.test;',
      '       dmarc=fail (p=REJECT sp=REJECT dis=NONE) header.from=example.com',
      'Received: from mx.google.com by mx-in.example.com; Wed, 01 Jan 2026 10:00:00 -0800',
      'Received: from mail.evil-sender.test (mail.evil-sender.test [45.33.32.156])',
      '        by mx.google.com with ESMTPS id abc123',
      '        for <victim@example.com>; Wed, 01 Jan 2026 09:59:00 -0800',
      'Received: from internal-relay (internal-relay [10.0.0.5])',
      '        by mail.evil-sender.test; Wed, 01 Jan 2026 09:58:00 -0800',
      'From: "CEO" <ceo@example.com>',
      'Return-Path: <spoof@evil-sender.test>',
      'Subject: Urgent wire transfer'
    ].join('\n');

    const env = makeEnv('<body><p>x</p></body>', {
      triage: {
        '45.33.32.156': { value: '45.33.32.156', type: 'ip', verdict: 'malicious', note: 'ThreatFox', malware: 'Phishing kit' }
      },
      replies: {
        geo: { verdict: 'unknown', country: 'RU', city: 'Moscow', org: 'Bad Hosting LLC', as: 'AS12345' },
        rdap:  { registrar: 'Fake Registrar Inc', registered: new Date(Date.now() - 3 * 86400000).toISOString() }
      }
    });

    env.fire({ action: 'showPaste' });
    await wait(80);

    const p = env.panel();
    p.querySelector('#p-text').value = headers;
    p.querySelector('#p-email').click();
    await wait(100);

    const results = env.panel();
    truthy('paste box closed, email results opened', !results.querySelector('#p-text'));
    truthy('SPF shown as fail', /SPF: fail/i.test(results.textContent));
    truthy('DKIM shown as pass', /DKIM: pass/i.test(results.textContent));
    truthy('DMARC shown as fail', /DMARC: fail/i.test(results.textContent));
    truthy('From address shown', /ceo@example\.com/.test(results.textContent));
    truthy('spoofing mismatch flagged', /evil-sender\.test/.test(results.textContent));
    eq('all three hops listed', results.querySelectorAll('.hop-row').length, 3);
    truthy('private hop labelled', /10\.0\.0\.5/.test(results.textContent) && /private/i.test(results.textContent));

    truthy('originating IP identified as the public sending server, not the internal relay',
      /45\.33\.32\.156/.test(results.querySelector('#e-origin').textContent));
    truthy('originating IP geolocation shown', /Moscow/.test(results.querySelector('#e-origin').textContent));
    truthy('sender domain registrar shown', /Fake Registrar/.test(results.querySelector('#e-domain').textContent));
    truthy('newly-registered sender domain flagged', /⚠/.test(results.querySelector('#e-domain').textContent));
    truthy('malicious hop IP colour-coded from the local index', !!results.querySelector('.hop-row .chip-dot.malicious'));
  }
  {
    const env = makeEnv('<body><p>x</p></body>');
    env.fire({ action: 'showPaste' });
    await wait(80);
    const p = env.panel();
    p.querySelector('#p-text').value = 'just a regular paragraph of text, nothing header-shaped';
    p.querySelector('#p-email').click();
    await wait(20);
    truthy('non-header text is rejected, paste box stays open', !!env.panel().querySelector('#p-text'));
  }
  {
    // A bounce subdomain of the sender's own domain (VERP, standard practice
    // for bulk/transactional mail) must not be flagged as spoofing.
    const headers = [
      'From: "Scout Camp" <noreply@google.com>',
      'Return-Path: <bounces+abc123@scoutcamp.bounces.google.com>',
      'Received: from mail.google.com (mail.google.com [64.233.160.1])',
      '        by mx.example.com; Wed, 01 Jan 2026 09:59:00 -0800'
    ].join('\n');

    const env = makeEnv('<body><p>x</p></body>', { replies: { ipapi: { verdict: 'clean', country: 'US' } } });
    env.fire({ action: 'showPaste' });
    await wait(80);
    const p = env.panel();
    p.querySelector('#p-text').value = headers;
    p.querySelector('#p-email').click();
    await wait(80);

    const results = env.panel();
    truthy('legitimate bounce subdomain is not flagged as a mismatch',
      !/does not match/i.test(results.textContent));
  }

  console.log(`\n${pass} passed, ${fail} failed\n`);
  process.exit(fail ? 1 : 0);
})().catch(e => { console.error('HARNESS ERROR:', e); process.exit(2); });
