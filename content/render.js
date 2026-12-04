// Per-source renderers, the summary tab, the aggregate verdict and the Markdown report.
// One of the content/*.js files injected together into the page's isolated
// world, in the order listed in background.js (CONTENT_FILES). They share one
// global scope and are injected only once per page.

// ── Helpers ───────────────────────────────────────────────────────────────
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

// Renders a value the user can click to run a fresh lookup on it.
function pv(value, type) {
  if (!value) return '';
  const v = String(value).replace(/\.$/, '');
  return `<span class="pv" data-pv="${esc(v)}" data-pvt="${esc(type)}">${esc(v)}</span>`;
}

// Clickable values, laid out as a plain run of text.
function pvList(arr, type) {
  if (!arr?.length) return '';
  return `<div class="tags mono">${arr.map(v => {
    const s = String(v).replace(/\.$/, '');
    return `<span class="tag pv" data-pv="${esc(s)}" data-pvt="${esc(type)}">${esc(s)}</span>`;
  }).join('')}</div>`;
}

// Every one of these renders data pulled from third-party APIs — WHOIS
// registrant fields, certificate CN/O fields, OTX pulse names, scanned
// URLs — none of which this extension controls. Escape by default; the
// handful of call sites that intentionally pass pre-built HTML (pv()
// output, or a static t('yes')/t('no') wrapped in a colored span) opt in
// explicitly with `raw = true`.
function row(label, value, cls = '', raw = false) {
  if (value === null || value === undefined || value === '' || value === '—') return '';
  const v = raw ? value : esc(value);
  return `<div class="row"><span class="row-key">${label}</span><span class="row-val ${cls}">${v}</span></div>`;
}
function section(label) { return `<div class="section">${label}</div>`; }
// `layout`: '' for words, 'mono' for identifiers, 'lines' for one per line.
function tagList(arr, layout = '') {
  if (!arr?.length) return '';
  return `<div class="tags ${layout}">${arr.map(v => `<span class="tag">${esc(v)}</span>`).join('')}</div>`;
}
function verdict(cls, label, detail = '') {
  return `<div class="verdict ${cls}">
    <div class="verdict-bar"></div>
    <div class="verdict-body">
      <span class="verdict-label">${esc(label)}</span>
      ${detail ? `<span class="verdict-detail">${esc(detail)}</span>` : ''}
    </div>
  </div>`;
}
function extLink(href, label) {
  return `<a href="${esc(href)}" target="_blank" class="ext-link">↗ ${esc(label)}</a>`;
}
function msg(text, type = 'neutral') { return `<div class="msg ${type}">${esc(text)}</div>`; }

// Turns a transport failure into a sentence a person would write. The
// background reports timeouts as `timeout:<ms>` and bare HTTP failures as
// `HTTP <code>`; anything else is already a sentence from the source itself.
function describeError(label, err) {
  const e = String(err || '');
  const short = t('errShort');
  let m;
  if ((m = e.match(/^timeout:(\d+)$/))) {
    return { long: t('errTimeout', label, Math.round(Number(m[1]) / 1000)), short: short.timeout };
  }
  if ((m = e.match(/^(?:CIRCL )?HTTP (\d{3})$/))) {
    const c = Number(m[1]);
    return { long: t('errHttp', label, c), short: short.http(c) };
  }
  if (/failed to fetch|networkerror|load failed|net::/i.test(e)) {
    return { long: t('errNetwork', label), short: short.network };
  }
  return { long: e, short: e };
}

function errorEl(svc, err) {
  return `<div class="msg">${esc(describeError(svc.label, err).long)}</div>` +
    `<div class="err-actions"><button class="retry" type="button" data-retry="${esc(svc.id)}">${esc(t('retry'))}</button></div>`;
}
function loadingEl(name) {
  return `<div class="loading"><div class="spinner"><span></span><span></span><span></span></div><span>${t('loading', name)}</span></div>`;
}

// ── Renderers ─────────────────────────────────────────────────────────────
function renderIPAPI(d) {
  if (d._na) return msg(t('naService'));
  if (d.error) return msg(d.error, 'error');
  const vl = t('verdict')[d.verdict] || d.verdict;
  return `
    ${verdict(d.verdict, vl)}
    ${row(t('country'), d.country && d.countryCode ? `${d.country} (${d.countryCode})` : d.country)}
    ${row(t('region'), [d.region, d.city].filter(Boolean).join(', '))}
    ${row(t('isp'), d.isp)}
    ${row(t('org'), d.org)}
    ${row(t('as'), d.as, 'mono')}
    ${row(t('hostname'), d.hostname ? pv(d.hostname, 'domain') : null, 'mono', true)}
    ${row(t('timezone'), d.timezone)}
    ${row(t('coordinates'), d.lat && d.lon ? `${d.lat}, ${d.lon}` : null)}
    ${d.flags?.length ? section(t('flags')) + tagList(d.flags) : ''}
  `;
}

function renderInternetDB(d) {
  if (d._na) return msg(t('naService'));
  if (d.error) return msg(d.error, 'error');
  if (!d.ports?.length && !d.vulns?.length) return msg(t('notInDb', 'InternetDB'), 'info');
  const vl = t('verdict')[d.verdict] || d.verdict;
  const vDetail = d.vulns?.length
    ? `${d.vulns.length} CVE${d.maxScore != null ? ` · ${t('highestCvss')} ${d.maxScore}` : ''}`
    : '';
  const kevBanner = d.kevCount
    ? `<div class="warn-banner mal">${esc(t('kevWarn', d.kevCount))}</div>`
    : '';
  const detailed = (d.cveDetails || []).filter(c => c.score != null || c.summary);
  const plainIds = (d.vulns || []).filter(v => !detailed.some(c => c.id === v));
  return `
    ${verdict(d.verdict, vl, vDetail)}
    ${kevBanner}
    ${d.ports?.length ? section(`${t('openPorts')} (${d.ports.length})`) + tagList(d.ports, 'mono') : ''}
    ${d.vulns?.length ? section(`${t('cves')} (${d.vulns.length})`) : ''}
    ${detailed.map(c => {
      const sev = c.kev ? 'critical'
                : c.severity ? String(c.severity).toLowerCase()
                : c.score >= 9 ? 'critical' : c.score >= 7 ? 'high' : c.score >= 4 ? 'medium' : 'low';
      return `<div class="cve-card sev-${esc(sev)}">
        <div class="cve-head">
          <span class="cve-id">${esc(c.id)}</span>
          ${c.score != null ? `<span class="cve-score">${esc(t('cvss'))} ${esc(c.score)}</span>` : ''}
          ${c.severity ? `<span class="cve-score">${esc(c.severity)}</span>` : ''}
          ${c.kev ? `<span class="cve-score kev">KEV</span>` : ''}
        </div>
        ${c.summary ? `<div class="cve-summary">${esc(c.summary)}</div>` : ''}
      </div>`;
    }).join('')}
    ${plainIds.length ? tagList(plainIds, 'mono') : ''}
    ${d.cpes?.length ? section(t('cpes')) + tagList(d.cpes, 'lines mono') : ''}
    ${d.tags?.length ? section(t('tags')) + tagList(d.tags) : ''}
    ${d.hostnames?.length ? section(t('hostnames')) + pvList(d.hostnames, 'domain') : ''}
  `;
}

function renderCVE(d) {
  if (d._na) return msg(t('naService'));
  if (d.error) return msg(d.error, 'error');
  const vl = t('verdict')[d.verdict] || d.verdict;
  const sev = d.kev ? 'critical'
            : d.severity ? String(d.severity).toLowerCase()
            : d.score >= 9 ? 'critical' : d.score >= 7 ? 'high' : d.score >= 4 ? 'medium' : 'low';
  const detail = d.score != null ? `${t('cvss')} ${d.score}${d.severity ? ' · ' + d.severity : ''}` : '';
  return `
    ${verdict(d.verdict, vl, detail)}
    <div class="cve-card sev-${esc(sev)}">
      <div class="cve-head">
        <span class="cve-id">${esc(d.id)}</span>
        ${d.score != null ? `<span class="cve-score">${esc(t('cvss'))} ${esc(d.score)}</span>` : ''}
        ${d.severity ? `<span class="cve-score">${esc(d.severity)}</span>` : ''}
        ${d.kev ? `<span class="cve-score kev">KEV</span>` : ''}
      </div>
      ${d.summary ? `<div class="cve-summary">${esc(d.summary)}</div>` : ''}
    </div>
    ${d.link ? extLink(d.link, 'CIRCL') : ''}
  `;
}

function renderGreyNoise(d) {
  if (d._na) return msg(t('naService'));
  if (d.error) return msg(d.error, 'error');
  if (d.unseen) return msg(t('unseenIP'), 'info');
  const vl = t('verdict')[d.verdict] || d.verdict;
  const clsMap = { malicious: 'Malicious', benign: 'Benign', unknown: 'Unknown' };
  return `
    ${verdict(d.verdict, vl)}
    ${row(t('classification'), clsMap[d.classification] || d.classification)}
    ${row(t('name'), d.name && d.name !== 'unknown' ? d.name : null)}
    ${row(t('lastSeen'), d.lastSeen)}
    ${row(t('scanNoise'), d.noise ? t('activeScanner') : t('no'))}
    ${row(t('knownGood'), d.riot ? t('yes') : t('no'))}
    ${d.link ? extLink(d.link, 'GreyNoise') : ''}
  `;
}

function renderRDAP(d) {
  if (d._na) return msg(t('naService'));
  if (d.error) return msg(d.error, 'error');
  if (d.domainName) {
    return `
      ${d.ageWarning ? `<div class="warn-banner">${esc(t('newDomain'))}</div>` : ''}
      ${row(t('domainName'), d.domainName, 'mono')}
      ${row(t('registered'), d.registered)}
      ${row(t('expires'), d.expires)}
      ${row(t('lastChanged'), d.lastChanged)}
      ${row(t('registrar'), d.registrar)}
      ${d.nameservers?.length ? section(t('nameservers')) + pvList(d.nameservers, 'domain') : ''}
      ${d.status?.length ? section(t('status')) + tagList(d.status, 'lines') : ''}
      ${d.link ? extLink(d.link, 'RDAP') : ''}
    `;
  }
  return `
    ${row(t('handle'), d.handle, 'mono')}
    ${row(t('name'), d.name)}
    ${row(t('country'), d.country)}
    ${row(t('ipVersion'), d.ipVersion)}
    ${row(t('startAddr'), d.startAddress, 'mono')}
    ${row(t('endAddr'), d.endAddress, 'mono')}
    ${row(t('type'), d.type)}
  `;
}

function renderCrtSh(d) {
  if (d._na) return msg(t('naService'));
  if (d.error) return msg(d.error, 'error');
  if (!d.certCount) return msg(t('noCerts'), 'neutral');
  return `
    ${verdict('unknown', t('certCount') + ': ' + d.certCount)}
    ${d.uniqueSubdomains?.length ? `
      ${section(`${t('subdomains')} (${d.uniqueSubdomains.length})`)}
      <div class="subdomain-list">${d.uniqueSubdomains.map(s =>
        `<div class="sub pv" data-pv="${esc(s)}" data-pvt="domain">${esc(s)}</div>`).join('')}</div>
    ` : ''}
    ${d.recentCerts?.length ? `
      ${section(t('recentCerts'))}
      ${d.recentCerts.map(c => `
        <div class="cert-card">
          <div class="cert-cn">${esc(c.cn)}</div>
          <div class="cert-meta">${esc(c.issuer)} &nbsp;·&nbsp; ${esc(c.notBefore)} → ${esc(c.notAfter)}</div>
        </div>
      `).join('')}
    ` : ''}
    ${d.link ? extLink(d.link, 'crt.sh') : ''}
  `;
}

function renderDNS(d) {
  if (d._na) return msg(t('naService'));
  if (d.error) return msg(d.error, 'error');
  const types = Object.keys(d.records || {});
  if (!types.length) return msg(t('noRecords'), 'neutral');
  return `
    ${verdict('unknown', t('dnsRecords'))}
    ${types.map(rt => `
      <div class="dns-group">
        <div class="dns-type">${esc(rt)}</div>
        ${d.records[rt].map(v => {
          const s = String(v).trim();
          // A/AAAA give addresses; MX values carry a priority prefix.
          if (rt === 'A')    return `<div class="dns-val pv" data-pv="${esc(s)}" data-pvt="ip">${esc(s)}</div>`;
          if (rt === 'AAAA') return `<div class="dns-val pv" data-pv="${esc(s)}" data-pvt="ipv6">${esc(s)}</div>`;
          if (rt === 'NS' || rt === 'CNAME') {
            const h = s.replace(/\.$/, '');
            return `<div class="dns-val pv" data-pv="${esc(h)}" data-pvt="domain">${esc(s)}</div>`;
          }
          if (rt === 'MX') {
            const h = s.split(/\s+/).pop().replace(/\.$/, '');
            return `<div class="dns-val pv" data-pv="${esc(h)}" data-pvt="domain">${esc(s)}</div>`;
          }
          return `<div class="dns-val">${esc(s)}</div>`;
        }).join('')}
      </div>
    `).join('')}
  `;
}

function renderCIRCL(d) {
  if (d._na) return msg(t('naService'));
  if (d.error) return msg(d.error, 'error');
  if (!d.found) return msg(t('hashNotInNsrl'), 'neutral');
  const vl = d.knownMalicious ? (t('verdict').malicious) : t('knownGoodFile');
  const detail = d.knownMalicious ? d.knownMalicious : '';
  return `
    ${verdict(d.verdict, vl, detail)}
    ${row(t('fileName'), d.fileName, 'mono')}
    ${row(t('mimeType'), d.mimeType, 'mono')}
    ${row(t('size'), d.fileSize ? `${d.fileSize} bytes` : null)}
    ${d.knownMalicious ? row(t('knownMalicious'), d.knownMalicious) : ''}
    ${row(t('product'), d.productName)}
    ${row(t('sourceDb'), d.source, 'mono')}
    ${row(t('trustScore'), d.trustScore !== undefined ? `${d.trustScore} / 100` : null)}
    ${section('Hashes')}
    ${row('MD5', d.md5, 'mono')}
    ${row('SHA-1', d.sha1, 'mono')}
    ${row('SHA-256', d.sha256 ? d.sha256.slice(0, 26) + '…' : null, 'mono')}
    ${d.link ? extLink(d.link, 'CIRCL HASHLOOKUP') : ''}
  `;
}

function renderEmailRep(d) {
  if (d._na) return msg(t('naService'));
  if (d.error) return msg(d.error, 'error');
  const vl = t('verdict')[d.verdict] || d.verdict;
  const flag = (v, label) => v
    ? `<span style="color:var(--danger);font-weight:600">${label}</span>`
    : `<span style="color:var(--text2)">${t('no')}</span>`;
  return `
    ${verdict(d.verdict, vl)}
    ${d.didYouMean ? `<div class="warn-banner">${esc(t('didYouMean', d.didYouMean))}</div>` : ''}
    ${row('Domain', d.domain, 'mono')}
    ${row(t('domainAge'), d.domainAge)}
    ${row('MX Records', d.mx ? t('yes') : `<span style="color:var(--danger)">${t('no')}</span>`, '', true)}
    ${row('Mail Provider', d.mxProviders)}
    ${section('Flags')}
    ${row(t('disposable'),   flag(d.disposable,   t('yes')), '', true)}
    ${row(t('spam'),         flag(d.spam,         t('yes')), '', true)}
    ${row(t('freeProvider'), d.publicDomain ? t('yes') : t('no'))}
    ${row('Role Account',    d.roleAccount  ? t('yes') : t('no'))}
    ${row('Alias',           d.alias        ? t('yes') : t('no'))}
    ${d.link ? extLink(d.link, 'mailcheck.ai') : ''}
  `;
}

function renderURLScan(d) {
  if (d._na) return msg(t('naService'));
  if (d.error) return msg(d.error, 'error');
  if (d.total === 0) return msg(t('notInDb', 'URLScan.io'), 'neutral');
  const vl = t('verdict')[d.verdict] || d.verdict;
  const detail = [
    d.maliciousCount  ? `${d.maliciousCount} malicious`  : '',
    d.suspiciousCount ? `${d.suspiciousCount} suspicious` : ''
  ].filter(Boolean).join(', ') || `${d.total} scans`;
  return `
    ${verdict(d.verdict, vl, detail)}
    ${row(t('totalScans'), String(d.total))}
    ${d.recentScans?.length ? `
      ${section(t('recentScans'))}
      ${d.recentScans.map(s => `
        <div class="cert-card">
          <div class="cert-cn" style="font-size:11px;word-break:break-all;">${esc(s.url) || '—'}</div>
          <div class="cert-meta" style="margin-top:4px;display:flex;gap:8px;align-items:center;">
            <span>${esc(s.time) || ''}</span>
            ${s.country ? `<span>${esc(s.country)}</span>` : ''}
            ${s.malicious  ? `<span style="color:var(--danger);font-weight:600">Malicious</span>`  : ''}
            ${s.suspicious ? `<span style="color:var(--warning);font-weight:600">Suspicious</span>` : ''}
            ${!s.malicious && !s.suspicious ? `<span style="color:var(--success)">Clean</span>` : ''}
            <a href="${esc(s.link)}" target="_blank" style="color:var(--accent);text-decoration:none;margin-left:auto;">↗</a>
          </div>
        </div>
      `).join('')}
    ` : ''}
    ${d.link ? extLink(d.link, 'URLScan.io') : ''}
  `;
}

function renderTor(d) {
  if (d._na) return msg(t('naService'));
  if (d.error) return msg(d.error, 'error');
  const vl = t('verdict')[d.verdict] || d.verdict;
  return `
    ${verdict(d.verdict, vl, d.isExit ? t('torExit') : '')}
    ${msg(d.isExit ? t('torYes') : t('torNo'), d.isExit ? 'error' : 'info')}
    ${row(t('torListSize'), d.listSize != null ? String(d.listSize) : null)}
    ${d.link ? extLink(d.link, 'ExoneraTor') : ''}
  `;
}

// ── Summary — the screen you actually read; tabs are the drill-down ──────
function renderSummary(_d, type) {
  const R = state.results;
  const has = Object.keys(R).length;
  if (!has) return `<div class="loading"><div class="spinner"><span></span><span></span><span></span></div><span>${esc(t('waiting'))}</span></div>`;

  const good = id => { const r = R[id]; return r && !r._na && !r.error ? r : null; };
  const facts = [];

  // A feed hit is the single most actionable thing we can say — lead with it.
  const fd = good('feeds');
  if (fd?.hits?.length) {
    facts.push([t('listedIn'), fd.hits.map(h => h.src).join(', ')]);
    const fam = fd.hits.map(h => h.malware).filter(Boolean)[0];
    if (fam) facts.push([t('malwareFamily'), fam]);
    const thr = fd.hits.map(h => h.threat).filter(Boolean)[0];
    if (thr) facts.push([t('threatType'), thr]);
  }

  if (type === 'ip' || type === 'ipv6') {
    const g = good('geo') || good('ipapi'), ia = good('ipapi');
    const i = good('internetdb'), n = good('greynoise'), to = good('tor');
    if (g && !g.bogon) {
      facts.push([t('location'), [g.city, g.region, g.country].filter(Boolean).join(', ')]);
      facts.push([t('network'), [g.isp || g.org, g.as].filter(Boolean).join(' · ')]);
      if (g.hostname) facts.push([t('hostname'), pv(g.hostname, 'domain'), true]);
    }
    if (ia?.flags?.length) facts.push([t('flags'), ia.flags.join(', ')]);
    if (i) {
      if (i.ports?.length) facts.push([t('exposure'), `${i.ports.length} ports · ${i.ports.slice(0, 6).join(', ')}`]);
      if (i.vulns?.length) {
        const top = (i.cveDetails || []).find(c => c.score != null || c.kev);
        facts.push([t('worstCve'), top
          ? `${top.id}${top.score != null ? ` · CVSS ${top.score}` : ''}${top.kev ? ' · KEV' : ''}`
          : `${i.vulns.length} CVE`]);
      }
    }
    if (n && !n.unseen && n.classification) facts.push([t('scanner'), n.classification]);
    if (to) facts.push([t('torNode'), to.isExit ? t('yes') : t('no')]);
  } else if (type === 'domain' || type === 'url') {
    const w = good('rdap'), c = good('crtsh'), d = good('dns'), u = good('urlscan');
    if (w) {
      if (w.registrar) facts.push([t('registrar'), w.registrar]);
      if (w.registered) {
        const days = Math.floor((Date.now() - new Date(w.registered)) / 86400000);
        facts.push([t('domainAgeK'), isNaN(days) ? w.registered : `${t('daysOld', days)} (${w.registered})`]);
      }
      if (w.nameservers?.length) facts.push([t('nameservers'), w.nameservers.slice(0, 3).join(', ')]);
    }
    if (d?.records) {
      const a = [...(d.records.A || []), ...(d.records.AAAA || [])];
      if (a.length) facts.push(['A / AAAA', a.slice(0, 4).map(x => pv(x, x.includes(':') ? 'ipv6' : 'ip')).join(' '), true]);
      if (d.records.MX?.length) facts.push(['MX', d.records.MX.map(x => String(x).split(/\s+/).pop().replace(/\.$/, '')).slice(0, 3).join(', ')]);
    }
    if (c?.certCount) facts.push([t('certs'), `${c.certCount} · ${c.uniqueSubdomains?.length || 0} subdomains`]);
    if (u && u.total) facts.push([t('scans'), `${u.total} scans${u.maliciousCount ? ` · ${u.maliciousCount} malicious` : ''}`]);
  } else if (['md5', 'sha1', 'sha256'].includes(type)) {
    const mal = good('mhr'), h = good('circl'), mb = good('bazaar');
    if (mb && !mb.notFound) {
      facts.push([t('knownMalicious'), `${t('yes')} · MalwareBazaar`]);
      if (mb.signature) facts.push([t('malwareFamily'), mb.signature]);
    }
    if (mal) {
      facts.push([t('knownMalicious'), mal.known ? t('yes') : t('no')]);
      if (mal.detectionRate != null) facts.push([t('detectionRate'), `${mal.detectionRate} / 100`]);
      if (mal.lastSeen) facts.push([t('lastSeen'), mal.lastSeen]);
    } else if (type === 'sha256' && !mb) {
      facts.push([t('knownMalicious'), t('sha256Note')]);
    }
    if (h) {
      if (h.fileName) facts.push([t('fileName2'), h.fileName]);
      if (h.found && !h.knownMalicious) facts.push([t('status'), t('knownGoodFile')]);
      if (h.trustScore !== undefined) facts.push([t('trustScore'), `${h.trustScore} / 100`]);
    }
  } else if (type === 'email') {
    const m = good('emailrep');
    if (m) {
      if (m.domain) facts.push([t('mailDomain'), pv(m.domain, 'domain'), true]);
      if (m.domainAge) facts.push([t('domainAgeK'), m.domainAge]);
      facts.push(['MX', m.mx ? t('yes') : t('no')]);
      const fl = [m.disposable && t('disposable'), m.spam && t('spam')].filter(Boolean);
      if (fl.length) facts.push([t('flags'), fl.join(', ')]);
    }
  } else if (type === 'cve') {
    const cv = good('cve');
    if (cv) {
      if (cv.score != null) facts.push([t('cvss'), `${cv.score}${cv.severity ? ` · ${cv.severity}` : ''}`]);
      facts.push(['KEV', cv.kev ? t('yes') : t('no')]);
      if (cv.summary) facts.push([t('summary'), cv.summary]);
    }
  }

  const lines = activeServices(type).map(s => {
    const r = R[s.id];
    if (!r) return { s, cls: 'pending', txt: t('pending') };
    if (r._na) return null;
    if (r.error) return { s, cls: 'error', txt: describeError(s.label, r.error).short };
    return { s, cls: r.verdict || 'unknown', txt: summarize(s.id, r).replace(/\*\*/g, '') };
  }).filter(Boolean);

  return `
    ${facts.length ? section(t('keyFacts')) + facts.map(([k, v, raw]) =>
      `<div class="row"><span class="row-key">${esc(k)}</span><span class="row-val">${raw ? v : esc(v)}</span></div>`
    ).join('') : ''}
    ${section(t('findings'))}
    ${lines.map(l => `
      <div class="finding">
        <span class="chip-dot ${esc(l.cls)}"></span>
        <span class="finding-name${l.cls === 'pending' ? ' loading' : ''}">${esc(l.s.label)}</span>
        <span class="finding-txt">${esc(l.txt)}</span>
      </div>`).join('')}
    ${openIn(type)}
    <div class="pivot-hint">${esc(t('pivotHint'))}</div>
  `;
}

function renderGeo(d) {
  if (d._na) return msg(t('naService'));
  if (d.bogon) return msg(t('bogon'));
  return `
    ${row(t('country'), d.country)}
    ${row(t('region'), [d.region, d.city].filter(Boolean).join(', '))}
    ${row(t('org'), d.org)}
    ${row(t('as'), d.as, 'mono')}
    ${row(t('hostname'), d.hostname ? pv(d.hostname, 'domain') : null, 'mono', true)}
    ${row(t('timezone'), d.timezone)}
    ${row(t('coordinates'), d.lat && d.lon ? `${d.lat}, ${d.lon}` : null)}
    <div class="pivot-hint">${esc(t('geoNote'))}</div>
    ${d.link ? extLink(d.link, 'ipinfo.io') : ''}
  `;
}

function renderBazaar(d) {
  if (d._needsKey) return msg(t('needsKey', d._needsKey), 'neutral');
  if (d._na) return msg(t('naService'));
  if (d.notFound) return msg(t('bazaarNone'));
  return `
    ${verdict('malicious', t('verdict').malicious, d.signature || '')}
    ${row(t('malwareFamily'), d.signature)}
    ${row(t('fileName2'), d.fileName, 'mono')}
    ${row(t('type'), d.fileType)}
    ${row(t('firstSeen'), d.firstSeen)}
    ${row(t('lastSeen'), d.lastSeen)}
    ${row(t('delivery'), d.delivery)}
    ${d.tags?.length ? section(t('tags')) + tagList(d.tags) : ''}
    ${d.clamav?.length ? section('ClamAV') + tagList(d.clamav, 'lines mono') : ''}
    ${d.link ? extLink(d.link, 'MalwareBazaar') : ''}
  `;
}

// ── Open elsewhere ────────────────────────────────────────────────────────
// The services an analyst checks by hand next. Plain links: nothing is sent
// anywhere until the user clicks one.
const OPEN_IN = {
  ip: v => [
    ['VirusTotal', `https://www.virustotal.com/gui/ip-address/${v}`],
    ['AbuseIPDB',  `https://www.abuseipdb.com/check/${v}`],
    ['Shodan',     `https://www.shodan.io/host/${v}`],
    ['Censys',     `https://search.censys.io/hosts/${v}`],
    ['GreyNoise',  `https://viz.greynoise.io/ip/${v}`],
    ['OTX',        `https://otx.alienvault.com/indicator/ip/${v}`]
  ],
  domain: v => [
    ['VirusTotal', `https://www.virustotal.com/gui/domain/${v}`],
    ['urlscan.io', `https://urlscan.io/domain/${v}`],
    ['OTX',        `https://otx.alienvault.com/indicator/domain/${v}`],
    ['crt.sh',     `https://crt.sh/?q=${v}`],
    ['SecurityTrails', `https://securitytrails.com/domain/${v}/dns`]
  ],
  url: v => [
    ['VirusTotal', `https://www.virustotal.com/gui/search/${encodeURIComponent(encodeURIComponent(v))}`],
    ['urlscan.io', `https://urlscan.io/search/#${encodeURIComponent(`page.url:"${v}"`)}`]
  ],
  hash: (v, type) => [
    ['VirusTotal',    `https://www.virustotal.com/gui/file/${v}`],
    ['MalwareBazaar', `https://bazaar.abuse.ch/browse.php?search=${type}%3A${v}`],
    ['Hybrid Analysis', `https://www.hybrid-analysis.com/search?query=${v}`],
    ['Triage',        `https://tria.ge/s?q=${v}`],
    ['OTX',           `https://otx.alienvault.com/indicator/file/${v}`]
  ],
  cve: v => [
    ['NVD',      `https://nvd.nist.gov/vuln/detail/${v}`],
    ['CVE.org',  `https://www.cve.org/CVERecord?id=${v}`],
    ['CISA KEV', `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${v}`]
  ],
  email: v => [
    ['Have I Been Pwned', 'https://haveibeenpwned.com/'],
    ['Google', `https://www.google.com/search?q=${encodeURIComponent(`"${v}"`)}`]
  ]
};

function openIn(type) {
  const v = state.query;
  const kind = ['md5', 'sha1', 'sha256'].includes(type) ? 'hash' : type === 'ipv6' ? 'ip' : type;
  const fn = OPEN_IN[kind];
  if (!fn || !v) return '';
  const val = kind === 'url' ? v : encodeURIComponent(v);
  return section(t('openElsewhere')) +
    `<div class="tags">${fn(val, type).map(([n, href]) =>
      `<a class="ext-inline" href="${esc(href)}" target="_blank" rel="noopener noreferrer">${esc(n)}</a>`).join('')}</div>`;
}

function renderMHR(d) {
  if (d._na) return msg(t('naService'));
  if (d.error) return msg(d.error, 'error');
  if (!d.known) return msg(t('mhrUnknown'), 'neutral');
  return `
    ${verdict('malicious', t('verdict').malicious, d.detectionRate != null ? `${d.detectionRate}% AV` : '')}
    ${msg(t('mhrHit'), 'error')}
    ${row(t('detectionRate'), d.detectionRate != null ? `${d.detectionRate} / 100` : null)}
    ${row(t('lastSeen'), d.lastSeen)}
    ${d.link ? extLink(d.link, 'Team Cymru MHR') : ''}
  `;
}

function renderFeeds(d) {
  if (d._na) return msg(t('naService'));
  if (d.error) return msg(d.error, 'error');
  const when = d.indexedAt ? new Date(d.indexedAt).toISOString().replace('T', ' ').slice(0, 16) : null;
  const foot = `
    ${section(t('sourceDb'))}
    ${row(t('indexedIocs'), d.indexSize ? String(d.indexSize) : null)}
    ${row(t('updated'), when)}
    <div class="pivot-hint">${esc(t('feedNote'))}</div>
    ${d.needKey?.length ? `<div class="pivot-hint">${esc(t('feedNeedKey'))}</div>` : ''}`;

  if (!d.hits?.length) return msg(t('feedClean'), 'info') + foot;

  return `
    ${verdict('malicious', t('verdict').malicious, d.hits.map(h => h.src).join(', '))}
    ${d.hits.map(h => `
      <div class="cve-card sev-critical">
        <div class="cve-head">
          <span class="cve-id prose">${esc(h.src)}</span>
          ${h.confidence ? `<span class="cve-score">${esc(t('confidence').toLowerCase())} ${esc(h.confidence)}%</span>` : ''}
        </div>
        ${h.malware ? `<div class="row"><span class="row-key">${esc(t('malwareFamily'))}</span><span class="row-val">${esc(h.malware)}</span></div>` : ''}
        ${h.threat  ? `<div class="row"><span class="row-key">${esc(t('threatType'))}</span><span class="row-val mono">${esc(h.threat)}</span></div>` : ''}
        ${h.firstSeen ? `<div class="row"><span class="row-key">${esc(t('firstSeen'))}</span><span class="row-val">${esc(h.firstSeen)}</span></div>` : ''}
      </div>`).join('')}
    ${foot}
  `;
}

function renderOTX(d) {
  if (d._na) return msg(t('naService'));
  if (d.error) return msg(d.error, 'error');
  const link = d.link ? extLink(d.link, 'AlienVault OTX') : '';
  const solid = d.solidCount ?? d.pulseCount;
  if (d.verdict === 'clean') {
    return verdict('clean', t('verdict').clean) + msg(t('otxClean'), 'info') +
           (d.validation?.length ? section(t('sourceDb')) + tagList(d.validation) : '') +
           (d.pulseCount ? `<div class="pivot-hint">${esc(t('otxWhitelistNote', d.pulseCount))}</div>` : '') + link;
  }
  if (!d.pulseCount) return msg(t('otxNone'), 'neutral');
  if (!solid) return verdict('unknown', t('verdict').unknown) + msg(t('otxBulkOnly', d.pulseCount), 'info') + link;
  const vl = t('verdict')[d.verdict] || d.verdict;
  return `
    ${verdict(d.verdict, vl, `${solid} ${t('pulses').toLowerCase()}`)}
    ${d.families?.length ? section(t('malwareFamily')) + tagList(d.families) : ''}
    ${d.attack?.length ? section(t('attack')) + tagList(d.attack, 'mono') : ''}
    ${section(t('pulses'))}
    ${d.pulses.filter(p => !p.bulk).map(p => `
      <div class="cve-card">
        <div class="cve-head">
          <span class="cve-id prose">${esc(p.name)}</span>
          ${p.created ? `<span class="cve-score">${esc(p.created)}</span>` : ''}
        </div>
        ${p.adversary ? `<div class="row"><span class="row-key">${esc(t('adversary'))}</span><span class="row-val">${esc(p.adversary)}</span></div>` : ''}
        ${p.tags?.length ? `<div class="cve-summary">${esc(p.tags.join(' · '))}</div>` : ''}
      </div>`).join('')}
    ${d.bulkCount ? `<div class="pivot-hint">${esc(t('otxBulkIgnored', d.bulkCount))}</div>` : ''}
    ${link}
  `;
}

function renderRIPE(d) {
  if (d._na) return msg(t('naService'));
  if (d.error) return msg(d.error, 'error');
  const a = d.asns?.[0];
  return `
    ${verdict('unknown', t('routing'))}
    ${row(t('prefix'), d.prefix, 'mono')}
    ${row(t('announcedBy'), a ? `AS${a.asn}` : null, 'mono')}
    ${row(t('org'), a?.holder)}
    ${row(t('asnPrefixes'), d.prefixCount != null ? String(d.prefixCount) : null)}
    ${row(t('asnPeers'), d.neighbours != null ? String(d.neighbours) : null)}
    ${d.link ? extLink(d.link, 'RIPEstat') : ''}
  `;
}

function renderVT(d) {
  if (d._needsKey) return msg(t('needsKey', d._needsKey), 'neutral');
  if (d._na) return msg(t('naService'));
  if (d.error) return msg(d.error, 'error');
  if (d.notFound) return msg(t('vtNotFound'), 'neutral');
  const vl = t('verdict')[d.verdict] || d.verdict;
  return `
    ${verdict(d.verdict, vl, d.total ? `${d.malicious} / ${d.total}` : '')}
    ${row(t('detections'), d.total ? `${d.malicious} ${t('maliciousL')}, ${d.suspicious} ${t('suspiciousL')} / ${d.total}` : null)}
    ${row(t('reputation'), d.reputation !== undefined ? String(d.reputation) : null)}
    ${row(t('fileName2'), d.names?.length ? d.names.join(', ') : null, 'mono')}
    ${row(t('type'), d.typeDesc)}
    ${d.engines?.length ? section(t('engines')) + tagList(d.engines, 'lines') : ''}
    ${d.link ? extLink(d.link, 'VirusTotal') : ''}
  `;
}

function renderShodan(d) {
  if (d._needsKey) return msg(t('needsKey', d._needsKey), 'neutral');
  if (d._na) return msg(t('naService'));
  if (d.error) return msg(d.error, 'error');
  if (d.notFound) return msg(t('notInDb', 'Shodan'), 'neutral');
  const vl = t('verdict')[d.verdict] || d.verdict;
  return `
    ${verdict(d.verdict, vl, d.vulns?.length ? `${d.vulns.length} CVE` : '')}
    ${row(t('org'), d.org)}
    ${row(t('isp'), d.isp)}
    ${row('OS', d.os)}
    ${row(t('lastSeen'), d.lastUpdate)}
    ${d.ports?.length ? section(`${t('openPorts')} (${d.ports.length})`) + tagList(d.ports, 'mono') : ''}
    ${d.services?.length ? section(t('services2')) + d.services.map(s => `
      <div class="row"><span class="row-key mono">${esc(s.port)}/${esc(s.transport || 'tcp')}</span>
      <span class="row-val">${esc([s.product, s.version].filter(Boolean).join(' ') || '—')}</span></div>`).join('') : ''}
    ${d.vulns?.length ? section(t('cves')) + tagList(d.vulns, 'mono') : ''}
    ${d.tags?.length ? section(t('tags')) + tagList(d.tags) : ''}
    ${d.hostnames?.length ? section(t('hostnames')) + pvList(d.hostnames, 'domain') : ''}
    ${d.link ? extLink(d.link, 'Shodan') : ''}
  `;
}

const SUMMARY = { id: 'summary', label: '', types: [], render: renderSummary, virtual: true };

// ── Service definitions ───────────────────────────────────────────────────
const SERVICES = [
  { id: 'feeds',      label: 'Threat Feeds', types: ['ip','ipv6','domain','url','md5','sha1','sha256'], render: renderFeeds },
  { id: 'otx',        label: 'OTX',          types: ['ip','ipv6','domain','url','md5','sha1','sha256'], render: renderOTX },
  { id: 'ripe',       label: 'Routing',      types: ['ip','ipv6'],                render: renderRIPE },
  { id: 'vt',         label: 'VirusTotal',   types: ['ip','ipv6','domain','md5','sha1','sha256'], render: renderVT, optional: true },
  { id: 'shodan',     label: 'Shodan',       types: ['ip','ipv6'],                render: renderShodan, optional: true },
  { id: 'geo',        label: 'Location',     types: ['ip','ipv6'],                render: renderGeo },
  { id: 'ipapi',      label: 'IP-API',       types: ['ip','ipv6'],                render: renderIPAPI },
  { id: 'internetdb', label: 'InternetDB',   types: ['ip','ipv6'],                render: renderInternetDB },
  { id: 'greynoise',  label: 'GreyNoise',    types: ['ip','ipv6'],                render: renderGreyNoise },
  { id: 'tor',        label: 'Tor Exit',     types: ['ip'],                       render: renderTor },
  { id: 'rdap',       label: 'Whois / RDAP', types: ['ip','ipv6','domain','url'], render: renderRDAP },
  { id: 'crtsh',      label: 'crt.sh',       types: ['domain','url'],             render: renderCrtSh },
  { id: 'dns',        label: 'DNS',          types: ['domain','url'],             render: renderDNS },
  { id: 'bazaar',     label: 'MalwareBazaar', types: ['md5','sha1','sha256'],         render: renderBazaar, optional: true },
  { id: 'mhr',        label: 'Malware DB',   types: ['md5','sha1'],                    render: renderMHR },
  { id: 'circl',      label: 'Known Files',  types: ['md5','sha1','sha256'],           render: renderCIRCL },
  { id: 'emailrep',   label: 'mailcheck.ai', types: ['email'],                         render: renderEmailRep },
  { id: 'urlscan',    label: 'URLScan.io',   types: ['domain','url'],                  render: renderURLScan },
  { id: 'cve',        label: 'CVE Database', types: ['cve'],                           render: renderCVE },
];

// Optional services only appear once their key exists — an empty tab that
// just says "add a key" is noise on every single lookup.
function activeServices(type) {
  return SERVICES.filter(s =>
    s.types.includes(type) &&
    !state.settings.disabled[s.id] &&
    (!s.optional || state.keys[s.id])
  );
}

// ── Aggregate verdict ─────────────────────────────────────────────────────
const RANK = { unknown: 0, clean: 1, suspicious: 2, malicious: 3 };

function aggregate() {
  const vals = Object.values(state.results).filter(r => r && !r._na && !r.error && r.verdict);
  if (!vals.length) return null;
  let worst = 'unknown', flagged = 0;
  vals.forEach(r => {
    if ((RANK[r.verdict] ?? 0) > RANK[worst]) worst = r.verdict;
    if (r.verdict === 'malicious' || r.verdict === 'suspicious') flagged++;
  });
  return { verdict: worst, flagged, total: vals.length };
}

function paintOverall(wrap, type) {
  const el = wrap.querySelector('#overall');
  if (!el) return;
  const total = activeServices(type).length;
  const a = aggregate();
  const done = Object.keys(state.results).length >= total;
  // A source that failed has said nothing; never let silence read as "no record".
  const failed = Object.values(state.results).filter(r => r && r.error).length;
  if (!a) {
    el.className = done ? 'overall unknown' : 'overall waiting';
    el.innerHTML = done
      ? `<span class="overall-label">${esc(t('verdict').unknown)}</span>` +
        `<span class="overall-detail">${esc(failed ? t('overallNoAnswer', failed) : t('overallUnknown'))}</span>`
      : `<span class="overall-label">${esc(t('overallWaiting', total - Object.keys(state.results).length))}</span>`;
    return;
  }
  el.className = `overall ${a.verdict}`;
  const detail = (a.flagged ? t('overallDetail', a.flagged, a.total)
               : a.verdict === 'unknown' ? t('overallUnknown')
               : t('overallClean')) + (done && failed ? ` ${t('overallSomeFailed', failed)}` : '');
  el.innerHTML =
    `<span class="overall-label">${esc(t('verdict')[a.verdict] || a.verdict)}</span>` +
    `<span class="overall-detail">${esc(detail)}</span>`;
}

// ── Markdown report ───────────────────────────────────────────────────────
function summarize(id, r) {
  if (r.error) return `error: ${describeError(id, r.error).short}`;
  const bits = [];
  if (r.verdict) bits.push(t('verdict')[r.verdict] || r.verdict);
  switch (id) {
    case 'geo':
      bits.push([r.country, r.city].filter(Boolean).join(' / '));
      if (r.org) bits.push(r.org);
      break;
    case 'bazaar':
      bits.push(r.notFound ? 'not in MalwareBazaar' : (r.signature || 'known sample'));
      break;
    case 'ipapi':
      bits.push([r.country, r.city].filter(Boolean).join(' / '));
      if (r.isp) bits.push(r.isp);
      if (r.flags?.length) bits.push(r.flags.join(', '));
      break;
    case 'internetdb':
      if (r.ports?.length) bits.push(`ports ${r.ports.slice(0, 10).join(', ')}`);
      if (r.vulns?.length) bits.push(`${r.vulns.length} CVE${r.maxScore != null ? ` (max CVSS ${r.maxScore})` : ''}`);
      if (r.kevCount) bits.push(`**${r.kevCount} in CISA KEV**`);
      break;
    case 'greynoise':
      if (r.unseen) bits.push('not observed');
      else {
        if (r.classification) bits.push(r.classification);
        if (r.lastSeen) bits.push(`last seen ${r.lastSeen}`);
      }
      break;
    case 'tor':
      bits.push(r.isExit ? 'Tor exit node' : 'not a Tor exit node');
      break;
    case 'rdap':
      if (r.domainName) {
        if (r.registrar) bits.push(r.registrar);
        if (r.registered) bits.push(`registered ${r.registered}`);
      } else {
        if (r.name) bits.push(r.name);
        if (r.country) bits.push(r.country);
      }
      break;
    case 'crtsh':
      bits.push(`${r.certCount || 0} certs`);
      if (r.uniqueSubdomains?.length) bits.push(`${r.uniqueSubdomains.length} subdomains`);
      break;
    case 'dns': {
      const ks = Object.keys(r.records || {});
      if (ks.length) bits.push(ks.map(k => `${k} ${r.records[k].slice(0, 2).join(' ')}`).join(' · '));
      break;
    }
    case 'feeds':
      if (!r.hits?.length) bits.push('not in any threat feed');
      else bits.push(r.hits.map(h => `${h.src}${h.malware ? ` (${h.malware})` : ''}`).join(', '));
      break;
    case 'mhr':
      if (!r.known) bits.push('no malware record');
      else bits.push(`known malware${r.detectionRate != null ? ` · ${r.detectionRate}% AV detection` : ''}${r.lastSeen ? ` · last seen ${r.lastSeen}` : ''}`);
      break;
    case 'circl':
      if (!r.found) bits.push('not a known legitimate file');
      else {
        if (r.fileName) bits.push(r.fileName);
        if (r.knownMalicious) bits.push(`flagged by ${r.knownMalicious}`);
      }
      break;
    case 'emailrep':
      if (r.domain) bits.push(r.domain);
      if (r.disposable) bits.push('disposable');
      if (r.spam) bits.push('spam');
      if (!r.mx) bits.push('no MX record');
      break;
    case 'urlscan':
      bits.push(`${r.total || 0} scans`);
      if (r.maliciousCount) bits.push(`${r.maliciousCount} malicious`);
      break;
  }
  return (bits.filter(Boolean).join(' · ') || '—').replace(/\|/g, '\\|');
}

// Reports are pasted into tickets, chat and email, where a live indicator
// turns into a clickable link. Write them defanged, the way analysts share.
function defang(v, type) {
  const s = String(v || '');
  if (type === 'url') return s.replace(/^http/i, 'hxxp').replace(/\./g, '[.]');
  if (type === 'ip' || type === 'domain') return s.replace(/\./g, '[.]');
  if (type === 'email') return s.replace('@', '[@]').replace(/\./g, '[.]');
  return s;
}

function buildReport() {
  const a = aggregate();
  const out = [];
  out.push(`## ${defang(state.query, state.type)}${a ? ` · ${t('verdict')[a.verdict] || a.verdict}` : ''}`);
  out.push('');
  if (a) { out.push(a.flagged ? `**${t('overallDetail', a.flagged, a.total)}**` : `**${t('overallClean')}**`); out.push(''); }
  out.push('| Service | Result |');
  out.push('|---------|--------|');
  activeServices(state.type).forEach(s => {
    const r = state.results[s.id];
    if (!r || r._na) return;
    out.push(`| ${s.label} | ${summarize(s.id, r)} |`);
  });
  out.push('');
  out.push(`_OSINT Research Assistant · ${new Date().toISOString().split('T')[0]}_`);
  return out.join('\n');
}
