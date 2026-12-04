const DEFAULTS = {
  lang: 'en',
  theme: 'auto',
  disabled: { ipapi: true },   // plain HTTP, so opt-in
  rememberPanel: true,
  historyOn: true
};

// `nc` marks sources whose terms restrict them to non-commercial use. Read
// from each provider's own terms page, not assumed — see README "Licensing".
const SERVICES = [
  { id: 'geo',        label: 'ipinfo.io',         types: 'IPv4, IPv6' },
  { id: 'ipapi',      label: 'IP-API',            types: 'IPv4, IPv6', nc: true },
  { id: 'internetdb', label: 'Shodan InternetDB', types: 'IPv4, IPv6' },
  { id: 'greynoise',  label: 'GreyNoise',         types: 'IPv4, IPv6' },
  { id: 'tor',        label: 'Tor Exit Nodes',    types: 'IPv4' },
  { id: 'rdap',       label: 'Whois / RDAP',      types: 'IP, Domain, URL' },
  { id: 'crtsh',      label: 'crt.sh',            types: 'Domain, URL' },
  { id: 'dns',        label: 'Google DNS',        types: 'Domain, URL' },
  { id: 'urlscan',    label: 'URLScan.io',        types: 'Domain, URL' },
  { id: 'feeds',      label: 'Threat Feeds',      types: 'IP, Domain, URL, Hash', nc: true },
  { id: 'otx',        label: 'AlienVault OTX',    types: 'IP, Domain, URL, Hash' },
  { id: 'ripe',       label: 'RIPEstat',          types: 'IPv4, IPv6', nc: true },
  { id: 'mhr',        label: 'Team Cymru MHR',    types: 'MD5, SHA-1', nc: true },
  { id: 'circl',      label: 'CIRCL HASHLOOKUP',  types: 'MD5, SHA-1, SHA-256' },
  { id: 'emailrep',   label: 'mailcheck.ai',      types: 'Email' },
  { id: 'cve',        label: 'CVE Database',      types: 'CVE' }
];

const SVC_DESC = {
  en: {
    geo: 'Location, network and reverse DNS, over HTTPS. 1,000 lookups a day per address',
    ipapi: 'Adds proxy, VPN and hosting flags. Plain HTTP only, so the address you look up is sent unencrypted. Off by default',
    internetdb: 'Open ports and known CVEs, enriched with CVSS scores',
    greynoise: 'Internet scanner classification',
    tor: 'Checks the IP against the public Tor exit node list',
    rdap: 'Registration dates, registrar and IP block owner',
    crtsh: 'Certificate Transparency logs and subdomains',
    dns: 'A, AAAA, MX, TXT, NS and CNAME records',
    urlscan: 'Past scan history and malicious verdicts',
    feeds: 'ThreatFox, URLhaus, Feodo and OpenPhish, matched on this device; names the malware family',
    otx: 'Community threat reports: campaign names and MITRE ATT&CK techniques',
    ripe: 'Which AS announces this address, and how large that network is',
    mhr: 'Is this hash known malware? Returns the antivirus detection rate',
    circl: 'Is this hash a known legitimate file? (NSRL known-good database)',
    emailrep: 'Disposable address, spam and MX checks',
    cve: 'CVSS score, severity and CISA KEV (actively exploited) status'
  },
  tr: {
    geo: 'Konum, ağ ve ters DNS, HTTPS üzerinden. Adres başına günde 1.000 sorgu',
    ipapi: 'Proxy, VPN ve hosting işaretleri ekler. Yalnızca düz HTTP çalışır, yani sorguladığınız adres şifresiz gider. Varsayılan olarak kapalı',
    internetdb: 'Açık portlar ve CVE\'ler, CVSS skorlarıyla zenginleştirilmiş',
    greynoise: 'İnternet tarayıcı sınıflandırması',
    tor: 'IP\'yi genel Tor çıkış nodu listesiyle karşılaştırır',
    rdap: 'Kayıt tarihleri, kayıt kuruluşu ve IP blok sahibi',
    crtsh: 'Sertifika Şeffaflığı kayıtları ve alt domainler',
    dns: 'A, AAAA, MX, TXT, NS ve CNAME kayıtları',
    urlscan: 'Geçmiş tarama kayıtları ve zararlı yargıları',
    feeds: 'ThreatFox, URLhaus, Feodo ve OpenPhish, bu cihazda eşleştirilir; zararlı ailesini adlandırır',
    otx: 'Topluluk tehdit raporları: kampanya adları ve MITRE ATT&CK teknikleri',
    ripe: 'Bu adresi hangi AS duyuruyor ve o ağ ne kadar büyük',
    mhr: 'Bu hash bilinen zararlı yazılım mı? Antivirüs tespit oranını verir',
    circl: 'Bu hash bilinen meşru bir dosya mı? (NSRL temiz dosya veritabanı)',
    emailrep: 'Geçici adres, spam ve MX kontrolü',
    cve: 'CVSS skoru, önem derecesi ve CISA KEV (aktif istismar) durumu'
  }
};

// Step text is static and ours, so it may carry <kbd>; nothing from storage
// or the network is ever put into these strings.
const UI = {
  en: {
    title: 'OSINT Research Assistant', sub: 'Settings',
    welcomeSub: 'Installed. It works as is: no account, no key, nothing to set up first.',
    pin: 'Tip: pin it from the puzzle-piece menu in the toolbar so the popup is one click away.',
    how: 'Using it',
    steps: [
      'Select an IP, domain, URL, email, hash or CVE on any page and press <kbd>Ctrl+Shift+O</kbd>, or right-click it. Defanged text such as <code>185.220.101[.]45</code> works too.',
      'Press <kbd>Ctrl+Shift+U</kbd> to grade every indicator on the page at once, worst first. This uses the local feed index, so it sends no lookups.',
      'For text that is not on a page, such as an email or a chat message, use <b>Paste</b> in the toolbar popup. Pasted email headers get SPF, DKIM and DMARC checks and the originating IP.',
      'On an IP or domain result, <b>Graph</b> shows what it connects to: the network that announces it, its name servers, subdomains from certificates. Double-click a node to go one step further.'
    ],
    types: 'Recognised: IPv4, IPv6, domain, URL, email, MD5, SHA-1, SHA-256, CVE.',
    feeds: 'Threat feeds',
    feedDesc: 'ThreatFox, URLhaus, Feodo and OpenPhish are downloaded every six hours and matched on this device.',
    keyPerm: 'Chrome has not been allowed to reach abuse.ch. Press Test again and choose Allow.',
    feedNeedPerm: 'ThreatFox and URLhaus are skipped until Chrome is allowed to reach abuse.ch: press Test next to the abuse.ch key.',
    feedNeedKey: 'ThreatFox and URLhaus are skipped: abuse.ch has required a free Auth-Key for them since October 2026. Add it under abuse.ch below.',
    feedKeyBad: 'abuse.ch rejected the key, so ThreatFox and URLhaus were skipped.',
    feedBtn: 'Refresh now', feedBusy: 'Refreshing…',
    feedStat: (n, when) => `${n} indicators, updated ${when}`,
    feedNone: 'Not downloaded yet.',
    healthLine: (rate, n, ms) => `${rate}% of ${n} recent calls answered, ${ms} ms on average`,
    resetHealth: 'Reset source stats',
    keysLabel: 'API keys (optional)',
    keysDesc: 'Each key adds one source. Leave them empty and nothing else changes. Keys stay on this device and are not synced.',
    vtDesc: 'Antivirus verdicts for IPs, domains and file hashes. The free tier allows 4 requests a minute.',
    shodanDesc: 'Service banners and product versions, beyond what the free InternetDB returns. Shodan only accepts the key as part of the request address; it is sent over HTTPS.',
    bazaarDesc: 'Malware family, file name and first sighting for MD5, SHA-1 and SHA-256 hashes. The same key also unlocks the ThreatFox and URLhaus feeds. It is free at auth.abuse.ch.',
    test: 'Test', testing: 'Checking…',
    keyOk: 'Key accepted.', keyBad: 'Key rejected.', keyQuota: 'Key accepted, but the quota is used up for now.',
    keyEmpty: 'Enter a key first.', keyErr: (r) => `Could not check: ${r}.`,
    general: 'General', services: 'Sources', shortcuts: 'Keyboard shortcuts', data: 'Data',
    lang: 'Language',
    theme: 'Panel theme', themeD: 'Auto follows your system setting.',
    auto: 'Auto', dark: 'Dark', light: 'Light',
    remember: 'Remember panel position', rememberD: 'Reopen the panel where you last left it.',
    history: 'Keep lookup history', historyD: 'The last 50 lookups, on this device only.',
    sc1: 'Look up selected text', sc2: 'Triage the page',
    scD: 'Change them at <code>chrome://extensions/shortcuts</code>.',
    clearCache: 'Clear cache', clearHistory: 'Clear history', reset: 'Reset settings',
    saved: 'Saved', cleared: 'Cleared',
    ncBadge: 'non-commercial terms',
    ncTitle: 'This provider\'s terms limit free use to non-commercial purposes.',
    ncNotice: 'Four sources are free for personal and research use only. Their terms do not cover use at a company, a security team included. If that is you, turn them off or buy the provider\'s commercial plan.',
    foot: 'Settings sync with your browser profile. Keys, history and cached results stay on this device. Lookups go from your browser straight to each source.'
  },
  tr: {
    title: 'OSINT Research Assistant', sub: 'Ayarlar',
    welcomeSub: 'Kuruldu. Olduğu gibi çalışır: hesap, anahtar veya ön ayar gerekmez.',
    pin: 'İpucu: araç çubuğundaki yapboz menüsünden sabitleyin, açılır pencere tek tıkla açılsın.',
    how: 'Kullanım',
    steps: [
      'Herhangi bir sayfada bir IP, domain, URL, e-posta, hash veya CVE seçip <kbd>Ctrl+Shift+O</kbd> tuşlarına basın ya da sağ tıklayın. <code>185.220.101[.]45</code> gibi zararsızlaştırılmış metin de olur.',
      'Sayfadaki tüm göstergeleri tek seferde, en kötüsü önde olacak şekilde derecelendirmek için <kbd>Ctrl+Shift+U</kbd>. Yerel feed indeksini kullanır, hiçbir sorgu göndermez.',
      'Bir sayfada olmayan metin için (e-posta, sohbet mesajı) açılır penceredeki <b>Yapıştır</b> düğmesini kullanın. Yapıştırılan e-posta başlıklarında SPF, DKIM, DMARC ve kaynak IP kontrol edilir.',
      'Bir IP veya domain sonucunda <b>Grafik</b>, neye bağlandığını gösterir: onu duyuran ağ, name server\'lar, sertifikalardaki alt domainler. Bir adım ileri gitmek için düğüme çift tıklayın.'
    ],
    types: 'Tanınanlar: IPv4, IPv6, domain, URL, e-posta, MD5, SHA-1, SHA-256, CVE.',
    feeds: 'Tehdit feed\'leri',
    feedDesc: 'ThreatFox, URLhaus, Feodo ve OpenPhish altı saatte bir indirilir ve bu cihazda eşleştirilir.',
    keyPerm: 'Chrome\'un abuse.ch\'ye erişmesine izin verilmedi. Tekrar Test\'e basıp İzin ver\'i seçin.',
    feedNeedPerm: 'Chrome\'un abuse.ch\'ye erişmesine izin verilene kadar ThreatFox ve URLhaus atlanır: abuse.ch anahtarının yanındaki Test\'e basın.',
    feedNeedKey: 'ThreatFox ve URLhaus atlandı: abuse.ch Ekim 2026\'dan beri bunlar için ücretsiz bir Auth-Key istiyor. Aşağıda abuse.ch satırına ekleyin.',
    feedKeyBad: 'abuse.ch anahtarı reddetti, bu yüzden ThreatFox ve URLhaus atlandı.',
    feedBtn: 'Şimdi yenile', feedBusy: 'Yenileniyor…',
    feedStat: (n, when) => `${n} gösterge, güncelleme ${when}`,
    feedNone: 'Henüz indirilmedi.',
    healthLine: (rate, n, ms) => `son ${n} çağrının %${rate} kadarı yanıtlandı, ortalama ${ms} ms`,
    resetHealth: 'Kaynak istatistiklerini sıfırla',
    keysLabel: 'API anahtarları (isteğe bağlı)',
    keysDesc: 'Her anahtar bir kaynak ekler. Boş bırakırsanız başka hiçbir şey değişmez. Anahtarlar bu cihazda kalır, senkronize edilmez.',
    vtDesc: 'IP, domain ve dosya hash\'leri için antivirüs sonuçları. Ücretsiz katman dakikada 4 istek verir.',
    shodanDesc: 'Ücretsiz InternetDB\'nin ötesinde servis banner\'ları ve ürün sürümleri. Shodan anahtarı yalnızca istek adresinin içinde kabul ediyor; HTTPS üzerinden gönderilir.',
    bazaarDesc: 'MD5, SHA-1 ve SHA-256 hash\'leri için zararlı ailesi, dosya adı ve ilk görülme. Aynı anahtar ThreatFox ve URLhaus feed\'lerini de açar. auth.abuse.ch adresinde ücretsiz.',
    test: 'Test et', testing: 'Kontrol ediliyor…',
    keyOk: 'Anahtar kabul edildi.', keyBad: 'Anahtar reddedildi.', keyQuota: 'Anahtar geçerli ama kota şimdilik dolmuş.',
    keyEmpty: 'Önce bir anahtar girin.', keyErr: (r) => `Kontrol edilemedi: ${r}.`,
    general: 'Genel', services: 'Kaynaklar', shortcuts: 'Klavye kısayolları', data: 'Veri',
    lang: 'Dil',
    theme: 'Panel teması', themeD: 'Otomatik, sistem ayarınızı izler.',
    auto: 'Otomatik', dark: 'Koyu', light: 'Açık',
    remember: 'Panel konumunu hatırla', rememberD: 'Paneli en son bıraktığınız yerde açar.',
    history: 'Sorgu geçmişini tut', historyD: 'Son 50 sorgu, yalnızca bu cihazda.',
    sc1: 'Seçili metni sorgula', sc2: 'Sayfayı triyaj et',
    scD: '<code>chrome://extensions/shortcuts</code> adresinden değiştirebilirsiniz.',
    clearCache: 'Önbelleği temizle', clearHistory: 'Geçmişi temizle', reset: 'Ayarları sıfırla',
    saved: 'Kaydedildi', cleared: 'Temizlendi',
    ncBadge: 'ticari olmayan kullanım şartı',
    ncTitle: 'Bu sağlayıcının şartları ücretsiz kullanımı ticari olmayan amaçlarla sınırlar.',
    ncNotice: 'Dört kaynak yalnızca kişisel ve araştırma amaçlı kullanımda ücretsizdir. Şartları, bir güvenlik ekibi dahil şirket içi kullanımı kapsamaz. Durumunuz buysa bunları kapatın ya da sağlayıcının ticari planını alın.',
    foot: 'Ayarlar tarayıcı profilinizle senkronize olur. Anahtarlar, geçmiş ve önbellek bu cihazda kalır. Sorgular tarayıcınızdan doğrudan her kaynağa gider.'
  }
};

const WELCOME = new URLSearchParams(location.search).has('welcome');

let settings = { ...DEFAULTS };

const $ = id => document.getElementById(id);

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]
  ));
}

async function load() {
  try {
    const o = await chrome.storage.sync.get('osint_settings');
    Object.assign(settings, o.osint_settings || {});
  } catch (_) {}
  if (!settings.disabled) settings.disabled = {};
  render();
  showFeedStatus(false);
  wireKeys();
}

async function save() {
  try { await chrome.storage.sync.set({ osint_settings: settings }); } catch (_) {}
  flash((UI[settings.lang] || UI.en).saved);
}

let flashTimer = null;
function flash(text) {
  const el = $('saved');
  el.textContent = text;
  el.classList.add('show');
  clearTimeout(flashTimer);
  flashTimer = setTimeout(() => el.classList.remove('show'), 1600);
}

function render() {
  const u = UI[settings.lang] || UI.en;
  document.documentElement.lang = settings.lang;
  const txt = (id, v) => { $(id).textContent = v; };

  txt('h-title', u.title);
  txt('h-sub', WELCOME ? u.welcomeSub : u.sub);
  txt('h-pin', WELCOME ? u.pin : '');
  txt('l-how', u.how);
  $('steps').innerHTML = u.steps.map(x => `<li>${x}</li>`).join('');
  txt('types', u.types);

  txt('l-general', u.general);
  txt('n-lang', u.lang);
  txt('n-theme', u.theme);    txt('d-theme', u.themeD);
  txt('th-auto', u.auto);     txt('th-dark', u.dark);   txt('th-light', u.light);
  txt('n-remember', u.remember); txt('d-remember', u.rememberD);
  txt('n-history', u.history);   txt('d-history', u.historyD);
  $('sel-lang').value  = settings.lang;
  $('sel-theme').value = settings.theme;
  $('cb-remember').checked = settings.rememberPanel !== false;
  $('cb-history').checked  = settings.historyOn !== false;

  txt('l-feeds', u.feeds);    txt('d-feed', u.feedDesc);  txt('btn-feed', u.feedBtn);
  txt('l-keys', u.keysLabel); txt('d-keys', u.keysDesc);
  txt('d-vt', u.vtDesc);      txt('d-shodan', u.shodanDesc);  txt('d-bazaar', u.bazaarDesc);
  document.querySelectorAll('.ktest').forEach(b => { b.textContent = u.test; });
  txt('l-services', u.services);
  txt('nc-notice', u.ncNotice);
  txt('l-shortcuts', u.shortcuts);
  txt('n-sc1', u.sc1);        txt('n-sc2', u.sc2);
  $('d-shortcuts').innerHTML = u.scD;
  txt('l-data', u.data);
  txt('btn-health', u.resetHealth); txt('btn-cache', u.clearCache);
  txt('btn-history', u.clearHistory); txt('btn-reset', u.reset);
  txt('foot', u.foot);

  const desc = SVC_DESC[settings.lang] || SVC_DESC.en;
  $('svc-list').innerHTML = SERVICES.map(s => `
    <label class="check opt-svc">
      <input type="checkbox" data-svc="${esc(s.id)}"${settings.disabled[s.id] ? '' : ' checked'}>
      <span class="opt-main">
        <span>${esc(s.label)}</span>
        <span class="opt-desc"> · ${esc(desc[s.id] || '')}</span>
        <span class="meta" style="display:block">${esc(s.types)}${s.nc ? ` · <span class="nc" title="${esc(u.ncTitle)}">${esc(u.ncBadge)}</span>` : ''}</span>
      </span>
    </label>`).join('');

  paintHealth();

  $('svc-list').querySelectorAll('input[data-svc]').forEach(cb => {
    cb.addEventListener('change', () => {
      if (cb.checked) delete settings.disabled[cb.dataset.svc];
      else settings.disabled[cb.dataset.svc] = true;
      save();
    });
  });
}

// ── Optional keys ───────────────────────────────────────────────────────────
// Stored in storage.local, not sync: a credential should not ride the profile
// to every machine signed into this browser.
async function loadKeys() {
  try {
    const o = await chrome.storage.local.get('osint_keys');
    return o.osint_keys || {};
  } catch (_) { return {}; }
}

async function wireKeys() {
  const keys = await loadKeys();
  for (const id of ['vt', 'shodan', 'bazaar']) {
    const el = $(`key-${id}`);
    if (!el) continue;
    if (keys[id]) { el.value = keys[id]; el.classList.add('set'); }
    el.addEventListener('change', async () => {
      const cur = await loadKeys();
      const v = el.value.trim();
      if (v) cur[id] = v; else delete cur[id];
      try { await chrome.storage.local.set({ osint_keys: cur }); } catch (_) {}
      el.classList.toggle('set', !!v);
      flash((UI[settings.lang] || UI.en).saved);
      // The abuse.ch key decides whether ThreatFox and URLhaus can be fetched.
      if (id === 'bazaar') showFeedStatus(true);
    });
  }
}

// Ask the provider whether the key works, without saving anything.
async function testKey(id) {
  const u = UI[settings.lang] || UI.en;
  const out = $(`kt-${id}`);
  const key = $(`key-${id}`).value.trim();
  out.className = 'meta';
  if (!key) { out.textContent = u.keyEmpty; return; }
  out.textContent = u.testing;
  let r;
  try { r = await chrome.runtime.sendMessage({ action: 'testKey', provider: id, key }); }
  catch (e) { r = { ok: false, reason: e.message }; }
  if (r?.ok) {
    out.className = 'meta good';
    out.textContent = u.keyOk + (r.detail ? ` ${r.detail}.` : '');
  } else {
    out.className = 'meta bad';
    out.textContent = r?.reason === 'rejected' ? u.keyBad
                    : r?.reason === 'perm' ? u.keyPerm
                    : r?.reason === 'quota' ? u.keyQuota
                    : u.keyErr(humanError(r?.reason || 'error'));
  }
}
// abuse.ch hosts are optional permissions (see background.js). Chrome only
// shows the prompt inside a click, so the request must come before any await.
const ABUSE_ORIGINS = [
  'https://mb-api.abuse.ch/*',
  'https://threatfox-api.abuse.ch/*',
  'https://urlhaus-api.abuse.ch/*'
];
document.querySelectorAll('.ktest').forEach(b => b.addEventListener('click', () => {
  const id = b.dataset.k;
  if (id !== 'bazaar') { testKey(id); return; }
  chrome.permissions.request({ origins: ABUSE_ORIGINS })
    .catch(() => false)
    .then(async () => {
      const r = await testKey(id);
      showFeedStatus(true);
      return r;
    });
}));

// ── Source health ───────────────────────────────────────────────────────────
async function paintHealth() {
  let h = {};
  try {
    const res = await chrome.runtime.sendMessage({ action: 'health' });
    h = (res && res.health) || {};
  } catch (_) { return; }

  const u = UI[settings.lang] || UI.en;
  document.querySelectorAll('#svc-list .opt-svc').forEach(row => {
    const cb = row.querySelector('input[data-svc]');
    if (!cb) return;
    const s = h[cb.dataset.svc];
    let el = row.querySelector('.health');
    if (!el) {
      el = document.createElement('div');
      el.className = 'health';
      row.querySelector('.opt-main').appendChild(el);
    }
    if (!s || (!s.ok && !s.fail)) { el.textContent = ''; return; }
    const total = s.ok + s.fail;
    const rate = Math.round((s.ok / total) * 100);
    // Only a source that keeps failing is worth colour; the rest is a footnote.
    el.className = s.streak >= 3 ? 'health bad' : 'health';
    el.textContent = u.healthLine(rate, total, s.ms || 0) +
      (s.streak >= 3 && s.lastError ? `. Last error: ${humanError(s.lastError)}` : '');
  });
}

function humanError(e) {
  const m = String(e).match(/^timeout:(\d+)$/);
  return m ? `no answer within ${Math.round(Number(m[1]) / 1000)} s` : String(e);
}

// ── Threat feed index ───────────────────────────────────────────────────────
async function showFeedStatus(refresh) {
  const u = UI[settings.lang] || UI.en;
  const btn = $('btn-feed');
  if (refresh) { btn.disabled = true; btn.textContent = u.feedBusy; }
  let s;
  try { s = await chrome.runtime.sendMessage({ action: 'feedStatus', refresh: !!refresh }); }
  catch (_) { s = null; }
  btn.disabled = false;
  btn.textContent = u.feedBtn;

  if (!s || !s.at) { $('feed-stat').textContent = u.feedNone; return; }
  const when = new Date(s.at).toISOString().replace('T', ' ').slice(0, 16);
  const parts = Object.entries(s.counts || {}).map(([k, v]) => `${k} ${v}`).join(', ');
  $('feed-stat').textContent = u.feedStat(s.total, when) + (parts ? ` (${parts})` : '');
  const nk = $('feed-key');
  if (nk) {
    const keyed = !!(await loadKeys()).bazaar;
    nk.textContent = !s.needKey?.length ? '' : s.needPerm ? u.feedNeedPerm
                   : keyed ? u.feedKeyBad : u.feedNeedKey;
  }
}

// ── Wiring ──────────────────────────────────────────────────────────────────
$('btn-feed').addEventListener('click', () => showFeedStatus(true));
$('btn-health').addEventListener('click', async () => {
  try { await chrome.runtime.sendMessage({ action: 'resetHealth' }); } catch (_) {}
  paintHealth();
  flash((UI[settings.lang] || UI.en).cleared);
});
$('sel-lang').addEventListener('change', e => { settings.lang = e.target.value; save(); render(); });
$('sel-theme').addEventListener('change', e => { settings.theme = e.target.value; save(); });
$('cb-remember').addEventListener('change', e => { settings.rememberPanel = e.target.checked; save(); });
$('cb-history').addEventListener('change',  e => { settings.historyOn     = e.target.checked; save(); });

$('btn-cache').addEventListener('click', async () => {
  try { await chrome.storage.session.clear(); } catch (_) {}
  flash((UI[settings.lang] || UI.en).cleared);
});
$('btn-history').addEventListener('click', async () => {
  try { await chrome.storage.local.remove('osint_history'); } catch (_) {}
  flash((UI[settings.lang] || UI.en).cleared);
});
$('btn-reset').addEventListener('click', async () => {
  settings = { ...DEFAULTS, disabled: { ...DEFAULTS.disabled } };
  try { await chrome.storage.local.remove('osint_box'); } catch (_) {}
  await save();
  render();
});

load();
