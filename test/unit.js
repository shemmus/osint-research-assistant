const fs = require('fs');
const vm = require('vm');

const src = fs.readFileSync(require('path').join(__dirname, '..', 'background.js'), 'utf8');

const noop = () => {};
const listener = { addListener: noop };
const sandbox = {
  chrome: {
    runtime: { onInstalled: listener, onMessage: listener, onStartup: listener },
    contextMenus: { removeAll: (cb) => cb && cb(), create: noop, onClicked: listener },
    commands: { onCommand: listener },
    scripting: {}, tabs: {},
    storage: {
      session: { get: async () => ({}), set: async () => {}, remove: async () => {} },
      local:   { get: async () => ({}), set: async () => {}, remove: async () => {} }
    }
  },
  fetch: async () => ({ ok: true, status: 200, json: async () => ({}) }),
  setTimeout, clearTimeout, AbortController, console
};
vm.createContext(sandbox);
vm.runInContext(src + '\n;globalThis.__T = { refang, detectIOCType, analyze, otx, expandNode, getIndex, buildIndex, setIdx: (i) => { memoIndex = i; } };', sandbox);
const { refang, detectIOCType, analyze, otx, expandNode, getIndex, buildIndex, setIdx } = sandbox.__T;

let pass = 0, fail = 0;
function eq(label, got, want) {
  if (got === want) { pass++; }
  else { fail++; console.log(`  FAIL  ${label}\n        got  ${JSON.stringify(got)}\n        want ${JSON.stringify(want)}`); }
}

console.log('\n=== refang ===');
eq('bracket dot',   refang('185.220.101[.]45'),      '185.220.101.45');
eq('paren dot',     refang('185.220.101(.)45'),      '185.220.101.45');
eq('brace dot',     refang('evil{.}com'),            'evil.com');
eq('hxxp',          refang('hxxp://evil.com'),       'http://evil.com');
eq('hxxps',         refang('hxxps://evil[.]com'),    'https://evil.com');
eq('HXXPS upper',   refang('hXXps://evil[.]com'),    'https://evil.com');
eq('email at',      refang('user[at]mail[.]com'),    'user@mail.com');
eq('email paren',   refang('user(at)mail(.)com'),    'user@mail.com');
eq('[dot]',         refang('evil[dot]com'),          'evil.com');
eq('[://]',         refang('hxxps[://]evil[.]com/a'), 'https://evil.com/a');
eq('h**p',          refang('h**ps://evil[.]com'),    'https://evil.com');
eq('word dot',      refang('evil dot com'),          'evil.com');
eq('angle wrap',    refang('<185.220.101.45>'),      '185.220.101.45');
eq('colon',         refang('http[:]//evil.com'),     'http://evil.com');
eq('clean passes',  refang('8.8.8.8'),               '8.8.8.8');
eq('domain passes', refang('example.com'),           'example.com');

console.log('\n=== detectIOCType ===');
eq('ipv4',        detectIOCType('185.220.101.45'), 'ip');
eq('ipv4 edge',   detectIOCType('255.255.255.255'), 'ip');
eq('bad octet',   detectIOCType('999.1.1.1'),      'unknown');
eq('version num', detectIOCType('1.2.3.4'),        'ip');
eq('md5',         detectIOCType('d41d8cd98f00b204e9800998ecf8427e'), 'md5');
eq('sha1',        detectIOCType('da39a3ee5e6b4b0d3255bfef95601890afd80709'), 'sha1');
eq('sha256',      detectIOCType('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'), 'sha256');
eq('domain',      detectIOCType('example.com'),    'domain');
eq('url',         detectIOCType('https://evil.com/x'), 'url');
eq('email',       detectIOCType('a@b.com'),        'email');
eq('junk',        detectIOCType('hello world'),    'unknown');
eq('cve',         detectIOCType('CVE-2021-44228'), 'cve');
eq('cve lowercase', detectIOCType('cve-2021-44228'), 'cve');
eq('cve short id', detectIOCType('CVE-1999-0001'), 'cve');
eq('cve malformed', detectIOCType('CVE-99-1234'),  'unknown');

console.log('\n=== analyze (end to end) ===');
const a1 = analyze('185.220.101[.]45');
eq('defanged ip value',    a1.value, '185.220.101.45');
eq('defanged ip type',     a1.type, 'ip');
eq('defanged ip flag',     a1.defanged, true);

const a2 = analyze('hxxps://evil[.]com/path');
eq('defanged url value',   a2.value, 'https://evil.com/path');
eq('defanged url type',    a2.type, 'url');

const a3 = analyze('  8.8.8.8  ');
eq('clean ip value',       a3.value, '8.8.8.8');
eq('clean ip not flagged', a3.defanged, false);

const a4 = analyze('user[at]evil[.]com');
eq('defanged email value', a4.value, 'user@evil.com');
eq('defanged email type',  a4.type, 'email');

console.log('\n=== scan-mode IP regex (octet validated) ===');
const OCTET = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const IP_RE = new RegExp(`(?<![\\w.])${OCTET}(?:\\.${OCTET}){3}(?![\\w])(?!\\.\\d)`, 'g');
function m(s) { IP_RE.lastIndex = 0; return s.match(IP_RE) || []; }
eq('valid ip found',   m('connect to 185.220.101.45 now').join(), '185.220.101.45');
eq('invalid rejected', m('build 999.999.999.999 here').join(),    '');
eq('semver rejected',  m('version 1.2.3.4.5 released').join(),    '');
eq('sentence end',     m('IPs 8.8.8.8 and 1.1.1.1.').join(),      '8.8.8.8,1.1.1.1');
eq('parenthesised',    m('host (192.168.1.100) down').join(),     '192.168.1.100');
eq('v-prefix skipped', m('release v1.2.3.4 shipped').join(),      '');
eq('comma list',       m('1.1.1.1, 8.8.4.4').join(),              '1.1.1.1,8.8.4.4');

(async () => {
  console.log('\n=== OTX verdict (bulk pulses, whitelist) ===');
  const pulse = (user, size, extra = {}) => ({
    name: `p-${user}-${size}`, created: '2026-01-01T00:00:00', indicator_count: size,
    author: { username: user }, malware_families: [{ display_name: 'TinyNote' }],
    attack_ids: [{ id: 'T1027' }], tags: [], ...extra
  });
  const run = async (body) => {
    sandbox.fetch = async () => ({ ok: true, status: 200, json: async () => body });
    return otx('example.org', 'domain');
  };

  // Shape of world-nuclear.org on 2026-12-04: OTX whitelists it via Majestic,
  // and all 50 pulses are bulk dumps by three accounts.
  const bulkOnly = Array.from({ length: 50 }, (_, i) => pulse(['Q.Vashti', 'OctoSeek', 'scoreblue'][i % 3], 5000 + i));
  let r = await run({ validation: [{ source: 'majestic', name: 'Whitelisted domain', message: 'Whitelisted domain example.org' }],
                      pulse_info: { count: 50, pulses: bulkOnly } });
  eq('majestic whitelist is recognised', r.whitelisted, true);
  eq('whitelisted + bulk-only is clean', r.verdict, 'clean');
  eq('bulk families are not reported', r.families.length, 0);

  r = await run({ validation: [], pulse_info: { count: 50, pulses: bulkOnly } });
  eq('bulk-only, not whitelisted, is unknown', r.verdict, 'unknown');
  eq('bulk count reported', r.bulkCount, 50);

  r = await run({ validation: [], pulse_info: { count: 3, pulses: [pulse('a', 40), pulse('a', 60), pulse('x', 9000)] } });
  eq('one real author is suspicious', r.verdict, 'suspicious');
  eq('solid count excludes bulk', r.solidCount, 2);

  r = await run({ validation: [], pulse_info: { count: 2, pulses: [pulse('a', 40), pulse('b', 120)] } });
  eq('two real authors is malicious', r.verdict, 'malicious');
  eq('families come from real pulses', r.families[0], 'TinyNote');

  r = await run({ validation: [{ source: 'majestic', name: 'Whitelisted domain' }],
                  pulse_info: { count: 1, pulses: [pulse('AlienVault', 20000)] } });
  eq('AlienVault pulse overrides whitelist', r.verdict, 'suspicious');

  console.log('\n=== graph root carries its own feed verdict ===');
  setIdx({ v: 2, at: Date.now(), tf: {}, uh: {}, fd: {}, op: { 'phish.example.net': 1 }, counts: {}, needKey: [] });
  sandbox.fetch = async () => ({ ok: false, status: 404, json: async () => ({}) });
  let e = await expandNode('Phish.example.net', 'domain');
  eq('root in OpenPhish is flagged', e.flagged, true);
  e = await expandNode('clean.example.net', 'domain');
  eq('root not in a feed is not flagged', e.flagged, false);

  console.log('\n=== speed: no waiting on feeds or slow sources ===');
  const hang = () => new Promise(() => {});
  const realLocal = sandbox.chrome.storage.local.get;

  // An index saved by the previous version answers at once; the rebuild runs behind it.
  setIdx(null);
  const v1 = { v: 1, at: Date.now() - 1000, tf: { 'old.example.net': 'x|||' }, uh: {}, fd: {}, op: {}, counts: {} };
  sandbox.chrome.storage.local.get = async (k) => (k === 'osint_feedindex' ? { osint_feedindex: v1 } : {});
  sandbox.fetch = hang;
  let t0 = Date.now();
  const got = await getIndex();
  eq('older saved index is used, not waited past', got.tf['old.example.net'] !== undefined && Date.now() - t0 < 200, true);

  // The four feeds download side by side.
  sandbox.chrome.storage.local.get = async (k) => (k === 'osint_keys' ? { osint_keys: { bazaar: 'k' } } : {});
  sandbox.chrome.permissions = { contains: async () => true };
  const urls = new Set();
  sandbox.fetch = (url) => { urls.add(String(url)); return new Promise(r => setTimeout(() => r({ ok: true, status: 200, json: async () => ({}), text: async () => '' }), 150)); };
  t0 = Date.now();
  await buildIndex();
  const took = Date.now() - t0;
  eq('all four feeds requested', urls.size, 4);
  eq('feeds fetched in parallel (~150 ms, not ~600)', took < 400, true);
  sandbox.chrome.storage.local.get = realLocal;
  delete sandbox.chrome.permissions;

  // Expanding uses what the lookup panel already cached, and a stuck crt.sh
  // does not hold the graph up for its 30 s timeout.
  setIdx({ v: 2, at: Date.now(), tf: {}, uh: {}, fd: {}, op: {}, counts: {}, needKey: [] });
  const realSession = sandbox.chrome.storage.session.get;
  sandbox.chrome.storage.session.get = async (k) => (k === 'dns:domain:fast.example.net'
    ? { [k]: { val: { records: { A: ['192.0.2.10'] } }, exp: Date.now() + 60000 } } : {});
  sandbox.fetch = hang;
  t0 = Date.now();
  e = await expandNode('fast.example.net', 'domain');
  eq('cached DNS answer becomes a branch', e.neighbours.some(n => n.value === '192.0.2.10'), true);
  eq('a source that never answers is cut off within ~7 s', Date.now() - t0 < 8000, true);
  sandbox.chrome.storage.session.get = realSession;

  console.log(`\n${pass} passed, ${fail} failed\n`);
  process.exit(fail ? 1 : 0);
})();
