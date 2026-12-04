// Content-side state: settings, history, and the promise every entry point waits on.
// One of the content/*.js files injected together into the page's isolated
// world, in the order listed in background.js (CONTENT_FILES). They share one
// global scope and are injected only once per page.

// ── Settings ─────────────────────────────────────────────────────────────
// Stored in chrome.storage.sync: previously localStorage, which is per-site —
// the language reset on every new domain.
const DEFAULTS = {
  lang: 'en',
  theme: 'auto',        // auto | dark | light
  disabled: { ipapi: true },   // { [serviceId]: true }; ip-api is plain HTTP, so opt-in
  rememberPanel: true,
  historyOn: true
};

const state = {
  lang: 'en',
  settings: { ...DEFAULTS },
  results: {},
  query: '', original: '', type: '', defanged: false,
  box: null,
  keys: {}          // which optional providers are configured, never the values
};

const ready = (async () => {
  let stored = null;
  try {
    const o = await chrome.storage.sync.get('osint_settings');
    stored = o.osint_settings || null;
  } catch (_) {}

  if (stored) {
    Object.assign(state.settings, stored);
  } else {
    // one-time migration from the old per-site value
    try {
      const old = localStorage.getItem('osint_lang');
      if (old === 'tr' || old === 'en') state.settings.lang = old;
    } catch (_) {}
    saveSettings();
  }
  state.lang = state.settings.lang;

  try {
    const p = await chrome.storage.local.get(['osint_box', 'osint_keys']);
    state.box = p.osint_box || null;
    const k = p.osint_keys || {};
    state.keys = { vt: !!k.vt, shodan: !!k.shodan, bazaar: !!k.bazaar };
  } catch (_) {}
})();

function saveSettings() {
  try { chrome.storage.sync.set({ osint_settings: state.settings }); } catch (_) {}
}

// The options page writes to storage.sync, but this script is injected once
// per page — without these two paths an already-open tab keeps whatever
// settings were current at injection time.
try {
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area === 'sync' && changes.osint_settings) {
      Object.assign(state.settings, changes.osint_settings.newValue || {});
      state.lang = state.settings.lang;
    }
    if (area === 'local' && changes.osint_box) {
      state.box = changes.osint_box.newValue || null;
    }
  });
} catch (_) {}

async function refreshSettings() {
  try {
    const o = await chrome.storage.sync.get('osint_settings');
    if (o.osint_settings) {
      Object.assign(state.settings, o.osint_settings);
      state.lang = state.settings.lang;
    }
    const p = await chrome.storage.local.get(['osint_box', 'osint_keys']);
    state.box = p.osint_box || null;
    const k = p.osint_keys || {};
    state.keys = { vt: !!k.vt, shodan: !!k.shodan, bazaar: !!k.bazaar };
  } catch (_) {}
}

async function addHistory(entry) {
  if (!state.settings.historyOn) return;
  try {
    const o = await chrome.storage.local.get('osint_history');
    const h = (o.osint_history || []).filter(x => x.q !== entry.q);
    h.unshift(entry);
    await chrome.storage.local.set({ osint_history: h.slice(0, 50) });
  } catch (_) {}
}
