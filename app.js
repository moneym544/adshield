/* ==========================================================================
   AdShield

   One file, three roles. Which one it plays is decided at load time:

     Service worker      manifest.json points here. Runs the blocking engine.
     Extension popup     index.html loads it. Runs the interface, and talks to
                         the worker by message.
     Ordinary web page   index.html opened outside Chrome's extension context.
                         Installs a stand-in for the Chrome APIs, runs the
                         engine and the interface together in the page, and
                         drives simulated browsing so the figures move.

   The engine and the interface below are the same code in every case. Only
   the surrounding browser differs.

   Manifest V3 note: the blocking form of chrome.webRequest is unavailable to
   ordinary extensions, so blocking is declared as rules and evaluated
   natively by Chrome through declarativeNetRequest. chrome.webRequest appears
   below only to observe traffic, never to block it.

   To change what gets blocked, edit HOST_LIST and FILTER_RULES near the top
   of the engine. Nothing else needs to change.
   ========================================================================== */

'use strict';

(function () {

  const IS_WORKER = (typeof window === 'undefined');
  const IS_EXTENSION = (typeof chrome !== 'undefined' && chrome.runtime && !!chrome.runtime.id);
  const IS_DEMO = !IS_WORKER && !IS_EXTENSION;

  // Set by the engine when it starts, so the in-app search can use the real
  // selector resolution and the real filtering pass rather than a copy of it.
  let activeSelectorsFor = null;
  let filterContainer = null;

  // Shared with the interface in demo mode only.
  const DEMO = { shim: null };

  /* ======================================================================
     THE ENGINE
     ====================================================================== */

  function startEngine() {
  /* ==========================================================================
     1. THE HOST-LIST
     --------------------------------------------------------------------------
     Each category maps to one filter list in the interface. Matching covers
     the domain and every subdomain, so "doubleclick.net" also blocks
     "ad.doubleclick.net" and "stats.g.doubleclick.net".
     ========================================================================== */

  const LIST_VERSION = '1.0';
  const LIST_UPDATED = '1 June 2026';

  const HOST_LIST = {
    base: {
      name: 'AdShield Base Filter',
      description: 'Blocks general ads and banners from webpages.',
      kind: 'ad',
      domains: [
        'doubleclick.net', 'googlesyndication.com', 'googleadservices.com',
        'googletagservices.com', '2mdn.net', 'adnxs.com', 'adsrvr.org',
        'rubiconproject.com', 'pubmatic.com', 'openx.net', 'criteo.com',
        'criteo.net', 'casalemedia.com', 'smartadserver.com', 'adform.net',
        'sharethrough.com', 'teads.tv', 'indexww.com', 'media.net',
        'amazon-adsystem.com', 'advertising.com', 'bidswitch.net',
        'mathtag.com', 'adcolony.com', 'applovin.com', 'yieldmo.com',
        '33across.com', 'gumgum.com'
      ]
    },
    privacy: {
      name: 'Privacy Filter',
      description: 'Blocks tracking and telemetry.',
      kind: 'tracker',
      domains: [
        'google-analytics.com', 'googletagmanager.com', 'scorecardresearch.com',
        'quantserve.com', 'moatads.com', 'bluekai.com', 'demdex.net',
        'everesttech.net', 'krxd.net', 'agkn.com', 'adroll.com', 'hotjar.com',
        'mixpanel.com', 'segment.io', 'branch.io', 'chartbeat.com',
        'optimizely.com', 'fullstory.com', 'clarity.ms', 'amplitude.com'
      ]
    },
    social: {
      name: 'Social Filter',
      description: 'Blocks social media widgets.',
      kind: 'tracker',
      domains: [
        'connect.facebook.net', 'platform.twitter.com', 'static.ads-twitter.com',
        'analytics.twitter.com', 'platform.linkedin.com', 'ads.linkedin.com',
        'assets.pinterest.com', 'ct.pinterest.com', 'platform.instagram.com',
        'snap.licdn.com'
      ]
    },
    annoyances: {
      name: 'Annoyances Filter',
      description: 'Blocks pop-ups and cookie notices.',
      kind: 'ad',
      domains: [
        'taboola.com', 'outbrain.com', 'zemanta.com', 'revcontent.com',
        'mgid.com', 'onesignal.com', 'pushcrew.com', 'cookielaw.org',
        'onetrust.com'
      ]
    },
    malware: {
      name: 'Malware Protection',
      description: 'Blocks malicious and dangerous domains.',
      kind: 'malware',
      domains: [
        'propellerads.com', 'popads.net', 'popcash.net', 'adcash.com',
        'exoclick.com', 'juicyads.com', 'trafficjunky.com', 'clickadu.com',
        'hilltopads.net', 'adsterra.com'
      ]
    }
  };

  /* ==========================================================================
     2. CONTENT-FILTERING RULES
     --------------------------------------------------------------------------
     The host-list stops requests to known ad servers before they leave the
     browser. Advertisements served from a site's own domain make no such
     request, so they survive that stage and are removed from the rendered
     document instead. These selectors identify them.
     ========================================================================== */

  const FILTER_RULES = {
    base: [
      '.advertisement', '.advertisment', '.ad-banner', '.ad-container',
      '.ad-wrapper', '.ad-slot', '.ad-unit', '.banner-ad', '.google-ad',
      '.adsbygoogle', 'ins.adsbygoogle', "[id^='div-gpt-ad']",
      "[id^='google_ads_']", "iframe[src*='doubleclick']",
      "iframe[src*='googlesyndication']", "iframe[id^='google_ads_iframe']",
      "aside[class*='advert']", "div[class*='sponsored-']", 'div[data-ad-slot]'
    ],
    privacy: [
      "img[width='1'][height='1']", "iframe[src*='google-analytics']",
      "iframe[src*='googletagmanager']"
    ],
    social: [
      '.fb-like', '.fb-share-button', '.twitter-share-button',
      '.linkedin-share-button', "iframe[src*='platform.twitter.com']",
      "iframe[src*='connect.facebook.net']"
    ],
    annoyances: [
      '.newsletter-popup', '.cookie-banner', '.cookie-consent',
      '#onetrust-banner-sdk', '.ot-sdk-container', '.taboola',
      '.trc_related_container', '.OUTBRAIN', "[class*='push-notification-prompt']"
    ],
    malware: [
      "a[href*='popads']", "a[href*='propellerads']", "iframe[src*='exoclick']"
    ]
  };

  /* ==========================================================================
     3. Constants and defaults
     ========================================================================== */

  const BLOCK_ID_BASE = 1000;
  const ALLOW_ID_BASE = 900000;
  const BLOCK_PRIORITY = 1;
  const ALLOW_PRIORITY = 100;

  // Used only for the "data saved" and "time saved" figures in the interface.
  // These are averages for a blocked ad or tracker request, not measurements:
  // a request that was never made cannot be weighed. The interface labels
  // both as estimates.
  const AVG_BLOCKED_BYTES = 55 * 1024;
  const AVG_BLOCKED_MS = 120;

  const ACTIVITY_CAP = 200;

  const DEFAULTS = {
    enabled: true,
    filters: { base: true, privacy: true, social: false, annoyances: true, malware: true },
    whitelist: [],
    whitelistMeta: {},
    settings: {
      showBadge: true,
      autoUpdate: true,
      blockTrackers: true,
      blockMalware: true,
      bypassWhitelisted: true
    },
    totals: { ad: 0, tracker: 0, malware: 0, elements: 0, requests: 0, pages: 0 },
    daily: {},
    activity: [],
    lists: { version: LIST_VERSION, updated: LIST_UPDATED, domainCount: 0, ruleCount: 0 }
  };

  /* ==========================================================================
     4. State
     ========================================================================== */

  const todayKey = () => new Date().toISOString().slice(0, 10);

  // structuredClone is present in Chrome, but the fallback keeps this working
  // in any environment that lacks it, including older browsers running the
  // web demo build.
  const clone = (o) => (typeof structuredClone === 'function'
    ? structuredClone(o)
    : JSON.parse(JSON.stringify(o)));

  async function getState() {
    const stored = await chrome.storage.local.get(null);
    const state = clone(DEFAULTS);
    for (const key of Object.keys(DEFAULTS)) {
      if (stored[key] === undefined) continue;
      const def = DEFAULTS[key];
      state[key] = (def && typeof def === 'object' && !Array.isArray(def))
        ? Object.assign({}, def, stored[key])
        : stored[key];
    }
    return state;
  }

  const setState = (patch) => chrome.storage.local.set(patch);

  // Blocked requests arrive in bursts, and every counter update is a
  // read-modify-write against storage. Run them one at a time so concurrent
  // increments cannot overwrite each other and silently lose counts.
  let writeChain = Promise.resolve();
  function serialise(fn) {
    const run = writeChain.then(fn, fn);
    writeChain = run.then(() => {}, () => {});
    return run;
  }

  // Per-tab counters are disposable; a service worker can be torn down at any
  // moment. The durable totals live in storage.
  const tabCounts = new Map();

  function bumpTab(tabId, kind, n = 1) {
    if (tabId == null || tabId < 0) return;
    const c = tabCounts.get(tabId) || { ad: 0, tracker: 0, malware: 0, elements: 0 };
    c[kind] = (c[kind] || 0) + n;
    tabCounts.set(tabId, c);
  }

  function tabTotal(tabId) {
    const c = tabCounts.get(tabId);
    return c ? c.ad + c.tracker + c.malware + c.elements : 0;
  }

  async function paintBadge(tabId) {
    const { enabled, settings } = await getState();
    if (!enabled || !settings.showBadge) {
      chrome.action.setBadgeText({ text: '', tabId });
      return;
    }
    const n = tabTotal(tabId);
    chrome.action.setBadgeText({ text: n ? String(n) : '', tabId });
    chrome.action.setBadgeBackgroundColor({ color: '#6D3AE8', tabId });
  }

  /* ==========================================================================
     5. Rule building
     ========================================================================== */

  // Maps a rule back to the domain and category that produced it, so a block
  // can be attributed rather than merely counted.
  let ruleIdIndex = new Map();
  let domainCategory = {};

  async function buildRules() {
    const state = await getState();
    ruleIdIndex = new Map();
    domainCategory = {};

    const rules = [];
    let id = BLOCK_ID_BASE;

    if (state.enabled) {
      for (const [key, cat] of Object.entries(HOST_LIST)) {
        if (!state.filters[key]) continue;
        if (cat.kind === 'tracker' && !state.settings.blockTrackers) continue;
        if (cat.kind === 'malware' && !state.settings.blockMalware) continue;

        for (const domain of cat.domains) {
          rules.push({
            id,
            priority: BLOCK_PRIORITY,
            action: { type: 'block' },
            condition: {
              requestDomains: [domain],
              resourceTypes: ['script', 'image', 'xmlhttprequest', 'sub_frame',
                              'media', 'font', 'stylesheet', 'ping',
                              'websocket', 'object', 'other']
            }
          });
          ruleIdIndex.set(id, { domain, category: key, kind: cat.kind });
          domainCategory[domain] = key;
          id++;
        }
      }
    }

    // A whitelisted site gets an allow rule at higher priority, which outranks
    // every blocking rule for pages originating there.
    if (state.settings.bypassWhitelisted) {
      let allowId = ALLOW_ID_BASE;
      for (const site of state.whitelist) {
        rules.push({
          id: allowId++,
          priority: ALLOW_PRIORITY,
          action: { type: 'allowAllRequests' },
          condition: {
            initiatorDomains: [site],
            resourceTypes: ['main_frame', 'sub_frame']
          }
        });
      }
    }

    // Swap the whole set in one call so there is never a partial ruleset live.
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    await chrome.declarativeNetRequest.updateDynamicRules({
      removeRuleIds: existing.map(r => r.id),
      addRules: rules
    });

    const domainCount = Object.values(HOST_LIST)
      .reduce((n, c) => n + c.domains.length, 0);

    await setState({
      lists: { version: LIST_VERSION, updated: LIST_UPDATED, domainCount, ruleCount: rules.length }
    });

    // Used by the in-app search to name which filter list caught a domain.
    DEMO.hostIndex = domainCategory;

    return rules.length;
  }

  /* ==========================================================================
     6. Accounting
     ========================================================================== */

  function recordBlock(entry) {
    return serialise(() => recordBlockNow(entry));
  }

  async function recordBlockNow({ domain, category, kind, tabId }) {
    const state = await getState();
    const day = todayKey();

    const totals = Object.assign({}, state.totals);
    totals[kind] = (totals[kind] || 0) + 1;

    const daily = Object.assign({}, state.daily);
    const d = Object.assign({ ad: 0, tracker: 0, malware: 0, elements: 0 }, daily[day]);
    d[kind] = (d[kind] || 0) + 1;
    daily[day] = d;

    // Keep a fortnight; the statistics screen shows seven days.
    const keys = Object.keys(daily).sort();
    while (keys.length > 14) delete daily[keys.shift()];

    const label = kind === 'malware' ? 'Malicious domain blocked'
      : kind === 'tracker' ? 'Tracker domain blocked'
      : 'Ad / tracker blocked';

    const activity = [{ domain, category, kind, label, at: Date.now() }, ...state.activity]
      .slice(0, ACTIVITY_CAP);

    await setState({ totals, daily, activity });
    bumpTab(tabId, kind);
    paintBadge(tabId);
  }

  /* ==========================================================================
     7. The content script
     --------------------------------------------------------------------------
     Injected rather than shipped as a separate file. It hides advertisement
     elements that the host-list cannot reach, and keeps watching for ones
     inserted after the page has loaded.
     ========================================================================== */

  function adshieldContentScript(selectors) {
    if (!selectors || !selectors.length) return;
    if (window.__adshieldRunning) return;
    window.__adshieldRunning = true;

    const HIDDEN = 'data-adshield-hidden';
    let pending = 0;
    let timer = null;

    // Counts are batched. Reporting each element separately would send one
    // message per node on ad-heavy pages, which is the overhead the
    // non-functional requirements rule out.
    const flush = () => {
      if (!pending) return;
      const count = pending;
      pending = 0;
      try {
        chrome.runtime.sendMessage({ type: 'elementsHidden', count },
          () => void chrome.runtime.lastError);
      } catch (_) { /* page unloading */ }
    };
    const schedule = () => { clearTimeout(timer); timer = setTimeout(flush, 400); };

    // display:none rather than removal. Some sites check that their ad
    // container still exists and break their layout if it has gone.
    const hide = (el) => {
      if (!el || el.nodeType !== 1 || el.hasAttribute(HIDDEN)) return false;
      el.setAttribute(HIDDEN, '1');
      el.style.setProperty('display', 'none', 'important');
      pending++;
      return true;
    };

    const sweep = (root) => {
      let n = 0;
      for (const sel of selectors) {
        let found;
        try { found = (root || document).querySelectorAll(sel); }
        catch (_) { continue; }          // one bad selector must not stop the rest
        for (const el of found) if (hide(el)) n++;
      }
      if (n) schedule();
      return n;
    };

    // Hide matches before first paint, so no advertisement flashes on screen
    // and then disappears. In CSS a single malformed selector invalidates the
    // whole rule, so each one is verified first and bad entries are dropped
    // rather than taking the rest of the list down with them.
    const valid = selectors.filter((sel) => {
      try { document.querySelector(sel); return true; }
      catch (_) { return false; }
    });
    if (valid.length) {
      const style = document.createElement('style');
      style.id = 'adshield-style';
      style.textContent = valid.join(',\n') + ' { display: none !important; }';
      (document.head || document.documentElement).appendChild(style);
    }

    sweep(document);

    new MutationObserver((mutations) => {
      let touched = 0;
      for (const m of mutations) {
        for (const node of m.addedNodes) {
          if (node.nodeType !== 1) continue;
          for (const sel of selectors) {
            try { if (node.matches(sel)) { hide(node); touched++; break; } }
            catch (_) { /* ignore */ }
          }
          if (node.children && node.children.length) touched += sweep(node);
        }
      }
      if (touched) schedule();
    }).observe(document.documentElement, { childList: true, subtree: true });

    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', () => sweep(document), { once: true });
    }
    window.addEventListener('load', () => { sweep(document); flush(); }, { once: true });
    window.addEventListener('pagehide', flush, { once: true });
  }

  async function activeSelectors(url) {
    const state = await getState();
    if (!state.enabled) return null;

    let host = '';
    try { host = new URL(url).hostname.replace(/^www\./, ''); } catch (_) { return null; }
    if (state.whitelist.some(s => host === s || host.endsWith('.' + s))) return null;

    const out = [];
    for (const [key, on] of Object.entries(state.filters)) {
      if (on && FILTER_RULES[key]) out.push(...FILTER_RULES[key]);
    }
    return out.length ? out : null;
  }

  // Apply the content-filtering rules to one element and its descendants,
  // returning how many were hidden. Same rules and same hiding behaviour as
  // the script injected into live pages; only the root differs.
  function filterWithin(root, selectors) {
    const HIDDEN = 'data-adshield-hidden';
    let n = 0;
    const hide = (el) => {
      if (!el || el.nodeType !== 1 || el.hasAttribute(HIDDEN)) return;
      el.setAttribute(HIDDEN, '1');
      el.style.setProperty('display', 'none', 'important');
      n++;
    };
    for (const sel of selectors) {
      let found;
      try { found = root.querySelectorAll(sel); }
      catch (_) { continue; }
      for (const el of found) hide(el);
    }
    return n;
  }

  activeSelectorsFor = activeSelectors;
  filterContainer = filterWithin;

  chrome.tabs.onUpdated.addListener(async (tabId, info, tab) => {
    if (info.status !== 'loading' || !tab.url) return;
    if (!/^https?:/.test(tab.url)) return;

    const selectors = await activeSelectors(tab.url);
    if (!selectors) return;

    try {
      await chrome.scripting.executeScript({
        target: { tabId, allFrames: true },
        func: adshieldContentScript,
        args: [selectors],
        injectImmediately: true
      });
    } catch (_) {
      // Restricted page, or the tab closed mid-navigation. Nothing to do.
    }
  });

  /* ==========================================================================
     8. Observation
     --------------------------------------------------------------------------
     This never blocks. It counts how many requests a page actually issued,
     which the statistics screen reports alongside the blocked figure.
     ========================================================================== */

  chrome.webRequest.onCompleted.addListener(
    (details) => {
      if (details.tabId == null || details.tabId < 0) return;
      if (details.type === 'main_frame') {
        tabCounts.set(details.tabId, { ad: 0, tracker: 0, malware: 0, elements: 0 });
      }
      serialise(async () => {
        const state = await getState();
        const totals = Object.assign({}, state.totals);
        totals.requests = (totals.requests || 0) + 1;
        if (details.type === 'main_frame') totals.pages = (totals.pages || 0) + 1;
        await setState({ totals });
      });
    },
    { urls: ['<all_urls>'] }
  );

  if (chrome.declarativeNetRequest.onRuleMatchedDebug) {
    // Fires for unpacked extensions, which is how this is loaded for
    // development and demonstration. It is what turns a silent block into a
    // countable, attributable event.
    chrome.declarativeNetRequest.onRuleMatchedDebug.addListener((info) => {
      const meta = ruleIdIndex.get(info.rule.ruleId);
      if (!meta) return;
      recordBlock({ ...meta, tabId: info.request.tabId });
    });
  }

  chrome.tabs.onRemoved.addListener((tabId) => tabCounts.delete(tabId));
  chrome.tabs.onActivated.addListener(({ tabId }) => paintBadge(tabId));

  /* ==========================================================================
     9. Messages from the interface
     ========================================================================== */

  chrome.runtime.onMessage.addListener((msg, sender, reply) => {
    (async () => {
      const state = await getState();

      switch (msg.type) {

        case 'getState': {
          const tabId = msg.tabId ?? sender.tab?.id;
          const blocked = state.totals.ad + state.totals.tracker + state.totals.malware;
          reply({
            ...state,
            catalogue: Object.fromEntries(Object.entries(HOST_LIST).map(([k, v]) => [k, {
              name: v.name,
              description: v.description,
              kind: v.kind,
              domains: v.domains.length,
              selectors: (FILTER_RULES[k] || []).length,
              list: v.domains
            }])),
            tab: tabCounts.get(tabId) || { ad: 0, tracker: 0, malware: 0, elements: 0 },
            estimates: {
              bytesSaved: blocked * AVG_BLOCKED_BYTES,
              msSaved: blocked * AVG_BLOCKED_MS
            }
          });
          break;
        }

        case 'elementsHidden': {
          const n = msg.count || 0;
          await serialise(async () => {
            const fresh = await getState();
            const day = todayKey();
            const totals = Object.assign({}, fresh.totals, {
              elements: (fresh.totals.elements || 0) + n
            });
            const daily = Object.assign({}, fresh.daily);
            const d = Object.assign({ ad: 0, tracker: 0, malware: 0, elements: 0 }, daily[day]);
            d.elements += n;
            daily[day] = d;
            await setState({ totals, daily });
          });
          bumpTab(sender.tab?.id, 'elements', n);
          paintBadge(sender.tab?.id);
          reply({ ok: true });
          break;
        }

        // Is this domain blocked, and by which list? Asked of the live rules
        // rather than a copy, so the answer always matches what the browser
        // actually does. Used by the search screen in both builds.
        case 'checkDomain': {
          const host = String(msg.host || '').trim().toLowerCase();
          const rules = await chrome.declarativeNetRequest.getDynamicRules();
          let match = null;

          for (const r of rules) {
            if (r.action.type !== 'block') continue;
            const dm = (r.condition.requestDomains || [])
              .find((x) => host === x || host.endsWith('.' + x));
            if (dm) { match = { rule: r, domain: dm }; break; }
          }

          if (!match) {
            // Distinguish "not on any list" from "listed, but that list is
            // switched off", which are very different answers for the user.
            let dormant = null;
            for (const [key, cat] of Object.entries(HOST_LIST)) {
              const dm = cat.domains.find((x) => host === x || host.endsWith('.' + x));
              if (dm) { dormant = { key, cat, domain: dm }; break; }
            }
            reply({
              blocked: false,
              listed: !!dormant,
              filterKey: dormant ? dormant.key : null,
              filterName: dormant ? dormant.cat.name : null,
              matchedDomain: dormant ? dormant.domain : null,
              reason: dormant
                ? (state.enabled ? 'That filter list is switched off.' : 'Protection is off.')
                : null,
              domainCount: Object.values(HOST_LIST).reduce((n, c) => n + c.domains.length, 0),
              activeLists: Object.values(state.filters).filter(Boolean).length
            });
            break;
          }

          const meta = ruleIdIndex.get(match.rule.id) || {};
          const cat = HOST_LIST[meta.category] || {};
          reply({
            blocked: true,
            filterKey: meta.category || null,
            filterName: cat.name || 'A filter list',
            kind: meta.kind || 'ad',
            matchedDomain: match.domain,
            exact: host === match.domain,
            ruleCount: state.lists.ruleCount
          });
          break;
        }

        // Run a list of requests past the engine and record whatever it
        // blocks, so the figures a demonstration page produces are the
        // engine's own rather than a separate tally.
        case 'simulateVisit': {
          const rules = await chrome.declarativeNetRequest.getDynamicRules();
          let blocked = 0;

          for (const host of (msg.requests || [])) {
            const hit = rules.find((r) => r.action.type === 'block' &&
              (r.condition.requestDomains || [])
                .some((x) => host === x || host.endsWith('.' + x)));
            if (!hit) continue;
            const meta = ruleIdIndex.get(hit.id);
            if (!meta) continue;
            blocked++;
            await recordBlock({ ...meta, tabId: msg.tabId ?? -1 });
          }

          await serialise(async () => {
            const fresh = await getState();
            await setState({
              totals: Object.assign({}, fresh.totals, {
                requests: (fresh.totals.requests || 0) + (msg.requests || []).length + 1,
                pages: (fresh.totals.pages || 0) + 1
              })
            });
          });

          reply({ ok: true, blocked });
          break;
        }

        case 'selectorsFor': {
          const sel = await activeSelectors(msg.url || '');
          reply({ selectors: sel || [] });
          break;
        }

        case 'setEnabled':
          await setState({ enabled: !!msg.value });
          await buildRules();
          reply({ ok: true });
          break;

        case 'setFilter':
          await setState({ filters: Object.assign({}, state.filters, { [msg.key]: !!msg.value }) });
          await buildRules();
          reply({ ok: true });
          break;

        case 'setAllFilters': {
          const next = {};
          for (const k of Object.keys(HOST_LIST)) next[k] = !!msg.value;
          await setState({ filters: next });
          await buildRules();
          reply({ ok: true });
          break;
        }

        case 'setSetting':
          await setState({ settings: Object.assign({}, state.settings, { [msg.key]: !!msg.value }) });
          await buildRules();
          reply({ ok: true });
          break;

        case 'addWhitelist': {
          const site = String(msg.site || '').trim().toLowerCase()
            .replace(/^https?:\/\//, '').replace(/^www\./, '').replace(/\/.*$/, '');
          if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(site)) {
            reply({ ok: false, error: 'That does not look like a website address.' });
            break;
          }
          if (state.whitelist.includes(site)) {
            reply({ ok: false, error: site + ' is already on the list.' });
            break;
          }
          await setState({
            whitelist: [...state.whitelist, site],
            whitelistMeta: Object.assign({}, state.whitelistMeta, { [site]: Date.now() })
          });
          await buildRules();
          reply({ ok: true, site });
          break;
        }

        case 'removeWhitelist': {
          const meta = Object.assign({}, state.whitelistMeta);
          delete meta[msg.site];
          await setState({
            whitelist: state.whitelist.filter(s => s !== msg.site),
            whitelistMeta: meta
          });
          await buildRules();
          reply({ ok: true });
          break;
        }

        case 'rebuild':
          reply({ ok: true, rules: await buildRules() });
          break;

        case 'clearStats':
          await setState({
            totals: clone(DEFAULTS.totals),
            daily: {},
            activity: []
          });
          tabCounts.clear();
          reply({ ok: true });
          break;

        default:
          reply({ ok: false, error: 'Unknown message: ' + msg.type });
      }
    })();

    return true;   // keep the channel open for the async reply
  });

  /* ==========================================================================
     10. Boot
     ========================================================================== */

  chrome.runtime.onInstalled.addListener(async () => {
    const stored = await chrome.storage.local.get('enabled');
    if (stored.enabled === undefined) await setState(clone(DEFAULTS));
    await buildRules();
  });

  chrome.runtime.onStartup.addListener(() => buildRules());

  // The worker can be revived at any point, so rebuild the in-memory index
  // that lets a block be attributed to its domain and category.
  buildRules();

  }

  /* ======================================================================
     THE INTERFACE
     ====================================================================== */

  function startInterface() {
  /* ----------------------------------------------------------------- helpers */

  const $ = (id) => document.getElementById(id);

  const esc = (v) => String(v == null ? '' : v).replace(/[&<>"']/g, (c) =>
    ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  function svg(inner, size, o) {
    o = o || {};
    return `<svg width="${size || 20}" height="${size || 20}" viewBox="0 0 24 24" fill="${o.fill || 'none'}"
      stroke="${o.stroke || 'currentColor'}" stroke-width="${o.w || 2}" stroke-linecap="round"
      stroke-linejoin="round" aria-hidden="true">${inner}</svg>`;
  }

  const I = {
    menu:    '<path d="M4 7h16M4 12h16M4 17h16"/>',
    bell:    '<path d="M18 8.5A6 6 0 0 0 6 8.5c0 7-3 8.8-3 8.8h18s-3-1.8-3-8.8"/><path d="M13.7 21a2 2 0 0 1-3.4 0"/>',
    shield:  '<path d="M12 2 4 5.4v5.6c0 5 3.4 9.5 8 10.8 4.6-1.3 8-5.8 8-10.8V5.4z"/>',
    check:   '<path d="M12 2 4 5.4v5.6c0 5 3.4 9.5 8 10.8 4.6-1.3 8-5.8 8-10.8V5.4z"/><polyline points="8.8 11.8 11.2 14.2 15.4 9.6"/>',
    target:  '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4.4"/><circle cx="12" cy="12" r="1"/>',
    down:    '<path d="M12 4v11"/><polyline points="8 11.5 12 15.5 16 11.5"/><path d="M5 20h14"/>',
    clock:   '<circle cx="12" cy="12" r="9"/><polyline points="12 7 12 12 15.2 13.8"/>',
    chart:   '<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>',
    filter:  '<path d="M3.5 5.5h17l-6.6 7.8V20l-3.8-2.2v-4.5z"/>',
    gear:    '<circle cx="12" cy="12" r="3.2"/><path d="M19.4 15a1.6 1.6 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.6 1.6 0 0 0-1.8-.3 1.6 1.6 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1A1.6 1.6 0 0 0 9 19.4a1.6 1.6 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.6 1.6 0 0 0 .3-1.8 1.6 1.6 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1A1.6 1.6 0 0 0 4.6 9a1.6 1.6 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.6 1.6 0 0 0 1.8.3H9a1.6 1.6 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.6 1.6 0 0 0 1 1.5 1.6 1.6 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.6 1.6 0 0 0-.3 1.8V9a1.6 1.6 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.6 1.6 0 0 0-1.5 1z"/>',
    home:    '<path d="M3 10.4 12 3l9 7.4"/><path d="M5.6 9.4V20a1 1 0 0 0 1 1h10.8a1 1 0 0 0 1-1V9.4"/>',
    chev:    '<polyline points="9 18 15 12 9 6"/>',
    back:    '<polyline points="15 18 9 12 15 6"/>',
    plus:    '<path d="M12 5.5v13M5.5 12h13"/>',
    x:       '<path d="M6 6l12 12M18 6L6 18"/>',
    search:  '<circle cx="11" cy="11" r="7"/><path d="M16.5 16.5 21 21"/>',
    globe:   '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a15 15 0 0 1 0 18 15 15 0 0 1 0-18"/>',
    kebab:   '<circle cx="12" cy="5" r="1.6"/><circle cx="12" cy="12" r="1.6"/><circle cx="12" cy="19" r="1.6"/>',
    refresh: '<path d="M20.5 12a8.5 8.5 0 1 1-2.6-6.1"/><polyline points="20.5 4 20.5 9 15.5 9"/>',
    block:   '<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6 18.4 18.4"/>',
    pulse:   '<path d="M2.5 12h4l2.4-7 4.6 14 2.6-7h5.4"/>',
    doc:     '<path d="M14 2H6.5a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 19.5 8"/>',
    eye:     '<path d="M2 12s3.6-6.6 10-6.6S22 12 22 12s-3.6 6.6-10 6.6S2 12 2 12z"/><circle cx="12" cy="12" r="2.6"/>',
    trash:   '<path d="M4 6.5h16"/><path d="M9.2 6.5V5a1.6 1.6 0 0 1 1.6-1.6h2.4A1.6 1.6 0 0 1 14.8 5v1.5"/><path d="M6.6 6.5l.8 13a2 2 0 0 0 2 1.9h5.2a2 2 0 0 0 2-1.9l.8-13"/>',
    help:    '<circle cx="12" cy="12" r="9"/><path d="M9.6 9.4a2.5 2.5 0 1 1 3.3 2.4c-.6.2-.9.8-.9 1.4v.4"/><path d="M12 17h.01"/>',
    star:    '<path d="M12 3.6l2.6 5.3 5.8.8-4.2 4.1 1 5.8-5.2-2.7-5.2 2.7 1-5.8L3.6 9.7l5.8-.8z"/>',
    info:    '<circle cx="12" cy="12" r="9"/><path d="M12 11v5.2M12 7.9h.01"/>',
    social:  '<circle cx="18" cy="5.5" r="2.6"/><circle cx="6" cy="12" r="2.6"/><circle cx="18" cy="18.5" r="2.6"/><path d="M8.3 10.8l7.4-4M8.3 13.2l7.4 4"/>',
    bug:     '<path d="M8 6.5a4 4 0 0 1 8 0"/><rect x="6" y="6.5" width="12" height="12" rx="6"/><path d="M2.5 11h3.5M18 11h3.5M2.5 16h3.5M18 16h3.5M4.5 6.5 7 8M19.5 6.5 17 8"/>',
    expand:  '<polyline points="14 3 21 3 21 10"/><polyline points="10 21 3 21 3 14"/><path d="M21 3l-8 8M3 21l8-8"/>'
  };

  const KIND_STYLE = {
    ad:      { bg: 'var(--red-tint)',    fg: 'var(--red)',    ico: I.block },
    tracker: { bg: 'var(--green-tint)',  fg: 'var(--green)',  ico: I.check },
    malware: { bg: 'var(--orange-tint)', fg: 'var(--orange)', ico: I.bug }
  };

  const FILTER_ICONS = {
    base:       { ico: I.doc,    bg: 'var(--purple-tint)', fg: 'var(--purple)' },
    privacy:    { ico: I.target, bg: 'var(--green-tint)',  fg: 'var(--green)' },
    social:     { ico: I.social, bg: 'var(--blue-tint)',   fg: 'var(--blue)' },
    annoyances: { ico: I.bell,   bg: 'var(--orange-tint)', fg: 'var(--orange)' },
    malware:    { ico: I.shield, bg: 'var(--purple-tint)', fg: 'var(--purple)' }
  };

  function fmtBytes(b) {
    if (!b) return '0';
    if (b < 1024 * 1024) return (b / 1024).toFixed(0);
    if (b < 1024 * 1024 * 1024) return (b / 1024 / 1024).toFixed(1);
    return (b / 1024 / 1024 / 1024).toFixed(2);
  }
  function bytesUnit(b) {
    if (!b) return 'KB';
    if (b < 1024 * 1024) return 'KB';
    if (b < 1024 * 1024 * 1024) return 'MB';
    return 'GB';
  }
  function fmtDuration(ms) {
    const s = Math.round(ms / 1000);
    if (s < 60) return s + 's';
    const m = Math.floor(s / 60);
    if (m < 60) return m + 'm ' + (s % 60) + 's';
    const h = Math.floor(m / 60);
    return h + 'h ' + (m % 60) + 'm';
  }
  function fmtTime(ts) {
    return new Date(ts).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
  }
  function dayLabel(ts) {
    const d = new Date(ts), now = new Date();
    const same = (a, b) => a.toDateString() === b.toDateString();
    const y = new Date(now); y.setDate(now.getDate() - 1);
    return same(d, now) ? 'Today' : same(d, y) ? 'Yesterday' : d.toLocaleDateString([], { day: 'numeric', month: 'short' });
  }

  /* ------------------------------------------------------------------- state */

  let S = null;                       // last state from the service worker
  const UI = {
    screen: 'home',
    from: 'home',
    param: null,
    drawer: false,
    sheet: null,
    actFilter: 'All',
    wlQuery: '',
    searchQuery: '',
    searchResult: null,
    toast: null
  };
  let toastTimer = null;

  function send(msg) {
    return new Promise((resolve) => {
      chrome.runtime.sendMessage(msg, (res) => {
        if (chrome.runtime.lastError) return resolve({ ok: false, error: chrome.runtime.lastError.message });
        resolve(res || {});
      });
    });
  }

  async function refresh() {
    const tab = await new Promise(r => chrome.tabs.query({ active: true, currentWindow: true }, t => r(t[0])));
    S = await send({ type: 'getState', tabId: tab ? tab.id : undefined });
    S.currentHost = (() => { try { return new URL(tab.url).hostname.replace(/^www\./, ''); } catch { return ''; } })();
  }

  function say(msg) {
    clearTimeout(toastTimer);
    $('toastwrap').innerHTML = `<div class="toast">${esc(msg)}</div>`;
    toastTimer = setTimeout(() => { $('toastwrap').innerHTML = ''; }, 2600);
  }

  /* ==========================================================================
     Screen: Home
     ========================================================================== */

  function scrHome() {
    const on = S.enabled;
    const t = S.totals;
    const ads = t.ad + t.elements;
    const unread = S.activity.filter(a => a.kind === 'malware').length;

    return `
    <div class="hero">
      <span class="orb a"></span><span class="orb b"></span>
      <div class="hbar">
        <button class="icobtn menu" data-a="drawer" aria-label="Menu">${svg(I.menu, 20)}</button>
        <div class="grow">
          <div class="wordmark">Ad<span>Shield</span></div>
          <div class="tagline">Secure &bull; Fast &bull; Ad-free</div>
        </div>
        <button class="icobtn" data-a="go" data-s="search" aria-label="Check a website">
          ${svg(I.search, 20)}
        </button>
        <button class="icobtn" data-a="go" data-s="activity" aria-label="Recent activity">
          ${svg(I.bell, 20)}${unread ? `<span class="nub">${unread > 9 ? '9+' : unread}</span>` : ''}
        </button>
      </div>

      <div class="shieldwrap">
        <span class="ring r1"></span><span class="ring r2"></span>
        ${svg(on ? I.check : I.shield, 108, { stroke: on ? '#A98BFF' : '#FCA5A5', w: 1.4 })}
      </div>

      <div class="status">
        <div class="line1">
          <span class="dot ${on ? '' : 'off'}"></span>
          Protection is <span class="${on ? 'on' : 'off'}">${on ? 'ON' : 'OFF'}</span>
        </div>
        <div class="line2">${on
          ? "We're blocking ads and trackers<br>to keep you safe and your browsing fast."
          : 'Ads and trackers are loading normally.<br>Turn protection on to block them.'}</div>
      </div>

      <button class="bigtoggle ${on ? '' : 'off'}" data-a="toggle" role="switch" aria-checked="${on}">
        <span class="label">${on ? 'ON' : 'OFF'}</span><span class="knob"></span>
      </button>

      <div class="herofoot"></div>
    </div>

    <div class="pad">
      <div class="sechead">
        <span class="t">${svg(I.chart, 17, { stroke: 'var(--purple)' })} Today's Overview</span>
        <button class="more" data-a="go" data-s="stats">View all ${svg(I.chev, 14, { w: 2.4 })}</button>
      </div>

      <div class="tiles">
        ${tile('p', I.check,  'var(--purple)', ads,                              'Ads Blocked')}
        ${tile('g', I.target, 'var(--green)',  t.tracker,                        'Trackers Blocked')}
        ${tile('b', I.down,   'var(--blue)',   fmtBytes(S.estimates.bytesSaved), 'Data Saved', bytesUnit(S.estimates.bytesSaved))}
        ${tile('o', I.clock,  'var(--orange)', fmtDuration(S.estimates.msSaved), 'Time Saved')}
      </div>

      <div class="promo">
        <span class="em">&#128640;</span>
        <span class="txt">Browse faster, <b>safer and without distractions.</b></span>
        <span class="go">${svg(I.chev, 16, { w: 2.4 })}</span>
      </div>

      <div class="sechead">
        <span class="t">${svg(I.pulse, 17, { stroke: 'var(--purple)' })} Recent Activity</span>
        <button class="more" data-a="go" data-s="activity">See all ${svg(I.chev, 14, { w: 2.4 })}</button>
      </div>

      <div class="card">
        ${S.activity.length
          ? S.activity.slice(0, 3).map(actRow).join('')
          : `<div class="empty"><div class="t">Nothing blocked yet</div>
             <div class="d">Browse a site with advertising and blocked domains will appear here.</div></div>`}
      </div>
    </div>`;
  }

  function tile(cls, ico, fg, n, k, unit) {
    return `<div class="tile ${cls}">
      <div class="ic">${svg(ico, 17, { stroke: fg, w: 2.1 })}</div>
      <div class="n">${esc(n)}${unit ? ` <small>${unit}</small>` : ''}</div>
      <div class="k">${esc(k)}</div>
    </div>`;
  }

  function actRow(a) {
    const s = KIND_STYLE[a.kind] || KIND_STYLE.ad;
    return `<button class="act" data-a="none">
      <span class="ic" style="background:${s.bg}">${svg(s.ico, 19, { stroke: s.fg, w: 2 })}</span>
      <span class="grow">
        <span class="dom" style="display:block">${esc(a.domain)}</span>
        <span class="kind ${a.kind}" style="display:block">${esc(a.label)}</span>
      </span>
      <span class="time">${fmtTime(a.at)}</span>
    </button>`;
  }

  /* ==========================================================================
     Screen: Filters
     ========================================================================== */

  function scrFilters() {
    const all = Object.values(S.filters).every(Boolean);
    const keys = Object.keys(S.catalogue);

    return `
    ${phead(I.filter, 'Filters', 'Manage filter lists used to block ads and trackers.', true)}
    <div class="pad top">
      <div class="card">
        <div class="row">
          <span class="ic" style="background:var(--purple-tint)">${svg(I.check, 19, { stroke: 'var(--purple)' })}</span>
          <span class="grow">
            <span class="t" style="display:block">Enable All Filters</span>
            <span class="d" style="display:block">Turn on all filter lists for maximum protection.</span>
          </span>
          ${sw(all, 'allFilters')}
        </div>
      </div>

      <div class="label">Active Filters</div>
      <div class="card">
        ${keys.map(k => {
          const c = S.catalogue[k], ic = FILTER_ICONS[k];
          return `<div class="row">
            <button class="ic" style="background:${ic.bg}" data-a="go" data-s="filterDetail" data-p="${k}">
              ${svg(ic.ico, 19, { stroke: ic.fg })}</button>
            <button class="grow" data-a="go" data-s="filterDetail" data-p="${k}">
              <span class="t" style="display:block">${esc(c.name)}</span>
              <span class="d" style="display:block">${esc(c.description)}</span>
            </button>
            ${sw(S.filters[k], 'filter', k)}
          </div>`;
        }).join('')}
      </div>

      <button class="btn primary" data-a="rebuild">${svg(I.refresh, 18)} Update All Filters</button>
      <div class="note" style="text-align:center">Last updated: ${esc(S.lists.updated)} &bull; ${S.lists.ruleCount} rules active</div>
    </div>`;
  }

  function scrFilterDetail() {
    const k = UI.param, c = S.catalogue[k];
    if (!c) return scrFilters();
    const ic = FILTER_ICONS[k];
    const on = S.filters[k];

    return `
    <div class="phead">
      <button class="kebab" data-a="back" aria-label="Back">${svg(I.back, 18, { w: 2.3 })}</button>
      <span class="ic" style="background:${ic.bg}">${svg(ic.ico, 22, { stroke: ic.fg })}</span>
      <div class="grow"><h1>${esc(c.name)}</h1><p>${esc(c.description)}</p></div>
    </div>
    <div class="pad top">
      <div class="card">
        <div class="row">
          <span class="ic" style="background:${on ? 'var(--green-tint)' : 'var(--line-2)'}">
            ${svg(I.check, 19, { stroke: on ? 'var(--green)' : 'var(--faint)' })}</span>
          <span class="grow">
            <span class="t" style="display:block">Status</span>
            <span class="d" style="display:block">${on ? 'Filter is active' : 'Filter is off'}</span>
          </span>
          ${sw(on, 'filter', k, 'green')}
        </div>
        <div class="row">
          <span class="ic" style="background:var(--purple-tint)">${svg(I.doc, 19, { stroke: 'var(--purple)' })}</span>
          <span class="grow">
            <span class="t" style="display:block">Rules</span>
            <span class="d" style="display:block">${c.domains} domains &bull; ${c.selectors} page selectors</span>
          </span>
        </div>
        <div class="row">
          <span class="ic" style="background:var(--blue-tint)">${svg(I.clock, 19, { stroke: 'var(--blue)' })}</span>
          <span class="grow">
            <span class="t" style="display:block">Last Updated</span>
            <span class="d" style="display:block">${esc(S.lists.updated)}</span>
          </span>
        </div>
      </div>

      <div class="card pad">
        <div class="label" style="margin-bottom:8px">${svg(I.info, 14, { stroke: 'var(--muted)' })} Description</div>
        <div style="font-size:13.5px;line-height:1.6;color:var(--muted)">
          ${esc(c.description)} It works in two stages: requests to any of its ${c.domains} listed
          domains are cancelled before leaving the browser, and ${c.selectors} page selectors remove
          matching elements that a site serves from its own domain.
        </div>
      </div>

      <button class="btn ${on ? 'danger' : 'primary'}" data-a="filterToggle" data-p="${k}">
        ${svg(on ? I.block : I.check, 18)} ${on ? 'Disable Filter' : 'Enable Filter'}
      </button>
    </div>`;
  }

  /* ==========================================================================
     Screen: Whitelist
     ========================================================================== */

  function scrWhitelist() {
    const q = UI.wlQuery.trim().toLowerCase();
    const list = S.whitelist.filter(s => !q || s.includes(q));

    return `
    ${phead(I.check, 'Whitelist', "Websites you trust and don't want to block.", true)}
    <div class="pad top">
      <div class="search">${svg(I.search, 17)}
        <input id="wlq" type="text" value="${esc(UI.wlQuery)}" placeholder="Search website..." aria-label="Search whitelist">
      </div>

      ${list.length ? `<div class="card">${list.map(site => {
        const added = S.whitelistMeta[site];
        return `<div class="row">
          <span class="ic" style="background:var(--blue-tint)">${svg(I.globe, 19, { stroke: 'var(--blue)' })}</span>
          <span class="grow">
            <span class="t" style="display:block">${esc(site)}</span>
            <span class="d" style="display:block">Added ${added
              ? new Date(added).toLocaleDateString([], { day: 'numeric', month: 'short', year: 'numeric' })
              : 'earlier'}</span>
          </span>
          <button class="btn small danger" data-a="unwhitelist" data-p="${esc(site)}">Remove</button>
        </div>`;
      }).join('')}</div>`
      : `<div class="card"><div class="empty">
          <div class="t">${S.whitelist.length ? 'No match' : 'No whitelisted sites'}</div>
          <div class="d">${S.whitelist.length
            ? 'No site on your list matches that search.'
            : 'Add a site here and AdShield will leave all of its content alone.'}</div>
        </div></div>`}

      <button class="btn primary" data-a="sheet" data-p="addSite">${svg(I.plus, 18)} Add Website</button>
      ${S.currentHost && !S.whitelist.includes(S.currentHost)
        ? `<button class="btn ghost" data-a="whitelistCurrent">${svg(I.globe, 18)} Add this site (${esc(S.currentHost)})</button>`
        : ''}
    </div>`;
  }

  /* ==========================================================================
     Screen: Statistics
     ========================================================================== */

  function scrStats() {
    const days = [];
    for (let i = 6; i >= 0; i--) {
      const d = new Date(); d.setDate(d.getDate() - i);
      const key = d.toISOString().slice(0, 10);
      const v = S.daily[key] || { ad: 0, tracker: 0, malware: 0, elements: 0 };
      days.push({ key, label: d.toLocaleDateString([], { weekday: 'short' }).slice(0, 3), ...v });
    }

    const t = S.totals;
    const weekAds = days.reduce((n, d) => n + d.ad + d.elements, 0);
    const weekTrk = days.reduce((n, d) => n + d.tracker, 0);
    const weekAll = weekAds + weekTrk + days.reduce((n, d) => n + d.malware, 0);

    return `
    ${phead(I.chart, 'Statistics', 'Track how AdShield protects you every day.', true)}
    <div class="pad top">
      <div class="chips"><button class="chip on">This Week</button></div>

      <div class="chart">
        <div class="legend">
          <span><i style="background:#34D399"></i>Ads Blocked</span>
          <span><i style="background:#A98BFF"></i>Trackers Blocked</span>
          <span><i style="background:#60A5FA"></i>Data Saved</span>
        </div>
        ${sparkChart(days)}
        <div class="days">${days.map(d => `<span>${d.label}</span>`).join('')}</div>
      </div>

      <div class="statgrid">
        <div class="statbox p"><div class="n">${weekAds}</div><div class="k">Ads Blocked</div></div>
        <div class="statbox g"><div class="n">${weekTrk}</div><div class="k">Trackers Blocked</div></div>
        <div class="statbox b"><div class="n">${fmtBytes(S.estimates.bytesSaved)} <span style="font-size:13px">${bytesUnit(S.estimates.bytesSaved)}</span></div><div class="k">Data Saved (est.)</div></div>
        <div class="statbox o"><div class="n">${fmtDuration(S.estimates.msSaved)}</div><div class="k">Time Saved (est.)</div></div>
      </div>

      <div class="card">
        <div class="row">
          <span class="grow">
            <span class="t" style="display:block">Total Requests Processed</span>
            <span class="d" style="display:block">All requests analysed and filtered</span>
            <span style="display:block;font-size:24px;font-weight:700;letter-spacing:-.03em;margin-top:6px">${t.requests.toLocaleString()}</span>
          </span>
          <span class="ic" style="background:var(--purple-tint);width:44px;height:44px;border-radius:50%">
            ${svg(I.pulse, 20, { stroke: 'var(--purple)' })}</span>
        </div>
        <div class="row"><span class="grow"><span class="t" style="display:block">Pages protected</span></span>
          <span class="pill p">${t.pages.toLocaleString()}</span></div>
        <div class="row"><span class="grow"><span class="t" style="display:block">Page elements hidden</span></span>
          <span class="pill p">${t.elements.toLocaleString()}</span></div>
        <div class="row"><span class="grow"><span class="t" style="display:block">Malicious domains blocked</span></span>
          <span class="pill p">${t.malware.toLocaleString()}</span></div>
      </div>

      <div class="note">
        Blocked counts and request totals are measured. Data saved and time saved are estimates,
        calculated from an average size of 55&nbsp;KB and 120&nbsp;ms per blocked request, because
        a request that was never sent cannot be weighed.
      </div>

      <button class="btn ghost" data-a="clearStats">${svg(I.trash, 18)} Reset statistics</button>
    </div>`;
  }

  // A small inline line chart. Drawn rather than pulled from a library, since
  // Manifest V3 forbids loading remote code.
  function sparkChart(days) {
    const W = 330, H = 108, P = 6;
    const series = [
      { key: d => d.ad + d.elements, colour: '#34D399' },
      { key: d => d.tracker,         colour: '#A98BFF' },
      { key: d => d.malware,         colour: '#60A5FA' }
    ];
    const max = Math.max(1, ...days.flatMap(d => series.map(s => s.key(d))));
    const x = (i) => P + (i * (W - P * 2)) / (days.length - 1);
    const y = (v) => H - P - (v / max) * (H - P * 2);

    const grid = [0, .25, .5, .75, 1].map(f =>
      `<line x1="0" y1="${P + f * (H - P * 2)}" x2="${W}" y2="${P + f * (H - P * 2)}"
        stroke="rgba(255,255,255,.07)" stroke-width="1"/>`).join('');

    const lines = series.map(s => {
      const pts = days.map((d, i) => `${x(i)},${y(s.key(d))}`).join(' ');
      const dots = days.map((d, i) =>
        `<circle cx="${x(i)}" cy="${y(s.key(d))}" r="3" fill="${s.colour}"/>`).join('');
      return `<polyline points="${pts}" fill="none" stroke="${s.colour}" stroke-width="2"
        stroke-linecap="round" stroke-linejoin="round"/>${dots}`;
    }).join('');

    return `<svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}" aria-label="Seven day blocking history">
      ${grid}${lines}</svg>`;
  }

  /* ==========================================================================
     Screen: Settings
     ========================================================================== */

  function scrSettings() {
    const s = S.settings;
    return `
    ${phead(I.gear, 'Settings', 'Customize AdShield to fit your needs.', true)}
    <div class="pad top cols">

      <div class="label">General</div>
      <div class="card">
        ${setRow(I.check, 'var(--green-tint)', 'var(--green)', 'Enable Protection', 'Block ads and trackers', S.enabled, 'toggle')}
        ${setRow(I.eye, 'var(--blue-tint)', 'var(--blue)', 'Show Badge Count', 'Show blocked count on the toolbar icon', s.showBadge, 'setting', 'showBadge')}
        ${setRow(I.refresh, 'var(--green-tint)', 'var(--green)', 'Update Filters Automatically', 'Rebuild rules when the browser starts', s.autoUpdate, 'setting', 'autoUpdate')}
      </div>

      <div class="label">Privacy</div>
      <div class="card">
        ${setRow(I.target, 'var(--green-tint)', 'var(--green)', 'Block Tracking Scripts', 'Prevent tracking and analytics scripts', s.blockTrackers, 'setting', 'blockTrackers')}
        ${setRow(I.shield, 'var(--purple-tint)', 'var(--purple)', 'Block Phishing &amp; Malware', 'Protect against dangerous websites', s.blockMalware, 'setting', 'blockMalware')}
        ${setRow(I.globe, 'var(--blue-tint)', 'var(--blue)', 'Whitelisted Site Bypass', 'Allow whitelisted sites always', s.bypassWhitelisted, 'setting', 'bypassWhitelisted')}
      </div>

      <div class="label">Advanced</div>
      <div class="card">
        <button class="row" data-a="rebuild">
          <span class="ic" style="background:var(--purple-tint)">${svg(I.refresh, 19, { stroke: 'var(--purple)' })}</span>
          <span class="grow"><span class="t" style="display:block">Rebuild Blocking Rules</span>
            <span class="d" style="display:block">Reapply the host-list to the browser</span></span>
          <span class="chev">${svg(I.chev, 17, { w: 2.2 })}</span>
        </button>
        <button class="row" data-a="clearStats">
          <span class="ic" style="background:var(--red-tint)">${svg(I.trash, 19, { stroke: 'var(--red)' })}</span>
          <span class="grow"><span class="t" style="display:block;color:var(--red)">Clear Statistics</span>
            <span class="d" style="display:block">Reset all counters and activity</span></span>
          <span class="chev">${svg(I.chev, 17, { w: 2.2 })}</span>
        </button>
        <button class="row" data-a="go" data-s="about">
          <span class="ic" style="background:var(--line-2)">${svg(I.info, 19, { stroke: 'var(--muted)' })}</span>
          <span class="grow"><span class="t" style="display:block">About AdShield</span>
            <span class="d" style="display:block">Version 1.0.0</span></span>
          <span class="chev">${svg(I.chev, 17, { w: 2.2 })}</span>
        </button>
      </div>
    </div>`;
  }

  function setRow(ico, bg, fg, title, desc, on, action, key) {
    return `<div class="row">
      <span class="ic" style="background:${bg}">${svg(ico, 19, { stroke: fg })}</span>
      <span class="grow">
        <span class="t" style="display:block">${title}</span>
        <span class="d" style="display:block">${desc}</span>
      </span>
      ${sw(on, action, key)}
    </div>`;
  }

  /* ==========================================================================
     Screens: Activity, About
     ========================================================================== */

  function scrActivity() {
    const f = UI.actFilter;
    const list = S.activity.filter(a =>
      f === 'All' ? true :
      f === 'Ads' ? a.kind === 'ad' :
      f === 'Trackers' ? a.kind === 'tracker' :
      a.kind === 'malware');

    const groups = [];
    for (const a of list) {
      const label = dayLabel(a.at);
      let g = groups.find(x => x.label === label);
      if (!g) groups.push(g = { label, items: [] });
      g.items.push(a);
    }

    return `
    <div class="phead">
      <button class="kebab" data-a="back" aria-label="Back">${svg(I.back, 18, { w: 2.3 })}</button>
      <span class="ic">${svg(I.pulse, 22, { stroke: '#A98BFF' })}</span>
      <div class="grow"><h1>Recent Activity</h1><p>Review the latest blocked ads and trackers.</p></div>
    </div>
    <div class="pad top">
      <div class="chips">
        ${['All', 'Ads', 'Trackers', 'Malware'].map(l =>
          `<button class="chip ${f === l ? 'on' : ''}" data-a="actFilter" data-p="${l}">${l}</button>`).join('')}
      </div>
      ${groups.length ? groups.map(g => `
        <div class="label">${esc(g.label)}</div>
        <div class="card">${g.items.map(actRow).join('')}</div>`).join('')
        : `<div class="card"><div class="empty">
            <div class="t">Nothing here yet</div>
            <div class="d">${S.activity.length
              ? 'No blocked items match that filter.'
              : 'Blocked domains appear here as you browse.'}</div></div></div>`}
    </div>`;
  }

  function scrAbout() {
    const t = S.totals;
    return `
    <div class="phead">
      <button class="kebab" data-a="back" aria-label="Back">${svg(I.back, 18, { w: 2.3 })}</button>
      <span class="ic">${svg(I.check, 22, { stroke: '#A98BFF' })}</span>
      <div class="grow"><h1>About AdShield</h1><p>Version 1.0.0</p></div>
    </div>
    <div class="pad top">
      <div class="card"><dl class="kv">
        <div><dt>Version</dt><dd>1.0.0</dd></div>
        <div><dt>Filter lists</dt><dd>${Object.keys(S.catalogue).length}</dd></div>
        <div><dt>Domains in host-list</dt><dd>${S.lists.domainCount}</dd></div>
        <div><dt>Blocking rules active</dt><dd>${S.lists.ruleCount}</dd></div>
        <div><dt>List version</dt><dd>${esc(S.lists.version)} &bull; ${esc(S.lists.updated)}</dd></div>
        <div><dt>Requests processed</dt><dd>${t.requests.toLocaleString()}</dd></div>
      </dl></div>
      <div class="card pad">
        <div class="label" style="margin-bottom:8px">How it works</div>
        <div style="font-size:13px;line-height:1.65;color:var(--muted)">
          Two stages. Requests to any domain on the host-list are cancelled by the browser
          before they leave your machine, using declarativeNetRequest. Advertisements a site
          serves from its own domain make no such request, so a second stage removes them from
          the page itself and keeps watching for ones inserted later.
        </div>
      </div>
      <div class="note">
        Nothing is sent anywhere. There is no account, no server, and no browsing history
        leaves this browser. Counters live in local extension storage.
      </div>
    </div>`;
  }


  /* ========================================================================
     Screen: Check a website
     ------------------------------------------------------------------------
     Works in both builds. The verdict comes from the engine's live rules by
     message, never from a second copy of the list, so what this screen says
     is what the browser actually does.

       On a block list   the verdict names the filter and the matched domain.
                         The site is not opened.
       A demo domain     a page is drawn carrying real advertising markup and
                         the real filtering pass runs over it.
       Anything else     the site is opened, in a new tab.
     ======================================================================== */

  const DEMO_HOSTS = {
    'dailynews.example':  'news',
    'sportsdesk.example': 'news',
    'techblog.example':   'blog',
    'shopnow.example':    'shopping',
    'freemovies.example': 'streaming'
  };

  // Third-party requests a page of each kind typically issues. Which of them
  // are blocked is decided by the engine, not by this table.
  const DEMO_PROFILES = {
    news:      ['doubleclick.net', 'googlesyndication.com', 'google-analytics.com',
                'taboola.com', 'adnxs.com', 'criteo.com', 'scorecardresearch.com',
                'chartbeat.com', 'pubmatic.com'],
    shopping:  ['criteo.com', 'connect.facebook.net', 'bluekai.com', 'adroll.com',
                'googletagmanager.com', 'amazon-adsystem.com', 'hotjar.com'],
    blog:      ['google-analytics.com', 'doubleclick.net', 'media.net',
                'outbrain.com', 'hotjar.com'],
    streaming: ['popads.net', 'propellerads.com', 'exoclick.com', 'adsterra.com',
                'doubleclick.net', 'juicyads.com']
  };

  // Same domain always draws the same page, so a demonstration repeats.
  function hashOf(str) {
    let h = 0;
    for (let i = 0; i < str.length; i++) h = (h * 31 + str.charCodeAt(i)) >>> 0;
    return h;
  }

  function cleanHost(raw) {
    return String(raw || '').trim().toLowerCase()
      .replace(/^https?:\/\//, '').replace(/^www\./, '').replace(/\/.*$/, '');
  }

  const MOCK_ADS = [
    { cls: 'adslot advertisement',  label: 'Leaderboard banner' },
    { cls: 'adslot ad-banner',      label: 'In-article banner' },
    { cls: 'adslot ads', id: 'div-gpt-ad-1234567', label: 'Publisher tag slot' },
    { cls: 'adslot sponsored-post', label: 'Sponsored content' },
    { cls: 'adslot taboola',        label: 'Recommended for you' },
    { cls: 'adslot tall banner-ad', label: 'Sidebar skyscraper' }
  ];

  function mockPageHtml(host, adCount) {
    const name = host.split('.')[0].replace(/^./, (c) => c.toUpperCase());
    const ads = MOCK_ADS.slice(0, adCount).map((a) =>
      `<div class="${a.cls}"${a.id ? ` id="${a.id}"` : ''}>
         <span class="tag">ADVERTISEMENT</span>${a.label}</div>`);
    return `<div class="mock">
      <div class="top"><div class="brand">${esc(name)}</div>
        <div class="nav">Home &bull; Latest &bull; Opinion &bull; Contact</div></div>
      <div class="body">
        ${ads[0] || ''}
        <h4>How the modern web pays for itself</h4>
        <div class="by">Staff writer &bull; ${new Date().toLocaleDateString()}</div>
        <div class="photo">Article photograph</div>
        <p>Most of what you read online is funded by advertising. That works until
          a page loads dozens of scripts from companies you have never heard of.</p>
        ${ads[1] || ''}
        <p>Every advertisement is a request, and every request is time and
          bandwidth spent before the words you came for arrive.</p>
        ${ads[2] || ''}
        <p>Requests to known advertising servers are cancelled before they leave
          the browser. Advertisements a site serves from its own domain make no
          such request, so those are removed from the page itself.</p>
        ${ads[3] || ''}
        ${ads[4] || ''}
        ${ads[5] || ''}
      </div></div>`;
  }

  /* --------------------------------------------------------------- screen */

  // Every domain on every list, with the list it belongs to. Shown beneath
  // the search box and narrowed as the user types.
  function allBlockedDomains() {
    const out = [];
    for (const [key, cat] of Object.entries(S.catalogue || {})) {
      for (const dm of (cat.list || [])) {
        out.push({ domain: dm, key, name: cat.name, kind: cat.kind, on: !!S.filters[key] });
      }
    }
    return out.sort((a, b) => a.domain.localeCompare(b.domain));
  }

  function scrSearch() {
    const r = UI.searchResult;
    const q = UI.searchQuery.trim().toLowerCase();
    const all = allBlockedDomains();
    const matches = q ? all.filter((d) => d.domain.includes(q)) : all;
    const active = all.filter((d) => d.on).length;

    return `
    <div class="phead">
      <button class="kebab" data-a="back" aria-label="Back">${svg(I.back, 18, { w: 2.3 })}</button>
      <span class="ic">${svg(I.search, 22, { stroke: '#A98BFF' })}</span>
      <div class="grow"><h1>Check a website</h1>
        <p>See whether AdShield would block it.</p></div>
    </div>

    <div class="pad top">
      <div class="srchbar">
        <div class="srchbox">${svg(I.search, 17)}
          <input id="srch" type="text" value="${esc(UI.searchQuery)}"
            placeholder="Enter a website address" autocomplete="off" spellcheck="false">
          ${q ? `<button data-a="clearSearch" aria-label="Clear">${svg(I.x, 16, { w: 2.2 })}</button>` : ''}
        </div>
        <button class="srchgo" data-a="doSearch">Check</button>
      </div>

      ${r ? renderSearchResult(r) : ''}

      <div class="sechead">
        <span class="t">${svg(I.block, 16, { stroke: 'var(--red)' })} Blocked websites</span>
        <span class="pill gr">${active} of ${all.length} active</span>
      </div>

      ${matches.length ? `<div class="card">
        ${matches.slice(0, 60).map((d) => `
          <button class="row" data-a="searchSite" data-p="${esc(d.domain)}">
            <span class="ic" style="background:${d.on ? 'var(--red-tint)' : 'var(--line-2)'}">
              ${svg(d.on ? I.block : I.shield, 18,
                { stroke: d.on ? 'var(--red)' : 'var(--faint)' })}</span>
            <span class="grow">
              <span class="t" style="display:block">${esc(d.domain)}</span>
              <span class="d" style="display:block">${esc(d.name)}${d.on ? '' : ' &bull; list is off'}</span>
            </span>
            <span class="pill ${d.on ? 'p' : 'gr'}">${d.on ? 'Blocked' : 'Allowed'}</span>
          </button>`).join('')}
        ${matches.length > 60
          ? `<div class="row"><span class="grow"><span class="d" style="display:block">
             and ${matches.length - 60} more. Keep typing to narrow it down.</span></span></div>`
          : ''}
      </div>`
      : `<div class="card"><div class="empty">
          <div class="t">Not on any block list</div>
          <div class="d">No blocked domain contains "${esc(q)}". Press Check to
            look it up properly and open it if it is safe.</div>
        </div></div>`}
    </div>`;
  }

  function renderSearchResult(r) {
    if (r.kind === 'blocked') {
      return `
        <div class="verdict stop">
          <span class="ic">${svg(I.block, 34, { stroke: '#FCA5A5', w: 2 })}</span>
          <span class="head">Blocked</span>
          <span class="dom">${esc(r.host)}</span>
          <span class="body">This domain is on your host-list, so requests to it are
            cancelled before they leave the browser. The site was not opened.</span>
        </div>
        <div class="card"><dl class="kv">
          <div><dt>Caught by</dt><dd>${esc(r.filterName)}</dd></div>
          <div><dt>Category</dt><dd>${esc(r.category)}</dd></div>
          <div><dt>Matched</dt><dd>${esc(r.matched)}</dd></div>
          <div><dt>Rules live</dt><dd>${r.ruleCount}</dd></div>
        </dl></div>
        <button class="btn ghost" data-a="whitelistFromSearch" data-p="${esc(r.host)}">
          ${svg(I.globe, 18)} Allow this site anyway</button>`;
    }

    if (r.kind === 'dormant') {
      return `
        <div class="verdict warn">
          <span class="ic">${svg(I.shield, 34, { stroke: '#FCD34D', w: 2 })}</span>
          <span class="head">Listed, but not blocked</span>
          <span class="dom">${esc(r.host)}</span>
          <span class="body">${esc(r.host)} is on the ${esc(r.filterName)}, but
            ${esc(r.reason)} It would load normally right now.</span>
        </div>
        <button class="btn primary" data-a="go" data-s="filters">
          ${svg(I.filter, 18)} Open Filters</button>`;
    }

    if (r.kind === 'demo') {
      const on = S.enabled && !S.whitelist.includes(r.host);
      return `
        <div class="verdict ${on ? 'safe' : 'warn'}">
          <span class="ic">${svg(on ? I.check : I.shield, 34,
            { stroke: on ? '#6EE7A8' : '#FCD34D', w: 2 })}</span>
          <span class="head">${on ? 'Page filtered' : 'Not filtered'}</span>
          <span class="dom">${esc(r.host)}</span>
          <span class="body">${on
            ? `${r.blocked} request${r.blocked === 1 ? '' : 's'} to advertising and
               tracking domains cancelled, and ${r.hidden} advertisement
               element${r.hidden === 1 ? '' : 's'} removed from the page below.`
            : 'Protection is off for this site, so every advertisement below loaded '
              + 'normally. Switch it on and check again.'}</span>
        </div>
        <div class="label">The page</div>
        <div id="mockwrap">${r.html}</div>
        <div class="note">This page is drawn by AdShield for the demonstration, but its
          advertisement elements carry the same class names and ids real ad networks
          use, and the filtering that hides them is the engine itself.</div>`;
    }

    if (r.kind === 'opened') {
      return `
        <div class="verdict safe">
          <span class="ic">${svg(I.check, 34, { stroke: '#6EE7A8', w: 2 })}</span>
          <span class="head">Not blocked</span>
          <span class="dom">${esc(r.host)}</span>
          <span class="body">This domain is not on any of your block lists, so
            AdShield had no reason to stop it. The site has been opened in a new tab.</span>
        </div>
        <div class="card"><dl class="kv">
          <div><dt>Checked against</dt><dd>${r.domainCount} domains</dd></div>
          <div><dt>Filter lists active</dt><dd>${r.activeLists}</dd></div>
          <div><dt>Result</dt><dd>No match</dd></div>
        </dl></div>
        <button class="btn ghost" data-a="openSite" data-p="${esc(r.host)}">
          ${svg(I.globe, 18)} Open ${esc(r.host)} again</button>`;
    }

    return `<div class="card"><div class="empty">
      <div class="t">That is not a website address</div>
      <div class="d">Try something like doubleclick.net or wikipedia.org.</div>
    </div></div>`;
  }

  /* ------------------------------------------------------------ searching */

  function openSite(host) {
    const url = 'https://' + host + '/';
    if (IS_EXTENSION && chrome.tabs && chrome.tabs.create) {
      chrome.tabs.create({ url });
    } else {
      window.open(url, '_blank', 'noopener');
    }
  }

  async function runSearch(raw) {
    const host = cleanHost(raw);
    UI.searchQuery = host;

    if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host)) {
      UI.searchResult = { kind: 'invalid' };
      render();
      return;
    }

    const v = await send({ type: 'checkDomain', host });

    if (v.blocked) {
      UI.searchResult = {
        kind: 'blocked',
        host,
        filterName: v.filterName,
        category: String(v.kind || 'ad').replace(/^./, (c) => c.toUpperCase()),
        matched: v.exact ? 'Exact domain' : 'Subdomain of ' + v.matchedDomain,
        ruleCount: v.ruleCount
      };
      render();
      say(host + ' is blocked.');
      return;
    }

    if (v.listed) {
      UI.searchResult = {
        kind: 'dormant', host, filterName: v.filterName, reason: v.reason
      };
      render();
      say(host + ' is listed but not being blocked.');
      return;
    }

    if (DEMO_HOSTS[host]) {
      await runDemoVisit(host);
      return;
    }

    UI.searchResult = {
      kind: 'opened', host,
      domainCount: v.domainCount, activeLists: v.activeLists
    };
    render();
    say('Not on any block list. Opening ' + host + '.');
    openSite(host);
  }

  async function runDemoVisit(host) {
    const requests = DEMO_PROFILES[DEMO_HOSTS[host]] || [];

    // The engine evaluates and records these, so the figures shown are its own.
    const res = await send({ type: 'simulateVisit', host, requests });
    const blocked = res.blocked || 0;

    const adCount = 2 + (hashOf(host) % 4);
    UI.searchResult = { kind: 'demo', host, blocked, hidden: 0, html: mockPageHtml(host, adCount) };
    await refresh();
    render();

    // Now run the real content-filtering pass over the page just drawn.
    const wrap = document.getElementById('mockwrap');
    let hidden = 0;
    if (wrap) {
      const selectors = await activeSelectorsFor
        ? await activeSelectorsFor('https://' + host + '/')
        : null;
      if (selectors && selectors.length && filterContainer) {
        hidden = filterContainer(wrap, selectors);
      } else {
        // Extension build: the engine lives in the worker, so ask it for the
        // active selectors and apply them here with the same rules.
        const reply = await send({ type: 'selectorsFor', url: 'https://' + host + '/' });
        if (reply && reply.selectors && reply.selectors.length) {
          hidden = applySelectors(wrap, reply.selectors);
        }
      }
      if (hidden) await send({ type: 'elementsHidden', count: hidden });
    }

    UI.searchResult.hidden = hidden;
    UI.searchResult.html = wrap ? wrap.innerHTML : UI.searchResult.html;
    await refresh();
    render();
  }

  // Same hiding behaviour as the engine's injected script, applied to one
  // container. Used when the engine is in a worker and cannot reach this DOM.
  function applySelectors(root, selectors) {
    const HIDDEN = 'data-adshield-hidden';
    let n = 0;
    for (const sel of selectors) {
      let found;
      try { found = root.querySelectorAll(sel); }
      catch (_) { continue; }
      for (const el of found) {
        if (el.hasAttribute(HIDDEN)) continue;
        el.setAttribute(HIDDEN, '1');
        el.style.setProperty('display', 'none', 'important');
        n++;
      }
    }
    return n;
  }

  /* ==========================================================================
     Shared pieces
     ========================================================================== */

  function phead(ico, title, sub, kebab) {
    return `<div class="phead">
      <span class="ic">${svg(ico, 22, { stroke: '#A98BFF' })}</span>
      <div class="grow"><h1>${esc(title)}</h1><p>${sub}</p></div>
      ${kebab ? `<button class="kebab menu" data-a="drawer" aria-label="Menu">${svg(I.kebab, 18)}</button>` : ''}
    </div>`;
  }

  function sw(on, action, key, tone) {
    return `<button class="sw ${tone || ''}" role="switch" aria-checked="${!!on}"
      data-a="${action}" ${key ? `data-p="${key}"` : ''}><span></span></button>`;
  }

  /* ==========================================================================
     Drawer and sheets
     ========================================================================== */

  const NAV = [
    { key: 'home',      label: 'Home',       icon: I.home },
    { key: 'filters',   label: 'Filters',    icon: I.filter },
    { key: 'whitelist', label: 'Whitelist',  icon: I.check },
    { key: 'stats',     label: 'Stats',      icon: I.chart },
    { key: 'settings',  label: 'Settings',   icon: I.gear }
  ];

  const DRAWER_ITEMS = [
    { key: 'home',      label: 'Home',       icon: I.home },
    { key: 'filters',   label: 'Filters',    icon: I.filter },
    { key: 'whitelist', label: 'Whitelist',  icon: I.check },
    { key: 'stats',     label: 'Statistics', icon: I.chart },
    { key: 'settings',  label: 'Settings',   icon: I.gear },
    { key: 'activity',  label: 'Recent Activity', icon: I.pulse },
    { key: 'about',     label: 'About',      icon: I.info }
  ];

  function drawerHtml() {
    const on = S.enabled;
    return `<div class="scrim" data-a="closeDrawer">
      <div class="drawer" data-stop="1">
        <div class="top">
          <span class="logo">${svg(I.check, 21, { stroke: '#fff' })}</span>
          <span class="grow"><span class="nm" style="display:block">AdShield</span>
            <span class="vs" style="display:block">Version 1.0.0</span></span>
          <button class="kebab" style="background:rgba(255,255,255,.1);width:30px;height:30px;border-radius:9px"
            data-a="closeDrawer" aria-label="Close">${svg(I.x, 15)}</button>
        </div>
        ${DRAWER_ITEMS.map(d => `<button class="item ${UI.screen === d.key ? 'on' : ''}"
          data-a="go" data-s="${d.key}">${svg(d.icon, 18, { w: 1.9 })} ${d.label}</button>`).join('')}
        <div class="spacer"></div>
        <div class="statuscard ${on ? '' : 'off'}">
          ${svg(on ? I.check : I.shield, 22, { stroke: on ? '#34D399' : '#FCA5A5' })}
          <span><span class="t" style="display:block">Protection is ${on ? 'ON' : 'OFF'}</span>
            <span class="d" style="display:block">${on ? "We're keeping you safe" : 'Nothing is being blocked'}</span></span>
          ${sw(on, 'toggle', null, 'green')}
        </div>
      </div>
    </div>`;
  }

  function sheetHtml() {
    if (UI.sheet !== 'addSite') return '';
    return `<div class="sheetwrap" data-a="closeSheet">
      <div class="sheet" data-stop="1">
        <span class="grab"></span>
        <div style="display:flex;gap:13px;align-items:center">
          <span class="ic" style="width:46px;height:46px;border-radius:15px;background:var(--purple-tint);display:grid;place-items:center">
            ${svg(I.plus, 22, { stroke: 'var(--purple)' })}</span>
          <span><h2>Add Website</h2>
            <span class="sub" style="display:block">Add a website to your whitelist to allow all its content.</span></span>
        </div>
        <div class="field">
          <label for="newSite">Website Address</label>
          <input id="newSite" type="text" placeholder="e.g. example.com"
            value="${esc(S.currentHost || '')}" autocomplete="off">
        </div>
        <div>
          <div class="label" style="margin-bottom:10px">How it works</div>
          <div class="bullets">
            <div>${svg(I.check, 16, { stroke: 'var(--purple)' })}<span>AdShield won't block any content from this website.</span></div>
            <div>${svg(I.check, 16, { stroke: 'var(--purple)' })}<span>All ads, trackers and scripts will be allowed.</span></div>
            <div>${svg(I.check, 16, { stroke: 'var(--purple)' })}<span>You can remove it anytime from your whitelist.</span></div>
          </div>
        </div>
        <button class="btn primary" data-a="addSite">Add to Whitelist</button>
        <button class="btn ghost" data-a="closeSheet">Cancel</button>
      </div>
    </div>`;
  }

  /* ==========================================================================
     Render
     ========================================================================== */

  const SCREENS = {
    home: scrHome, filters: scrFilters, whitelist: scrWhitelist,
    stats: scrStats, settings: scrSettings,
    activity: scrActivity, about: scrAbout, filterDetail: scrFilterDetail,
    search: scrSearch
  };

  const MAIN = ['home', 'filters', 'whitelist', 'stats', 'settings'];

  function render() {
    if (!S) return;

    const active = document.activeElement;
    const fid = active && active.tagName === 'INPUT' ? active.id : null;
    const caret = fid ? active.selectionStart : null;
    const top = $('view').scrollTop;

    $('view').innerHTML = (SCREENS[UI.screen] || scrHome)();

    $('nav').innerHTML = NAV.map(n => `
      <button class="${UI.screen === n.key ? 'on' : ''}" data-a="go" data-s="${n.key}">
        ${svg(n.icon, 20, { w: UI.screen === n.key ? 2.1 : 1.8 })}<span>${n.label}</span>
      </button>`).join('');

    $('overlay').innerHTML = (UI.drawer ? drawerHtml() : '') + sheetHtml();

    if (fid) {
      const el = $(fid);
      if (el) { el.focus(); try { el.setSelectionRange(caret, caret); } catch (_) {} }
      $('view').scrollTop = top;
    }
  }

  /* ==========================================================================
     Actions
     ========================================================================== */

  const A = {
    go: async (el) => {
      const s = el.dataset.s;
      if (SCREENS[s]) {
        UI.from = MAIN.includes(UI.screen) ? UI.screen : UI.from;
        UI.screen = s;
        UI.param = el.dataset.p || null;
        UI.drawer = false;
        $('view').scrollTop = 0;
        render();
      }
    },
    back: () => { UI.screen = UI.from || 'home'; render(); },
    none: () => {},

    drawer: () => { UI.drawer = true; render(); },
    closeDrawer: () => { UI.drawer = false; render(); },
    sheet: (el) => { UI.sheet = el.dataset.p; render(); setTimeout(() => $('newSite')?.focus(), 60); },
    closeSheet: () => { UI.sheet = null; render(); },

    toggle: async () => {
      const next = !S.enabled;
      await send({ type: 'setEnabled', value: next });
      await refresh(); render();
      say(next ? 'Protection is on.' : 'Protection is off. Ads will load normally.');
    },

    filter: async (el) => {
      const k = el.dataset.p;
      await send({ type: 'setFilter', key: k, value: !S.filters[k] });
      await refresh(); render();
    },

    filterToggle: async (el) => {
      const k = el.dataset.p;
      const next = !S.filters[k];
      await send({ type: 'setFilter', key: k, value: next });
      await refresh(); render();
      say(`${S.catalogue[k].name} ${next ? 'enabled' : 'disabled'}.`);
    },

    allFilters: async () => {
      const next = !Object.values(S.filters).every(Boolean);
      await send({ type: 'setAllFilters', value: next });
      await refresh(); render();
      say(next ? 'All filter lists enabled.' : 'All filter lists disabled.');
    },

    setting: async (el) => {
      const k = el.dataset.p;
      await send({ type: 'setSetting', key: k, value: !S.settings[k] });
      await refresh(); render();
    },

    actFilter: (el) => { UI.actFilter = el.dataset.p; render(); },

    doSearch: () => {
      const v = (document.getElementById('srch') || {}).value || UI.searchQuery;
      runSearch(v);
    },
    searchSite: (el) => { UI.searchQuery = el.dataset.p; runSearch(el.dataset.p); },
    clearSearch: () => { UI.searchQuery = ''; UI.searchResult = null; render(); },
    openSite: (el) => openSite(el.dataset.p),
    whitelistFromSearch: async (el) => {
      const res = await send({ type: 'addWhitelist', site: el.dataset.p });
      if (!res.ok) { say(res.error || 'Could not add that site.'); return; }
      await refresh();
      UI.searchResult = null;
      render();
      say(res.site + ' whitelisted. It will no longer be blocked.');
    },

    addSite: async () => {
      const site = ($('newSite')?.value || '').trim();
      if (!site) { say('Enter a website address.'); return; }
      const res = await send({ type: 'addWhitelist', site });
      if (!res.ok) { say(res.error || 'Could not add that site.'); return; }
      UI.sheet = null;
      await refresh();
      UI.screen = 'whitelist';
      render();
      say(`${res.site} added to your whitelist.`);
    },

    whitelistCurrent: async () => {
      const res = await send({ type: 'addWhitelist', site: S.currentHost });
      if (!res.ok) { say(res.error || 'Could not add that site.'); return; }
      await refresh(); render();
      say(`${res.site} added to your whitelist.`);
    },

    unwhitelist: async (el) => {
      const site = el.dataset.p;
      await send({ type: 'removeWhitelist', site });
      await refresh(); render();
      say(`${site} removed. It will be filtered again.`);
    },

    rebuild: async () => {
      const res = await send({ type: 'rebuild' });
      await refresh(); render();
      say(`Filters updated. ${res.rules} rules active.`);
    },

    clearStats: async () => {
      await send({ type: 'clearStats' });
      await refresh(); render();
      say('Statistics reset.');
    }
  };

  /* ==========================================================================
     Wiring
     ========================================================================== */

  document.addEventListener('click', (ev) => {
    // A click inside a drawer or sheet must not close it.
    if (ev.target.closest('[data-stop]') && ev.target.closest('[data-a]')?.dataset.a === undefined) return;

    const el = ev.target.closest('[data-a]');
    if (!el) return;

    // Scrim clicks: only when the scrim itself was hit, not its children.
    const a = el.dataset.a;
    if ((a === 'closeDrawer' || a === 'closeSheet') && ev.target !== el && !ev.target.closest('button')) return;

    const fn = A[a];
    if (!fn) return;
    ev.preventDefault();
    ev.stopPropagation();
    fn(el, ev);
  });

  document.addEventListener('input', (ev) => {
    if (ev.target.id === 'wlq') { UI.wlQuery = ev.target.value; render(); }
    if (ev.target.id === 'srch') { UI.searchQuery = ev.target.value; render(); }
  });

  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Enter' && ev.target.id === 'srch') { ev.preventDefault(); A.doSearch(); }
    if (ev.key === 'Enter' && ev.target.id === 'newSite') { ev.preventDefault(); A.addSite(); }
    if (ev.key === 'Escape') {
      if (UI.sheet) { UI.sheet = null; render(); }
      else if (UI.drawer) { UI.drawer = false; render(); }
    }
  });

  // Blocking happens while the popup is open, so keep the figures live.
  let lastSignature = '';
  chrome.storage.onChanged.addListener(async () => {
    if (UI.sheet || UI.drawer) return;
    await refresh();

    // On the search screen, a change to protection or the filters should be
    // visible immediately, so the page is checked again.
    const sig = JSON.stringify([S.enabled, S.filters, S.whitelist, S.settings]);
    if (UI.screen === 'search' && UI.searchResult && UI.searchResult.kind === 'demo'
        && sig !== lastSignature) {
      lastSignature = sig;
      runDemoVisit(UI.searchResult.host);
      return;
    }
    lastSignature = sig;
    render();
  });

  (async () => { await refresh(); render(); })();

  }

  /* ========================================================================
     Stand-in for the Chrome extension APIs
     ------------------------------------------------------------------------
     Only used when this file is opened as an ordinary web page. A browser
     tab has no chrome.declarativeNetRequest and no extension storage, so
     these supply just enough for the engine and interface to run unchanged.
     Nothing here blocks a real request; the traffic is simulated below.
     ======================================================================== */

  function installShim() {
    const store = {};
    const L = {
      message: [], installed: [], startup: [], tabUpdated: [],
      completed: [], ruleMatched: [], tabRemoved: [], tabActivated: [],
      storageChanged: []
    };
    let dynamicRules = [];

    try {
      Object.assign(store, JSON.parse(localStorage.getItem('adshield-demo') || '{}'));
    } catch (_) { /* first visit, or storage unavailable */ }

    window.chrome = {
      runtime: {
        lastError: undefined,
        getURL: (p) => p,
        onMessage:   { addListener: (f) => L.message.push(f) },
        onInstalled: { addListener: (f) => L.installed.push(f) },
        onStartup:   { addListener: (f) => L.startup.push(f) },
        sendMessage: (msg, cb) => {
          const sender = { tab: { id: 1, url: location.href } };
          let replied = false;
          for (const f of L.message) {
            f(msg, sender, (res) => { if (!replied) { replied = true; cb && cb(res); } });
          }
        }
      },

      storage: {
        local: {
          get: async (keys) => {
            if (keys == null) return JSON.parse(JSON.stringify(store));
            if (typeof keys === 'string') {
              return store[keys] !== undefined ? { [keys]: store[keys] } : {};
            }
            const out = {};
            for (const k of keys) if (store[k] !== undefined) out[k] = store[k];
            return out;
          },
          set: async (patch) => {
            Object.assign(store, JSON.parse(JSON.stringify(patch)));
            try { localStorage.setItem('adshield-demo', JSON.stringify(store)); } catch (_) {}
            for (const f of L.storageChanged) f(patch, 'local');
          }
        },
        onChanged: { addListener: (f) => L.storageChanged.push(f) }
      },

      declarativeNetRequest: {
        getDynamicRules: async () => dynamicRules.slice(),
        updateDynamicRules: async ({ removeRuleIds = [], addRules = [] }) => {
          dynamicRules = dynamicRules
            .filter((r) => !removeRuleIds.includes(r.id))
            .concat(addRules);
        },
        onRuleMatchedDebug: { addListener: (f) => L.ruleMatched.push(f) }
      },

      webRequest: { onCompleted: { addListener: (f) => L.completed.push(f) } },

      tabs: {
        onUpdated:   { addListener: (f) => L.tabUpdated.push(f) },
        onRemoved:   { addListener: (f) => L.tabRemoved.push(f) },
        onActivated: { addListener: (f) => L.tabActivated.push(f) },
        query: (q, cb) => cb([{ id: 1, url: 'https://demo.example/news' }]),
        getCurrent: (cb) => cb(undefined)
      },

      scripting: { executeScript: async () => [{ result: null }] },
      action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} }
    };

    return { listeners: L, rules: () => dynamicRules };
  }

  /* ========================================================================
     Simulated browsing
     ------------------------------------------------------------------------
     Every domain below is checked against the real host-list by the real
     engine. What is fabricated is only that these requests were ever made.
     ======================================================================== */



  // The web build lays out differently from the popup, and the class is what
  // switches it. It used to be set as a side effect of the demo notice, which
  // has been removed.
  function markWebBuild() {
    const apply = () => document.body.classList.add('web');
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', apply, { once: true });
    } else {
      apply();
    }
  }

  /* ========================================================================
     Start
     ======================================================================== */

  if (IS_WORKER) {
    // Service worker: the engine, nothing else.
    startEngine();

  } else if (IS_EXTENSION) {
    // Extension popup: the interface only. The worker holds the engine.
    startInterface();

  } else {
    // Ordinary web page: everything in one place, with simulated traffic.
    const shim = installShim();
    DEMO.shim = shim;
    startEngine();
    startInterface();
    markWebBuild();
    markWebBuild();
  }

})();