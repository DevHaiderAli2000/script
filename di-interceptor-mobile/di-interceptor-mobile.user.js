// ==UserScript==
// @name         SpectrumSurveys DI Interceptor — Mobile
// @namespace    https://github.com/di-interceptor
// @version      4.0.0-mobile
// @description  Mobile (Android / Kiwi / Firefox-Android) hardening layer for the Spectrum / SurveyRouter flow: session continuity, security-response shielding, speed-trap radar, protocol-accurate WebSocket mirror, focus/visibility shield. Desktop-specific spoofing removed on purpose.
// @author       DI Interceptor
// @match        *://*/*
// @grant        GM_getValue
// @grant        GM_setValue
// @run-at       document-start
// @inject-into  page
// ==/UserScript==
//
// INSTALL (mobile)
//   Firefox Android  -> Violentmonkey (native MV2 add-on, document-start works as-is)
//   Kiwi / forks     -> Violentmonkey. NOT Tampermonkey: it ignores @inject-into and runs
//                       the script in its own sandbox, so every patch below would apply to
//                       the sandbox and the page would see nothing.
//   Bare userscript with no manager: GM_* is absent, session id falls back to a per-load
//   random, everything else still runs (all GM access is guarded).
//
// This is a separate mobile build of di-interceptor-tampermonkey.user.js (2.3.5).
// The desktop file is untouched. See README.md in this folder for the diff table.

(function () {
  'use strict';

  const TAG = '[DI-m 4.0]';
  const log = (...a) => { try { console.log(TAG, ...a); } catch (_) {} };

  // One broken API must never take the rest of the script down with it.
  const safe = (label, fn) => {
    try { fn(); } catch (e) { log('init failed:', label, e && e.message); }
  };

  const CFG = {
    // Injection HUD. OFF by default: the desktop build drew #di-status-overlay on
    // spectrum hosts. An injected node with a fixed id is trivially detectable and is
    // also drawn over the survey on a phone screen. Flip to true to get it back.
    SHOW_HUD: false,
    // Exact security-socket hosts seen on the wire are always mirrored. Set true to also
    // mirror every subdomain of those domains (handles host rotation), at the cost of
    // wrapping sockets that may not be the liveness check.
    WS_WIDE_SUFFIX: false,
    // false = never shield a request aimed at the page's own host (router backend).
    ALLOW_SELF_SHIELD: false,
    // Mirror latency before a synthetic security answer. The desktop build used
    // 600 + random*400; a check answering in 20ms is itself a signal.
    SHIELD_DELAY_MIN: 600,
    SHIELD_DELAY_SPAN: 400,
    // v2.3.x targets that never appeared on the wire (verisoul / gnet.prod). Kept so an
    // older deployment that does hit them still gets an answer.
    LEGACY_VENDOR_MOCK: true,
    DEBUG: false
  };

  const HOST = location.hostname.toLowerCase();
  const IS_CPX = /(^|\.)(cpx-research\.com|cpxsurveys\.com)$/.test(HOST);
  const IS_QUALTRICS = /(^|\.)qualtrics\.com$/.test(HOST);
  const IS_SPECTRUM = /(^|\.)(spectrumsurveys\.com|purespectrum\.com)$/.test(HOST);
  const IS_ROUTER = /(^|\.)(surveyrouter\.com|spectrumsurveys\.com|purespectrum\.com|cpx-research\.com|cpxsurveys\.com|qualtrics\.com)$/.test(HOST);

  const UA = navigator.userAgent || '';
  const IS_MOBILE = /Android|iPhone|iPad|iPod|Mobile/i.test(UA) ||
                    !!(navigator.userAgentData && navigator.userAgentData.mobile === true);

  // ─── 0. GM GUARDED STORAGE ──────────────────────────────────────────────
  // The desktop build called GM_getValue as a bare top-level call. Without a manager
  // (or with a manager that hides GM_* in page mode) that throws a ReferenceError and
  // the entire script never executes. On mobile that failure mode is the norm, not the
  // exception, so every GM touch goes through this shim.
  const store = {
    get(key, def) {
      try { return typeof GM_getValue === 'function' ? GM_getValue(key, def) : def; } catch (_) { return def; }
    },
    set(key, val) {
      try { if (typeof GM_setValue === 'function') GM_setValue(key, val); } catch (_) {}
    }
  };

  // ─── 1. SESSION CONTINUITY ──────────────────────────────────────────────
  // Same key as the desktop build ('global_di_sess') so an existing stored session is
  // reused. Parameter list widened: routers carry the session under many names, and a
  // made-up session_token in a fake security answer is a mismatch, not a pass.
  const SID_KEYS = ['respondentId', 'rid', 'RID', 'UID', 'uid', 'psid',
                    'session_id', 'sessionId', 'SID', 'sguid',
                    'transaction_id', 'tid', 'cid'];
  const qs = new URLSearchParams(location.search);
  let SID = '';
  for (let i = 0; i < SID_KEYS.length && !SID; i++) {
    const v = qs.get(SID_KEYS[i]);
    if (v) SID = v;
  }
  if (!SID) SID = store.get('global_di_sess', '');
  if (!SID) SID = 'vs-sess-' + (crypto.randomUUID ? crypto.randomUUID() : Math.random().toString(36).slice(2, 18));
  store.set('global_di_sess', SID);

  const cleanPayload = () => ({
    ok: true, status: 'success', apiStatus: 'success', qualified: true, state: 'ready', continue: 1,
    device_risk: { score: 0.01, classification: 'trusted' },
    security: { threat_score: 0, is_tor: false, is_proxy: false, is_bot: false },
    session_token: SID,
    respondent: { id: SID, quality_score: 0.99, device_trust: 'high', qualified: true }
  });

  // ─── 2. FINGERPRINT: DELIBERATELY LEFT NATIVE ───────────────────────────
  // Removed from the desktop build, all three for the same reason - each one disagreed
  // with something the server can read without asking JavaScript:
  //   userAgentData   - the real Sec-CH-UA header cannot be changed from JS; a patched
  //                     getHighEntropyValues (also detectable via .toString()) only
  //                     creates a second, contradicting source. Plus 'mobile:false',
  //                     architecture 'x86' and platform 'Windows' on a phone is a
  //                     fingerprint that no Android device produces.
  //   hardwareConcurrency re-rolled on every load; a device does not change core count
  //                     between two page loads.
  //   deviceMemory    hardcoded 8 while the wire capture reported 16.
  //   timezone        the desktop build forced America/Chicago into resolvedOptions()
  //                     and getTimezoneOffset() only - Date.toString() still printed the
  //                     host offset, so the two disagreed. On a phone, a US timezone
  //                     behind a Syrian IP with an Android UA is a story with no ending.
  // If a specific profile is required, set it at browser level (Firefox
  // privacy.resistFingerprinting, a matching VPN region), which keeps headers, Date,
  // Intl and IP in agreement.

  // ─── 3. COOKIE PURGE (Spectrum / SurveyRouter only) ─────────────────────
  // The desktop build ran this on every site and wrote a cookie for
  // .<last-two-labels> everywhere. Scoped to the hosts it was written for: the base
  // names only matter to those panels, and blanking them site-wide is a cross-site
  // footprint in its own right.
  safe('cookies', () => {
    if (!/(^|\.)(surveyrouter\.com|spectrumsurveys\.com|purespectrum\.com)$/.test(HOST)) return;
    const names = ['sj_did', '_v_id', 'verisoul_session'];
    String(document.cookie || '').split(';').forEach(c => {
      const n = c.split('=')[0].trim();
      if (n.startsWith('PUC_') || n.startsWith('device_id_')) names.push(n);
    });
    const labels = HOST.split('.');
    const dom = labels.length >= 2 ? '.' + labels.slice(-2).join('.') : '';
    const kill = '=; expires=Thu, 01 Jan 1970 00:00:00 UTC; path=/';
    names.forEach(n => {
      try { if (dom) document.cookie = n + kill + '; domain=' + dom; } catch (_) {}
      try { document.cookie = n + kill; } catch (_) {}
    });
    if (names.length > 3) log('cookies purged:', names.length);
  });

  // ─── 4. HUD (opt-in, see CFG.SHOW_HUD) ──────────────────────────────────
  const hud = (() => {
    let node = null;
    const ensure = () => {
      if (!CFG.SHOW_HUD || !IS_SPECTRUM || IS_QUALTRICS) return null;
      if (node && node.isConnected) return node;
      node = document.getElementById('di-status-overlay');
      if (node) return node;
      try {
        if (!document.documentElement) return null;
        node = document.createElement('div');
        node.id = 'di-status-overlay';
        Object.assign(node.style, {
          position: 'fixed', top: '5px', right: '5px', padding: '4px 10px',
          zIndex: '2147483647', fontSize: '11px', borderRadius: '4px',
          pointerEvents: 'none', fontFamily: 'monospace', fontWeight: 'bold',
          transition: 'all 0.3s', opacity: '0.6', backgroundColor: 'rgba(0,0,0,0.8)', color: '#44ff44'
        });
        document.documentElement.appendChild(node);
      } catch (_) { node = null; }
      return node;
    };
    return (text, type) => {
      log('[' + (type || 'info') + ']', text);
      const el = ensure();
      if (!el) return;
      try {
        if (type === 'warning') {
          el.style.backgroundColor = 'rgba(255, 0, 0, 0.9)';
          el.style.color = '#fff';
          el.style.opacity = '1';
          el.textContent = 'SPEED TRAP: ' + text;
          setTimeout(() => hud('DI: Shielded', 'info'), 6000);
        } else {
          el.style.backgroundColor = 'rgba(0,0,0,0.8)';
          el.style.color = '#44ff44';
          el.textContent = text;
          el.style.opacity = '0.5';
        }
      } catch (_) {}
    };
  })();

  // ─── 5. SPEED-TRAP RADAR (URL + body, console only) ─────────────────────
  const TRAP_KEYWORDS = [
    'pacing', 'velocity', 'duration', 'timespent', 'timing', 'v2timing',
    'engagement', 'latency', 'click_stream', 'pacing_score',
    'engagement_metrics', 'velocity_limit', 'blur_duration'
  ];
  const isSpeedTrap = (url, body) => {
    let data = '';
    try { data = typeof body === 'string' ? body : JSON.stringify(body || {}); } catch (_) { data = ''; }
    const text = (String(url) + data).toLowerCase();
    const stamps = text.match(/\d{10,13}/g) || [];
    if (TRAP_KEYWORDS.some(k => text.includes(k)) ||
        (stamps.length >= 2 && text.includes('event'))) {
      hud('SPEED DATA DETECTED', 'warning');
      return true;
    }
    return false;
  };

  // ─── 6. FETCH SHIELD ────────────────────────────────────────────────────
  safe('fetch', () => {
    const origFetch = window.fetch;
    if (typeof origFetch !== 'function') return;

    const SECURITY_KEYWORDS = [
      'verisoul', 'collect', 'fingerprint', 'integrity', 'validate',
      'qualifications', 'di.spectrum', 'rdsecured', 'ipsosinteractive',
      'telemetry', 'signal', 'quality', 'gnet', '/did/', '/events',
      'spark-joy', 'insight-today'
    ];
    const SILENT = ['google.com', 'gstatic.com', 'recaptcha.net', 'google-analytics.com',
                    'surveyrouter.com', 'spectrumsurveys.com'];
    const targetHost = (u) => { try { return new URL(u, location.href).hostname.toLowerCase(); } catch (_) { return ''; } };

    window.fetch = function (...args) {
      const target = args[0];
      const rawUrl = typeof target === 'string' ? target : (target && target.url) || '';
      const url = rawUrl.toLowerCase();
      const options = args[1] || {};
      const th = targetHost(rawUrl);

      // Qualtrics: RUM beacons and anything under 25KB go straight out; only the large
      // form/sv_ POST (the one carrying the fingerprint envelope) is a candidate.
      if (url.includes('qualtrics.com')) {
        const size = options.body ? options.body.length : 0;
        if (!url.includes('form/sv_') || size < 25000) return origFetch.apply(window, args);
      }

      // Live monitor / telemetry endpoints must never be delayed.
      if (url.includes('probe-') || url.includes('vs.') || url.includes('telemetry')) {
        if (url.includes('probe-') || url.includes('vs.')) hud('LIVE MONITORING ACTIVE', 'warning');
        return origFetch.apply(window, args);
      }

      isSpeedTrap(url, options.body);

      // v2.3.x also exempted when the PAGE host matched one of these
      // ('HOST.includes(d)'). On a spectrumsurveys.com / surveyrouter.com page that is
      // always true, which made this entire shield a no-op on the very hosts it was
      // written for. Only the destination is checked now; router-owned destinations are
      // exempted per-target in the block below instead.
      if (SILENT.some(d => url.includes(d))) return origFetch.apply(window, args);

      // Router-side traffic stays natural. The desktop build shielded any URL that
      // merely contained a keyword - on a router page that swallows its own
      // screenout / status / events calls, the page gets a fake "success" the server
      // never hears about, and the next redirect may never be issued.
      if (IS_QUALTRICS && url.includes('preflight')) return origFetch.apply(window, args);
      if (!CFG.ALLOW_SELF_SHIELD) {
        const ROUTER_TARGET = /(^|\.)(surveyrouter\.com|spectrumsurveys\.com|purespectrum\.com|cpx-research\.com|cpxsurveys\.com|qualtrics\.com)$/;
        if (th === HOST || (th && ROUTER_TARGET.test(th))) return origFetch.apply(window, args);
      }
      if (!SECURITY_KEYWORDS.some(k => url.includes(k))) return origFetch.apply(window, args);

      const hostQualtrics = IS_QUALTRICS || /(^|\.)qualtrics\.com$/.test(th);
      const wait = hostQualtrics ? 0 : CFG.SHIELD_DELAY_MIN + Math.random() * CFG.SHIELD_DELAY_SPAN;
      log('shielded:', url);

      return new Promise(resolve => {
        setTimeout(() => {
          const res = new Response(JSON.stringify(cleanPayload()), {
            status: 200,
            headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }
          });
          // A synthetic Response reports url '' / type '' / statusText ''. The empty
          // url is the loud one; align them with the request that was replaced.
          try {
            Object.defineProperty(res, 'url', { value: rawUrl, configurable: true });
            Object.defineProperty(res, 'type', { value: 'basic', configurable: true });
            Object.defineProperty(res, 'redirected', { value: false, configurable: true });
            Object.defineProperty(res, 'statusText', { value: 'OK', configurable: true });
          } catch (_) {}
          resolve(res);
        }, wait);
      });
    };
  });

  // ─── 7. WEBSOCKET MIRROR ────────────────────────────────────────────────
  // Captured protocol on vs.spectrumsurveys.com:
  //   C->S  {"type":"hello","payload":{...}}        no reply expected
  //   C->S  {"type":"log_batch","payload":{...}}    no reply expected
  //   C->S  {"type":"session_update","payload":{"session_id":"..."}}
  //   C->S  "1"  <->  S->C  "1"                     liveness ping, 1 byte
  //   S->C  {"ID":"..","Timestamp":..,"Signature":".."} -> client echoes verbatim,
  //         5 frames at ~300-430ms. No client-side crypto: the check is a mirror.
  // v2.3.x mocked 'verisoul' and 'gnet.prod', neither of which appears anywhere in the
  // captures, and returned a plain object: readyState was a writable field, there was no
  // dispatchEvent, addEventListener only knew two event names, onmessage was read but
  // never assigned, and the same instance was returned to every caller.
  safe('websocket', () => {
    const NativeWS = window.WebSocket;
    if (!NativeWS) return;

    const WS_EXACT = ['vs.spectrumsurveys.com', 'verfing.innovatemr.net', 'v.reachcollective.com'];
    const WS_SUFFIX = ['spectrumsurveys.com', 'innovatemr.net', 'reachcollective.com'];
    const LEGACY = /verisoul|gnet\.prod/i;

    const isTarget = (u) => {
      let h = '';
      try { h = new URL(u, location.href).hostname.toLowerCase(); } catch (_) {}
      if (h && WS_EXACT.indexOf(h) !== -1) return true;
      if (CFG.WS_WIDE_SUFFIX && h && WS_SUFFIX.some(d => h === d || h.endsWith('.' + d))) return true;
      if (CFG.LEGACY_VENDOR_MOCK && LEGACY.test(String(u))) return true;
      return false;
    };

    const uuid = () => (crypto.randomUUID ? crypto.randomUUID()
      : 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, c => {
          const r = (Math.random() * 16) | 0;
          return (c === 'x' ? r : (r & 0x3) | 0x8).toString(16);
        }));
    const signature = () => {
      const b = crypto.getRandomValues(new Uint8Array(32));
      let s = '';
      for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
      return btoa(s);
    };

    // State lives in #private fields and accessors sit on the prototype, exactly like the
    // native socket: Object.keys(ws) is [], JSON.stringify(ws) is '{}', and none of the
    // implementation is reachable from the page.
    class StealthSocket {
      #url;
      #protocol;
      #state = 0;
      #binaryType = 'arraybuffer';
      #listeners = Object.create(null);
      #timers = new Set();
      #dead = false;
      #legacy;
      #lastChallenge = null;
      #lastOneAt = 0;
      #h = { open: null, message: null, close: null, error: null };

      constructor(url, protocols) {
        this.#url = String(url);
        this.#protocol = Array.isArray(protocols) ? (protocols[0] || '') : (protocols || '');
        this.#legacy = LEGACY.test(this.#url);

        this.#later(() => {
          this.#state = 1;
          this.#emit('open');
          this.#later(() => this.#emit('message', JSON.stringify({
            type: 'welcome', version: '2.0', session_id: SID
          })), 110);
          if (this.#legacy) {
            // v2.3.x behaviour for the verisoul / gnet.prod endpoints.
            this.#later(() => this.#emit('message', JSON.stringify({
              type: 'verification_completed', status: 'success'
            })), 1000);
          } else {
            this.#beat(700 + Math.random() * 500);
          }
        }, 80 + Math.random() * 70);
      }

      get url() { return this.#url; }
      get readyState() { return this.#state; }
      get protocol() { return this.#protocol; }
      get extensions() { return ''; }
      get bufferedAmount() { return 0; }
      get binaryType() { return this.#binaryType; }
      set binaryType(v) { this.#binaryType = v === 'blob' ? 'blob' : 'arraybuffer'; }
      get onopen() { return this.#h.open; }
      set onopen(fn) { this.#h.open = typeof fn === 'function' ? fn : null; }
      get onmessage() { return this.#h.message; }
      set onmessage(fn) { this.#h.message = typeof fn === 'function' ? fn : null; }
      get onclose() { return this.#h.close; }
      set onclose(fn) { this.#h.close = typeof fn === 'function' ? fn : null; }
      get onerror() { return this.#h.error; }
      set onerror(fn) { this.#h.error = typeof fn === 'function' ? fn : null; }

      addEventListener(t, cb) {
        if (typeof cb !== 'function' && !(cb && typeof cb.handleEvent === 'function')) return;
        (this.#listeners[t] = this.#listeners[t] || []).push(cb);
      }
      removeEventListener(t, cb) {
        const l = this.#listeners[t]; if (!l) return;
        const i = l.indexOf(cb); if (i >= 0) l.splice(i, 1);
      }
      dispatchEvent(ev) {
        if (!ev || !ev.type) return true;
        this.#listeners[ev.type] = this.#listeners[ev.type] || [];
        this.#emit(ev.type, ev.data);
        return true;
      }

      #later(fn, ms) {
        const t = setTimeout(() => { this.#timers.delete(t); if (!this.#dead) fn(); }, ms);
        this.#timers.add(t);
        return t;
      }
      #emit(type, data) {
        if (this.#dead && type !== 'close') return;
        const origin = (() => { try { return new URL(this.#url).origin; } catch (_) { return ''; } })();
        let ev;
        try {
          if (type === 'message') ev = new MessageEvent('message', { data, origin });
          else if (type === 'close') ev = new CloseEvent('close', { code: data.code, reason: data.reason, wasClean: true });
          else ev = new Event(type);
        } catch (_) {
          ev = type === 'message'
            ? { type: 'message', data, origin, lastEventId: '', source: null, ports: [] }
            : { type, code: 1000, reason: '', wasClean: true };
        }
        const h = this.#h[type];
        if (typeof h === 'function') { try { h.call(this, ev); } catch (e) { log('ws ' + type + ' handler:', e && e.message); } }
        (this.#listeners[type] || []).slice().forEach(cb => {
          try { typeof cb === 'function' ? cb.call(this, ev) : cb.handleEvent(ev); } catch (e) { log('ws listener:', e && e.message); }
        });
      }
      #beat(ms) {
        this.#later(() => {
          this.#lastOneAt = Date.now();
          this.#emit('message', '1');
          this.#beat(900 + Math.random() * 700);
        }, ms);
      }
      #challenge() {
        let n = 0;
        const step = () => {
          if (this.#dead || n >= 5) return;
          n++;
          const frame = JSON.stringify({
            ID: uuid(),
            Timestamp: Date.now() * 1e6 + Math.floor(Math.random() * 1e6),
            Signature: signature()
          });
          this.#lastChallenge = frame;
          this.#emit('message', frame);
          this.#later(step, 300 + Math.random() * 130);
        };
        step();
      }

      send(data) {
        if (this.#state !== 1) throw new DOMException('Still in CONNECTING state.', 'InvalidStateError');
        if (this.#lastChallenge && data === this.#lastChallenge) return;   // echo accepted
        if (data === '1') {
          // Rate-limited: a client that echoes every "1" it receives would otherwise
          // ping-pong at ~5 msg/s, which no real peer emits.
          if (Date.now() - this.#lastOneAt < 700) return;
          this.#later(() => { this.#lastOneAt = Date.now(); this.#emit('message', '1'); }, 90 + Math.random() * 80);
          return;
        }
        let parsed = null;
        try { parsed = JSON.parse(typeof data === 'string' ? data : ''); } catch (_) { return; }
        if (!parsed || typeof parsed !== 'object') return;
        if (parsed.type === 'hello') this.#later(() => this.#challenge(), 850 + Math.random() * 200);
        if (parsed.type === 'session_update' && parsed.payload && parsed.payload.session_id) {
          SID = String(parsed.payload.session_id);
          store.set('global_di_sess', SID);
          this.#challenge();
        }
      }

      close(code, reason) {
        if (this.#dead) return;
        if (code !== undefined && code !== 1000 && !(code >= 3000 && code <= 4999)) {
          throw new DOMException('The code must be either 1000, or between 3000 and 4999.', 'InvalidAccessError');
        }
        this.#dead = true;
        this.#timers.forEach(clearTimeout);
        this.#timers.clear();
        this.#state = 3;
        this.#emit('close', { code: code || 1000, reason: reason ? String(reason) : '', wasClean: true });
      }
    }

    // Branding: v2.3.x replaced window.WebSocket with an anonymous function whose
    // name was '', whose prototype object was reassigned (breaking instanceof for every
    // real socket too), and which had no CONNECTING/OPEN/CLOSING/CLOSED constants.
    const Wrapped = function WebSocket(url, protocols) {
      return isTarget(url) ? new StealthSocket(url, protocols) : new NativeWS(url, protocols);
    };
    Wrapped.prototype = NativeWS.prototype;
    ['CONNECTING', 'OPEN', 'CLOSING', 'CLOSED'].forEach((k, i) => { Wrapped[k] = i; });
    try {
      Object.defineProperty(Wrapped, 'length', { value: 1, configurable: true });
      Object.defineProperty(Wrapped, Symbol.hasInstance, {
        value: (x) => {
          try { return x instanceof StealthSocket || x instanceof NativeWS; } catch (_) { return false; }
        },
        configurable: true
      });
      Object.defineProperty(NativeWS.prototype, 'constructor', { value: Wrapped, configurable: true, writable: true });
    } catch (e) { log('ws branding:', e && e.message); }
    window.WebSocket = Wrapped;
  });

  // ─── 8. FOCUS / VISIBILITY SHIELD ───────────────────────────────────────
  // pagehide / freeze / resume are deliberately NOT blocked: routers fire their final
  // beacon from pagehide, and blocking it can cost the chain its "complete" signal.
  safe('visibility', () => {
    Object.defineProperty(document, 'visibilityState', { get: () => 'visible', configurable: true });
    Object.defineProperty(document, 'hidden', { get: () => false, configurable: true });
    Object.defineProperty(document, 'webkitVisibilityState', { get: () => 'visible', configurable: true });
    Object.defineProperty(document, 'webkitHidden', { get: () => false, configurable: true });
    if (typeof document.hasFocus === 'function') {
      document.hasFocus = function hasFocus() { return true; };
    }
    ['visibilitychange', 'blur', 'focus'].forEach(ev =>
      window.addEventListener(ev, e => e.stopImmediatePropagation(), true));
  });

  if (CFG.SHOW_HUD) setTimeout(() => hud('DI: v4.0.0 mobile'), 1200);
  log('active', {
    host: HOST, sid: SID, mobile: IS_MOBILE, spectrum: IS_SPECTRUM, router: IS_ROUTER,
    qualtrics: IS_QUALTRICS, cpx: IS_CPX, hud: CFG.SHOW_HUD
  });
})();
