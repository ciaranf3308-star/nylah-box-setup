/* Nylah Box — family PIN unlock (docs/FAMILY.md).
   A family IPK variant carries family-bundle.json encrypted under a
   6-digit PIN (PBKDF2-HMAC-SHA256, 600k iterations, AES-256-GCM):
   provider server + username + password, TMDB key, GPT key
   (+ optional update token). PIN entry autofills all of it; the
   only manual step left is the OMDb (IMDb ratings) key, skippable.
   Mum variant: creator toggle leaves the provider login out, so
   PIN -> her own login -> OMDb step. Legacy bundles carrying an
   OMDb key still import it (then that step is skipped).
   The main IPK never contains a bundle; absent bundle = normal mode.
   Settings shows login + Family setup + updates status, everything
   else behind PIN re-entry (settingsVisibility below).
   ES2019, NB namespace, Node-exportable, storage/fetch injectable. */
(function (root) {
  'use strict';
  var NB = root.NB = root.NB || {};
  var C = NB.SetupCrypto ||
    (typeof require !== 'undefined' ? require('./setup-crypto.js') : null);

  /* GPT endpoint/model: locked app defaults, never in the bundle. */
  var BUNDLE_FIELDS = ['tmdb', 'omdb', 'gpt', 'updateToken'];
  var UNLOCKED_KEY = 'nb_family_unlocked';
  var ATTEMPTS_KEY = 'nb_pin_attempts';

  function storageOr(s) {
    if (s) return s;
    try { return root.localStorage; } catch (e) { return null; }
  }
  function fetchOr(f) {
    if (f) return f;
    if (typeof root.fetch === 'function') return root.fetch.bind(root);
    return null;
  }

  /* Hard 8s cap (AbortController + race): the bundle check runs
     under the boot splash and must never hang it. */
  function fetchWithTimeout(f, url, opts, timeoutMs) {
    opts = opts || {};
    var controller = null, timer = null, timedOut = false;
    var fetchOpts = {}, k;
    for (k in opts) fetchOpts[k] = opts[k];
    if (!fetchOpts.signal && typeof AbortController !== 'undefined') {
      try {
        controller = new AbortController();
        fetchOpts.signal = controller.signal;
      } catch (e) { controller = null; }
    }
    var timeout = new Promise(function (resolve, reject) {
      timer = setTimeout(function () {
        timedOut = true;
        if (controller) { try { controller.abort(); } catch (e) {} }
        var err = new Error('timeout');
        err.nbTimeout = true;
        reject(err);
      }, timeoutMs || 8000);
    });
    var request;
    try { request = Promise.resolve(f(url, fetchOpts)); }
    catch (e) { request = Promise.reject(e); }
    request.catch(function () {});
    return Promise.race([request, timeout]).then(function (res) {
      clearTimeout(timer);
      return res;
    }, function (err) {
      clearTimeout(timer);
      if (timedOut && !(err && err.nbTimeout)) {
        var tagged = new Error('timeout');
        tagged.nbTimeout = true;
        throw tagged;
      }
      throw err;
    });
  }

  function sanitizeBundleKeys(input) {
    var out = {};
    if (!input || typeof input !== 'object') return out;
    BUNDLE_FIELDS.forEach(function (k) {
      var v = input[k];
      if (typeof v === 'string' && v.trim() !== '') out[k] = v.trim();
    });
    return out;
  }

  /* Optional provider server: kept out of `keys` so key
     clearing/re-lock never touches the login. */
  function sanitizeServer(input) {
    if (!input || typeof input.server !== 'string') return '';
    return input.server.trim().replace(/\/+$/, '');
  }

  /* Optional provider login (creator toggle). Both halves or none:
     a half login autofills nothing. Password is not trimmed inside,
     only surrounding whitespace from pasting is dropped. */
  function sanitizeLogin(input) {
    if (!input || typeof input !== 'object') return null;
    var src = (input.login && typeof input.login === 'object')
      ? input.login : input;
    var username = typeof src.username === 'string'
      ? src.username.trim() : '';
    var password = typeof src.password === 'string'
      ? src.password.trim() : '';
    if (!username || !password) return null;
    return { username: username, password: password };
  }

  /* Creator side (setup/bundle.html): login + keys + PIN -> bundle.
     includeLogin === false is the mum variant: username/password are
     dropped even if typed, server stays as a login prefill. */
  function createBundle(keys, pin) {
    if (!/^\d{6}$/.test(String(pin || ''))) {
      return Promise.reject(new Error('PIN must be 6 digits.'));
    }
    var clean = sanitizeBundleKeys(keys);
    var login = (keys && keys.includeLogin === false)
      ? null : sanitizeLogin(keys);
    /* Login completeness: including a login means server +
       username + password, all of it. A half login silently
       dropped here becomes a family TV that cannot log in. */
    if (keys && keys.includeLogin === true) {
      var serverIn = sanitizeServer(keys);
      var userIn = keys && typeof keys.username === 'string'
        ? keys.username.trim() : '';
      var passIn = keys && typeof keys.password === 'string'
        ? keys.password.trim() : '';
      {
        if (!serverIn) {
          return Promise.reject(new Error(
            'Add the provider server, or turn the login off.'));
        }
        if (!userIn || !passIn) {
          return Promise.reject(new Error(
            'Add both username and password, or turn the login off.'));
        }
      }
    }
    if (!Object.keys(clean).length && !login) {
      return Promise.reject(new Error('Add at least one key.'));
    }
    var payload = { v: 1, keys: clean };
    var server = sanitizeServer(keys);
    if (server) payload.server = server;
    if (login) payload.login = login;
    return C.encryptEnvelope(String(pin), payload,
      C.PIN_ITERATIONS).then(function (envelope) {
      return { v: 1, kind: 'nylahbox-family', envelope: envelope };
    });
  }

  /* What an unlock writes into settings. Bundle login present:
     autofill server + username + password (PIN is the consent).
     No login (mum variant): keys only, bundle server prefills the
     login form only when no server is saved yet. */
  function applyUnlock(currentSettings, unlockResult, opts) {
    var out = {};
    var keys = sanitizeBundleKeys(unlockResult && unlockResult.keys);
    Object.keys(keys).forEach(function (k) { out[k] = keys[k]; });
    /* Advanced re-entry (keysOnly): re-entering the PIN to edit
       settings must never overwrite the login on the TV — mum may
       have changed hers since the bundle was made. */
    if (opts && opts.keysOnly) return out;
    var server = sanitizeServer(unlockResult);
    var login = sanitizeLogin(unlockResult);
    if (login) {
      if (server) out.server = server;
      out.username = login.username;
      out.password = login.password;
      return out;
    }
    var current = currentSettings && currentSettings.server;
    if (server && !(typeof current === 'string' && current.trim())) {
      out.server = server;
    }
    return out;
  }

  function hasLogin(settings) {
    return !!(settings && settings.server && settings.username &&
      settings.password);
  }

  /* Onboarding shape. Family: PIN already autofilled login + TMDB +
     GPT, so only the OMDb step remains (skippable). Mum variant (no
     login in bundle): her login first, then OMDb. OMDb already set
     (legacy bundle): no step. Normal mode keeps the full sequence. */
  var NORMAL_STEPS = ['welcome', 'source', 'tmdb', 'omdb', 'gpt',
    'updates', 'done'];
  var FAMILY_STEPS = ['source', 'omdb'];
  function onboardingSteps(familyLocked, settings) {
    if (!familyLocked) return NORMAL_STEPS.slice();
    var steps = [];
    if (!hasLogin(settings)) steps.push('source');
    if (!(settings && settings.omdb)) steps.push('omdb');
    return steps;
  }

  /* Settings shape. Family locked: login, Family setup state and
     updates status only. Keys, update token/fields, M3U and phone
     setup need PIN re-entry (advanced). Normal mode shows all. */
  function settingsVisibility(family, advancedUnlocked) {
    var locked = !!family && !advancedUnlocked;
    return {
      login: true,
      familySetup: !!family,
      updatesStatus: true,
      keys: !locked,
      updateFields: !locked,
      m3u: !locked,
      phoneSetup: !locked,
      runSetup: !locked,
      removeKeys: !locked,
      toggles: !locked,
      relock: !!family && !!advancedUnlocked
    };
  }

  function isBundle(obj) {
    return !!(obj && obj.v === 1 && obj.kind === 'nylahbox-family' &&
      obj.envelope);
  }

  /* App side: fetch the bundle if this build carries one.
     Corrupt vs absent: the family build also ships a marker file
     (family-bundle.marker). Marker present + bundle missing/bad =
     a family build whose bundle is corrupt — that must surface as
     an error, never silently become normal (unlocked) mode.
     No marker + no bundle = the normal main build. */
  var MARKER_URL = 'family-bundle.marker';
  function loadBundleState(opts) {
    opts = opts || {};
    var f = fetchOr(opts.fetch);
    if (!f) return Promise.resolve({ state: 'absent', bundle: null });
    var bundleUrl = opts.url || 'family-bundle.json';
    var markerUrl = opts.markerUrl || MARKER_URL;
    return fetchWithTimeout(f, bundleUrl, {}, opts.timeoutMs)
      .then(function (res) {
        if (!res || !res.ok) return null;
        return res.json();
      })
      .then(function (obj) {
        return isBundle(obj) ? obj : null;
      })
      .catch(function () { return null; })
      .then(function (bundle) {
        if (bundle) return { state: 'present', bundle: bundle };
        return fetchWithTimeout(f, markerUrl, {}, opts.timeoutMs)
          .then(function (res) {
            return (res && res.ok)
              ? { state: 'corrupt', bundle: null }
              : { state: 'absent', bundle: null };
          })
          .catch(function () {
            return { state: 'absent', bundle: null };
          });
      });
  }
  function loadBundle(opts) {
    return loadBundleState(opts).then(function (r) { return r.bundle; });
  }

  function isUnlocked(storage) {
    var s = storageOr(storage);
    try { return !!(s && s.getItem(UNLOCKED_KEY) === '1'); }
    catch (e) { return false; }
  }
  function setUnlocked(storage, on) {
    var s = storageOr(storage);
    if (!s) return;
    try {
      if (on) s.setItem(UNLOCKED_KEY, '1');
      else s.removeItem(UNLOCKED_KEY);
    } catch (e) { /* non-fatal */ }
  }

  /* Attempt backoff: 3 free tries, then 30s doubling to 15 min.
     This only slows guessing on the TV; offline strength is the
     PBKDF2 iteration count (docs/FAMILY.md is honest about both). */
  function lockoutState(storage, now) {
    var s = storageOr(storage), rec = null;
    try { rec = JSON.parse(s && s.getItem(ATTEMPTS_KEY) || 'null'); }
    catch (e) { rec = null; }
    if (!rec || typeof rec !== 'object' || Array.isArray(rec)) {
      return { count: 0, lockedUntil: 0, locked: false };
    }
    var at = now || Date.now();
    var count = (typeof rec.count === 'number' && isFinite(rec.count) &&
      rec.count > 0) ? Math.floor(rec.count) : 0;
    var lockedUntil = (typeof rec.lockedUntil === 'number' &&
      isFinite(rec.lockedUntil) && rec.lockedUntil > 0)
      ? rec.lockedUntil : 0;
    return { count: count, lockedUntil: lockedUntil,
      locked: at < lockedUntil,
      retryInMs: Math.max(0, lockedUntil - at) };
  }
  function recordFailure(storage, now) {
    var s = storageOr(storage), at = now || Date.now();
    var cur = lockoutState(storage, at);
    var count = cur.count + 1;
    var delay = count < 3 ? 0
      : Math.min(15 * 60 * 1000, 30000 * Math.pow(2, count - 3));
    var rec = { count: count, lockedUntil: at + delay };
    try { if (s) s.setItem(ATTEMPTS_KEY, JSON.stringify(rec)); }
    catch (e) { /* non-fatal */ }
    return { count: count, lockedUntil: rec.lockedUntil,
      locked: delay > 0, retryInMs: delay };
  }
  function clearFailures(storage) {
    var s = storageOr(storage);
    try { if (s) s.removeItem(ATTEMPTS_KEY); } catch (e) { /* */ }
  }

  /* Try a PIN. Resolves {ok:true, keys} or {ok:false, reason}. */
  function tryUnlock(bundle, pin, opts) {
    opts = opts || {};
    var now = opts.now || Date.now();
    var lock = lockoutState(opts.storage, now);
    if (lock.locked) {
      return Promise.resolve({ ok: false, reason: 'locked',
        retryInMs: lock.retryInMs });
    }
    if (!isBundle(bundle) || !/^\d{6}$/.test(String(pin || ''))) {
      return Promise.resolve({ ok: false, reason: 'wrong-pin' });
    }
    return C.decryptEnvelope(String(pin), bundle.envelope)
      .then(function (payload) {
        if (!payload || payload.v !== 1) throw new Error('bad payload');
        clearFailures(opts.storage);
        return { ok: true, keys: sanitizeBundleKeys(payload.keys),
          server: sanitizeServer(payload),
          login: sanitizeLogin(payload) };
      })
      .catch(function () {
        var after = recordFailure(opts.storage, now);
        return { ok: false, reason: 'wrong-pin',
          locked: after.locked, retryInMs: after.retryInMs };
      });
  }

  NB.Family = {
    BUNDLE_FIELDS: BUNDLE_FIELDS,
    NORMAL_STEPS: NORMAL_STEPS,
    FAMILY_STEPS: FAMILY_STEPS,
    sanitizeServer: sanitizeServer,
    sanitizeLogin: sanitizeLogin,
    hasLogin: hasLogin,
    applyUnlock: applyUnlock,
    onboardingSteps: onboardingSteps,
    settingsVisibility: settingsVisibility,
    createBundle: createBundle,
    isBundle: isBundle,
    loadBundle: loadBundle,
    loadBundleState: loadBundleState,
    MARKER_URL: MARKER_URL,
    isUnlocked: isUnlocked,
    setUnlocked: setUnlocked,
    lockoutState: lockoutState,
    tryUnlock: tryUnlock
  };
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = NB.Family;
  }
})(typeof window !== 'undefined' ? window : globalThis);
