/* Nylah Box — QR phone setup (docs/SETUP.md).
   TV shows a QR + 12-char pairing code (60-bit). The phone page
   encrypts the settings with a key derived from the code and posts
   ciphertext to a public relay topic named by a hash of the code.
   The TV polls the relay, decrypts locally, imports. The relay only
   ever sees ciphertext; the code never leaves the TV screen / phone.
   ES2019, NB namespace, Node-exportable, fetch injectable for tests. */
(function (root) {
  'use strict';
  var NB = root.NB = root.NB || {};
  var C = NB.SetupCrypto ||
    (typeof require !== 'undefined' ? require('./setup-crypto.js') : null);

  var DEFAULT_RELAY = 'https://ntfy.sh';
  var DEFAULT_SETUP_URL =
    'https://ciaranf3308-star.github.io/nylah-box-setup/';
  var WINDOW_MS = 10 * 60 * 1000; /* pairing code lifetime */
  /* GPT endpoint/model are locked defaults in the app — never
     imported, so absent/blank (or stale) values can't overwrite. */
  var IMPORT_FIELDS = ['server', 'username', 'password', 'm3u',
    'tmdb', 'omdb', 'gpt', 'updateToken'];

  function fetchOr(f) {
    if (f) return f;
    if (typeof root.fetch === 'function') return root.fetch.bind(root);
    return null;
  }
  /* Hard 10s cap (AbortController + race) on relay publish/poll. */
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
      }, timeoutMs || 10000);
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

  /* The phone page prefills this server. It must never overwrite a
     custom server already on the TV just because someone sent only
     keys: the default server imports only alongside a login
     (username/password) or when it was changed from the prefill
     (a non-default value is a deliberate change). */
  var DEFAULT_SERVER = 'http://playwithme.pw:80';
  function isDefaultServer(v) {
    return String(v || '').trim().replace(/\/+$/, '') ===
      DEFAULT_SERVER;
  }

  /* Whitelist + type-check an imported settings object. Blank values
     never overwrite what's already on the TV. */
  function sanitizeSettings(input) {
    var out = {};
    if (!input || typeof input !== 'object') return out;
    IMPORT_FIELDS.forEach(function (k) {
      var v = input[k];
      if (typeof v === 'string' && v.trim() !== '') out[k] = v.trim();
    });
    if (out.server && isDefaultServer(out.server) &&
        !out.username && !out.password) {
      delete out.server;
    }
    return out;
  }

  /* Phone side: build the relay message for a code + settings. */
  function buildMessage(code, settings, now) {
    var clean = sanitizeSettings(settings);
    if (!Object.keys(clean).length) {
      /* Nothing to send (all blank, or only the prefilled default
         server): reject here so the phone says so, instead of a
         cheerful "Sent" the TV silently ignores. */
      return Promise.reject(new Error(
        'Add your login or a key first — nothing to send.'));
    }
    var payload = {
      v: 1,
      issuedAt: now || Date.now(),
      nonce: C._hex(C._randomBytes(12)),
      settings: clean
    };
    return C.encryptEnvelope(C.normalizeCode(code), payload,
      C.SETUP_ITERATIONS).then(function (envelope) {
      var text = JSON.stringify(envelope);
      if (text.length > 3900) {
        throw new Error('Setup is too large to send. Shorten a field.');
      }
      return text;
    });
  }

  function publish(code, settings, opts) {
    opts = opts || {};
    var f = fetchOr(opts.fetch);
    if (!f) return Promise.reject(new Error('No network'));
    var relay = (opts.relay || DEFAULT_RELAY).replace(/\/+$/, '');
    return buildMessage(code, settings, opts.now).then(function (text) {
      return fetchWithTimeout(f, relay + '/' + C.topicForCode(code), {
        method: 'POST', body: text
      }, opts.timeoutMs);
    }).then(function (res) {
      if (!res || !res.ok) {
        throw new Error('Could not send. Check your connection.');
      }
      return true;
    });
  }

  /* TV side: one poll of the relay. Returns imported settings object
     or null (nothing yet). Rejects expired / replayed / undecryptable
     messages by ignoring them (returns null), never by importing. */
  function pollOnce(session, opts) {
    opts = opts || {};
    /* Single-flight per session: the 3s poll timer must not stack
       overlapping relay requests (slow relay + no timeout used to
       pile them up, each re-decrypting the same messages). Callers
       joining an in-flight poll share its result. */
    if (session._pollPromise) return session._pollPromise;
    var f = fetchOr(opts.fetch);
    if (!f) return Promise.resolve(null);
    var relay = (opts.relay || DEFAULT_RELAY).replace(/\/+$/, '');
    var since = Math.floor((session.startedAt - 60000) / 1000);
    var url = relay + '/' + C.topicForCode(session.code) +
      '/json?poll=1&since=' + since;
    var work = fetchWithTimeout(f, url, {}, opts.timeoutMs)
      .then(function (res) {
      if (!res || !res.ok) return null;
      return res.text();
    }).then(function (text) {
      if (!text) return null;
      var lines = String(text).split('\n'), chain = Promise.resolve(null);
      lines.forEach(function (line) {
        if (!line.trim()) return;
        chain = chain.then(function (found) {
          if (found) return found;
          var msg;
          try { msg = JSON.parse(line); } catch (e) { return null; }
          if (!msg || msg.event !== 'message' || !msg.message) return null;
          /* Seen relay ids: each message is processed at most once
             per session. Without this every poll re-decrypted the
             whole window (junk included) every 3 seconds. */
          if (msg.id) {
            if (!session.seenIds) session.seenIds = {};
            if (session.seenIds[msg.id]) return null;
            session.seenIds[msg.id] = 1;
          }
          var envelope;
          try { envelope = JSON.parse(msg.message); }
          catch (e) { return null; }
          return C.decryptEnvelope(C.normalizeCode(session.code), envelope)
            .then(function (payload) {
              return validatePayload(payload, session, opts.now);
            })
            .catch(function () { return null; /* wrong code / junk */ });
        });
      });
      return chain;
    }).catch(function () { return null; });
    session._pollPromise = work.then(function (r) {
      session._pollPromise = null;
      return r;
    }, function () {
      session._pollPromise = null;
      return null;
    });
    return session._pollPromise;
  }

  function validatePayload(payload, session, now) {
    if (!payload || payload.v !== 1) return null;
    var at = now || Date.now();
    /* Expiry: issued within the pairing window, not from the future. */
    if (!payload.issuedAt ||
        payload.issuedAt < session.startedAt - 60000 ||
        payload.issuedAt > at + 60000 ||
        at - payload.issuedAt > WINDOW_MS) return null;
    var settings = sanitizeSettings(payload.settings);
    if (!Object.keys(settings).length) return null;
    /* Replay: each nonce imports at most once per session. */
    if (!session.seenNonces) session.seenNonces = {};
    if (!payload.nonce || session.seenNonces[payload.nonce]) return null;
    session.seenNonces[payload.nonce] = 1;
    return settings;
  }

  function createSession(now) {
    return {
      code: C.generateCode(),
      startedAt: now || Date.now(),
      seenNonces: {},
      seenIds: {},
      _pollPromise: null,
      expiresAt: (now || Date.now()) + WINDOW_MS
    };
  }

  NB.PhoneSetup = {
    DEFAULT_RELAY: DEFAULT_RELAY,
    DEFAULT_SETUP_URL: DEFAULT_SETUP_URL,
    WINDOW_MS: WINDOW_MS,
    IMPORT_FIELDS: IMPORT_FIELDS,
    DEFAULT_SERVER: DEFAULT_SERVER,
    sanitizeSettings: sanitizeSettings,
    buildMessage: buildMessage,
    publish: publish,
    pollOnce: pollOnce,
    validatePayload: validatePayload,
    createSession: createSession
  };
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = NB.PhoneSetup;
  }
})(typeof window !== 'undefined' ? window : globalThis);
