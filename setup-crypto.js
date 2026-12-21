/* Nylah Box — setup crypto, shared by the TV app, the phone setup
   page (setup/) and the family bundle creator (setup/bundle.html).
   One wire format everywhere: PBKDF2-HMAC-SHA256 -> AES-256-GCM.

   Why pure JS at all: WebCrypto needs a secure context. The phone
   page (HTTPS) has one; a packaged webOS app may not, so the TV
   cannot rely on crypto.subtle. This module uses subtle when present
   and falls back to a self-contained implementation otherwise.
   Both paths produce identical bytes and are cross-tested against
   Node's WebCrypto in test/setup.test.js.

   ES2019, NB namespace, Node-exportable. No secrets in this file. */
(function (root) {
  'use strict';
  var NB = root.NB = root.NB || {};

  /* ---------------- byte helpers ---------------- */
  function utf8(str) {
    var out = [], i, c;
    var s = unescape(encodeURIComponent(String(str)));
    for (i = 0; i < s.length; i++) out.push(s.charCodeAt(i) & 255);
    return new Uint8Array(out);
  }
  function fromUtf8(bytes) {
    var s = '', i;
    for (i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return decodeURIComponent(escape(s));
  }
  function b64(bytes) {
    var s = '', i;
    for (i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return root.btoa(s).replace(/\+/g, '-').replace(/\//g, '_')
      .replace(/=+$/, '');
  }
  function unb64(str) {
    var s = String(str).replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    var bin = root.atob(s), out = new Uint8Array(bin.length), i;
    for (i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function hex(bytes) {
    var s = '', i;
    for (i = 0; i < bytes.length; i++) {
      s += ('0' + bytes[i].toString(16)).slice(-2);
    }
    return s;
  }
  function randomBytes(n) {
    var out = new Uint8Array(n);
    if (root.crypto && root.crypto.getRandomValues) {
      root.crypto.getRandomValues(out);
      return out;
    }
    /* Last resort only (old WebViews without getRandomValues is not
       expected on webOS 22 / modern phones). */
    for (var i = 0; i < n; i++) out[i] = Math.floor(Math.random() * 256);
    return out;
  }
  function concat(a, b) {
    var out = new Uint8Array(a.length + b.length);
    out.set(a, 0); out.set(b, a.length);
    return out;
  }
  function timingSafeEqual(a, b) {
    if (a.length !== b.length) return false;
    var d = 0, i;
    for (i = 0; i < a.length; i++) d |= a[i] ^ b[i];
    return d === 0;
  }

  /* ---------------- SHA-256 (pure JS) ---------------- */
  var K256 = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b,
    0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
    0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7,
    0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152,
    0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819,
    0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08,
    0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
    0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2];
  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }
  var H0 = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  var W = new Uint32Array(64);
  function shaCompress(H, block, off) {
    var t, i;
    for (t = 0; t < 16; t++) {
      i = off + t * 4;
      W[t] = (block[i] << 24) | (block[i + 1] << 16) |
        (block[i + 2] << 8) | block[i + 3];
    }
    for (t = 16; t < 64; t++) {
      var x = W[t - 15], y = W[t - 2];
      W[t] = (W[t - 16] +
        (rotr(x, 7) ^ rotr(x, 18) ^ (x >>> 3)) + W[t - 7] +
        (rotr(y, 17) ^ rotr(y, 19) ^ (y >>> 10))) | 0;
    }
    var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4],
      f = H[5], g = H[6], h = H[7];
    for (t = 0; t < 64; t++) {
      var t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) +
        ((e & f) ^ (~e & g)) + K256[t] + W[t]) | 0;
      var t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) +
        ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0;
      d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0;
    H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
    H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0;
    H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
  }
  /* Hash msg continuing from state H after prefixLen bytes (multiple
     of 64). Lets HMAC cache its ipad/opad midstates, halving PBKDF2
     work — matters on the TV CPU. */
  function sha256From(Hin, prefixLen, msg) {
    var H = Hin.slice();
    var total = prefixLen + msg.length;
    var padded = new Uint8Array(((msg.length + 9 + 63) >> 6) << 6);
    padded.set(msg, 0);
    padded[msg.length] = 0x80;
    var dv = new DataView(padded.buffer);
    dv.setUint32(padded.length - 4, (total * 8) >>> 0);
    dv.setUint32(padded.length - 8, Math.floor(total / 536870912));
    for (var i = 0; i < padded.length; i += 64) shaCompress(H, padded, i);
    var out = new Uint8Array(32), odv = new DataView(out.buffer);
    for (i = 0; i < 8; i++) odv.setUint32(i * 4, H[i] >>> 0);
    return out;
  }
  function sha256(msg) { return sha256From(H0, 0, msg); }
  function hmacMidstates(key) {
    var k = key.length > 64 ? sha256(key) : key;
    var ipad = new Uint8Array(64), opad = new Uint8Array(64), i;
    for (i = 0; i < 64; i++) {
      var kb = i < k.length ? k[i] : 0;
      ipad[i] = kb ^ 0x36;
      opad[i] = kb ^ 0x5c;
    }
    var Hi = H0.slice(); shaCompress(Hi, ipad, 0);
    var Ho = H0.slice(); shaCompress(Ho, opad, 0);
    return { Hi: Hi, Ho: Ho };
  }
  function hmacWith(mid, msg) {
    return sha256From(mid.Ho, 64, sha256From(mid.Hi, 64, msg));
  }
  function pbkdf2(password, salt, iterations, dkLen) {
    var mid = hmacMidstates(password);
    var out = new Uint8Array(dkLen), done = 0, block = 1;
    while (done < dkLen) {
      var msg = concat(salt, new Uint8Array([
        (block >>> 24) & 255, (block >>> 16) & 255,
        (block >>> 8) & 255, block & 255]));
      var u = hmacWith(mid, msg), t = new Uint8Array(u), i, j;
      for (i = 1; i < iterations; i++) {
        u = hmacWith(mid, u);
        for (j = 0; j < 32; j++) t[j] ^= u[j];
      }
      var take = Math.min(32, dkLen - done);
      out.set(t.subarray(0, take), done);
      done += take; block++;
    }
    return out;
  }

  /* ---------------- AES-256 (encrypt block only; GCM is CTR) ------- */
  var SBOX = null;
  function buildSbox() {
    /* Generate the S-box (GF inverse + affine) instead of trusting a
       hand-typed 256-entry table. */
    var p = 1, q = 1, sbox = new Uint8Array(256), i;
    do {
      p = p ^ ((p << 1) & 255) ^ (p & 0x80 ? 0x1b : 0);
      q ^= q << 1; q ^= q << 2; q ^= q << 4;
      q &= 255;
      if (q & 0x80) q ^= 0x09;
      q &= 255;
      var x = q, s = q;
      for (i = 0; i < 4; i++) {
        s = ((s << 1) | (s >>> 7)) & 255;
        x ^= s;
      }
      sbox[p] = (x ^ 0x63) & 255;
    } while (p !== 1);
    sbox[0] = 0x63;
    return sbox;
  }
  function aesKeyExpand(key) {
    if (!SBOX) SBOX = buildSbox();
    var Nk = key.length / 4, Nr = Nk + 6;
    var w = new Uint8Array(16 * (Nr + 1));
    w.set(key, 0);
    var rcon = 1, i, j;
    for (i = Nk; i < 4 * (Nr + 1); i++) {
      var t0 = w[(i - 1) * 4], t1 = w[(i - 1) * 4 + 1],
        t2 = w[(i - 1) * 4 + 2], t3 = w[(i - 1) * 4 + 3];
      if (i % Nk === 0) {
        var tmp = t0;
        t0 = SBOX[t1] ^ rcon; t1 = SBOX[t2]; t2 = SBOX[t3]; t3 = SBOX[tmp];
        rcon = (rcon << 1) ^ (rcon & 0x80 ? 0x1b : 0);
        rcon &= 255;
      } else if (Nk > 6 && i % Nk === 4) {
        t0 = SBOX[t0]; t1 = SBOX[t1]; t2 = SBOX[t2]; t3 = SBOX[t3];
      }
      w[i * 4] = w[(i - Nk) * 4] ^ t0;
      w[i * 4 + 1] = w[(i - Nk) * 4 + 1] ^ t1;
      w[i * 4 + 2] = w[(i - Nk) * 4 + 2] ^ t2;
      w[i * 4 + 3] = w[(i - Nk) * 4 + 3] ^ t3;
      void j;
    }
    return { w: w, Nr: Nr };
  }
  function xtime(x) { return ((x << 1) ^ (x & 0x80 ? 0x1b : 0)) & 255; }
  function aesEncryptBlock(expanded, input) {
    var s = new Uint8Array(16), i, r, c;
    for (i = 0; i < 16; i++) s[i] = input[i] ^ expanded.w[i];
    for (r = 1; r <= expanded.Nr; r++) {
      for (i = 0; i < 16; i++) s[i] = SBOX[s[i]];
      /* ShiftRows (state is column-major: s[col*4+row]) */
      var t;
      t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
      t = s[2]; s[2] = s[10]; s[10] = t;
      t = s[6]; s[6] = s[14]; s[14] = t;
      t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
      if (r < expanded.Nr) {
        for (c = 0; c < 4; c++) {
          var a0 = s[c * 4], a1 = s[c * 4 + 1],
            a2 = s[c * 4 + 2], a3 = s[c * 4 + 3];
          s[c * 4] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3;
          s[c * 4 + 1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3;
          s[c * 4 + 2] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3);
          s[c * 4 + 3] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3);
        }
      }
      for (i = 0; i < 16; i++) s[i] ^= expanded.w[r * 16 + i];
    }
    return s;
  }

  /* ---------------- AES-256-GCM (pure JS) ---------------- */
  function ghashMul(x, y) {
    /* GF(2^128) multiply, GCM bit convention. */
    var z = new Uint8Array(16), v = new Uint8Array(y), i, j;
    for (i = 0; i < 16; i++) {
      for (j = 7; j >= 0; j--) {
        if ((x[i] >>> j) & 1) {
          for (var k = 0; k < 16; k++) z[k] ^= v[k];
        }
        var lsb = v[15] & 1;
        for (var m = 15; m > 0; m--) {
          v[m] = ((v[m] >>> 1) | ((v[m - 1] & 1) << 7)) & 255;
        }
        v[0] = (v[0] >>> 1) & 255;
        if (lsb) v[0] ^= 0xe1;
      }
    }
    return z;
  }
  function gcmCrypt(expanded, iv, data) {
    var out = new Uint8Array(data.length);
    var counter = new Uint8Array(16);
    counter.set(iv, 0);
    var dv = new DataView(counter.buffer);
    dv.setUint32(12, 1); /* J0 = IV||1; first data block uses IV||2 */
    for (var off = 0; off < data.length; off += 16) {
      var ctr = (dv.getUint32(12) + 1) >>> 0;
      dv.setUint32(12, ctr);
      var keystream = aesEncryptBlock(expanded, counter);
      var n = Math.min(16, data.length - off);
      for (var i = 0; i < n; i++) out[off + i] = data[off + i] ^ keystream[i];
    }
    return out;
  }
  function gcmTag(expanded, iv, ciphertext) {
    var H = aesEncryptBlock(expanded, new Uint8Array(16));
    var y = new Uint8Array(16), off, i;
    for (off = 0; off < ciphertext.length; off += 16) {
      var block = new Uint8Array(16);
      block.set(ciphertext.subarray(off, Math.min(off + 16,
        ciphertext.length)), 0);
      for (i = 0; i < 16; i++) y[i] ^= block[i];
      y = ghashMul(y, H);
    }
    var lenBlock = new Uint8Array(16);
    var dv = new DataView(lenBlock.buffer);
    dv.setUint32(12, (ciphertext.length * 8) >>> 0); /* AAD length 0 */
    for (i = 0; i < 16; i++) y[i] ^= lenBlock[i];
    y = ghashMul(y, H);
    var j0 = new Uint8Array(16);
    j0.set(iv, 0);
    new DataView(j0.buffer).setUint32(12, 1);
    var s = aesEncryptBlock(expanded, j0);
    var tag = new Uint8Array(16);
    for (i = 0; i < 16; i++) tag[i] = y[i] ^ s[i];
    return tag;
  }
  function aesGcmEncryptPure(key, iv, plaintext) {
    var expanded = aesKeyExpand(key);
    var ct = gcmCrypt(expanded, iv, plaintext);
    return concat(ct, gcmTag(expanded, iv, ct));
  }
  function aesGcmDecryptPure(key, iv, ctAndTag) {
    if (ctAndTag.length < 16) throw new Error('ciphertext too short');
    var ct = ctAndTag.subarray(0, ctAndTag.length - 16);
    var tag = ctAndTag.subarray(ctAndTag.length - 16);
    var expanded = aesKeyExpand(key);
    var expected = gcmTag(expanded, iv, ct);
    if (!timingSafeEqual(expected, tag)) {
      throw new Error('authentication failed');
    }
    return gcmCrypt(expanded, iv, ct);
  }

  /* ---------------- envelope: PBKDF2 + AES-GCM ----------------
     {v:1, kdf:'PBKDF2-SHA256', iter, salt, iv, ct} base64url fields.
     ct includes the 16-byte GCM tag (WebCrypto layout). */
  var SETUP_ITERATIONS = 310000;  /* pairing code is 60-bit; see SETUP.md */
  var PIN_ITERATIONS = 600000;    /* 6-digit PIN is 20-bit; see FAMILY.md */

  function subtle() {
    return (root.crypto && root.crypto.subtle &&
      root.isSecureContext !== false) ? root.crypto.subtle : null;
  }
  function deriveKeySubtle(sub, secret, salt, iterations) {
    return sub.importKey('raw', utf8(secret), 'PBKDF2', false,
      ['deriveKey']).then(function (base) {
      return sub.deriveKey(
        { name: 'PBKDF2', salt: salt, iterations: iterations,
          hash: 'SHA-256' },
        base, { name: 'AES-GCM', length: 256 }, false,
        ['encrypt', 'decrypt']);
    });
  }
  function encryptEnvelope(secret, plaintextObj, iterations) {
    var salt = randomBytes(16), iv = randomBytes(12);
    var plain = utf8(JSON.stringify(plaintextObj));
    var sub = subtle();
    var done = function (ct) {
      return { v: 1, kdf: 'PBKDF2-SHA256', iter: iterations,
        salt: b64(salt), iv: b64(iv), ct: b64(new Uint8Array(ct)) };
    };
    if (sub) {
      return deriveKeySubtle(sub, secret, salt, iterations)
        .then(function (key) {
          return sub.encrypt({ name: 'AES-GCM', iv: iv }, key, plain);
        }).then(done);
    }
    return Promise.resolve().then(function () {
      var key = pbkdf2(utf8(secret), salt, iterations, 32);
      return done(aesGcmEncryptPure(key, iv, plain));
    });
  }
  function decryptEnvelope(secret, envelope) {
    if (!envelope || envelope.v !== 1 ||
        envelope.kdf !== 'PBKDF2-SHA256') {
      return Promise.reject(new Error('bad envelope'));
    }
    var salt = unb64(envelope.salt), iv = unb64(envelope.iv);
    var ct = unb64(envelope.ct);
    var iterations = Number(envelope.iter) || 0;
    if (iterations < 10000 || iterations > 5000000) {
      return Promise.reject(new Error('bad iteration count'));
    }
    var sub = subtle();
    var parse = function (plain) {
      return JSON.parse(fromUtf8(new Uint8Array(plain)));
    };
    if (sub) {
      return deriveKeySubtle(sub, secret, salt, iterations)
        .then(function (key) {
          return sub.decrypt({ name: 'AES-GCM', iv: iv }, key, ct);
        }).then(parse);
    }
    return Promise.resolve().then(function () {
      var key = pbkdf2(utf8(secret), salt, iterations, 32);
      return parse(aesGcmDecryptPure(key, iv, ct));
    });
  }

  /* ---------------- pairing code ----------------
     12 chars Crockford base32 = 60 bits. Shown XXXX-XXXX-XXXX. */
  var CODE_ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
  function generateCode() {
    var bytes = randomBytes(12), out = '', i;
    for (i = 0; i < 12; i++) out += CODE_ALPHABET[bytes[i] & 31];
    return out;
  }
  function formatCode(code) {
    var c = normalizeCode(code);
    return c.slice(0, 4) + '-' + c.slice(4, 8) + '-' + c.slice(8, 12);
  }
  function normalizeCode(code) {
    return String(code || '').toUpperCase()
      .replace(/[^0-9A-Z]/g, '')
      .replace(/O/g, '0').replace(/[IL]/g, '1');
  }
  function isValidCode(code) {
    var c = normalizeCode(code);
    if (c.length !== 12) return false;
    for (var i = 0; i < 12; i++) {
      if (CODE_ALPHABET.indexOf(c[i]) === -1) return false;
    }
    return true;
  }
  /* Relay topic: hash of the code, so the relay (and anyone who sees
     the topic) learns nothing usable; brute-forcing the 60-bit code
     from the hash is infeasible. */
  function topicForCode(code) {
    return 'nylahbox-' +
      hex(sha256(utf8('nylahbox-setup:' + normalizeCode(code))))
        .slice(0, 32);
  }

  NB.SetupCrypto = {
    SETUP_ITERATIONS: SETUP_ITERATIONS,
    PIN_ITERATIONS: PIN_ITERATIONS,
    encryptEnvelope: encryptEnvelope,
    decryptEnvelope: decryptEnvelope,
    generateCode: generateCode,
    formatCode: formatCode,
    normalizeCode: normalizeCode,
    isValidCode: isValidCode,
    topicForCode: topicForCode,
    /* exposed for tests / cross-checks */
    _sha256: sha256, _pbkdf2: pbkdf2,
    _aesGcmEncryptPure: aesGcmEncryptPure,
    _aesGcmDecryptPure: aesGcmDecryptPure,
    _utf8: utf8, _fromUtf8: fromUtf8, _b64: b64, _unb64: unb64,
    _hex: hex, _randomBytes: randomBytes, _aesKeyExpand: aesKeyExpand,
    _aesEncryptBlock: aesEncryptBlock
  };
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = NB.SetupCrypto;
  }
})(typeof window !== 'undefined' ? window : globalThis);
