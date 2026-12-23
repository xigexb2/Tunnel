// The browser's side of the ModSecurity challenge (rules/challenge.conf,
// docs/challenge.md). The page that loads this script carries a token the
// server signed:
//
//   <meta name="msc-challenge" content="1.<issued>.<difficulty>.<mac>">
//
// The script finds the first nonce (0, 1, 2, ... in decimal) for which
// SHA-256("<token>.<nonce>") starts with <difficulty> zero bits, stores
// "<token>.<nonce>" in the cookie msc_pass and loads the page again. The
// server checks the cookie with @verifyChallenge. No dependencies, no
// network requests, nothing from the page but the token.
//
// With a challenge provider (modsecurity_challenge_provider), the page also
// names it and its site key:
//
//   <meta name="msc-provider" content="turnstile">
//   <meta name="msc-site-key" content="0x4AAAAAAA...">
//
// The script then loads the provider's widget instead of doing the work,
// and posts the widget's answer with the token to /.msc/verify. The server
// asks the provider about it and sets the cookie; the script loads the page
// again.
//
// The rule that challenged the request says which of the two it asks for
// (the action challenge:pow or challenge:interactive):
//
//   <meta name="msc-level" content="pow">
//
// "pow" is the work, also where there is a provider; "interactive" is the
// provider's widget, and where there is none the page says that the site
// cannot check the browser. Empty (rules that set TX:challenge themselves),
// the widget if there is a provider, else the work.
(function (root) {
  "use strict";

  var COOKIE = "msc_pass";
  // A day: the server decides how long a token is valid
  // (SecChallengeLifetime) and challenges again after it.
  var COOKIE_MAX_AGE = 86400;
  // Hashes between two pauses that let the page draw.
  var BATCH = 20000;
  // More reloads than this within LOOP_WINDOW ms means the cookie does not
  // come back (cookies blocked, an address that changes every request).
  var MAX_ATTEMPTS = 3;
  var LOOP_WINDOW = 60000;

  // SHA-256 (FIPS 180-4) of an ASCII string, as eight 32-bit words.
  var K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];
  var W = new Int32Array(64);
  // The message words, reused (grown for a longer text).
  var words = new Int32Array(16);

  // SHA-256 of the first `length` bytes of `bytes`.
  function sha256Bytes(bytes, length) {
    var count = (((length + 8) >> 6) + 1) * 16;
    if (words.length < count) words = new Int32Array(count);
    var i;
    for (i = 0; i < count; i++) words[i] = 0;
    for (i = 0; i < length; i++) words[i >> 2] |= bytes[i] << (24 - (i & 3) * 8);
    words[length >> 2] |= 0x80 << (24 - (length & 3) * 8);
    words[count - 1] = length * 8;

    var h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
    var h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
    for (var block = 0; block < count; block += 16) {
      var a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (i = 0; i < 64; i++) {
        if (i < 16) {
          W[i] = words[block + i];
        } else {
          var w15 = W[i - 15], w2 = W[i - 2];
          var s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
          var s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
          W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
        }
        var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        var t1 = (h + S1 + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
        var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        var t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0;
        d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
      h4 = (h4 + e) | 0; h5 = (h5 + f) | 0; h6 = (h6 + g) | 0; h7 = (h7 + h) | 0;
    }
    return [h0, h1, h2, h3, h4, h5, h6, h7];
  }

  // The bytes of an ASCII string.
  function ascii(text) {
    var bytes = new Uint8Array(text.length);
    for (var i = 0; i < text.length; i++) bytes[i] = text.charCodeAt(i) & 0xff;
    return bytes;
  }

  function sha256(text) {
    return sha256Bytes(ascii(text), text.length);
  }

  // Whether the hash starts with `bits` zero bits.
  function hasZeroBits(hash, bits) {
    for (var i = 0; bits > 0; i++, bits -= 32) {
      var word = hash[i] >>> 0;
      if (bits >= 32) {
        if (word !== 0) return false;
      } else if (word >>> (32 - bits) !== 0) {
        return false;
      }
    }
    return true;
  }

  // Looks for the nonce from `start`, at most `count` of them; the nonce,
  // or -1. "<token>." is written once; each nonce writes its digits after
  // it.
  function search(token, bits, start, count) {
    var prefix = ascii(token + ".");
    var bytes = new Uint8Array(prefix.length + 20);
    bytes.set(prefix);
    for (var nonce = start; nonce < start + count; nonce++) {
      var digits = String(nonce);
      for (var i = 0; i < digits.length; i++) bytes[prefix.length + i] = digits.charCodeAt(i);
      if (hasZeroBits(sha256Bytes(bytes, prefix.length + digits.length), bits)) return nonce;
    }
    return -1;
  }

  // "<token>.<nonce>" for the first nonce that does the work.
  function solve(token) {
    var bits = parseInt(token.split(".")[2], 10);
    for (var start = 0; ; start += BATCH) {
      var nonce = search(token, bits, start, BATCH);
      if (nonce >= 0) return token + "." + nonce;
    }
  }

  function solveInBatches(token, done) {
    var bits = parseInt(token.split(".")[2], 10);
    var start = 0;
    (function next() {
      var nonce = search(token, bits, start, BATCH);
      if (nonce >= 0) return done(token + "." + nonce);
      start += BATCH;
      setTimeout(next, 0);
    })();
  }

  function show(id) {
    var element = document.getElementById(id);
    if (element) element.hidden = false;
    var waiting = document.getElementById("msc-waiting");
    if (waiting && id !== "msc-waiting") waiting.hidden = true;
  }

  // Counts this attempt; false after MAX_ATTEMPTS within LOOP_WINDOW.
  function mayTryAgain() {
    try {
      var now = Date.now();
      var seen = JSON.parse(sessionStorage.getItem("msc-challenge") || "[]").filter(function (t) {
        return now - t < LOOP_WINDOW;
      });
      seen.push(now);
      sessionStorage.setItem("msc-challenge", JSON.stringify(seen));
      return seen.length <= MAX_ATTEMPTS;
    } catch (e) {
      return true;
    }
  }

  // The widgets: their script, and the global object it makes. Each
  // renders with render(element, {sitekey, callback, "error-callback"}).
  var PROVIDERS = {
    turnstile: { script: "https://challenges.cloudflare.com/turnstile/v0/api.js", global: "turnstile" },
    hcaptcha: { script: "https://js.hcaptcha.com/1/api.js", global: "hcaptcha" },
    recaptcha: { script: "https://www.google.com/recaptcha/api.js", global: "grecaptcha" }
  };

  function metaContent(name) {
    var meta = document.querySelector('meta[name="' + name + '"]');
    return (meta && meta.getAttribute("content")) || "";
  }

  // Posts the widget's answer; the server sets the cookie (204).
  function verify(token, response) {
    var request = new XMLHttpRequest();
    request.open("POST", "/.msc/verify");
    request.setRequestHeader("Content-Type", "application/x-www-form-urlencoded");
    request.onload = function () {
      if (request.status === 204) location.reload();
      else show("msc-failed");
    };
    request.onerror = function () {
      show("msc-failed");
    };
    request.send("token=" + encodeURIComponent(token) + "&response=" + encodeURIComponent(response));
  }

  function runProvider(token, name, siteKey) {
    var provider = PROVIDERS[name];
    if (!provider || !siteKey) return show("msc-failed");
    root.mscProviderLoaded = function () {
      var options = {
        sitekey: siteKey,
        callback: function (response) {
          verify(token, response);
        },
        "error-callback": function () {
          show("msc-failed");
        }
      };
      // Turnstile gives it back to the server, which checks it is the
      // token of this page (its letters, digits, - and _: no dots).
      if (name === "turnstile") options.cData = token.replace(/\./g, "_");
      root[provider.global].render(document.getElementById("msc-widget"), options);
    };
    var script = document.createElement("script");
    script.src = provider.script + "?render=explicit&onload=mscProviderLoaded";
    script.async = true;
    script.onerror = function () {
      show("msc-failed");
    };
    document.head.appendChild(script);
  }

  // What the page does: "pow", "provider" or "unavailable".
  function method(level, provider) {
    if (level === "pow") return "pow";
    if (provider) return "provider";
    return level === "interactive" ? "unavailable" : "pow";
  }

  function run() {
    var token = metaContent("msc-challenge");
    if (!token || !/^1\.\d+\.\d+\.[A-Za-z0-9_-]+$/.test(token)) return show("msc-failed");
    if (!navigator.cookieEnabled || !mayTryAgain()) return show("msc-failed");
    var provider = metaContent("msc-provider");
    switch (method(metaContent("msc-level"), provider)) {
      case "provider":
        return runProvider(token, provider, metaContent("msc-site-key"));
      case "unavailable":
        return show("msc-unavailable");
    }
    solveInBatches(token, function (value) {
      var cookie = COOKIE + "=" + value + "; Path=/; Max-Age=" + COOKIE_MAX_AGE + "; SameSite=Lax";
      if (location.protocol === "https:") cookie += "; Secure";
      document.cookie = cookie;
      if (document.cookie.indexOf(COOKIE + "=" + value) < 0) return show("msc-failed");
      location.reload();
    });
  }

  // For the tests (rules/challenge/test.mjs).
  if (typeof module === "object" && module.exports) {
    module.exports = { sha256: sha256, hasZeroBits: hasZeroBits, solve: solve, method: method };
  } else if (root.document) {
    if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", run);
    else run();
  }
})(this);
