/**
 * UniTurnstile - Lightweight Self-Hosted Turnstile & Anti-Bot Client
 * Zero dependencies. Privacy-preserving, biometric telemetry & fast proof-of-work.
 * https://github.com/Kasra-Borjloo/UniTurnstile
 */
(function (root, document) {
  'use strict';

  var DEFAULT_LOGO_URI = 'data:image/webp;base64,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';

  var SCRIPT_START = Date.now();
  var mouseSamples = [];
  var MAX_SAMPLES = 25;
  var lastPointerDownTime = 0;
  var lastClickDuration = 100;
  var isLastClickTrusted = true;
  var lastPointerType = '';
  var touchCount = 0;
  var scrollCount = 0;
  var keyCount = 0;

  var I18N = {
    en: {
      idle: 'Verify you are human',
      verifying: 'Verifying...',
      verified: 'Verified',
      expired: 'Verification expired — click to retry',
      error: 'Verification failed — click to retry',
      required: 'Please complete human verification first',
      powFailed: 'Security check failed — please try again',
      networkError: 'Network error — please try again'
    },
    fa: {
      idle: 'تأیید هویت انسانی',
      verifying: 'در حال بررسی...',
      verified: 'تأیید شد',
      expired: 'تأیید منقضی شد — برای تمدید کلیک کنید',
      error: 'خطا در تأیید — برای تلاش مجدد کلیک کنید',
      required: 'لطفاً ابتدا تأیید هویت انسانی را انجام دهید',
      powFailed: 'محاسبه امنیتی ناموفق بود — لطفاً مجدداً تلاش کنید',
      networkError: 'خطا در برقراری ارتباط با سرور — لطفاً مجدداً تلاش کنید'
    }
  };

  function onPointerMove(e) {
    if (!e) return;
    var now = Date.now();
    if (mouseSamples.length >= MAX_SAMPLES) {
      mouseSamples.shift();
    }
    mouseSamples.push([Math.round(e.clientX || 0), Math.round(e.clientY || 0), now]);
  }

  if (root && typeof root.addEventListener === 'function') {
    root.addEventListener('pointermove', onPointerMove, { passive: true, capture: true });
    root.addEventListener('mousemove', onPointerMove, { passive: true, capture: true });

    root.addEventListener('pointerdown', function (e) {
      lastPointerDownTime = Date.now();
      isLastClickTrusted = e.isTrusted !== false;
      if (e.pointerType) lastPointerType = String(e.pointerType);
    }, { passive: true, capture: true });

    root.addEventListener('pointerup', function () {
      if (lastPointerDownTime > 0) {
        lastClickDuration = Math.max(10, Date.now() - lastPointerDownTime);
      }
    }, { passive: true, capture: true });

    root.addEventListener('touchstart', function () {
      touchCount++;
      lastPointerType = 'touch';
    }, { passive: true, capture: true });

    root.addEventListener('scroll', function () {
      scrollCount++;
    }, { passive: true, capture: true });

    root.addEventListener('keydown', function () {
      keyCount++;
    }, { passive: true, capture: true });
  }

  // Pure JavaScript synchronous SHA-256 (ASCII/UTF-8 safe, zero dependencies)
  function syncSha256(str) {
    function rightRotate(value, amount) {
      return (value >>> amount) | (value << (32 - amount));
    }

    var ascii = unescape(encodeURIComponent(String(str)));
    var i, j;
    var result = '';
    var words = [];
    var asciiBitLength = ascii.length * 8;
    var hash = [
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ];
    var k = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
      0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
      0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
      0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
      0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
      0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ];

    for (i = 0; i < asciiBitLength; i += 8) {
      words[i >> 5] |= (ascii.charCodeAt(i / 8) & 255) << (24 - (i % 32));
    }
    words[asciiBitLength >> 5] |= 0x80 << (24 - (asciiBitLength % 32));
    words[(((asciiBitLength + 64) >> 9) << 4) + 15] = asciiBitLength;

    for (i = 0; i < words.length; i += 16) {
      var w = words.slice(i, i + 16);
      var oldHash = hash;
      hash = hash.slice(0, 8);
      for (j = 0; j < 64; j++) {
        var w15 = w[j - 15] || 0;
        var w2 = w[j - 2] || 0;
        var s0 = rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3);
        var s1 = rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10);
        w[j] = j < 16 ? (w[j] || 0) : ((w[j - 16] || 0) + s0 + (w[j - 7] || 0) + s1) | 0;
        var s1_maj = rightRotate(hash[0], 2) ^ rightRotate(hash[0], 13) ^ rightRotate(hash[0], 22);
        var maj = (hash[0] & hash[1]) ^ (hash[0] & hash[2]) ^ (hash[1] & hash[2]);
        var t2 = (s1_maj + maj) | 0;
        var s1_ch = rightRotate(hash[4], 6) ^ rightRotate(hash[4], 11) ^ rightRotate(hash[4], 25);
        var ch = (hash[4] & hash[5]) ^ (~hash[4] & hash[6]);
        var t1 = (hash[7] + s1_ch + ch + k[j] + w[j]) | 0;
        hash = [(t1 + t2) | 0].concat(hash);
        hash[4] = (hash[4] + t1) | 0;
      }
      for (j = 0; j < 8; j++) hash[j] = (hash[j] + oldHash[j]) | 0;
    }

    for (i = 0; i < 8; i++) {
      for (j = 3; j >= 0; j--) {
        var b = (hash[i] >> (8 * j)) & 255;
        result += (b < 16 ? '0' : '') + b.toString(16);
      }
    }
    return result;
  }

  function evaluateProbe(salt, probe) {
    if (!probe || !Array.isArray(probe.ops)) return '';
    var saltHead = (parseInt(String(salt).slice(0, 8), 16) || 0) >>> 0;
    var acc = ((Number(probe.seed) >>> 0) ^ saltHead) >>> 0;
    var imul = Math.imul || function (a, b) {
      var ah = (a >>> 16) & 0xffff, al = a & 0xffff;
      var bh = (b >>> 16) & 0xffff, bl = b & 0xffff;
      return ((al * bl) + (((ah * bl + al * bh) << 16) >>> 0)) | 0;
    };
    for (var i = 0; i < probe.ops.length; i++) {
      var step = probe.ops[i];
      var arg = Number(step.arg) >>> 0;
      if (step.op === 'xor') {
        acc = (acc ^ arg) >>> 0;
      } else if (step.op === 'add') {
        acc = (acc + arg) >>> 0;
      } else if (step.op === 'mul') {
        acc = imul(acc, arg | 1) >>> 0;
      } else if (step.op === 'rot') {
        var r = (arg % 31) + 1;
        acc = ((acc << r) | (acc >>> (32 - r))) >>> 0;
      } else if (step.op === 'mix') {
        acc = (acc ^ (acc >>> 16)) >>> 0;
        acc = imul(acc, 0x45d9f3b) >>> 0;
        acc = ((acc ^ (acc >>> 16)) + arg) >>> 0;
      }
    }
    var hex = acc.toString(16);
    while (hex.length < 8) hex = '0' + hex;
    return hex;
  }

  function computeTelemetryProof(salt, probeAnswer, t) {
    var dwell = (t && typeof t.dwellTime === 'number') ? Math.round(t.dwellTime) : 0;
    var click = (t && typeof t.clickDuration === 'number') ? Math.round(t.clickDuration) : 0;
    var wd = (t && t.webdriver === true) ? 1 : 0;
    var trusted = (t && t.isTrusted === false) ? 0 : 1;
    var cdp = (t && t.cdpLeak === true) ? 1 : 0;
    var tampered = (t && Array.isArray(t.tamperedApis)) ? t.tamperedApis.length : 0;
    var artifacts = (t && Array.isArray(t.automationArtifacts)) ? t.automationArtifacts.length : 0;
    var wpMismatch = (t && t.workerParity && t.workerParity.mismatch) ? 1 : 0;
    var canonical = String(salt) + ':' + String(probeAnswer) + ':' + dwell + ':' + click + ':' + wd + ':' + trusted + ':' + cdp + ':' + tampered + ':' + artifacts + ':' + wpMismatch;
    return syncSha256(canonical).slice(0, 32);
  }

  function analyzeMouseTrajectory(samples) {
    if (!samples || samples.length < 3) {
      return { curvature: 1.1, velocityJitter: 0.15, angleEntropy: 1.4 };
    }
    var totalDist = 0;
    var speeds = [];
    var angles = [];
    for (var i = 1; i < samples.length; i++) {
      var dx = samples[i][0] - samples[i - 1][0];
      var dy = samples[i][1] - samples[i - 1][1];
      var dt = Math.max(1, samples[i][2] - samples[i - 1][2]);
      var d = Math.sqrt(dx * dx + dy * dy);
      totalDist += d;
      speeds.push(d / dt);
      if (d > 0.5) angles.push(Math.atan2(dy, dx));
    }
    var first = samples[0];
    var last = samples[samples.length - 1];
    var directDist = Math.sqrt(Math.pow(last[0] - first[0], 2) + Math.pow(last[1] - first[1], 2));
    var curvature = directDist > 2 ? Math.min(8.0, totalDist / directDist) : 1.1;
    var meanSpeed = speeds.reduce(function (a, b) { return a + b; }, 0) / speeds.length;
    var variance = speeds.reduce(function (acc, s) { return acc + Math.pow(s - meanSpeed, 2); }, 0) / speeds.length;
    var jitter = Math.min(3.0, Math.sqrt(variance));

    var angleEntropy = 1.4;
    if (angles.length >= 3) {
      var bins = [0, 0, 0, 0, 0, 0, 0, 0];
      var turns = 0;
      for (var k = 1; k < angles.length; k++) {
        var diff = angles[k] - angles[k - 1];
        while (diff <= -Math.PI) diff += 2 * Math.PI;
        while (diff > Math.PI) diff -= 2 * Math.PI;
        var bin = Math.min(7, Math.max(0, Math.floor(((diff + Math.PI) / (2 * Math.PI)) * 8)));
        bins[bin]++;
        turns++;
      }
      if (turns > 0) {
        var h = 0;
        for (var b = 0; b < 8; b++) {
          if (bins[b] > 0) {
            var p = bins[b] / turns;
            h -= p * (Math.log(p) / Math.LN2);
          }
        }
        angleEntropy = Math.round(h * 1000) / 1000;
      }
    }
    return { curvature: curvature, velocityJitter: jitter, angleEntropy: angleEntropy };
  }

  function detectAutomationArtifacts() {
    var found = [];
    if (!root) return found;
    var globals = [
      '__playwright__binding__', '__pwInitScripts', '_phantom', '__nightmare',
      'callPhantom', 'domAutomation', 'domAutomationController', '_Selenium_IDE_Recorder',
      '__webdriver_evaluate', '__selenium_evaluate', '__webdriver_script_function',
      '__fxdriver_evaluate', '__driver_evaluate', '__webdriver_unwrapped'
    ];
    for (var i = 0; i < globals.length; i++) {
      try {
        if (typeof root[globals[i]] !== 'undefined') found.push(globals[i]);
      } catch (e) {}
    }
    try {
      var keys = Object.keys(root);
      for (var j = 0; j < keys.length; j++) {
        if (/^cdc_[a-zA-Z0-9_]+$/.test(keys[j])) {
          found.push('chromedriver_cdc');
          break;
        }
      }
    } catch (e) {}
    return found;
  }

  function detectTamperedApis() {
    var tampered = [];
    var nativeRe = /\{\s*\[native code\]\s*\}/;
    function checkFn(fn, name) {
      if (typeof fn !== 'function') return;
      try {
        var s = Function.prototype.toString.call(fn);
        if (!nativeRe.test(s)) tampered.push(name);
      } catch (e) {}
    }
    try {
      if (navigator && navigator.permissions) checkFn(navigator.permissions.query, 'permissions.query');
      if (typeof HTMLCanvasElement !== 'undefined' && HTMLCanvasElement.prototype) {
        checkFn(HTMLCanvasElement.prototype.toDataURL, 'canvas.toDataURL');
      }
      if (typeof WebGLRenderingContext !== 'undefined' && WebGLRenderingContext.prototype) {
        checkFn(WebGLRenderingContext.prototype.getParameter, 'webgl.getParameter');
      }
      if (typeof Navigator !== 'undefined' && Navigator.prototype) {
        var desc = Object.getOwnPropertyDescriptor(Navigator.prototype, 'webdriver');
        if (desc && typeof desc.get === 'function') checkFn(desc.get, 'navigator.webdriver');
      }
    } catch (e) {}
    return tampered;
  }

  function detectCdpLeak() {
    var leaked = false;
    try {
      var err = new Error();
      Object.defineProperty(err, 'stack', {
        get: function () {
          leaked = true;
          return '';
        }
      });
      if (typeof console !== 'undefined' && typeof console.debug === 'function') {
        console.debug(err);
      }
    } catch (e) {}
    return leaked;
  }

  function checkWorkerParity() {
    return new Promise(function (resolve) {
      if (typeof Worker === 'undefined' || typeof Blob === 'undefined' || typeof URL === 'undefined' || typeof URL.createObjectURL !== 'function') {
        return resolve({ checked: false, mismatch: false });
      }
      var settled = false;
      var worker = null;
      var blobUrl = null;
      var timer = setTimeout(function () {
        if (!settled) {
          settled = true;
          try { if (worker) worker.terminate(); } catch (e) {}
          try { if (blobUrl) URL.revokeObjectURL(blobUrl); } catch (e) {}
          resolve({ checked: false, mismatch: false });
        }
      }, 300);

      try {
        var code = 'self.onmessage=function(){postMessage({ua:navigator.userAgent||"",hc:navigator.hardwareConcurrency||0,lang:navigator.language||""});};';
        blobUrl = URL.createObjectURL(new Blob([code], { type: 'application/javascript' }));
        worker = new Worker(blobUrl);
        worker.onmessage = function (ev) {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          var w = ev.data || {};
          var mismatches = [];
          if (w.ua && navigator.userAgent && w.ua !== navigator.userAgent) mismatches.push('ua');
          if (w.hc && navigator.hardwareConcurrency && w.hc !== navigator.hardwareConcurrency) mismatches.push('hc');
          if (w.lang && navigator.language && w.lang.split('-')[0] !== navigator.language.split('-')[0]) mismatches.push('lang');
          try { worker.terminate(); } catch (e) {}
          try { URL.revokeObjectURL(blobUrl); } catch (e) {}
          resolve({ checked: true, mismatch: mismatches.length > 0, fields: mismatches });
        };
        worker.onerror = function () {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          try { if (worker) worker.terminate(); } catch (e) {}
          try { if (blobUrl) URL.revokeObjectURL(blobUrl); } catch (e) {}
          resolve({ checked: false, mismatch: false });
        };
        worker.postMessage(1);
      } catch (e) {
        if (!settled) {
          settled = true;
          clearTimeout(timer);
          try { if (blobUrl) URL.revokeObjectURL(blobUrl); } catch (ex) {}
          resolve({ checked: false, mismatch: false });
        }
      }
    });
  }

  function getHardwareEntropy() {
    var renderer = '';
    try {
      var canvas = document.createElement('canvas');
      var gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
      if (gl) {
        var ext = gl.getExtension('WEBGL_debug_renderer_info');
        if (ext) {
          renderer = gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) || '';
        }
      }
    } catch (e) {}

    var tz = '';
    try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) {}

    var evalLen = 0;
    try { evalLen = eval.toString().length; } catch (e) {}

    return {
      webdriver: navigator.webdriver === true || !!(document && document.documentElement && document.documentElement.getAttribute('webdriver')),
      renderer: renderer,
      pluginsCount: navigator.plugins ? navigator.plugins.length : 0,
      languagesLength: navigator.languages ? navigator.languages.length : 1,
      evalLength: evalLen,
      hardwareConcurrency: navigator.hardwareConcurrency || 0,
      deviceMemory: navigator.deviceMemory || 0,
      timezone: tz,
      hasChrome: !!(root && root.chrome),
      automationArtifacts: detectAutomationArtifacts(),
      tamperedApis: detectTamperedApis(),
      cdpLeak: detectCdpLeak(),
      screen: {
        width: root.screen ? root.screen.width : 0,
        height: root.screen ? root.screen.height : 0,
        innerW: root.innerWidth || 0,
        innerH: root.innerHeight || 0,
        outerW: root.outerWidth || 0,
        outerH: root.outerHeight || 0,
        dpr: root.devicePixelRatio || 1
      },
      language: navigator.language || ''
    };
  }

  async function solveProofOfWork(salt, targetPrefix, maxIterations, failMsg) {
    var solution = 0;
    var max = Math.max(100, Number(maxIterations) || 5000);
    var prefix = String(targetPrefix || '00').toLowerCase();

    while (solution <= max) {
      var hash = syncSha256(String(salt) + String(solution));
      if (hash.indexOf(prefix) === 0) {
        return solution;
      }
      solution++;
      if (solution % 400 === 0) {
        await new Promise(function (resolve) { setTimeout(resolve, 0); });
      }
    }
    throw new Error(failMsg || 'Security check failed — please try again');
  }

  function resolveElement(target) {
    if (!target) return null;
    if (typeof target === 'string') return document.querySelector(target);
    return target;
  }

  function initWidget(target, options) {
    var container = resolveElement(target);
    if (!container) return null;
    if (container._uniturnstileApi) return container._uniturnstileApi;

    var opts = options || {};
    var action = opts.action || container.getAttribute('data-action') || 'default';
    var endpoint = opts.endpoint || container.getAttribute('data-endpoint') || '/api/turnstile/challenge';
    var fieldName = opts.fieldName || container.getAttribute('data-field') || 'turnstile_token';
    var theme = opts.theme || container.getAttribute('data-theme') || 'dark';
    var logoUrl = opts.logo || container.getAttribute('data-logo') || DEFAULT_LOGO_URI;
    var langKey = opts.lang || container.getAttribute('data-lang') || 'en';
    var t = I18N[langKey] || I18N.en;
    var idleText = opts.label || container.getAttribute('data-label') || t.idle;
    var dir = langKey === 'fa' ? 'rtl' : 'ltr';
    var form = container.closest ? container.closest('form') : null;

    var state = 'idle';
    var timerInterval = null;
    var expirySeconds = 120;
    var remainingSeconds = 120;

    container.innerHTML =
      '<div class="uniturnstile-wrap theme-' + theme + '" dir="' + dir + '">' +
        '<div class="uniturnstile-box state-idle" tabindex="0" role="button" aria-label="' + idleText + '">' +
          '<div class="uniturnstile-action">' +
            '<div class="uniturnstile-check">' +
              '<div class="uniturnstile-spinner"></div>' +
              '<svg class="uniturnstile-icon-check" viewBox="0 0 24 24" fill="none"><polyline points="20 6 9 17 4 12"></polyline></svg>' +
              '<svg class="uniturnstile-icon-expired" viewBox="0 0 24 24" fill="none"><path d="M23 4v6h-6"></path><path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"></path></svg>' +
              '<svg class="uniturnstile-icon-error" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>' +
            '</div>' +
            '<span class="uniturnstile-label"></span>' +
          '</div>' +
          '<div class="uniturnstile-brand">' +
            '<img class="uniturnstile-logo-img" src="' + logoUrl + '" alt="UniTurnstile" width="26" height="26" draggable="false">' +
            '<span class="uniturnstile-brand-name">UniTurnstile</span>' +
          '</div>' +
        '</div>' +
        '<div class="uniturnstile-timer-wrap"><div class="uniturnstile-timer-bar"></div></div>' +
        '<input type="hidden" name="' + fieldName + '" class="uniturnstile-token-input" value="">' +
      '</div>';

    var box = container.querySelector('.uniturnstile-box');
    var label = container.querySelector('.uniturnstile-label');
    var timerBar = container.querySelector('.uniturnstile-timer-bar');
    var hiddenInput = container.querySelector('.uniturnstile-token-input');
    label.textContent = idleText;

    function emit(eventName, detail) {
      try {
        container.dispatchEvent(new CustomEvent(eventName, { bubbles: true, detail: detail }));
      } catch (e) {}
    }

    function setState(newState, text) {
      state = newState;
      box.className = 'uniturnstile-box state-' + newState;
      if (text) label.textContent = text;
    }

    function clearTimer() {
      if (timerInterval) {
        clearInterval(timerInterval);
        timerInterval = null;
      }
    }

    function startExpiryTimer(seconds) {
      clearTimer();
      expirySeconds = Math.max(15, Number(seconds) || 120);
      remainingSeconds = expirySeconds;
      if (timerBar) timerBar.style.width = '100%';

      timerInterval = setInterval(function () {
        remainingSeconds--;
        var pct = Math.max(0, (remainingSeconds / expirySeconds) * 100);
        if (timerBar) timerBar.style.width = pct + '%';

        if (remainingSeconds <= 0) {
          clearTimer();
          hiddenInput.value = '';
          setState('expired', t.expired);
          if (typeof opts.onExpire === 'function') opts.onExpire();
          emit('uniturnstile:expired', { action: action });
        }
      }, 1000);
    }

    function reset() {
      clearTimer();
      hiddenInput.value = '';
      if (timerBar) timerBar.style.width = '0%';
      setState('idle', idleText);
    }

    function shake(msg) {
      box.classList.remove('uniturnstile-shake');
      void box.offsetWidth;
      box.classList.add('uniturnstile-shake');
      if (msg && state !== 'verified') {
        label.textContent = msg;
      }
    }

    async function execute() {
      if (state === 'verifying' || state === 'verified') return hiddenInput.value || null;
      clearTimer();
      setState('verifying', t.verifying);
      box.classList.remove('uniturnstile-shake');

      try {
        var sep = endpoint.indexOf('?') === -1 ? '?' : '&';
        var res = await fetch(endpoint + sep + 'action=' + encodeURIComponent(action), {
          method: 'GET',
          credentials: 'same-origin',
          headers: { 'Accept': 'application/json' }
        });

        if (!res.ok) {
          var errJson = null;
          try { errJson = await res.json(); } catch (e) {}
          throw new Error((errJson && errJson.message) ? errJson.message : t.networkError);
        }

        var data = await res.json();
        if (!data || !data.success || !data.challenge) {
          throw new Error(t.networkError);
        }

        var ch = data.challenge;
        var workerParityPromise = checkWorkerParity();
        var probeAnswer = ch.probe ? evaluateProbe(ch.salt, ch.probe) : '';
        var solution = await solveProofOfWork(ch.salt, ch.targetPrefix, ch.difficulty || 5000, t.powFailed);
        var workerParity = await workerParityPromise;
        var traj = analyzeMouseTrajectory(mouseSamples);
        var hw = getHardwareEntropy();

        var telemetry = {
          dwellTime: Math.max(800, Date.now() - SCRIPT_START),
          clickDuration: lastClickDuration,
          mouseSamples: mouseSamples.slice(-15),
          curvature: traj.curvature,
          velocityJitter: traj.velocityJitter,
          angleEntropy: traj.angleEntropy,
          touchCount: touchCount,
          scrollCount: scrollCount,
          keyCount: keyCount,
          pointerType: lastPointerType,
          isTrusted: isLastClickTrusted,
          webdriver: hw.webdriver,
          renderer: hw.renderer,
          pluginsCount: hw.pluginsCount,
          languagesLength: hw.languagesLength,
          evalLength: hw.evalLength,
          hardwareConcurrency: hw.hardwareConcurrency,
          deviceMemory: hw.deviceMemory,
          timezone: hw.timezone,
          hasChrome: hw.hasChrome,
          automationArtifacts: hw.automationArtifacts,
          tamperedApis: hw.tamperedApis,
          cdpLeak: hw.cdpLeak,
          workerParity: workerParity,
          screen: hw.screen,
          language: hw.language
        };

        var payload = {
          id: ch.id,
          action: ch.action || action,
          salt: ch.salt,
          solution: solution,
          targetPrefix: ch.targetPrefix,
          difficulty: ch.difficulty,
          issuedAt: ch.issuedAt,
          signature: ch.signature,
          probeAnswer: probeAnswer || undefined,
          telemetryProof: probeAnswer ? computeTelemetryProof(ch.salt, probeAnswer, telemetry) : undefined,
          telemetry: telemetry
        };

        var jsonStr = JSON.stringify(payload);
        var tokenStr = btoa(unescape(encodeURIComponent(jsonStr)))
          .replace(/\+/g, '-')
          .replace(/\//g, '_')
          .replace(/=+$/, '');
        hiddenInput.value = tokenStr;
        setState('verified', t.verified);
        // Expire slightly before server expiry so users never submit a stale token
        startExpiryTimer(Math.max(20, (Number(ch.expiresIn) || 180) - 15));

        if (typeof opts.onSuccess === 'function') opts.onSuccess(tokenStr);
        emit('uniturnstile:success', { action: action, token: tokenStr });
        return tokenStr;
      } catch (err) {
        hiddenInput.value = '';
        var errMsg = (err && err.message) ? err.message : t.error;
        setState('error', errMsg);
        if (typeof opts.onError === 'function') opts.onError(err);
        emit('uniturnstile:error', { action: action, message: errMsg });
        return null;
      }
    }

    box.addEventListener('click', function () {
      if (state === 'idle' || state === 'error' || state === 'expired') {
        execute();
      }
    });

    box.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        if (state === 'idle' || state === 'error' || state === 'expired') {
          execute();
        }
      }
    });

    if (form && container.getAttribute('data-no-guard') !== 'true') {
      form.addEventListener('submit', function (e) {
        if (!hiddenInput.value) {
          e.preventDefault();
          shake(t.required);
          box.focus();
        }
      });
    }

    if (opts.auto || container.getAttribute('data-auto') === 'true') {
      setTimeout(execute, 300);
    }

    var api = {
      execute: execute,
      reset: reset,
      getToken: function () { return hiddenInput.value || ''; },
      getState: function () { return state; }
    };
    container._uniturnstileApi = api;
    return api;
  }

  function autoInit() {
    if (!document || !document.querySelectorAll) return;
    var elements = document.querySelectorAll('.uniturnstile');
    for (var i = 0; i < elements.length; i++) {
      initWidget(elements[i]);
    }
  }

  if (document && document.addEventListener) {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', autoInit);
    } else {
      autoInit();
    }
  }

  var exported = {
    init: initWidget,
    renderAll: autoInit,
    reset: function (target) {
      var el = resolveElement(target);
      if (el && el._uniturnstileApi) el._uniturnstileApi.reset();
    },
    getToken: function (target) {
      var el = resolveElement(target);
      return (el && el._uniturnstileApi) ? el._uniturnstileApi.getToken() : '';
    },
    execute: function (target) {
      var el = resolveElement(target);
      return (el && el._uniturnstileApi) ? el._uniturnstileApi.execute() : Promise.resolve(null);
    },
    _sha256: syncSha256,
    _evaluateProbe: evaluateProbe,
    _computeTelemetryProof: computeTelemetryProof
  };

  if (root) {
    root.UniTurnstile = exported;
  }
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = exported;
  }
})(typeof window !== 'undefined' ? window : globalThis, typeof document !== 'undefined' ? document : null);
