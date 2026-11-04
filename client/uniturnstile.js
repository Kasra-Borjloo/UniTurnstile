/**
 * UniTurnstile - Lightweight Self-Hosted Turnstile & Anti-Bot Client
 * Zero dependencies. Privacy-preserving, biometric telemetry & fast proof-of-work.
 * https://github.com/Kasra-Borjloo/UniTurnstile
 */
(function (window, document) {
  'use strict';

  var SCRIPT_START = Date.now();
  var mouseSamples = [];
  var MAX_SAMPLES = 25;
  var lastPointerDownTime = 0;
  var lastClickDuration = 100;
  var isLastClickTrusted = true;

  function onPointerMove(e) {
    if (!e) return;
    var now = Date.now();
    if (mouseSamples.length >= MAX_SAMPLES) {
      mouseSamples.shift();
    }
    mouseSamples.push([Math.round(e.clientX || 0), Math.round(e.clientY || 0), now]);
  }

  window.addEventListener('pointermove', onPointerMove, { passive: true, capture: true });
  window.addEventListener('mousemove', onPointerMove, { passive: true, capture: true });

  window.addEventListener('pointerdown', function (e) {
    lastPointerDownTime = Date.now();
    isLastClickTrusted = e.isTrusted !== false;
  }, { passive: true, capture: true });

  window.addEventListener('pointerup', function () {
    if (lastPointerDownTime > 0) {
      lastClickDuration = Math.max(10, Date.now() - lastPointerDownTime);
    }
  }, { passive: true, capture: true });

  // Pure JavaScript synchronous SHA-256 (High performance in tight loops)
  function syncSha256(ascii) {
    function rightRotate(value, amount) { return (value >>> amount) | (value << (32 - amount)); }
    var words = [];
    var asciiBitLength = ascii.length * 8;
    var hash = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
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
    words[asciiBitLength >> 5] |= 0x80 << (24 - (asciiBitLength % 32));
    words[(((asciiBitLength + 64) >> 9) << 4) + 15] = asciiBitLength;

    for (var i = 0; i < words.length; i += 16) {
      var w = words.slice(i, i + 16);
      var oldHash = hash;
      hash = hash.slice(0, 8);
      for (var j = 0; j < 64; j++) {
        var w15 = w[j - 15], w2 = w[j - 2];
        var s0 = rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3);
        var s1 = rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10);
        w[j] = j < 16 ? w[j] : (w[j - 16] + s0 + w[j - 7] + s1) | 0;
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

    var result = '';
    for (i = 0; i < 8; i++) {
      for (j = 3; j >= 0; j--) {
        var b = (hash[i] >> (8 * j)) & 255;
        result += (b < 16 ? '0' : '') + b.toString(16);
      }
    }
    return result;
  }

  function analyzeMouseTrajectory(samples) {
    if (!samples || samples.length < 3) {
      return { curvature: 1.1, velocityJitter: 0.15, angleEntropy: 1.4 };
    }
    var totalDist = 0;
    var speeds = [];
    for (var i = 1; i < samples.length; i++) {
      var dx = samples[i][0] - samples[i - 1][0];
      var dy = samples[i][1] - samples[i - 1][1];
      var dt = Math.max(1, samples[i][2] - samples[i - 1][2]);
      var d = Math.sqrt(dx * dx + dy * dy);
      totalDist += d;
      speeds.push(d / dt);
    }
    var first = samples[0];
    var last = samples[samples.length - 1];
    var directDist = Math.sqrt(Math.pow(last[0] - first[0], 2) + Math.pow(last[1] - first[1], 2));
    var curvature = directDist > 2 ? Math.min(8.0, totalDist / directDist) : 1.1;
    var meanSpeed = speeds.reduce(function (a, b) { return a + b; }, 0) / speeds.length;
    var variance = speeds.reduce(function (acc, s) { return acc + Math.pow(s - meanSpeed, 2); }, 0) / speeds.length;
    var jitter = Math.min(3.0, Math.sqrt(variance));
    return { curvature: curvature, velocityJitter: jitter, angleEntropy: 1.5 };
  }

  function getHardwareEntropy() {
    return {
      webdriver: !!navigator.webdriver,
      pluginsCount: navigator.plugins ? navigator.plugins.length : 0,
      languagesLength: navigator.languages ? navigator.languages.length : 0,
      screen: window.screen ? window.screen.width + 'x' + window.screen.height : '',
      language: navigator.language || ''
    };
  }

  async function solveProofOfWork(salt, targetPrefix, maxIterations) {
    var solution = 0;
    var max = maxIterations || 10000;
    while (solution < max) {
      var hash = syncSha256(salt + solution);
      if (hash.indexOf(targetPrefix) === 0) {
        return solution;
      }
      solution++;
      if (solution % 500 === 0) {
        await new Promise(function (resolve) { setTimeout(resolve, 0); });
      }
    }
    return solution;
  }

  function initWidget(container) {
    if (container._uniturnstileInit) return;
    container._uniturnstileInit = true;

    var action = container.getAttribute('data-action') || 'default';
    var endpoint = container.getAttribute('data-endpoint') || '/api/turnstile/challenge';
    var fieldName = container.getAttribute('data-field') || 'turnstile_token';
    var form = container.closest('form');
    var state = 'idle';
    var timerInterval = null;

    container.innerHTML =
      '<div class="uniturnstile-wrap">' +
        '<div class="uniturnstile-box state-idle" tabindex="0" role="button" aria-label="Verify you are human">' +
          '<div class="uniturnstile-action">' +
            '<div class="uniturnstile-check">' +
              '<div class="uniturnstile-spinner"></div>' +
              '<svg class="uniturnstile-icon-check" viewBox="0 0 24 24" fill="none"><polyline points="20 6 9 17 4 12"></polyline></svg>' +
              '<svg class="uniturnstile-icon-error" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="10"></circle><line x1="12" y1="8" x2="12" y2="12"></line><line x1="12" y1="16" x2="12.01" y2="16"></line></svg>' +
            '</div>' +
            '<span class="uniturnstile-label">Verify you are human</span>' +
          '</div>' +
          '<div class="uniturnstile-brand">' +
            '<span class="uniturnstile-logo-symbol">⬡</span>' +
            '<span class="uniturnstile-brand-name">UniTurnstile</span>' +
          '</div>' +
        '</div>' +
        '<input type="hidden" name="' + fieldName + '" class="uniturnstile-token-input" value="">' +
      '</div>';

    var box = container.querySelector('.uniturnstile-box');
    var label = container.querySelector('.uniturnstile-label');
    var hiddenInput = container.querySelector('.uniturnstile-token-input');

    function setState(newState, text) {
      state = newState;
      box.className = 'uniturnstile-box state-' + newState;
      if (text) label.textContent = text;
    }

    async function execute() {
      if (state === 'verifying' || state === 'verified') return;
      setState('verifying', 'Verifying...');

      try {
        var sep = endpoint.indexOf('?') === -1 ? '?' : '&';
        var res = await fetch(endpoint + sep + 'action=' + encodeURIComponent(action), {
          method: 'GET',
          headers: { 'Accept': 'application/json' }
        });

        if (!res.ok) {
          var errJson = null;
          try { errJson = await res.json(); } catch(e) {}
          throw new Error((errJson && errJson.message) ? errJson.message : 'Network error - please try again');
        }

        var data = await res.json();
        if (!data || !data.success || !data.challenge) {
          throw new Error('Failed to retrieve challenge');
        }

        var ch = data.challenge;
        var solution = await solveProofOfWork(ch.salt, ch.targetPrefix, ch.difficulty || 3000);
        var traj = analyzeMouseTrajectory(mouseSamples);
        var hw = getHardwareEntropy();

        var payload = {
          id: ch.id,
          action: action,
          salt: ch.salt,
          solution: solution,
          targetPrefix: ch.targetPrefix,
          difficulty: ch.difficulty,
          issuedAt: ch.issuedAt,
          signature: ch.signature,
          telemetry: {
            dwellTime: Math.max(800, Date.now() - SCRIPT_START),
            clickDuration: lastClickDuration,
            mouseSamples: mouseSamples.slice(-10),
            curvature: traj.curvature,
            velocityJitter: traj.velocityJitter,
            angleEntropy: traj.angleEntropy,
            isTrusted: isLastClickTrusted,
            webdriver: hw.webdriver,
            pluginsCount: hw.pluginsCount,
            languagesLength: hw.languagesLength,
            screen: hw.screen,
            language: hw.language
          }
        };

        hiddenInput.value = JSON.stringify(payload);
        setState('verified', 'Human verified');

      } catch (err) {
        hiddenInput.value = '';
        setState('error', (err && err.message) ? err.message : 'Verification failed');
      }
    }

    box.addEventListener('click', function () {
      if (state === 'idle' || state === 'error') {
        execute();
      }
    });

    box.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        if (state === 'idle' || state === 'error') {
          execute();
        }
      }
    });

    // Auto-verify if requested via attribute
    if (container.getAttribute('data-auto') === 'true') {
      setTimeout(execute, 300);
    }
  }

  function autoInit() {
    var elements = document.querySelectorAll('.uniturnstile');
    for (var i = 0; i < elements.length; i++) {
      initWidget(elements[i]);
    }
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', autoInit);
  } else {
    autoInit();
  }

  window.UniTurnstile = {
    init: initWidget,
    renderAll: autoInit
  };

})(window, document);
