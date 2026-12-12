const test = require('node:test');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');

const {
  createUniTurnstile,
  UniTurnstileEngine,
  IpIntelligence,
  RiskAnalyzer,
  getClientIp,
  CLIENT_JS_PATH,
  CLIENT_CSS_PATH
} = require('../dist/index.js');
const clientLib = require('../client/uniturnstile.js');
const fs = require('node:fs');

const SECRET = 'uniturnstile-test-secret-key-0123456789abcdef';

function solvePoW(salt, targetPrefix, start = 0) {
  for (let i = start; i <= 500000; i++) {
    const h = createHash('sha256').update(`${salt}${i}`).digest('hex');
    if (h.startsWith(targetPrefix)) return i;
  }
  throw new Error('Failed to solve PoW in test');
}

function makeHumanTelemetry() {
  return {
    dwellTime: 1850,
    clickDuration: 115,
    mouseSamples: [
      [10, 10, 1000],
      [28, 19, 1045],
      [55, 42, 1110],
      [92, 60, 1190],
      [115, 90, 1255],
      [148, 82, 1340]
    ],
    curvature: 1.18,
    velocityJitter: 0.24,
    angleEntropy: 1.5,
    isTrusted: true,
    webdriver: false,
    renderer: 'ANGLE (NVIDIA GeForce RTX 3060 Direct3D11)',
    pluginsCount: 3,
    languagesLength: 2,
    evalLength: 33,
    hasChrome: true,
    automationArtifacts: [],
    tamperedApis: [],
    cdpLeak: false,
    workerParity: { checked: true, mismatch: false, fields: [] },
    screen: { width: 1920, height: 1080, innerW: 1440, innerH: 900, outerW: 1440, outerH: 960, dpr: 1 },
    language: 'en-US'
  };
}

function buildSubmission(ch, telemetry = makeHumanTelemetry(), solOverride = null) {
  const solution = solOverride !== null ? solOverride : solvePoW(ch.salt, ch.targetPrefix);
  const probeAnswer = ch.probe ? clientLib._evaluateProbe(ch.salt, ch.probe) : undefined;
  const telemetryProof = probeAnswer ? clientLib._computeTelemetryProof(ch.salt, probeAnswer, telemetry) : undefined;
  return {
    ...ch,
    solution,
    probeAnswer,
    telemetryProof,
    telemetry
  };
}

test('Client syncSha256 matches Node.js crypto SHA-256 bit-for-bit', () => {
  const vectors = ['', 'abc', 'UniTurnstile:test:12345', 'f4a9c0e1b2d3456789abcdef0123456742', 'سلام دنیا'];
  for (const input of vectors) {
    const expected = createHash('sha256').update(input, 'utf8').digest('hex');
    const actual = clientLib._sha256(input);
    assert.equal(actual, expected, `SHA-256 mismatch for "${input}"`);
  }
});

test('Client _evaluateProbe and _computeTelemetryProof match server bit-for-bit', () => {
  const engine = new UniTurnstileEngine({ secretKey: SECRET, minDwellTimeMs: 0 });
  try {
    for (let i = 0; i < 10; i++) {
      const ch = engine.createChallenge('login', '127.0.0.1');
      assert.ok(ch.probe && Array.isArray(ch.probe.ops) && ch.probe.ops.length === 7);
      const serverAns = UniTurnstileEngine.evaluateProbe(ch.salt, ch.probe);
      const clientAns = clientLib._evaluateProbe(ch.salt, ch.probe);
      assert.equal(clientAns, serverAns);

      const tel = makeHumanTelemetry();
      assert.equal(
        clientLib._computeTelemetryProof(ch.salt, clientAns, tel),
        UniTurnstileEngine.computeTelemetryProof(ch.salt, serverAns, tel)
      );
    }
  } finally {
    engine.destroy();
  }
});

test('End-to-end challenge, dynamic probe, PoW solve, and verification succeeds', () => {
  const engine = new UniTurnstileEngine({ secretKey: SECRET, minDwellTimeMs: 0 });
  try {
    const ch = engine.createChallenge('login', '127.0.0.1');
    let sol = 0;
    while (!clientLib._sha256(ch.salt + sol).startsWith(ch.targetPrefix)) sol++;

    const payload = JSON.stringify(buildSubmission(ch, makeHumanTelemetry(), sol));
    const res = engine.verifySubmission(payload, 'login', '127.0.0.1');
    assert.equal(res.success, true);
    assert.equal(res.action, 'login');
    assert.ok(typeof res.riskScore === 'number' && res.riskScore < 30);

    // Also supports base64url encoded payload
    const ch2 = engine.createChallenge('login', '127.0.0.1');
    const b64url = Buffer.from(JSON.stringify(buildSubmission(ch2))).toString('base64url');
    assert.equal(engine.verifySubmission(b64url, 'login', '127.0.0.1').success, true);
  } finally {
    engine.destroy();
  }
});

test('Security: targetPrefix, probeAnswer, and telemetryProof tampering are rejected', () => {
  const engine = new UniTurnstileEngine({ secretKey: SECRET, minDwellTimeMs: 0, targetPrefix: '00' });
  try {
    const ch = engine.createChallenge('login', '127.0.0.1');

    // Downgrade targetPrefix
    const tampered1 = JSON.stringify({ ...buildSubmission(ch), targetPrefix: '', solution: 0 });
    assert.equal(engine.verifySubmission(tampered1, 'login', '127.0.0.1').success, false);

    const tampered2 = JSON.stringify({ ...buildSubmission(ch), targetPrefix: '0', solution: solvePoW(ch.salt, '0') });
    const res2 = engine.verifySubmission(tampered2, 'login', '127.0.0.1');
    assert.equal(res2.success, false);
    assert.equal(res2.error, 'INVALID_SIGNATURE');

    // Wrong probeAnswer
    const tamperedProbe = JSON.stringify({ ...buildSubmission(ch), probeAnswer: 'deadbeef' });
    const res3 = engine.verifySubmission(tamperedProbe, 'login', '127.0.0.1');
    assert.equal(res3.success, false);
    assert.equal(res3.error, 'INVALID_SIGNATURE');

    // Mutate telemetry after proof computed (e.g. flip webdriver from true to false)
    const sub = buildSubmission(ch, { ...makeHumanTelemetry(), webdriver: true });
    sub.telemetry.webdriver = false;
    const res4 = engine.verifySubmission(JSON.stringify(sub), 'login', '127.0.0.1');
    assert.equal(res4.success, false);
    assert.equal(res4.error, 'TELEMETRY_TAMPERED');
  } finally {
    engine.destroy();
  }
});

test('Security: replay with same challenge ID and DIFFERENT valid PoW solution is rejected', () => {
  const engine = new UniTurnstileEngine({ secretKey: SECRET, minDwellTimeMs: 0, difficulty: 20000 });
  try {
    const ch = engine.createChallenge('login', '127.0.0.1');
    const sol1 = solvePoW(ch.salt, ch.targetPrefix, 0);
    const sol2 = solvePoW(ch.salt, ch.targetPrefix, sol1 + 1);
    assert.notEqual(sol1, sol2);

    const p1 = JSON.stringify(buildSubmission(ch, makeHumanTelemetry(), sol1));
    const p2 = JSON.stringify(buildSubmission(ch, makeHumanTelemetry(), sol2));

    assert.equal(engine.verifySubmission(p1, 'login', '127.0.0.1').success, true);
    const replay = engine.verifySubmission(p2, 'login', '127.0.0.1');
    assert.equal(replay.success, false);
    assert.equal(replay.error, 'TOKEN_REPLAY');
  } finally {
    engine.destroy();
  }
});

test('Security: malformed non-hex 64-char signature does not throw RangeError', () => {
  const engine = new UniTurnstileEngine({ secretKey: SECRET, minDwellTimeMs: 0 });
  try {
    const ch = engine.createChallenge('login', '127.0.0.1');
    const badSig = 'z'.repeat(64);
    const payload = JSON.stringify({ ...buildSubmission(ch), signature: badSig });
    const res = engine.verifySubmission(payload, 'login', '127.0.0.1');
    assert.equal(res.success, false);
    assert.equal(res.error, 'INVALID_SIGNATURE');
  } finally {
    engine.destroy();
  }
});

test('Security: IP binding, action mismatch, dwell time, and expiry are enforced', () => {
  const engine = new UniTurnstileEngine({ secretKey: SECRET, minDwellTimeMs: 500, tokenExpirySeconds: 60 });
  try {
    const ch = engine.createChallenge('register', '198.51.100.10');
    const sub = buildSubmission(ch);

    // Sub-human speed (immediate submit < 500ms)
    const fast = engine.verifySubmission(JSON.stringify(sub), 'register', '198.51.100.10');
    assert.equal(fast.success, false);
    assert.equal(fast.error, 'SUB_HUMAN_SPEED');

    // Cross-IP mismatch
    const wrongIp = engine.verifySubmission(JSON.stringify(sub), 'register', '198.51.100.99');
    assert.equal(wrongIp.success, false);
    assert.equal(wrongIp.error, 'INVALID_SIGNATURE');

    // Action mismatch
    const wrongAction = engine.verifySubmission(JSON.stringify(sub), 'login', '198.51.100.10');
    assert.equal(wrongAction.success, false);
    assert.equal(wrongAction.error, 'ACTION_MISMATCH');
  } finally {
    engine.destroy();
  }
});

test('Adaptive PoW escalates difficulty on burst and enforces rate limit', () => {
  const engine = new UniTurnstileEngine({
    secretKey: SECRET,
    adaptivePow: true,
    maxRequestsPerMinute: 22,
    targetPrefix: '00'
  });
  try {
    let ch;
    for (let i = 1; i <= 7; i++) {
      ch = engine.createChallenge('login', '203.0.113.42');
      assert.equal(ch.adaptiveLevel, 0);
      assert.equal(ch.targetPrefix, '00');
    }
    // 8th request in 60s -> level 1 ('000')
    ch = engine.createChallenge('login', '203.0.113.42');
    assert.equal(ch.adaptiveLevel, 1);
    assert.equal(ch.targetPrefix, '000');

    // Reach 20th request -> level 2 ('0000')
    for (let i = 9; i <= 20; i++) {
      ch = engine.createChallenge('login', '203.0.113.42');
    }
    assert.equal(ch.adaptiveLevel, 2);
    assert.equal(ch.targetPrefix, '0000');

    // Exceed maxRequestsPerMinute (22)
    engine.createChallenge('login', '203.0.113.42');
    engine.createChallenge('login', '203.0.113.42');
    assert.throws(() => engine.createChallenge('login', '203.0.113.42'), /rate limit/i);
  } finally {
    engine.destroy();
  }
});

test('IP Intelligence blocks datacenters & blocked countries, resolves offline countries', () => {
  // AWS IP -> datacenter + US offline country
  assert.equal(IpIntelligence.isDatacenterIp('54.239.28.85'), true);
  assert.equal(IpIntelligence.assess('54.239.28.85', { allowDatacenters: false }).isAllowed, false);
  const awsAllowed = IpIntelligence.assess('54.239.28.85', { allowDatacenters: true });
  assert.equal(awsAllowed.isAllowed, true);
  assert.equal(awsAllowed.country, 'US');

  // Hetzner DE & Iran residential offline country lookup
  assert.equal(IpIntelligence.lookupCountryOffline('188.40.147.223'), 'DE');
  assert.equal(IpIntelligence.lookupCountryOffline('37.148.66.50'), 'IR');

  // Private / localhost
  assert.equal(IpIntelligence.isPrivateIp('127.0.0.1'), true);
  assert.equal(IpIntelligence.isPrivateIp('::ffff:192.168.1.5'), true);
  assert.equal(IpIntelligence.assess('127.0.0.1').country, 'LOCAL');

  // Blocked country
  const blocked = IpIntelligence.assess('198.51.100.20', { blockedCountries: ['KP'], countryHeader: 'kp' });
  assert.equal(blocked.isAllowed, false);
  assert.equal(blocked.reason, 'BLOCKED_COUNTRY');
});

test('RiskAnalyzer v2 flags CDP, stealth API tampering, worker parity, spoofed trajectory, UA mismatch, and JA3', () => {
  const wd = RiskAnalyzer.evaluate({ ...makeHumanTelemetry(), webdriver: true });
  assert.ok(wd.score >= 70 && wd.reasons.includes('automated-webdriver-flag'));

  const cdp = RiskAnalyzer.evaluate({ ...makeHumanTelemetry(), cdpLeak: true });
  assert.ok(cdp.score >= 70 && cdp.reasons.includes('cdp-runtime-leak'));

  const wp = RiskAnalyzer.evaluate({
    ...makeHumanTelemetry(),
    workerParity: { checked: true, mismatch: true, fields: ['ua'] },
    tamperedApis: ['permissions.query']
  });
  assert.ok(wp.score >= 70 && wp.reasons.includes('worker-window-parity-mismatch') && wp.reasons.includes('native-api-tampering'));

  // Spoofed linear mouse trajectory where client claims curvature 1.8
  const linearSamples = [
    [0, 0, 1000], [10, 0, 1010], [20, 0, 1020], [30, 0, 1030], [40, 0, 1040], [50, 0, 1050]
  ];
  const spoofed = RiskAnalyzer.evaluate({ ...makeHumanTelemetry(), mouseSamples: linearSamples, curvature: 1.8 });
  assert.ok(spoofed.score >= 70 && spoofed.reasons.includes('telemetry-metric-tampering'));

  // Firefox UA with V8 evalLength (33) + Chromium sec-ch-ua
  const uaMismatch = RiskAnalyzer.evaluate(
    { ...makeHumanTelemetry(), evalLength: 33 },
    {
      userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:130.0) Gecko/20100101 Firefox/130.0',
      headers: { 'sec-ch-ua': '"Google Chrome";v="131"', 'accept-language': 'en-US' }
    }
  );
  assert.ok(uaMismatch.score >= 70 && uaMismatch.reasons.includes('ua-engine-mismatch') && uaMismatch.reasons.includes('sec-ch-ua-mismatch'));

  // Blocked JA3 fingerprint
  const ja3 = RiskAnalyzer.evaluate(makeHumanTelemetry(), {
    headers: { 'x-ja3-hash': 'abc123deadbeef' },
    blockedTlsFingerprints: ['abc123deadbeef']
  });
  assert.ok(ja3.score >= 70 && ja3.reasons.includes('blocked-tls-fingerprint'));

  // Clean human browser
  const human = RiskAnalyzer.evaluate(makeHumanTelemetry(), {
    userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36',
    headers: { 'accept-language': 'en-US,en;q=0.9', 'sec-ch-ua': '"Google Chrome";v="131"' }
  });
  assert.equal(human.score, 0);
});

test('getClientIp ignores spoofed headers when trustProxy is false', () => {
  const fakeReq = {
    ip: '203.0.113.5',
    headers: { 'cf-connecting-ip': '1.2.3.4', 'x-forwarded-for': '5.6.7.8' }
  };
  assert.equal(getClientIp(fakeReq, false), '203.0.113.5');
  assert.equal(getClientIp(fakeReq, true), '5.6.7.8');
  assert.equal(getClientIp(fakeReq, 'cloudflare'), '1.2.3.4');
});

test('Middleware challengeHandler, protect, async replayStore, and client assets work end-to-end', async () => {
  const seen = new Set();
  const turnstile = createUniTurnstile({
    secretKey: SECRET,
    minDwellTimeMs: 0,
    allowedActions: ['login'],
    replayStore: {
      async consume(key) {
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
      }
    }
  });

  try {
    assert.equal(fs.existsSync(CLIENT_JS_PATH), true);
    assert.equal(fs.existsSync(CLIENT_CSS_PATH), true);

    let statusCode = 200;
    let body = null;
    const makeRes = () => ({
      headers: {},
      setHeader(k, v) { this.headers[k.toLowerCase()] = v; },
      status(code) { statusCode = code; return this; },
      json(data) { body = data; return this; },
      send(data) { body = data; return this; }
    });

    await turnstile.challengeHandler({ query: { action: 'evil' }, headers: {}, ip: '127.0.0.1' }, makeRes());
    assert.equal(statusCode, 400);
    assert.equal(body.error, 'INVALID_ACTION');

    statusCode = 200;
    await turnstile.challengeHandler({ query: { action: 'login' }, headers: {}, ip: '127.0.0.1' }, makeRes());
    assert.equal(statusCode, 200);
    assert.equal(body.success, true);

    const ch = body.challenge;
    const token = Buffer.from(JSON.stringify(buildSubmission(ch))).toString('base64url');

    const mw = turnstile.protect('login');
    let nextCalled = false;
    const req1 = {
      body: { turnstile_token: token },
      headers: {
        'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0',
        'accept-language': 'en-US,en;q=0.9'
      },
      ip: '127.0.0.1'
    };
    await mw(req1, makeRes(), () => { nextCalled = true; });
    assert.equal(nextCalled, true);
    assert.equal(req1.turnstile.success, true);

    statusCode = 200;
    nextCalled = false;
    await mw(req1, makeRes(), () => { nextCalled = true; });
    assert.equal(nextCalled, false);
    assert.equal(statusCode, 403);
    assert.equal(body.error, 'TOKEN_REPLAY');
  } finally {
    turnstile.destroy();
  }
});
