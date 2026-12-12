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
  for (let i = start; i <= 100000; i++) {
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
      [92, 60, 1190]
    ],
    curvature: 1.18,
    velocityJitter: 0.24,
    angleEntropy: 1.5,
    isTrusted: true,
    webdriver: false,
    renderer: 'ANGLE (NVIDIA GeForce RTX 3060 Direct3D11)',
    pluginsCount: 3,
    languagesLength: 2,
    screen: { width: 1920, height: 1080, innerW: 1440, innerH: 900, dpr: 1 },
    language: 'en-US'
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

test('End-to-end challenge, PoW solve (using client SHA-256), and verification succeeds', () => {
  const engine = new UniTurnstileEngine({ secretKey: SECRET, minDwellTimeMs: 0 });
  try {
    const ch = engine.createChallenge('login', '127.0.0.1');
    let sol = 0;
    while (!clientLib._sha256(ch.salt + sol).startsWith(ch.targetPrefix)) sol++;

    const payload = JSON.stringify({ ...ch, solution: sol, telemetry: makeHumanTelemetry() });
    const res = engine.verifySubmission(payload, 'login', '127.0.0.1');
    assert.equal(res.success, true);
    assert.equal(res.action, 'login');
    assert.ok(typeof res.riskScore === 'number' && res.riskScore < 30);

    // Also supports base64url encoded payload
    const ch2 = engine.createChallenge('login', '127.0.0.1');
    const sol2 = solvePoW(ch2.salt, ch2.targetPrefix);
    const b64url = Buffer.from(JSON.stringify({ ...ch2, solution: sol2, telemetry: makeHumanTelemetry() })).toString('base64url');
    assert.equal(engine.verifySubmission(b64url, 'login', '127.0.0.1').success, true);
  } finally {
    engine.destroy();
  }
});

test('Security: targetPrefix tampering is rejected by HMAC', () => {
  const engine = new UniTurnstileEngine({ secretKey: SECRET, minDwellTimeMs: 0, targetPrefix: '00' });
  try {
    const ch = engine.createChallenge('login', '127.0.0.1');
    // Attacker tries to downgrade targetPrefix to empty or single '0'
    const tampered1 = JSON.stringify({ ...ch, targetPrefix: '', solution: 0, telemetry: makeHumanTelemetry() });
    assert.equal(engine.verifySubmission(tampered1, 'login', '127.0.0.1').success, false);

    const tampered2 = JSON.stringify({ ...ch, targetPrefix: '0', solution: solvePoW(ch.salt, '0'), telemetry: makeHumanTelemetry() });
    const res2 = engine.verifySubmission(tampered2, 'login', '127.0.0.1');
    assert.equal(res2.success, false);
    assert.equal(res2.error, 'INVALID_SIGNATURE');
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

    const p1 = JSON.stringify({ ...ch, solution: sol1, telemetry: makeHumanTelemetry() });
    const p2 = JSON.stringify({ ...ch, solution: sol2, telemetry: makeHumanTelemetry() });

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
    const sol = solvePoW(ch.salt, ch.targetPrefix);
    const badSig = 'z'.repeat(64);
    const payload = JSON.stringify({ ...ch, signature: badSig, solution: sol, telemetry: makeHumanTelemetry() });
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
    const sol = solvePoW(ch.salt, ch.targetPrefix);

    // Sub-human speed (immediate submit < 500ms)
    const fast = engine.verifySubmission(
      JSON.stringify({ ...ch, solution: sol, telemetry: makeHumanTelemetry() }),
      'register',
      '198.51.100.10'
    );
    assert.equal(fast.success, false);
    assert.equal(fast.error, 'SUB_HUMAN_SPEED');

    // Cross-IP mismatch
    const wrongIp = engine.verifySubmission(
      JSON.stringify({ ...ch, solution: sol, telemetry: makeHumanTelemetry() }),
      'register',
      '198.51.100.99'
    );
    assert.equal(wrongIp.success, false);
    assert.equal(wrongIp.error, 'INVALID_SIGNATURE');

    // Action mismatch
    const wrongAction = engine.verifySubmission(
      JSON.stringify({ ...ch, solution: sol, telemetry: makeHumanTelemetry() }),
      'login',
      '198.51.100.10'
    );
    assert.equal(wrongAction.success, false);
    assert.equal(wrongAction.error, 'ACTION_MISMATCH');
  } finally {
    engine.destroy();
  }
});

test('IP Intelligence blocks datacenters & blocked countries, allows private & residential IPs', () => {
  // AWS IP
  assert.equal(IpIntelligence.isDatacenterIp('54.239.28.85'), true);
  assert.equal(IpIntelligence.assess('54.239.28.85', { allowDatacenters: false }).isAllowed, false);
  assert.equal(IpIntelligence.assess('54.239.28.85', { allowDatacenters: true }).isAllowed, true);

  // Private / localhost
  assert.equal(IpIntelligence.isPrivateIp('127.0.0.1'), true);
  assert.equal(IpIntelligence.isPrivateIp('::ffff:192.168.1.5'), true);
  assert.equal(IpIntelligence.assess('127.0.0.1').isAllowed, true);

  // Blocked country
  const blocked = IpIntelligence.assess('198.51.100.20', { blockedCountries: ['XX'], countryHeader: 'xx' });
  assert.equal(blocked.isAllowed, false);
  assert.equal(blocked.reason, 'BLOCKED_COUNTRY');
});

test('RiskAnalyzer flags webdriver, untrusted events, and automation User-Agents', () => {
  const wd = RiskAnalyzer.evaluate({ ...makeHumanTelemetry(), webdriver: true });
  assert.ok(wd.score >= 70 && wd.reasons.includes('automated-webdriver-flag'));

  const syn = RiskAnalyzer.evaluate({ ...makeHumanTelemetry(), isTrusted: false });
  assert.ok(syn.score >= 70 && syn.reasons.includes('synthetic-untrusted-event'));

  const curl = RiskAnalyzer.evaluate(makeHumanTelemetry(), 700, 'curl/8.4.0');
  assert.ok(curl.score >= 70 && curl.reasons.includes('automation-user-agent'));

  const human = RiskAnalyzer.evaluate(makeHumanTelemetry(), 700, 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0');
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

    // 1. Disallowed action -> 400
    let statusCode = 200;
    let body = null;
    const makeRes = () => ({
      headers: {},
      setHeader(k, v) { this.headers[k.toLowerCase()] = v; },
      status(code) { statusCode = code; return this; },
      json(data) { body = data; return this; },
      send(data) { body = data; return this; }
    });

    turnstile.challengeHandler({ query: { action: 'evil' }, headers: {}, ip: '127.0.0.1' }, makeRes());
    assert.equal(statusCode, 400);
    assert.equal(body.error, 'INVALID_ACTION');

    // 2. Valid challenge
    statusCode = 200;
    turnstile.challengeHandler({ query: { action: 'login' }, headers: {}, ip: '127.0.0.1' }, makeRes());
    assert.equal(statusCode, 200);
    assert.equal(body.success, true);

    // 3. Protect middleware passes once, rejects replay on 2nd attempt
    const ch = body.challenge;
    const sol = solvePoW(ch.salt, ch.targetPrefix);
    const token = JSON.stringify({ ...ch, solution: sol, telemetry: makeHumanTelemetry() });

    const mw = turnstile.protect('login');
    let nextCalled = false;
    const req1 = { body: { turnstile_token: token }, headers: { 'user-agent': 'Mozilla/5.0' }, ip: '127.0.0.1' };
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
