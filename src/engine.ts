import { createHmac, createHash, randomBytes, timingSafeEqual } from 'crypto';
import {
  ChallengePayload,
  ChallengeProbe,
  ClientSubmissionPayload,
  IpAssessment,
  ProbeOp,
  ReplayStore,
  TelemetrySignals,
  UniTurnstileConfig,
  VerificationResult,
  VerifyOptions
} from './types';
import { RiskAnalyzer } from './risk-analyzer';
import { IpIntelligence } from './ip-intelligence';

const ACTION_REGEX = /^[a-zA-Z0-9._:-]{1,64}$/;
const HEX_PREFIX_REGEX = /^[0-9a-f]{1,6}$/i;
const HEX_SHA256_REGEX = /^[0-9a-f]{64}$/i;
const PROBE_OPS: Array<ProbeOp['op']> = ['xor', 'add', 'mul', 'rot', 'mix'];

interface IpActivity {
  timestamps: number[];
  failures: number;
  lastFailureAt: number;
}

interface ResolvedConfig {
  secretKey: string;
  tokenExpirySeconds: number;
  minDwellTimeMs: number;
  difficulty: number;
  targetPrefix: string;
  allowDatacenters: boolean;
  blockedCountries: string[];
  customDatacenterCidrs: string[];
  allowCidrs: string[];
  maxPayloadSize: number;
  riskThreshold: number;
  bindIp: boolean;
  allowedActions: Set<string> | null;
  maxUsedTokens: number;
  replayStore?: ReplayStore;
  adaptivePow: boolean;
  maxRequestsPerMinute: number;
  requireProbe: boolean;
  blockedTlsFingerprints: string[];
  enableGeoLookup: boolean;
  geoLookupTimeoutMs: number;
}

export class UniTurnstileEngine {
  private config: ResolvedConfig;
  private usedTokens = new Map<string, number>();
  private ipActivity = new Map<string, IpActivity>();
  private cleanupTimer: ReturnType<typeof setInterval>;

  constructor(config: UniTurnstileConfig) {
    if (!config || typeof config.secretKey !== 'string' || config.secretKey.length < 16) {
      throw new Error('UniTurnstile: secretKey must be at least 16 characters long.');
    }

    const targetPrefix = (config.targetPrefix ?? '00').toLowerCase();
    if (!HEX_PREFIX_REGEX.test(targetPrefix)) {
      throw new Error('UniTurnstile: targetPrefix must be 1 to 6 hexadecimal characters (e.g. "00").');
    }

    this.config = {
      secretKey: config.secretKey,
      tokenExpirySeconds: config.tokenExpirySeconds ?? 180,
      minDwellTimeMs: config.minDwellTimeMs ?? 700,
      difficulty: config.difficulty ?? 5000,
      targetPrefix,
      allowDatacenters: config.allowDatacenters ?? false,
      blockedCountries: config.blockedCountries ?? [],
      customDatacenterCidrs: config.customDatacenterCidrs ?? [],
      allowCidrs: config.allowCidrs ?? [],
      maxPayloadSize: config.maxPayloadSize ?? 16384,
      riskThreshold: config.riskThreshold ?? 70,
      bindIp: config.bindIp ?? true,
      allowedActions: config.allowedActions && config.allowedActions.length > 0 ? new Set(config.allowedActions) : null,
      maxUsedTokens: config.maxUsedTokens ?? 50000,
      replayStore: config.replayStore,
      adaptivePow: config.adaptivePow ?? true,
      maxRequestsPerMinute: config.maxRequestsPerMinute ?? 40,
      requireProbe: config.requireProbe ?? true,
      blockedTlsFingerprints: config.blockedTlsFingerprints ?? [],
      enableGeoLookup: config.enableGeoLookup ?? false,
      geoLookupTimeoutMs: config.geoLookupTimeoutMs ?? 800
    };

    this.cleanupTimer = setInterval(() => this.cleanup(), 5 * 60 * 1000);
    if (typeof this.cleanupTimer.unref === 'function') {
      this.cleanupTimer.unref();
    }
  }

  destroy(): void {
    clearInterval(this.cleanupTimer);
    this.usedTokens.clear();
    this.ipActivity.clear();
  }

  private cleanup(): void {
    const now = Date.now();
    for (const [key, expiresAt] of this.usedTokens.entries()) {
      if (expiresAt < now) {
        this.usedTokens.delete(key);
      }
    }
    const fiveMinAgo = now - 5 * 60 * 1000;
    for (const [ip, act] of this.ipActivity.entries()) {
      act.timestamps = act.timestamps.filter((t) => t >= now - 60_000);
      if (act.timestamps.length === 0 && act.lastFailureAt < fiveMinAgo) {
        this.ipActivity.delete(ip);
      }
    }
  }

  /**
   * Evaluate deterministic 32-bit micro-probe bytecode (identical across JS and PHP).
   */
  static evaluateProbe(salt: string, probe: ChallengeProbe): string {
    const saltHead = parseInt(String(salt).slice(0, 8), 16) >>> 0;
    let acc = ((probe.seed >>> 0) ^ saltHead) >>> 0;
    for (const step of probe.ops) {
      const arg = step.arg >>> 0;
      switch (step.op) {
        case 'xor':
          acc = (acc ^ arg) >>> 0;
          break;
        case 'add':
          acc = (acc + arg) >>> 0;
          break;
        case 'mul':
          acc = Math.imul(acc, arg | 1) >>> 0;
          break;
        case 'rot': {
          const r = (arg % 31) + 1;
          acc = ((acc << r) | (acc >>> (32 - r))) >>> 0;
          break;
        }
        case 'mix':
          acc = (acc ^ (acc >>> 16)) >>> 0;
          acc = Math.imul(acc, 0x45d9f3b) >>> 0;
          acc = ((acc ^ (acc >>> 16)) + arg) >>> 0;
          break;
      }
    }
    return acc.toString(16).padStart(8, '0');
  }

  /**
   * Compute canonical telemetry integrity proof bound to salt + probeAnswer.
   */
  static computeTelemetryProof(salt: string, probeAnswer: string, telemetry?: TelemetrySignals): string {
    const t = telemetry || {};
    const dwell = typeof t.dwellTime === 'number' && Number.isFinite(t.dwellTime) ? Math.round(t.dwellTime) : 0;
    const click = typeof t.clickDuration === 'number' && Number.isFinite(t.clickDuration) ? Math.round(t.clickDuration) : 0;
    const wd = t.webdriver === true ? 1 : 0;
    const trusted = t.isTrusted === false ? 0 : 1;
    const cdp = t.cdpLeak === true ? 1 : 0;
    const tampered = Array.isArray(t.tamperedApis) ? t.tamperedApis.length : 0;
    const artifacts = Array.isArray(t.automationArtifacts) ? t.automationArtifacts.length : 0;
    const wpMismatch = t.workerParity?.mismatch ? 1 : 0;
    const canonical = `${salt}:${probeAnswer}:${dwell}:${click}:${wd}:${trusted}:${cdp}:${tampered}:${artifacts}:${wpMismatch}`;
    return createHash('sha256').update(canonical).digest('hex').slice(0, 32);
  }

  private generateProbe(): ChallengeProbe {
    const bytes = randomBytes(4 + 7 * 5);
    const seed = bytes.readUInt32BE(0);
    const ops: ProbeOp[] = [];
    for (let i = 0; i < 7; i++) {
      const offset = 4 + i * 5;
      const op = PROBE_OPS[bytes[offset] % PROBE_OPS.length];
      const arg = bytes.readUInt32BE(offset + 1);
      ops.push({ op, arg });
    }
    return { seed, ops };
  }

  private recordRequest(clientIp: string): { allowed: boolean; adaptiveLevel: number } {
    const now = Date.now();
    if (this.ipActivity.size >= 20000 && !this.ipActivity.has(clientIp)) {
      this.cleanup();
    }
    let act = this.ipActivity.get(clientIp);
    if (!act) {
      act = { timestamps: [], failures: 0, lastFailureAt: 0 };
      this.ipActivity.set(clientIp, act);
    }
    act.timestamps = act.timestamps.filter((t) => t >= now - 60_000);
    if (act.lastFailureAt < now - 5 * 60_000) {
      act.failures = 0;
    }

    if (this.config.maxRequestsPerMinute > 0 && act.timestamps.length >= this.config.maxRequestsPerMinute) {
      return { allowed: false, adaptiveLevel: 2 };
    }
    act.timestamps.push(now);

    if (!this.config.adaptivePow) {
      return { allowed: true, adaptiveLevel: 0 };
    }

    let level = 0;
    if (act.timestamps.length >= 20 || act.failures >= 5) {
      level = 2;
    } else if (act.timestamps.length >= 8 || act.failures >= 2) {
      level = 1;
    }
    return { allowed: true, adaptiveLevel: level };
  }

  private recordFailure(clientIp: string): void {
    const now = Date.now();
    let act = this.ipActivity.get(clientIp);
    if (!act) {
      act = { timestamps: [], failures: 0, lastFailureAt: 0 };
      this.ipActivity.set(clientIp, act);
    }
    if (act.lastFailureAt < now - 5 * 60_000) {
      act.failures = 0;
    }
    act.failures++;
    act.lastFailureAt = now;
  }

  private consumeMemoryToken(tokenKey: string, ttlMs: number): boolean {
    const now = Date.now();
    if (this.usedTokens.size >= this.config.maxUsedTokens) {
      this.cleanup();
      if (this.usedTokens.size >= this.config.maxUsedTokens) {
        return false;
      }
    }
    const existing = this.usedTokens.get(tokenKey);
    if (existing !== undefined && existing >= now) {
      return false;
    }
    this.usedTokens.set(tokenKey, now + ttlMs);
    return true;
  }

  isActionAllowed(action: string): boolean {
    if (typeof action !== 'string' || !ACTION_REGEX.test(action)) return false;
    if (this.config.allowedActions && !this.config.allowedActions.has(action)) return false;
    return true;
  }

  assessIp(clientIp: string, countryHeader?: string): IpAssessment {
    return IpIntelligence.assess(clientIp, {
      allowDatacenters: this.config.allowDatacenters,
      blockedCountries: this.config.blockedCountries,
      customDatacenterCidrs: this.config.customDatacenterCidrs,
      allowCidrs: this.config.allowCidrs,
      countryHeader
    });
  }

  async assessIpAsync(clientIp: string, countryHeader?: string): Promise<IpAssessment> {
    let resolvedCountry = countryHeader;
    if (this.config.enableGeoLookup) {
      resolvedCountry = await IpIntelligence.resolveCountryAsync(
        clientIp,
        countryHeader,
        this.config.geoLookupTimeoutMs
      );
    }
    return this.assessIp(clientIp, resolvedCountry);
  }

  private signChallenge(
    challengeId: string,
    action: string,
    ipBinding: string,
    salt: string,
    issuedAt: number,
    difficulty: number,
    targetPrefix: string,
    probeAnswer = ''
  ): string {
    const base = `${challengeId}:${action}:${ipBinding}:${salt}:${issuedAt}:${difficulty}:${targetPrefix}`;
    const data = probeAnswer ? `${base}:${probeAnswer}` : base;
    return createHmac('sha256', this.config.secretKey).update(data).digest('hex');
  }

  checkRateLimit(clientIp: string): boolean {
    const act = this.ipActivity.get(clientIp);
    if (!act || this.config.maxRequestsPerMinute <= 0) return true;
    const now = Date.now();
    const recent = act.timestamps.filter((t) => t >= now - 60_000);
    return recent.length < this.config.maxRequestsPerMinute;
  }

  createChallenge(action: string, clientIp: string): ChallengePayload {
    if (!this.isActionAllowed(action)) {
      throw new Error(`UniTurnstile: invalid or disallowed action "${String(action)}".`);
    }

    const rate = this.recordRequest(clientIp);
    if (!rate.allowed) {
      const err = new Error('UniTurnstile: rate limit exceeded for this IP.');
      (err as any).code = 'RATE_LIMITED';
      throw err;
    }

    const id = randomBytes(16).toString('hex');
    const salt = randomBytes(16).toString('hex');
    const issuedAt = Date.now();

    let targetPrefix = this.config.targetPrefix;
    let difficulty = this.config.difficulty;

    if (rate.adaptiveLevel === 1) {
      if (targetPrefix.length < 3) targetPrefix = targetPrefix.padEnd(3, '0');
      difficulty = Math.max(difficulty, 30000);
    } else if (rate.adaptiveLevel >= 2) {
      if (targetPrefix.length < 4) targetPrefix = targetPrefix.padEnd(4, '0');
      difficulty = Math.max(difficulty, 200000);
    }

    const ipBinding = this.config.bindIp ? clientIp : 'any';
    const probe = this.config.requireProbe ? this.generateProbe() : undefined;
    const expectedProbeAnswer = probe ? UniTurnstileEngine.evaluateProbe(salt, probe) : '';

    const signature = this.signChallenge(
      id,
      action,
      ipBinding,
      salt,
      issuedAt,
      difficulty,
      targetPrefix,
      expectedProbeAnswer
    );

    const payload: ChallengePayload = {
      id,
      action,
      salt,
      targetPrefix,
      difficulty,
      issuedAt,
      expiresIn: this.config.tokenExpirySeconds,
      signature,
      adaptiveLevel: rate.adaptiveLevel
    };
    if (probe) {
      payload.probe = probe;
    }
    return payload;
  }

  private parsePayload(rawPayload: unknown): { payload?: ClientSubmissionPayload; error?: VerificationResult } {
    if (!rawPayload || typeof rawPayload !== 'string') {
      return { error: { success: false, error: 'INVALID_PAYLOAD', message: 'Challenge payload is missing or invalid.' } };
    }
    if (rawPayload.length > this.config.maxPayloadSize) {
      return { error: { success: false, error: 'PAYLOAD_TOO_LARGE', message: 'Payload exceeded maximum allowed size.' } };
    }

    const trimmed = rawPayload.trim();
    let parsed: unknown;
    try {
      if (trimmed.startsWith('{')) {
        parsed = JSON.parse(trimmed);
      } else {
        try {
          parsed = JSON.parse(Buffer.from(trimmed, 'base64url').toString('utf8'));
        } catch {
          parsed = JSON.parse(Buffer.from(trimmed, 'base64').toString('utf8'));
        }
      }
    } catch {
      return { error: { success: false, error: 'MALFORMED_JSON', message: 'Could not parse challenge payload.' } };
    }

    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { error: { success: false, error: 'MALFORMED_JSON', message: 'Challenge payload must be a JSON object.' } };
    }

    return { payload: parsed as ClientSubmissionPayload };
  }

  private preReplayValidate(
    rawPayload: unknown,
    expectedAction: string,
    clientIp: string,
    ipResult: IpAssessment
  ): {
    ok: false;
    result: VerificationResult;
  } | {
    ok: true;
    payload: ClientSubmissionPayload;
    ipResult: IpAssessment;
    tokenKey: string;
    ttlMs: number;
  } {
    // 1. IP Assessment
    if (!ipResult.isAllowed) {
      this.recordFailure(clientIp);
      return {
        ok: false,
        result: {
          success: false,
          error: ipResult.reason || 'IP_RESTRICTED',
          message: ipResult.message || 'Access restricted by policy.',
          clientIp,
          country: ipResult.country,
          isDatacenter: ipResult.isDatacenter
        }
      };
    }

    // 2. Parse Payload
    const parsed = this.parsePayload(rawPayload);
    if (parsed.error || !parsed.payload) {
      this.recordFailure(clientIp);
      return { ok: false, result: parsed.error! };
    }
    const payload = parsed.payload;
    const { id, action, salt, solution, targetPrefix, difficulty, issuedAt, signature, probeAnswer, telemetryProof } = payload;

    // 3. Action Match
    if (!action || action !== expectedAction || !this.isActionAllowed(action)) {
      this.recordFailure(clientIp);
      return {
        ok: false,
        result: { success: false, error: 'ACTION_MISMATCH', message: 'Action does not match expected target.' }
      };
    }

    // 4. Field & targetPrefix Validation
    if (
      typeof id !== 'string' || !id ||
      typeof salt !== 'string' || !salt ||
      typeof targetPrefix !== 'string' || !HEX_PREFIX_REGEX.test(targetPrefix) ||
      typeof difficulty !== 'number' || !Number.isFinite(difficulty) || difficulty < 1 ||
      typeof issuedAt !== 'number' || !Number.isFinite(issuedAt)
    ) {
      this.recordFailure(clientIp);
      return {
        ok: false,
        result: { success: false, error: 'INVALID_PAYLOAD', message: 'Challenge fields are missing or malformed.' }
      };
    }

    // 5. Cryptographic HMAC Signature Validation (binds targetPrefix, difficulty, ip, action, and probeAnswer)
    const ipBinding = this.config.bindIp ? clientIp : 'any';
    const cleanProbeAnswer = typeof probeAnswer === 'string' ? probeAnswer.trim().toLowerCase() : '';
    if (this.config.requireProbe && !/^[0-9a-f]{8}$/.test(cleanProbeAnswer)) {
      this.recordFailure(clientIp);
      return {
        ok: false,
        result: { success: false, error: 'INVALID_PROBE', message: 'Dynamic security probe verification failed.' }
      };
    }

    const expectedSig = this.signChallenge(
      id,
      action,
      ipBinding,
      salt,
      issuedAt,
      difficulty,
      targetPrefix.toLowerCase(),
      this.config.requireProbe ? cleanProbeAnswer : ''
    );
    if (
      typeof signature !== 'string' ||
      !HEX_SHA256_REGEX.test(signature) ||
      !timingSafeEqual(Buffer.from(signature, 'hex'), Buffer.from(expectedSig, 'hex'))
    ) {
      this.recordFailure(clientIp);
      return {
        ok: false,
        result: { success: false, error: 'INVALID_SIGNATURE', message: 'Challenge cryptographic signature is invalid.' }
      };
    }

    // 5b. Telemetry Integrity Proof verification (prevents post-solve telemetry tampering)
    if (this.config.requireProbe && typeof telemetryProof === 'string' && telemetryProof.length > 0) {
      const expectedProof = UniTurnstileEngine.computeTelemetryProof(salt, cleanProbeAnswer, payload.telemetry);
      if (telemetryProof.toLowerCase() !== expectedProof) {
        this.recordFailure(clientIp);
        return {
          ok: false,
          result: { success: false, error: 'TELEMETRY_TAMPERED', message: 'Telemetry integrity check failed.' }
        };
      }
    }

    // 6. Expiration & Minimum Dwell Time Window
    const now = Date.now();
    const age = now - issuedAt;
    if (age < this.config.minDwellTimeMs) {
      this.recordFailure(clientIp);
      return {
        ok: false,
        result: { success: false, error: 'SUB_HUMAN_SPEED', message: 'Challenge solved unnaturally fast.' }
      };
    }
    if (age > this.config.tokenExpirySeconds * 1000) {
      return {
        ok: false,
        result: { success: false, error: 'TOKEN_EXPIRED', message: 'Verification token has expired. Please try again.' }
      };
    }

    // 7. Proof of Work Mathematical Verification
    if (typeof solution !== 'number' || !Number.isInteger(solution) || solution < 0 || solution > difficulty) {
      this.recordFailure(clientIp);
      return {
        ok: false,
        result: { success: false, error: 'INVALID_POW_SOLUTION', message: 'Mathematical proof-of-work solution is out of bounds.' }
      };
    }

    const hash = createHash('sha256').update(`${salt}${solution}`).digest('hex');
    if (!hash.startsWith(targetPrefix.toLowerCase())) {
      this.recordFailure(clientIp);
      return {
        ok: false,
        result: { success: false, error: 'INVALID_POW_SOLUTION', message: 'Mathematical proof-of-work solution is incorrect.' }
      };
    }

    return {
      ok: true,
      payload,
      ipResult,
      // Key strictly by challenge ID so an attacker cannot submit a second valid PoW solution for the same challenge
      tokenKey: createHash('sha256').update(id).digest('hex'),
      ttlMs: this.config.tokenExpirySeconds * 1000
    };
  }

  private finalizeVerification(
    payload: ClientSubmissionPayload,
    ipResult: IpAssessment,
    clientIp: string,
    options?: VerifyOptions
  ): VerificationResult {
    const risk = RiskAnalyzer.evaluate(payload.telemetry, {
      expectedMinDwellMs: this.config.minDwellTimeMs,
      userAgent: options?.userAgent,
      headers: options?.headers,
      tlsFingerprint: options?.tlsFingerprint,
      blockedTlsFingerprints: this.config.blockedTlsFingerprints
    });

    if (risk.score >= this.config.riskThreshold) {
      this.recordFailure(clientIp);
      return {
        success: false,
        error: 'BOT_BEHAVIOR_DETECTED',
        message: 'Automated user behavior detected.',
        riskScore: risk.score,
        riskReasons: risk.reasons,
        clientIp,
        country: ipResult.country,
        isDatacenter: ipResult.isDatacenter
      };
    }

    return {
      success: true,
      action: payload.action,
      riskScore: risk.score,
      riskReasons: risk.reasons,
      country: ipResult.country,
      isDatacenter: ipResult.isDatacenter,
      clientIp
    };
  }

  /**
   * Synchronous verification (uses in-memory replay store or synchronous custom ReplayStore).
   */
  verifySubmission(
    rawPayload: unknown,
    expectedAction: string,
    clientIp: string,
    countryHeaderOrOptions?: string | VerifyOptions
  ): VerificationResult {
    const options: VerifyOptions =
      typeof countryHeaderOrOptions === 'string'
        ? { countryHeader: countryHeaderOrOptions }
        : (countryHeaderOrOptions || {});

    const countryHeader = options.countryHeader || IpIntelligence.extractCountryFromHeaders(options.headers);
    const ipResult = this.assessIp(clientIp, countryHeader);
    const check = this.preReplayValidate(rawPayload, expectedAction, clientIp, ipResult);
    if (!check.ok) return check.result;

    let fresh: boolean;
    if (this.config.replayStore) {
      const res = this.config.replayStore.consume(check.tokenKey, check.ttlMs);
      if (typeof res !== 'boolean') {
        throw new Error('UniTurnstile: async replayStore configured — use verifySubmissionAsync() instead.');
      }
      fresh = res;
    } else {
      fresh = this.consumeMemoryToken(check.tokenKey, check.ttlMs);
    }

    if (!fresh) {
      this.recordFailure(clientIp);
      return { success: false, error: 'TOKEN_REPLAY', message: 'Token has already been consumed.' };
    }

    return this.finalizeVerification(check.payload, check.ipResult, clientIp, options);
  }

  /**
   * Async verification (supports async ReplayStore like Redis/MySQL and optional live GeoIP lookup).
   */
  async verifySubmissionAsync(
    rawPayload: unknown,
    expectedAction: string,
    clientIp: string,
    countryHeaderOrOptions?: string | VerifyOptions
  ): Promise<VerificationResult> {
    const options: VerifyOptions =
      typeof countryHeaderOrOptions === 'string'
        ? { countryHeader: countryHeaderOrOptions }
        : (countryHeaderOrOptions || {});

    const countryHeader = options.countryHeader || IpIntelligence.extractCountryFromHeaders(options.headers);
    const ipResult = await this.assessIpAsync(clientIp, countryHeader);
    const check = this.preReplayValidate(rawPayload, expectedAction, clientIp, ipResult);
    if (!check.ok) return check.result;

    const fresh = this.config.replayStore
      ? await this.config.replayStore.consume(check.tokenKey, check.ttlMs)
      : this.consumeMemoryToken(check.tokenKey, check.ttlMs);

    if (!fresh) {
      this.recordFailure(clientIp);
      return { success: false, error: 'TOKEN_REPLAY', message: 'Token has already been consumed.' };
    }

    return this.finalizeVerification(check.payload, check.ipResult, clientIp, options);
  }
}
