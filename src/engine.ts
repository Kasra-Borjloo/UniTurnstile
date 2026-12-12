import { createHmac, createHash, randomBytes, timingSafeEqual } from 'crypto';
import {
  ChallengePayload,
  ClientSubmissionPayload,
  IpAssessment,
  ReplayStore,
  UniTurnstileConfig,
  VerificationResult,
  VerifyOptions
} from './types';
import { RiskAnalyzer } from './risk-analyzer';
import { IpIntelligence } from './ip-intelligence';

const ACTION_REGEX = /^[a-zA-Z0-9._:-]{1,64}$/;
const HEX_PREFIX_REGEX = /^[0-9a-f]{1,6}$/i;
const HEX_SHA256_REGEX = /^[0-9a-f]{64}$/i;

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
}

export class UniTurnstileEngine {
  private config: ResolvedConfig;
  private usedTokens = new Map<string, number>();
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
      replayStore: config.replayStore
    };

    this.cleanupTimer = setInterval(() => this.cleanup(), 5 * 60 * 1000);
    if (typeof this.cleanupTimer.unref === 'function') {
      this.cleanupTimer.unref();
    }
  }

  destroy(): void {
    clearInterval(this.cleanupTimer);
    this.usedTokens.clear();
  }

  private cleanup(): void {
    const now = Date.now();
    for (const [key, expiresAt] of this.usedTokens.entries()) {
      if (expiresAt < now) {
        this.usedTokens.delete(key);
      }
    }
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

  private signChallenge(
    challengeId: string,
    action: string,
    ipBinding: string,
    salt: string,
    issuedAt: number,
    difficulty: number,
    targetPrefix: string
  ): string {
    const data = `${challengeId}:${action}:${ipBinding}:${salt}:${issuedAt}:${difficulty}:${targetPrefix}`;
    return createHmac('sha256', this.config.secretKey).update(data).digest('hex');
  }

  createChallenge(action: string, clientIp: string): ChallengePayload {
    if (!this.isActionAllowed(action)) {
      throw new Error(`UniTurnstile: invalid or disallowed action "${String(action)}".`);
    }

    const id = randomBytes(16).toString('hex');
    const salt = randomBytes(16).toString('hex');
    const issuedAt = Date.now();
    const difficulty = this.config.difficulty;
    const targetPrefix = this.config.targetPrefix;
    const ipBinding = this.config.bindIp ? clientIp : 'any';

    const signature = this.signChallenge(id, action, ipBinding, salt, issuedAt, difficulty, targetPrefix);

    return {
      id,
      action,
      salt,
      targetPrefix,
      difficulty,
      issuedAt,
      expiresIn: this.config.tokenExpirySeconds,
      signature
    };
  }

  private parsePayload(rawPayload: unknown): { payload?: ClientSubmissionPayload; error?: VerificationResult } {
    if (!rawPayload || typeof rawPayload !== 'string') {
      return { error: { success: false, error: 'INVALID_PAYLOAD', message: 'Challenge payload is missing or invalid.' } };
    }
    if (rawPayload.length > this.config.maxPayloadSize) {
      return { error: { success: false, error: 'PAYLOAD_TOO_LARGE', message: 'Payload exceeded maximum allowed size.' } };
    }

    let parsed: unknown;
    try {
      if (rawPayload.startsWith('{')) {
        parsed = JSON.parse(rawPayload);
      } else {
        try {
          parsed = JSON.parse(Buffer.from(rawPayload, 'base64url').toString('utf8'));
        } catch {
          parsed = JSON.parse(Buffer.from(rawPayload, 'base64').toString('utf8'));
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
    options?: VerifyOptions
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
    const ipResult = this.assessIp(clientIp, options?.countryHeader);
    if (!ipResult.isAllowed) {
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
      return { ok: false, result: parsed.error! };
    }
    const payload = parsed.payload;
    const { id, action, salt, solution, targetPrefix, difficulty, issuedAt, signature } = payload;

    // 3. Action Match
    if (!action || action !== expectedAction || !this.isActionAllowed(action)) {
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
      return {
        ok: false,
        result: { success: false, error: 'INVALID_PAYLOAD', message: 'Challenge fields are missing or malformed.' }
      };
    }

    // 5. Cryptographic HMAC Signature Validation (includes targetPrefix to prevent PoW downgrade)
    const ipBinding = this.config.bindIp ? clientIp : 'any';
    const expectedSig = this.signChallenge(id, action, ipBinding, salt, issuedAt, difficulty, targetPrefix.toLowerCase());
    if (
      typeof signature !== 'string' ||
      !HEX_SHA256_REGEX.test(signature) ||
      !timingSafeEqual(Buffer.from(signature, 'hex'), Buffer.from(expectedSig, 'hex'))
    ) {
      return {
        ok: false,
        result: { success: false, error: 'INVALID_SIGNATURE', message: 'Challenge cryptographic signature is invalid.' }
      };
    }

    // 6. Expiration & Minimum Dwell Time Window
    const now = Date.now();
    const age = now - issuedAt;
    if (age < this.config.minDwellTimeMs) {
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

    // 7. Proof of Work Mathematical Verification (before consuming token? No—validate solution bounds & hash first, then consume!)
    if (typeof solution !== 'number' || !Number.isInteger(solution) || solution < 0 || solution > difficulty) {
      return {
        ok: false,
        result: { success: false, error: 'INVALID_POW_SOLUTION', message: 'Mathematical proof-of-work solution is out of bounds.' }
      };
    }

    const hash = createHash('sha256').update(`${salt}${solution}`).digest('hex');
    if (!hash.startsWith(targetPrefix.toLowerCase())) {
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
    const risk = RiskAnalyzer.evaluate(payload.telemetry, this.config.minDwellTimeMs, options?.userAgent);
    if (risk.score >= this.config.riskThreshold) {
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

    const check = this.preReplayValidate(rawPayload, expectedAction, clientIp, options);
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
      return { success: false, error: 'TOKEN_REPLAY', message: 'Token has already been consumed.' };
    }

    return this.finalizeVerification(check.payload, check.ipResult, clientIp, options);
  }

  /**
   * Async verification (supports both async external ReplayStore like Redis/MySQL and default in-memory store).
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

    const check = this.preReplayValidate(rawPayload, expectedAction, clientIp, options);
    if (!check.ok) return check.result;

    const fresh = this.config.replayStore
      ? await this.config.replayStore.consume(check.tokenKey, check.ttlMs)
      : this.consumeMemoryToken(check.tokenKey, check.ttlMs);

    if (!fresh) {
      return { success: false, error: 'TOKEN_REPLAY', message: 'Token has already been consumed.' };
    }

    return this.finalizeVerification(check.payload, check.ipResult, clientIp, options);
  }
}
