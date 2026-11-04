import { createHmac, createHash, randomBytes, timingSafeEqual } from 'crypto';
import { ChallengePayload, ClientSubmissionPayload, UniTurnstileConfig, VerificationResult } from './types';
import { RiskAnalyzer } from './risk-analyzer';
import { IpIntelligence } from './ip-intelligence';

export class UniTurnstileEngine {
  private config: Required<UniTurnstileConfig>;
  private usedTokens = new Map<string, number>();

  constructor(config: UniTurnstileConfig) {
    if (!config.secretKey || config.secretKey.length < 16) {
      throw new Error('UniTurnstile: secretKey must be at least 16 characters long.');
    }

    this.config = {
      secretKey: config.secretKey,
      tokenExpirySeconds: config.tokenExpirySeconds ?? 180,
      minDwellTimeMs: config.minDwellTimeMs ?? 700,
      difficulty: config.difficulty ?? 500,
      targetPrefix: config.targetPrefix ?? '00',
      allowDatacenters: config.allowDatacenters ?? false,
      blockedCountries: config.blockedCountries ?? [],
      maxPayloadSize: config.maxPayloadSize ?? 16384
    };

    // Periodically clean expired tokens (every 5 minutes)
    setInterval(() => this.cleanup(), 5 * 60 * 1000).unref();
  }

  private cleanup(): void {
    const now = Date.now();
    for (const [key, expiresAt] of this.usedTokens.entries()) {
      if (expiresAt < now) {
        this.usedTokens.delete(key);
      }
    }
  }

  private signChallenge(challengeId: string, action: string, ip: string, salt: string, issuedAt: number, difficulty: number): string {
    const data = `${challengeId}:${action}:${ip}:${salt}:${issuedAt}:${difficulty}`;
    return createHmac('sha256', this.config.secretKey).update(data).digest('hex');
  }

  createChallenge(action: string, clientIp: string): ChallengePayload {
    const id = randomBytes(16).toString('hex');
    const salt = randomBytes(16).toString('hex');
    const issuedAt = Date.now();
    const difficulty = this.config.difficulty;
    const targetPrefix = this.config.targetPrefix;

    const signature = this.signChallenge(id, action, clientIp, salt, issuedAt, difficulty);

    return {
      id,
      action,
      salt,
      targetPrefix,
      difficulty,
      issuedAt,
      signature
    };
  }

  verifySubmission(rawPayload: unknown, expectedAction: string, clientIp: string, countryHeader?: string): VerificationResult {
    // 1. IP Assessment
    const ipResult = IpIntelligence.assess(clientIp, {
      allowDatacenters: this.config.allowDatacenters,
      blockedCountries: this.config.blockedCountries,
      countryHeader
    });

    if (!ipResult.isAllowed) {
      return {
        success: false,
        error: ipResult.reason || 'IP_RESTRICTED',
        message: ipResult.message || 'Access restricted by policy.',
        clientIp,
        country: ipResult.country,
        isDatacenter: ipResult.isDatacenter
      };
    }

    // 2. Parse Payload
    if (!rawPayload || typeof rawPayload !== 'string') {
      return { success: false, error: 'INVALID_PAYLOAD', message: 'Challenge payload is missing or invalid.' };
    }

    if (rawPayload.length > this.config.maxPayloadSize) {
      return { success: false, error: 'PAYLOAD_TOO_LARGE', message: 'Payload exceeded maximum allowed size.' };
    }

    let payload: ClientSubmissionPayload;
    try {
      if (rawPayload.startsWith('{')) {
        payload = JSON.parse(rawPayload);
      } else {
        payload = JSON.parse(Buffer.from(rawPayload, 'base64').toString('utf8'));
      }
    } catch {
      return { success: false, error: 'MALFORMED_JSON', message: 'Could not parse challenge payload.' };
    }

    const { id, action, salt, solution, targetPrefix, difficulty, issuedAt, signature, telemetry } = payload;

    // 3. Action Match
    if (!action || action !== expectedAction) {
      return { success: false, error: 'ACTION_MISMATCH', message: 'Action does not match expected target.' };
    }

    // 4. Cryptographic HMAC Signature Validation
    const expectedSig = this.signChallenge(id, action, clientIp, salt, Number(issuedAt), Number(difficulty));
    if (
      !signature ||
      typeof signature !== 'string' ||
      signature.length !== 64 ||
      !timingSafeEqual(Buffer.from(signature, 'hex'), Buffer.from(expectedSig, 'hex'))
    ) {
      return { success: false, error: 'INVALID_SIGNATURE', message: 'Challenge cryptographic signature is invalid.' };
    }

    // 5. Expiration & Minimum Dwell Time Window
    const now = Date.now();
    const age = now - Number(issuedAt);

    if (age < this.config.minDwellTimeMs) {
      return { success: false, error: 'SUB_HUMAN_SPEED', message: 'Challenge solved unnaturally fast.' };
    }

    if (age > this.config.tokenExpirySeconds * 1000) {
      return { success: false, error: 'TOKEN_EXPIRED', message: 'Verification token has expired. Please try again.' };
    }

    // 6. Anti-Replay Check (Single-use token)
    const tokenKey = `${id}:${solution}`;
    if (this.usedTokens.has(tokenKey)) {
      return { success: false, error: 'TOKEN_REPLAY', message: 'Token has already been consumed.' };
    }
    this.usedTokens.set(tokenKey, now + this.config.tokenExpirySeconds * 1000);

    // 7. Proof of Work Mathematical Verification
    const hash = createHash('sha256').update(salt + solution).digest('hex');
    if (!hash.startsWith(targetPrefix)) {
      return { success: false, error: 'INVALID_POW_SOLUTION', message: 'Mathematical proof-of-work solution is incorrect.' };
    }

    // 8. Behavioral Risk Evaluation
    const risk = RiskAnalyzer.evaluate(telemetry, this.config.minDwellTimeMs);
    if (risk.score >= 70) {
      return {
        success: false,
        error: 'BOT_BEHAVIOR_DETECTED',
        message: 'Automated user behavior detected.',
        riskScore: risk.score
      };
    }

    return {
      success: true,
      action,
      riskScore: risk.score,
      country: ipResult.country,
      isDatacenter: ipResult.isDatacenter,
      clientIp
    };
  }
}
