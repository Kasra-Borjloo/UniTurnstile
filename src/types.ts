export type TrustProxyMode = boolean | 'cloudflare';

export interface ReplayStore {
  /**
   * Atomically mark a challenge ID as consumed for `ttlMs` milliseconds.
   * Return `true` if the token was fresh and is now consumed, or `false` if already used.
   */
  consume(tokenKey: string, ttlMs: number): boolean | Promise<boolean>;
}

export interface UniTurnstileConfig {
  /** Secret key for HMAC-SHA256 challenge signing (minimum 16 characters). */
  secretKey: string;
  /** Lifetime of an issued challenge token in seconds. Default: 180 */
  tokenExpirySeconds?: number;
  /** Minimum elapsed time between challenge issue and submission in ms. Default: 700 */
  minDwellTimeMs?: number;
  /** Maximum Proof-of-Work iterations allowed per challenge. Default: 5000 */
  difficulty?: number;
  /** Required hex prefix of SHA-256(salt + solution). Default: '00' */
  targetPrefix?: string;
  /** Allow traffic from known datacenter/cloud/hosting CIDRs. Default: false */
  allowDatacenters?: boolean;
  /** Two-letter ISO country codes to reject (matched against country header). Default: [] */
  blockedCountries?: string[];
  /** Additional CIDR ranges to treat as datacenters. Default: [] */
  customDatacenterCidrs?: string[];
  /** CIDR ranges explicitly exempted from datacenter blocking. Default: [] */
  allowCidrs?: string[];
  /** Maximum raw payload length in bytes/chars. Default: 16384 */
  maxPayloadSize?: number;
  /** Risk score threshold (0-100) at or above which submissions are rejected. Default: 70 */
  riskThreshold?: number;
  /** Bind challenge HMAC to the requesting client IP. Default: true */
  bindIp?: boolean;
  /** Optional allowlist of valid action names. Default: undefined (any valid action slug) */
  allowedActions?: string[];
  /**
   * How to extract client IP in middleware:
   * - `false` (default): use `req.ip` / `req.socket.remoteAddress` (prevents header spoofing)
   * - `true`: trust `X-Forwarded-For` first hop
   * - `'cloudflare'`: trust `CF-Connecting-IP` then `X-Forwarded-For`
   */
  trustProxy?: TrustProxyMode;
  /** Maximum entries kept in the default in-memory replay store. Default: 50000 */
  maxUsedTokens?: number;
  /** Optional external replay store (e.g., Redis, MySQL, SQLite) for multi-instance deployments. */
  replayStore?: ReplayStore;
}

export interface ChallengePayload {
  id: string;
  action: string;
  salt: string;
  targetPrefix: string;
  difficulty: number;
  issuedAt: number;
  expiresIn: number;
  signature: string;
}

export interface ScreenGeometry {
  width: number;
  height: number;
  innerW?: number;
  innerH?: number;
  dpr?: number;
}

export interface TelemetrySignals {
  dwellTime?: number;
  clickDuration?: number;
  mouseSamples?: Array<[number, number, number]>;
  curvature?: number;
  velocityJitter?: number;
  angleEntropy?: number;
  isTrusted?: boolean;
  webdriver?: boolean;
  renderer?: string;
  canvasHash?: string;
  pluginsCount?: number;
  languagesLength?: number;
  evalLength?: number;
  screen?: string | ScreenGeometry;
  language?: string;
}

export interface ClientSubmissionPayload {
  id: string;
  action: string;
  salt: string;
  solution: number;
  targetPrefix: string;
  difficulty: number;
  issuedAt: number;
  signature: string;
  telemetry?: TelemetrySignals;
}

export interface VerificationResult {
  success: boolean;
  error?: string;
  message?: string;
  action?: string;
  riskScore?: number;
  riskReasons?: string[];
  country?: string;
  isDatacenter?: boolean;
  clientIp?: string;
}

export interface IpAssessment {
  ip: string;
  country: string;
  isPrivate: boolean;
  isDatacenter: boolean;
  isTorOrProxy: boolean;
  isResidential: boolean;
  isAllowed: boolean;
  reason?: string;
  message?: string;
}

export interface VerifyOptions {
  countryHeader?: string;
  userAgent?: string;
}
