export interface UniTurnstileConfig {
  secretKey: string;
  tokenExpirySeconds?: number;
  minDwellTimeMs?: number;
  difficulty?: number;
  targetPrefix?: string;
  allowDatacenters?: boolean;
  blockedCountries?: string[];
  maxPayloadSize?: number;
}

export interface ChallengePayload {
  id: string;
  action: string;
  salt: string;
  targetPrefix: string;
  difficulty: number;
  issuedAt: number;
  signature: string;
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
  screen?: string;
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
