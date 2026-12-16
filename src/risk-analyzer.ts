import { TelemetrySignals } from './types';

export interface RiskEvaluation {
  score: number; // 0 to 100 (0 = human, 100 = definite bot)
  reasons: string[];
}

export interface RiskContext {
  expectedMinDwellMs?: number;
  userAgent?: string;
  headers?: Record<string, string | string[] | undefined>;
  tlsFingerprint?: string;
  blockedTlsFingerprints?: string[];
}

const AUTOMATION_UA_REGEX = /\b(headlesschrome|phantomjs|slimerjs|python-requests|python-urllib|curl|wget|scrapy|httpclient|node-fetch|undici|axios|postmanruntime|go-http-client|playwright|puppeteer|selenium|webdriver)\b/i;
const SOFTWARE_GPU_REGEX = /(swiftshader|llvmpipe|mesa offscreen|softpipe|virtualbox|vmware)/i;

function getHeader(headers: Record<string, string | string[] | undefined> | undefined, name: string): string {
  if (!headers) return '';
  const lower = name.toLowerCase();
  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() === lower) {
      const val = headers[key];
      return Array.isArray(val) ? String(val[0] ?? '').trim() : String(val ?? '').trim();
    }
  }
  return '';
}

export interface RecomputedTrajectory {
  curvature: number;
  velocityJitter: number;
  angleEntropy: number;
  validSamples: number;
}

/**
 * Recompute mouse trajectory curvature, velocity jitter, and turning-angle Shannon entropy
 * server-side from raw [x, y, timestamp] samples so clients cannot spoof metrics.
 */
export function recomputeTrajectory(samples?: Array<[number, number, number]>): RecomputedTrajectory | null {
  if (!Array.isArray(samples) || samples.length < 3) return null;

  const clean: Array<[number, number, number]> = [];
  for (const pt of samples) {
    if (
      Array.isArray(pt) &&
      pt.length >= 3 &&
      typeof pt[0] === 'number' && Number.isFinite(pt[0]) &&
      typeof pt[1] === 'number' && Number.isFinite(pt[1]) &&
      typeof pt[2] === 'number' && Number.isFinite(pt[2])
    ) {
      clean.push([pt[0], pt[1], pt[2]]);
    }
  }
  if (clean.length < 3) return null;

  let totalDist = 0;
  const speeds: number[] = [];
  const angles: number[] = [];

  for (let i = 1; i < clean.length; i++) {
    const dx = clean[i][0] - clean[i - 1][0];
    const dy = clean[i][1] - clean[i - 1][1];
    const dt = Math.max(1, clean[i][2] - clean[i - 1][2]);
    const d = Math.sqrt(dx * dx + dy * dy);
    totalDist += d;
    speeds.push(d / dt);
    if (d > 0.5) {
      angles.push(Math.atan2(dy, dx));
    }
  }

  const first = clean[0];
  const last = clean[clean.length - 1];
  const directDist = Math.sqrt(Math.pow(last[0] - first[0], 2) + Math.pow(last[1] - first[1], 2));
  const curvature = directDist > 2 ? Math.min(8.0, totalDist / directDist) : 1.1;

  const meanSpeed = speeds.reduce((a, b) => a + b, 0) / speeds.length;
  const variance = speeds.reduce((acc, s) => acc + Math.pow(s - meanSpeed, 2), 0) / speeds.length;
  const velocityJitter = Math.min(3.0, Math.sqrt(variance));

  // Real Shannon entropy of turning angles binned into 8 sectors (0..3 bits)
  let angleEntropy = 1.4;
  if (angles.length >= 3) {
    const bins = new Array<number>(8).fill(0);
    let turns = 0;
    for (let i = 1; i < angles.length; i++) {
      let diff = angles[i] - angles[i - 1];
      while (diff <= -Math.PI) diff += 2 * Math.PI;
      while (diff > Math.PI) diff -= 2 * Math.PI;
      const bin = Math.min(7, Math.max(0, Math.floor(((diff + Math.PI) / (2 * Math.PI)) * 8)));
      bins[bin]++;
      turns++;
    }
    if (turns > 0) {
      let h = 0;
      for (const count of bins) {
        if (count > 0) {
          const p = count / turns;
          h -= p * Math.log2(p);
        }
      }
      angleEntropy = h;
    }
  }

  return { curvature, velocityJitter, angleEntropy, validSamples: clean.length };
}

export class RiskAnalyzer {
  static evaluate(
    telemetry?: TelemetrySignals,
    expectedMinDwellMsOrContext: number | RiskContext = 700,
    userAgentArg?: string
  ): RiskEvaluation {
    const ctx: RiskContext =
      typeof expectedMinDwellMsOrContext === 'object'
        ? expectedMinDwellMsOrContext
        : { expectedMinDwellMs: expectedMinDwellMsOrContext, userAgent: userAgentArg };

    const expectedMinDwellMs = ctx.expectedMinDwellMs ?? 700;
    const userAgent = ctx.userAgent ?? getHeader(ctx.headers, 'user-agent');

    let score = 0;
    const reasons: string[] = [];

    // 0. TLS Fingerprint (JA3 / JA4) blocklist check
    const tlsFp = (
      ctx.tlsFingerprint ||
      getHeader(ctx.headers, 'x-ja3-hash') ||
      getHeader(ctx.headers, 'x-ja4') ||
      getHeader(ctx.headers, 'cf-ja3-hash')
    ).toLowerCase();
    if (tlsFp && Array.isArray(ctx.blockedTlsFingerprints) && ctx.blockedTlsFingerprints.length > 0) {
      if (ctx.blockedTlsFingerprints.some((h) => h.trim().toLowerCase() === tlsFp)) {
        score += 95;
        reasons.push('blocked-tls-fingerprint');
      }
    }

    // 1. Automation User-Agent & Header Consistency
    if (typeof userAgent === 'string' && userAgent.trim().length > 0 && AUTOMATION_UA_REGEX.test(userAgent)) {
      score += 70;
      reasons.push('automation-user-agent');
    }

    if (ctx.headers) {
      const secChUa = getHeader(ctx.headers, 'sec-ch-ua');
      const acceptLang = getHeader(ctx.headers, 'accept-language');
      if (secChUa && /headlesschrome/i.test(secChUa)) {
        score += 90;
        reasons.push('headless-sec-ch-ua');
      } else if (
        secChUa &&
        /chromium/i.test(secChUa) &&
        !/google chrome|microsoft edge|brave|opera|vivaldi|yandex|samsung/i.test(secChUa) &&
        (!userAgent || !/mobile|android/i.test(userAgent))
      ) {
        score += 25;
        reasons.push('unbranded-chromium-sec-ch-ua');
      }
      if (secChUa && userAgent) {
        const uaIsFirefox = /firefox\//i.test(userAgent);
        const chIsChromium = /chromium|google chrome|microsoft edge/i.test(secChUa);
        if (uaIsFirefox && chIsChromium) {
          score += 45;
          reasons.push('sec-ch-ua-mismatch');
        }
      }
      if (userAgent && /mozilla\/5\.0/i.test(userAgent) && !acceptLang) {
        score += 20;
        reasons.push('missing-accept-language');
      }
    }

    if (!telemetry || typeof telemetry !== 'object') {
      return { score: Math.min(100, score + 50), reasons: [...reasons, 'missing-telemetry'] };
    }

    // 2. Direct Webdriver / CDP / Automation Global Artifacts
    if (telemetry.webdriver === true) {
      score += 90;
      reasons.push('automated-webdriver-flag');
    }

    if (telemetry.cdpLeak === true) {
      score += 85;
      reasons.push('cdp-runtime-leak');
    }

    if (Array.isArray(telemetry.automationArtifacts) && telemetry.automationArtifacts.length > 0) {
      score += 85;
      reasons.push('automation-global-artifacts');
    }

    // 3. Native API / Prototype Tampering (stealth plugin detection)
    if (Array.isArray(telemetry.tamperedApis) && telemetry.tamperedApis.length > 0) {
      score += Math.min(75, 35 + telemetry.tamperedApis.length * 15);
      reasons.push('native-api-tampering');
    }

    // 4. WebWorker vs Window Environment Parity Mismatch
    if (telemetry.workerParity && telemetry.workerParity.checked && telemetry.workerParity.mismatch) {
      score += 60;
      reasons.push('worker-window-parity-mismatch');
    }

    // 5. Untrusted Event Dispatch
    if (telemetry.isTrusted === false) {
      score += 70;
      reasons.push('synthetic-untrusted-event');
    }

    // 6. Human Dwell Time (Sub-human speed)
    if (typeof telemetry.dwellTime === 'number' && Number.isFinite(telemetry.dwellTime)) {
      if (telemetry.dwellTime < 300) {
        score += 60;
        reasons.push('instant-sub-human-dwell-time');
      } else if (telemetry.dwellTime < expectedMinDwellMs) {
        score += 25;
        reasons.push('rapid-dwell-time');
      }
    }

    // 7. Click Duration (Human clicks typically last 40ms - 350ms)
    if (typeof telemetry.clickDuration === 'number' && Number.isFinite(telemetry.clickDuration)) {
      if (telemetry.clickDuration <= 18) {
        score += 40;
        reasons.push('synthetic-click-duration');
      } else if (telemetry.clickDuration > 8000) {
        score += 15;
        reasons.push('anomalous-click-hold');
      }
    }

    // 8. Server-Side Mouse Trajectory Recomputation & Spoof Detection
    const isTouchDevice = telemetry.pointerType === 'touch' || (typeof telemetry.touchCount === 'number' && telemetry.touchCount > 0);
    const recomputed = recomputeTrajectory(telemetry.mouseSamples);
    if (recomputed && !isTouchDevice) {
      if (recomputed.curvature <= 1.001) {
        score += 35;
        reasons.push('linear-robotic-trajectory');
      }
      if (recomputed.velocityJitter <= 0.005) {
        score += 30;
        reasons.push('zero-jitter-robotic-speed');
      }
      if (recomputed.validSamples >= 6 && recomputed.angleEntropy < 0.35) {
        score += 25;
        reasons.push('low-angle-entropy');
      }
      // Detect if client lied about its own curvature or jitter
      if (
        typeof telemetry.curvature === 'number' &&
        Number.isFinite(telemetry.curvature) &&
        recomputed.curvature <= 1.005 &&
        telemetry.curvature > 1.25
      ) {
        score += 45;
        reasons.push('telemetry-metric-tampering');
      }
    } else if (Array.isArray(telemetry.mouseSamples) && telemetry.mouseSamples.length > 2 && !isTouchDevice) {
      if (typeof telemetry.curvature === 'number' && telemetry.curvature <= 1.001) {
        score += 35;
        reasons.push('linear-robotic-trajectory');
      }
      if (typeof telemetry.velocityJitter === 'number' && telemetry.velocityJitter <= 0.005) {
        score += 30;
        reasons.push('zero-jitter-robotic-speed');
      }
    }

    // 9. Software / Headless GPU Renderer or Missing WebGL
    const isDesktopUa = typeof userAgent === 'string' && userAgent.length > 0 && !/mobile|android|iphone|ipad/i.test(userAgent);
    if (typeof telemetry.renderer === 'string') {
      if (SOFTWARE_GPU_REGEX.test(telemetry.renderer)) {
        score += 25;
        reasons.push('headless-software-gpu');
      } else if (telemetry.renderer.trim() === '' && isDesktopUa) {
        score += 25;
        reasons.push('no-webgl-renderer');
      }
    }

    // 10. Screen & Outer Window Geometry Anomalies
    if (telemetry.screen && typeof telemetry.screen === 'object') {
      const { width, height, innerW, innerH, outerW, outerH } = telemetry.screen;
      if (
        typeof width === 'number' && typeof height === 'number' &&
        typeof innerW === 'number' && typeof innerH === 'number' &&
        width > 0 && height > 0 &&
        (innerW > width + 120 || innerH > height + 120)
      ) {
        score += 20;
        reasons.push('screen-geometry-anomaly');
      }
      if (
        typeof outerW === 'number' && typeof outerH === 'number' &&
        outerW === 0 && outerH === 0 &&
        typeof width === 'number' && width > 0
      ) {
        score += 35;
        reasons.push('zero-outer-window-headless');
      } else if (
        isDesktopUa &&
        typeof outerW === 'number' && typeof outerH === 'number' &&
        typeof innerW === 'number' && typeof innerH === 'number' &&
        outerW >= 800 && outerH >= 600 &&
        outerW === innerW && outerH === innerH
      ) {
        score += 25;
        reasons.push('zero-browser-chrome');
      }
    }

    // 11. UA vs JS Engine Consistency
    if (typeof telemetry.evalLength === 'number' && userAgent) {
      const isFirefoxUa = /firefox\//i.test(userAgent);
      const isChromiumUa = /(chrome|chromium|edg|opr)\//i.test(userAgent) && !/crios/i.test(userAgent);
      if (isFirefoxUa && telemetry.evalLength === 33) {
        score += 45;
        reasons.push('ua-engine-mismatch');
      } else if (isChromiumUa && telemetry.evalLength === 37) {
        score += 45;
        reasons.push('ua-engine-mismatch');
      }
      if (isChromiumUa && telemetry.hasChrome === false && !/mobile|android/i.test(userAgent)) {
        score += 25;
        reasons.push('missing-chrome-runtime');
      }
    }

    // 12. Headless Browser Artifacts
    if (telemetry.pluginsCount === 0 && telemetry.languagesLength === 0) {
      score += 30;
      reasons.push('headless-environment-signals');
    }

    // 13. Interactive Hold Bonus (reduces borderline false-positives when human completed hold)
    if (typeof telemetry.holdDuration === 'number' && telemetry.holdDuration >= 350 && telemetry.holdDuration <= 5000 && telemetry.isTrusted !== false) {
      score = Math.max(0, score - 15);
    }

    return {
      score: Math.min(100, Math.max(0, score)),
      reasons
    };
  }
}
