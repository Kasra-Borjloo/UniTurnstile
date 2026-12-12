import { TelemetrySignals } from './types';

export interface RiskEvaluation {
  score: number; // 0 to 100 (0 = human, 100 = definite bot)
  reasons: string[];
}

const AUTOMATION_UA_REGEX = /\b(headlesschrome|phantomjs|slimerjs|python-requests|python-urllib|curl|wget|scrapy|httpclient|node-fetch|undici|axios|postmanruntime|go-http-client)\b/i;
const SOFTWARE_GPU_REGEX = /(swiftshader|llvmpipe|mesa offscreen|softpipe)/i;

export class RiskAnalyzer {
  static evaluate(telemetry?: TelemetrySignals, expectedMinDwellMs = 700, userAgent?: string): RiskEvaluation {
    if (!telemetry || typeof telemetry !== 'object') {
      return { score: 50, reasons: ['missing-telemetry'] };
    }

    let score = 0;
    const reasons: string[] = [];

    // 1. Direct Webdriver / Automation Flag
    if (telemetry.webdriver === true) {
      score += 90;
      reasons.push('automated-webdriver-flag');
    }

    // 2. Untrusted Event Dispatch
    if (telemetry.isTrusted === false) {
      score += 70;
      reasons.push('synthetic-untrusted-event');
    }

    // 3. Automation User-Agent (optional, when provided by server)
    if (typeof userAgent === 'string' && userAgent.trim().length > 0 && AUTOMATION_UA_REGEX.test(userAgent)) {
      score += 70;
      reasons.push('automation-user-agent');
    }

    // 4. Human Dwell Time (Sub-human speed)
    if (typeof telemetry.dwellTime === 'number' && Number.isFinite(telemetry.dwellTime)) {
      if (telemetry.dwellTime < 300) {
        score += 60;
        reasons.push('instant-sub-human-dwell-time');
      } else if (telemetry.dwellTime < expectedMinDwellMs) {
        score += 25;
        reasons.push('rapid-dwell-time');
      }
    }

    // 5. Click Duration (Human clicks typically last 40ms - 350ms)
    if (typeof telemetry.clickDuration === 'number' && Number.isFinite(telemetry.clickDuration)) {
      if (telemetry.clickDuration < 15) {
        score += 40;
        reasons.push('zero-click-duration');
      } else if (telemetry.clickDuration > 8000) {
        score += 15;
        reasons.push('anomalous-click-hold');
      }
    }

    // 6. Mouse Trajectory Analysis (Curvature and Velocity Jitter)
    if (Array.isArray(telemetry.mouseSamples) && telemetry.mouseSamples.length > 2) {
      if (typeof telemetry.curvature === 'number' && telemetry.curvature <= 1.001) {
        score += 35;
        reasons.push('linear-robotic-trajectory');
      }
      if (typeof telemetry.velocityJitter === 'number' && telemetry.velocityJitter <= 0.005) {
        score += 30;
        reasons.push('zero-jitter-robotic-speed');
      }
    }

    // 7. Software / Headless GPU Renderer
    if (typeof telemetry.renderer === 'string' && SOFTWARE_GPU_REGEX.test(telemetry.renderer)) {
      score += 25;
      reasons.push('headless-software-gpu');
    }

    // 8. Screen Geometry Anomaly
    if (telemetry.screen && typeof telemetry.screen === 'object') {
      const { width, height, innerW, innerH } = telemetry.screen;
      if (
        typeof width === 'number' && typeof height === 'number' &&
        typeof innerW === 'number' && typeof innerH === 'number' &&
        width > 0 && height > 0 &&
        (innerW > width + 120 || innerH > height + 120)
      ) {
        score += 20;
        reasons.push('screen-geometry-anomaly');
      }
    }

    // 9. Headless Browser Artifacts
    if (telemetry.pluginsCount === 0 && telemetry.languagesLength === 0) {
      score += 30;
      reasons.push('headless-environment-signals');
    }

    return {
      score: Math.min(100, Math.max(0, score)),
      reasons
    };
  }
}
