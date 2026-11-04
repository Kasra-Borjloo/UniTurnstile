import { TelemetrySignals } from './types';

export interface RiskEvaluation {
  score: number; // 0 to 100 (0 = human, 100 = definite bot)
  reasons: string[];
}

export class RiskAnalyzer {
  static evaluate(telemetry?: TelemetrySignals, expectedMinDwellMs = 700): RiskEvaluation {
    if (!telemetry) {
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

    // 3. Human Dwell Time (Sub-human speed)
    if (typeof telemetry.dwellTime === 'number') {
      if (telemetry.dwellTime < 300) {
        score += 60;
        reasons.push('instant-sub-human-dwell-time');
      } else if (telemetry.dwellTime < expectedMinDwellMs) {
        score += 25;
        reasons.push('rapid-dwell-time');
      }
    }

    // 4. Click Duration (Human mouse clicks last 60ms - 250ms)
    if (typeof telemetry.clickDuration === 'number') {
      if (telemetry.clickDuration < 15) {
        score += 40;
        reasons.push('zero-click-duration');
      } else if (telemetry.clickDuration > 8000) {
        score += 15;
        reasons.push('anomalous-click-hold');
      }
    }

    // 5. Mouse Trajectory Analysis (Curvature and Jitter)
    if (telemetry.mouseSamples && telemetry.mouseSamples.length > 2) {
      if (typeof telemetry.curvature === 'number' && telemetry.curvature <= 1.001) {
        // Perfectly linear mouse movement (straight line)
        score += 35;
        reasons.push('linear-robotic-trajectory');
      }
      if (typeof telemetry.velocityJitter === 'number' && telemetry.velocityJitter <= 0.005) {
        // Constant robotic speed with zero acceleration variance
        score += 30;
        reasons.push('zero-jitter-robotic-speed');
      }
    }

    // 6. Headless Browser Artifacts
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
