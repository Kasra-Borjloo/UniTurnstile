import { UniTurnstileEngine } from './engine';
import { IpIntelligence } from './ip-intelligence';
import { RiskAnalyzer } from './risk-analyzer';
import { UniTurnstileConfig, VerificationResult, ChallengePayload, ClientSubmissionPayload, IpAssessment } from './types';

export * from './types';
export { UniTurnstileEngine, IpIntelligence, RiskAnalyzer };

/**
 * Express Middleware Helper
 */
export function createUniTurnstile(config: UniTurnstileConfig) {
  const engine = new UniTurnstileEngine(config);

  return {
    engine,

    /**
     * Endpoint handler to issue a new challenge
     */
    challengeHandler: (req: any, res: any) => {
      const action = (req.query?.action || req.body?.action || 'default') as string;
      const clientIp = req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.ip || '127.0.0.1';
      const challenge = engine.createChallenge(action, clientIp);
      return res.json({ success: true, challenge });
    },

    /**
     * Middleware to verify turnstile on protected routes
     */
    protect: (action: string, fieldName = 'turnstile_token') => {
      return (req: any, res: any, next: any) => {
        const clientIp = req.headers['cf-connecting-ip'] || req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.ip || '127.0.0.1';
        const countryHeader = req.headers['cf-ipcountry'] as string | undefined;
        const rawPayload = req.body?.[fieldName] || req.headers['x-turnstile-token'];

        const result: VerificationResult = engine.verifySubmission(rawPayload, action, clientIp, countryHeader);

        if (!result.success) {
          return res.status(403).json({
            success: false,
            error: result.error,
            message: result.message
          });
        }

        req.turnstile = result;
        return next();
      };
    }
  };
}

export default createUniTurnstile;
