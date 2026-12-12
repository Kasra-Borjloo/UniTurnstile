import fs from 'fs';
import path from 'path';
import { UniTurnstileEngine } from './engine';
import { IpIntelligence } from './ip-intelligence';
import { RiskAnalyzer } from './risk-analyzer';
import { TrustProxyMode, UniTurnstileConfig, VerificationResult } from './types';

export * from './types';
export { UniTurnstileEngine, IpIntelligence, RiskAnalyzer };

export const CLIENT_DIR = path.resolve(__dirname, '..', 'client');
export const CLIENT_JS_PATH = path.join(CLIENT_DIR, 'uniturnstile.js');
export const CLIENT_CSS_PATH = path.join(CLIENT_DIR, 'uniturnstile.css');
export const CLIENT_LOGO_PATH = path.join(CLIENT_DIR, 'logo.png');

/**
 * Extract client IP safely according to the configured trustProxy policy.
 */
export function getClientIp(req: any, trustProxy: TrustProxyMode = false): string {
  const headers = req?.headers || {};
  if (trustProxy === 'cloudflare') {
    const cfIp = headers['cf-connecting-ip'];
    if (typeof cfIp === 'string' && cfIp.trim()) return cfIp.trim();
    const xff = headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff.trim()) return xff.split(',')[0].trim();
  } else if (trustProxy === true) {
    const xff = headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff.trim()) return xff.split(',')[0].trim();
  }
  return String(req?.ip || req?.socket?.remoteAddress || '127.0.0.1').trim();
}

/**
 * Create a ready-to-use UniTurnstile instance with Express/Node middleware helpers.
 */
export function createUniTurnstile(config: UniTurnstileConfig) {
  const engine = new UniTurnstileEngine(config);
  const trustProxy: TrustProxyMode = config.trustProxy ?? false;

  const serveAsset = (filename: 'uniturnstile.js' | 'uniturnstile.css', contentType: string) => {
    const filePath = path.join(CLIENT_DIR, filename);
    let cached: string | null = null;
    return (_req: any, res: any) => {
      if (cached === null) {
        cached = fs.readFileSync(filePath, 'utf8');
      }
      res.setHeader('Content-Type', contentType);
      res.setHeader('Cache-Control', 'public, max-age=3600');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      if (typeof res.send === 'function') return res.send(cached);
      res.statusCode = 200;
      return res.end(cached);
    };
  };

  return {
    engine,

    /**
     * Endpoint handler to issue a new challenge.
     * Mount at e.g. `app.get('/api/turnstile/challenge', turnstile.challengeHandler)`
     */
    challengeHandler: async (req: any, res: any) => {
      res.setHeader?.('Cache-Control', 'no-store');

      const secFetchSite = req?.headers?.['sec-fetch-site'];
      if (secFetchSite === 'cross-site') {
        return res.status(403).json({
          success: false,
          error: 'INVALID_ORIGIN',
          message: 'Cross-site challenge requests are not allowed.'
        });
      }

      const action = String(req?.query?.action || req?.body?.action || 'default').trim();
      if (!engine.isActionAllowed(action)) {
        return res.status(400).json({
          success: false,
          error: 'INVALID_ACTION',
          message: 'Invalid or disallowed Turnstile action.'
        });
      }

      const clientIp = getClientIp(req, trustProxy);
      const countryHeader = IpIntelligence.extractCountryFromHeaders(req?.headers);
      const ipCheck = await engine.assessIpAsync(clientIp, countryHeader);
      if (!ipCheck.isAllowed) {
        return res.status(403).json({
          success: false,
          error: ipCheck.reason || 'IP_RESTRICTED',
          message: ipCheck.message || 'Access restricted by policy.'
        });
      }

      try {
        const challenge = engine.createChallenge(action, clientIp);
        return res.json({ success: true, challenge });
      } catch (err: any) {
        if (err && err.code === 'RATE_LIMITED') {
          return res.status(429).json({
            success: false,
            error: 'RATE_LIMITED',
            message: 'Too many verification requests. Please wait a moment and try again.'
          });
        }
        return res.status(500).json({
          success: false,
          error: 'CHALLENGE_ERROR',
          message: 'Failed to generate security challenge.'
        });
      }
    },

    /**
     * Middleware to verify UniTurnstile tokens on protected routes.
     * Supports both sync and async ReplayStore configurations.
     */
    protect: (action: string, fieldName = 'turnstile_token') => {
      return async (req: any, res: any, next: any) => {
        try {
          const clientIp = getClientIp(req, trustProxy);
          const countryHeader = IpIntelligence.extractCountryFromHeaders(req?.headers);
          const userAgent = req?.headers?.['user-agent'] as string | undefined;
          const rawPayload = req?.body?.[fieldName] ?? req?.headers?.['x-turnstile-token'];

          const result: VerificationResult = await engine.verifySubmissionAsync(rawPayload, action, clientIp, {
            countryHeader,
            userAgent,
            headers: req?.headers
          });

          if (!result.success) {
            return res.status(403).json({
              success: false,
              error: result.error,
              message: result.message
            });
          }

          req.turnstile = result;
          return next();
        } catch (err) {
          return res.status(500).json({
            success: false,
            error: 'INTERNAL_ERROR',
            message: 'Turnstile verification failed unexpectedly.'
          });
        }
      };
    },

    /**
     * Built-in handlers for serving the zero-dependency client script and stylesheet.
     * Example:
     *   app.get('/uniturnstile.js', turnstile.clientJsHandler);
     *   app.get('/uniturnstile.css', turnstile.clientCssHandler);
     */
    clientJsHandler: serveAsset('uniturnstile.js', 'application/javascript; charset=utf-8'),
    clientCssHandler: serveAsset('uniturnstile.css', 'text/css; charset=utf-8'),

    destroy: () => engine.destroy()
  };
}

export default createUniTurnstile;
