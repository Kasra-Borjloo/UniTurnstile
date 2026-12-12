import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const { createUniTurnstile } = require('../dist/index.js');

const PORT = Number(process.env.PORT || 3000);
const turnstile = createUniTurnstile({
  secretKey: process.env.TURNSTILE_SECRET || 'demo-secret-key-replace-in-production-1234',
  difficulty: 5000,
  targetPrefix: '00',
  allowDatacenters: false
});

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = '';
    req.on('data', (chunk) => {
      data += chunk;
      if (data.length > 65536) reject(new Error('Body too large'));
    });
    req.on('end', () => resolve(data));
    req.on('error', reject);
  });
}

function sendJson(res, status, obj) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(obj));
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', `http://localhost:${PORT}`);

  if (req.method === 'GET' && url.pathname === '/') {
    const html = fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8');
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(html);
  }

  if (req.method === 'GET' && url.pathname === '/client/uniturnstile.js') {
    return turnstile.clientJsHandler(req, res);
  }

  if (req.method === 'GET' && url.pathname === '/client/uniturnstile.css') {
    return turnstile.clientCssHandler(req, res);
  }

  if (req.method === 'GET' && url.pathname === '/api/turnstile/challenge') {
    const action = url.searchParams.get('action') || 'default';
    const ip = req.socket.remoteAddress || '127.0.0.1';
    const ipCheck = turnstile.engine.assessIp(ip);
    if (!ipCheck.isAllowed) {
      return sendJson(res, 403, { success: false, error: ipCheck.reason, message: ipCheck.message });
    }
    const challenge = turnstile.engine.createChallenge(action, ip);
    return sendJson(res, 200, { success: true, challenge });
  }

  if (req.method === 'POST' && url.pathname === '/api/login') {
    try {
      const raw = await readBody(req);
      const ct = req.headers['content-type'] || '';
      const parsed = ct.includes('application/json')
        ? JSON.parse(raw || '{}')
        : Object.fromEntries(new URLSearchParams(raw));

      const ip = req.socket.remoteAddress || '127.0.0.1';
      const result = await turnstile.engine.verifySubmissionAsync(
        parsed.turnstile_token,
        'login-action',
        ip,
        { userAgent: req.headers['user-agent'] }
      );

      if (!result.success) {
        return sendJson(res, 403, { success: false, error: result.error, message: result.message });
      }

      return sendJson(res, 200, {
        success: true,
        message: 'Human verification passed!',
        username: parsed.username || null,
        riskScore: result.riskScore,
        country: result.country
      });
    } catch {
      return sendJson(res, 400, { success: false, error: 'BAD_REQUEST', message: 'Invalid request body.' });
    }
  }

  res.writeHead(404);
  res.end('Not found');
});

server.listen(PORT, () => {
  console.log(`UniTurnstile zero-dependency demo running at http://localhost:${PORT}`);
});
