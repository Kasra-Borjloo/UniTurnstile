import express from 'express';
import path from 'path';
import { createUniTurnstile } from '../src';

const app = express();
const PORT = Number(process.env.PORT || 3000);

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));

// Initialize UniTurnstile
const turnstile = createUniTurnstile({
  secretKey: process.env.TURNSTILE_SECRET || 'super-secure-production-secret-key-replace-me',
  difficulty: 5000,
  targetPrefix: '00',
  allowDatacenters: false, // Blocks AWS, GCP, Hetzner, DO, proxy servers
  allowedActions: ['login-action'],
  trustProxy: false // Set to true behind Nginx/reverse proxy, or 'cloudflare' behind Cloudflare
});

// Serve built-in client assets directly from the package
app.get('/client/uniturnstile.js', turnstile.clientJsHandler);
app.get('/client/uniturnstile.css', turnstile.clientCssHandler);

// 1. Challenge endpoint (called by frontend widget)
app.get('/api/turnstile/challenge', turnstile.challengeHandler);

// 2. Protected form submission route
app.post('/api/login', turnstile.protect('login-action'), (req: any, res) => {
  res.json({
    success: true,
    message: 'Welcome! Human verification passed.',
    username: req.body?.username || null,
    riskScore: req.turnstile?.riskScore,
    country: req.turnstile?.country
  });
});

app.listen(PORT, () => {
  console.log(`UniTurnstile Express example running on http://localhost:${PORT}`);
});
