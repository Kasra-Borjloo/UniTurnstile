import express from 'express';
import path from 'path';
import { createUniTurnstile } from '../src';

const app = express();
const PORT = 3000;

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));
app.use('/client', express.static(path.join(__dirname, '../client')));

// Initialize UniTurnstile
const turnstile = createUniTurnstile({
  secretKey: 'super-secure-production-secret-key-replace-me',
  difficulty: 400,
  targetPrefix: '00',
  allowDatacenters: false // Blocks AWS, GCP, Hetzner, DO, proxy servers
});

// 1. Challenge endpoint (called by frontend widget)
app.get('/api/turnstile/challenge', turnstile.challengeHandler);

// 2. Protected form submission route
app.post('/api/login', turnstile.protect('login-action'), (req, res) => {
  res.json({
    success: true,
    message: 'Welcome! Human verification passed.',
    riskScore: (req as any).turnstile?.riskScore
  });
});

app.listen(PORT, () => {
  console.log(`UniTurnstile example server running on http://localhost:${PORT}`);
});
