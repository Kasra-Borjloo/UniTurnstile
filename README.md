# UniTurnstile 🛡️

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Node.js](https://img.shields.io/badge/node-%3E%3D18.0.0-green.svg)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-Ready-3178c6.svg)](https://www.typescriptlang.org/)

An ultra-lightweight, self-hosted, privacy-first CAPTCHA and Cloudflare Turnstile alternative. Features client-side biometric proof-of-work, universal datacenter/proxy filtering, and HMAC-signed single-use challenges.

---

## ✨ Features

- **🔒 100% Self-Hosted & Privacy-Preserving:** No external scripts, no Google reCAPTCHA tracking, no external CDN dependencies.
- **⚡ Blazing Fast (< 50ms):** Pure mathematical proof-of-work running synchronously on client with zero UI lag.
- **🛡️ Universal Datacenter & Proxy Shield:** Comprehensive offline CIDR filter for AWS, Azure, GCP, DigitalOcean, Hetzner, OVH, and regional hosting datacenters. Every datacenter is treated equally without geographic bias.
- **🧠 Biometric Risk Engine:** Passive telemetry evaluation detecting automated webdrivers, synthetic clicks, linear robotic mouse trajectories, and zero-jitter speeds.
- **🔑 Cryptographic Anti-Replay:** Single-use HMAC-SHA256 signed challenges with bounded lifetime and action binding.
- **🎨 Sleek Drop-in Widget:** Modern, zero-dependency widget with smooth checkmark and spinner animations.

---

## 📦 Installation

```bash
npm install uniturnstile
```

Or clone the repository directly:

```bash
git clone https://github.com/Kasra-Borjloo/UniTurnstile.git
cd UniTurnstile
npm install
npm run build
```

---

## 🚀 Quick Start (Express.js)

### 1. Server Integration

```typescript
import express from 'express';
import { createUniTurnstile } from 'uniturnstile';

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Initialize Turnstile engine
const turnstile = createUniTurnstile({
  secretKey: 'your-long-random-production-secret-key',
  difficulty: 400,
  allowDatacenters: false // Rejects requests originating from hosting/VPN/proxies
});

// Endpoint to dispense challenges to the widget
app.get('/api/turnstile/challenge', turnstile.challengeHandler);

// Protect sensitive endpoints (e.g. login, register, submit ticket)
app.post('/api/login', turnstile.protect('player-login'), (req, res) => {
  res.json({ success: true, message: 'Authentication verified!' });
});

app.listen(3000, () => console.log('Server running on port 3000'));
```

### 2. Frontend Integration

Add the stylesheet and JavaScript widget to your HTML page:

```html
<!DOCTYPE html>
<html>
<head>
  <link rel="stylesheet" href="/client/uniturnstile.css">
</head>
<body>

  <form action="/api/login" method="POST">
    <input type="text" name="username" placeholder="Username" required>
    <input type="password" name="password" placeholder="Password" required>

    <!-- UniTurnstile Container -->
    <div class="uniturnstile" data-action="player-login" data-endpoint="/api/turnstile/challenge"></div>

    <button type="submit">Log In</button>
  </form>

  <script src="/client/uniturnstile.js"></script>
</body>
</html>
```

---

## ⚙️ Configuration Options

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `secretKey` | `string` | **Required** | Secret key for HMAC-SHA256 token signing (min. 16 chars). |
| `tokenExpirySeconds` | `number` | `180` | Lifetime of a verification token before expiration. |
| `minDwellTimeMs` | `number` | `700` | Minimum interaction dwell time before submission (sub-human protection). |
| `difficulty` | `number` | `500` | PoW iteration ceiling. |
| `targetPrefix` | `string` | `'00'` | Target prefix for SHA-256 hash output (e.g. `'00'`). |
| `allowDatacenters` | `boolean` | `false` | When `false`, blocks traffic from AWS, Azure, GCP, Hetzner, DO, and hosting servers. |
| `blockedCountries` | `string[]` | `[]` | List of 2-letter ISO country codes to reject. |
| `maxPayloadSize` | `number` | `16384` | Max allowable payload size in bytes. |

---

## 🧪 Architecture

```
[User Browser]
      │
      ├─ 1. Fetch Challenge (GET /api/turnstile/challenge?action=login)
      │      └─ Server returns: salt, targetPrefix, difficulty, signature
      │
      ├─ 2. Solve PoW (< 50ms) + Record Passive Biometrics (Mouse curvature, dwell)
      │
      └─ 3. Submit Form with token payload
             └─ Server verifies: HMAC Sig + PoW + Single-use nonce + IP Intel + Risk score
```

---

## 📄 License

This project is licensed under the [MIT License](LICENSE) © 2026 Kasra Borjloo.
