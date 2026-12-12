<p align="left">
  <img src="client/logo.png" alt="UniTurnstile Logo" width="72" height="72" />
</p>

# UniTurnstile 🛡️

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://opensource.org/licenses/MIT)
[![Node.js](https://img.shields.io/badge/node-%3E%3D18.0.0-green.svg)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-Ready-3178c6.svg)](https://www.typescriptlang.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](#)

An ultra-lightweight, **zero-dependency**, self-hosted, privacy-first CAPTCHA and Cloudflare Turnstile alternative. Features client-side biometric proof-of-work, offline datacenter/proxy CIDR filtering, and HMAC-SHA256 single-use challenges.

---

## ✨ Features

- **🔒 100% Self-Hosted & Zero Dependencies:** No external scripts, no Google reCAPTCHA tracking, no third-party CDN calls, and **0 runtime npm dependencies**.
- **⚡ Blazing Fast (< 20ms):** Pure synchronous SHA-256 Proof-of-Work on the client with zero UI lag.
- **🛡️ Offline Datacenter & Proxy Shield:** O(log N) merged-interval CIDR filter covering AWS, Azure, GCP, DigitalOcean, Hetzner, OVH, Linode, Oracle, Vultr, and regional hosting datacenters — plus custom allow/block CIDR support.
- **🧠 Biometric Risk Engine:** Passive telemetry scoring for webdriver flags, synthetic/untrusted clicks, robotic linear mouse paths, zero-jitter movement, software GPUs, screen anomalies, and automation User-Agents.
- **🔑 Hardened Anti-Replay & HMAC Binding:** Single-use challenges keyed strictly by challenge ID, HMAC-signed with `targetPrefix`, `difficulty`, `action`, and client IP, with pluggable `replayStore` support (Redis, MySQL, SQLite, or bounded in-memory default).
- **🎨 Drop-In Widget (Dark/Light, LTR/RTL):** Built-in `dark` & `light` themes, `en` & `fa` locales, expiry progress bar, form-submit guard, and JS API (`init`, `reset`, `execute`, `getToken`).

---

## 📦 Installation

```bash
npm install uniturnstile
```

Or clone and run the zero-dependency live demo locally:

```bash
git clone https://github.com/Kasra-Borjloo/UniTurnstile.git
cd UniTurnstile
npm install
npm run build
npm test
npm run demo
# Open http://localhost:3000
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

const turnstile = createUniTurnstile({
  secretKey: process.env.TURNSTILE_SECRET!, // min 16 chars
  difficulty: 5000,
  targetPrefix: '00',
  allowDatacenters: false,
  allowedActions: ['login', 'register'],
  trustProxy: false // set to true behind Nginx, or 'cloudflare' behind Cloudflare
});

// Serve the built-in client widget assets
app.get('/client/uniturnstile.js', turnstile.clientJsHandler);
app.get('/client/uniturnstile.css', turnstile.clientCssHandler);

// Challenge endpoint
app.get('/api/turnstile/challenge', turnstile.challengeHandler);

// Protect any route
app.post('/api/login', turnstile.protect('login'), (req: any, res) => {
  res.json({
    success: true,
    riskScore: req.turnstile.riskScore,
    country: req.turnstile.country
  });
});

app.listen(3000);
```

### 2. Frontend Integration

```html
<link rel="stylesheet" href="/client/uniturnstile.css">

<form action="/api/login" method="POST">
  <input type="text" name="username" required>
  <input type="password" name="password" required>

  <!-- UniTurnstile Widget -->
  <div
    class="uniturnstile"
    data-action="login"
    data-endpoint="/api/turnstile/challenge"
    data-theme="dark"
    data-lang="en">
  </div>

  <button type="submit">Log In</button>
</form>

<script src="/client/uniturnstile.js"></script>
```

### 3. Client Attributes & JS API

| Attribute | Default | Description |
| :--- | :--- | :--- |
| `data-action` | `'default'` | Action name bound to the HMAC signature. |
| `data-endpoint` | `'/api/turnstile/challenge'` | Challenge endpoint URL. |
| `data-field` | `'turnstile_token'` | Hidden input name submitted with the form. |
| `data-theme` | `'dark'` | `'dark'` or `'light'`. |
| `data-lang` | `'en'` | `'en'` (LTR) or `'fa'` (RTL). |
| `data-label` | *(locale default)* | Custom idle label text. |
| `data-auto` | `'false'` | Set `'true'` to verify automatically on load. |
| `data-no-guard` | `'false'` | Set `'true'` to disable automatic form submit guard. |

```js
// Programmatic API
const token = window.UniTurnstile.getToken('#my-widget');
window.UniTurnstile.reset('#my-widget');
await window.UniTurnstile.execute('#my-widget');
```

---

## ⚙️ Configuration Options

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `secretKey` | `string` | **Required** | Secret key for HMAC-SHA256 signing (min. 16 chars). |
| `tokenExpirySeconds` | `number` | `180` | Lifetime of an issued challenge before expiration. |
| `minDwellTimeMs` | `number` | `700` | Minimum elapsed time before submission (sub-human speed protection). |
| `difficulty` | `number` | `5000` | Maximum PoW iteration ceiling. |
| `targetPrefix` | `string` | `'00'` | Required hex prefix for `SHA-256(salt + solution)` (1–6 hex chars). |
| `allowDatacenters` | `boolean` | `false` | When `false`, blocks AWS, Azure, GCP, Hetzner, OVH, DO, etc. |
| `blockedCountries` | `string[]` | `[]` | 2-letter ISO country codes to reject (matched against country header). |
| `customDatacenterCidrs` | `string[]` | `[]` | Extra CIDR ranges to block as datacenters. |
| `allowCidrs` | `string[]` | `[]` | CIDR ranges explicitly exempted from datacenter blocking. |
| `allowedActions` | `string[]` | `undefined` | Optional allowlist of accepted action slugs. |
| `bindIp` | `boolean` | `true` | Bind challenge HMAC signature to the requesting client IP. |
| `trustProxy` | `boolean \| 'cloudflare'` | `false` | Safely configure client IP header trust (`false` prevents spoofing). |
| `riskThreshold` | `number` | `70` | Behavioral risk score (0–100) at or above which requests are rejected. |
| `maxPayloadSize` | `number` | `16384` | Max raw payload size in bytes. |
| `maxUsedTokens` | `number` | `50000` | Cap on in-memory replay store entries. |
| `replayStore` | `ReplayStore` | *(in-memory)* | Optional custom sync/async store (e.g. Redis or MySQL) for multi-node deployments. |

---

## 🗄️ Multi-Instance Replay Store (Redis / SQL Example)

```typescript
const turnstile = createUniTurnstile({
  secretKey: process.env.TURNSTILE_SECRET!,
  replayStore: {
    async consume(tokenKey, ttlMs) {
      // Redis SET NX PX returns 'OK' only on first use
      const res = await redis.set(`ut:${tokenKey}`, '1', 'PX', ttlMs, 'NX');
      return res === 'OK';
    }
  }
});
```

---

## 📄 License

This project is licensed under the [MIT License](LICENSE) © 2026 Kasra Borjloo.
