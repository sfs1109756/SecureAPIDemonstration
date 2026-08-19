const express = require('express');
const crypto = require('crypto');

const app = express();
const PORT = 5000;

// ─── CORS: Allow all origins ──────────────────────────────────────────────────
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', '*');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

// ─── CONFIG ──────────────────────────────────────────────────────────────────
const HMAC_SECRET = 'your-super-secret-key-change-this'; // Keep this private
const TOKEN_TTL_SECONDS = 30; // Token valid for only 30 seconds
const SESSION_KEY = 'my-session-abc123'; // Your app's session key

// ─── ONE-TIME-USE TOKEN STORE ─────────────────────────────────────────────────
const usedTokens = new Set();

// Cleanup every 5 minutes
setInterval(() => {
  usedTokens.clear();
}, 5 * 60 * 1000);


// ─── HELPERS ──────────────────────────────────────────────────────────────────

function generateToken() {
  const exp = Math.floor(Date.now() / 1000) + TOKEN_TTL_SECONDS;
  const hmac = crypto
    .createHmac('sha256', HMAC_SECRET)
    .update(String(exp))
    .digest('hex');
  return { exp, hmac, token: `exp=${exp}~hmac=${hmac}` };
}

function verifyToken(tokenString) {
  if (!tokenString) return { valid: false, reason: 'No token provided' };

  const match = tokenString.match(/^exp=(\d+)~hmac=([a-f0-9]+)$/);
  if (!match) return { valid: false, reason: 'Malformed token' };

  const exp = parseInt(match[1]);
  const receivedHmac = match[2];
  const now = Math.floor(Date.now() / 1000);

  // 1. Check expiry
  if (now > exp) {
    return { valid: false, reason: `Token expired ${now - exp}s ago` };
  }

  // 2. Verify HMAC signature
  const expectedHmac = crypto
    .createHmac('sha256', HMAC_SECRET)
    .update(String(exp))
    .digest('hex');

  const hmacMatch = crypto.timingSafeEqual(
    Buffer.from(receivedHmac, 'hex'),
    Buffer.from(expectedHmac, 'hex')
  );
  if (!hmacMatch) return { valid: false, reason: 'Invalid HMAC signature' };

  // 3. One-time-use check
  if (usedTokens.has(tokenString)) {
    return { valid: false, reason: 'Token already used' };
  }

  return { valid: true, exp };
}

function isBrowserRequest(req) {
  const ua = req.headers['user-agent'] || '';
  const accept = req.headers['accept'] || '';
  const isBrowserUA = /Mozilla|Chrome|Safari|Firefox|Edge/i.test(ua);
  const wantsHTML = accept.includes('text/html');
  return isBrowserUA && wantsHTML;
}


// ─── MIDDLEWARE: Token validation ─────────────────────────────────────────────
function requireToken(req, res, next) {
  // Block plain browser requests immediately
  if (isBrowserRequest(req)) {
    return res.status(403).json({
      status: 'failed',
      message: 'Unauthorized',
      code: 403
    });
  }

  // ✅ Token now comes from HEADER: X-Request-Token
  // Nothing sensitive in the URL anymore
  const tokenString = req.headers['x-request-token'];
  const result = verifyToken(tokenString);

  if (!result.valid) {
    return res.status(403).json({
      status: 'failed',
      message: 'Unauthorized',
      reason: result.reason,
      code: 403
    });
  }

  // Burn the token — one-time use
  usedTokens.add(tokenString);

  next();
}


// ─── ROUTE: Get a fresh token ─────────────────────────────────────────────────
// Session key passed in header too: X-Session-Key
app.get('/auth/token', (req, res) => {
  const sessionKey = req.headers['x-session-key'];

  if (sessionKey !== SESSION_KEY) {
    return res.status(401).json({
      status: 'failed',
      message: 'Invalid session key'
    });
  }

  const { exp, hmac, token } = generateToken();
  res.json({
    status: 'success',
    token,
    exp,
    expires_in: TOKEN_TTL_SECONDS
  });
});


// ─── ROUTE: Protected data endpoint ──────────────────────────────────────────
app.get('/api/data', requireToken, (req, res) => {
  res.json({
    status: 'success',
    data: {
      'sa-aqm02': 'aqm02',
      'sa-aqm02-wp': 'aqm02-wp',
      'sa-aqm04-485': 'aqm04-485',
      'sa-aqm05': 'aqm05',
      'sa-basic': 'basic',
      'sa-os01-485': 'os01-485',
      'sa-oso1-485': 'oso1-485',
      'sa-oso2-485': 'oso2-485',
      'sa-oso2a-wp': 'oso2a-wp',
      'sa-oso3a-485': 'oso3a-485',
      'sa-oso3a-wp': 'oso3a-wp',
      'sa-oso5': 'oso5'
    }
  });
});


// ─── START ────────────────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
  console.log(`\n1. Get token:  GET /auth/token  [header: X-Session-Key: my-session-abc123]`);
  console.log(`2. Use token:  GET /api/data    [header: X-Request-Token: exp=...~hmac=...]`);
});