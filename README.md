# SafeAir HMAC-Secured API

A minimal Express API demonstrating short-lived, one-time-use, HMAC-signed tokens for securing endpoints — without cookies, sessions, or JWT libraries.

## How it works

1. **Request a token** — call `/auth/token` with a valid session key. The server issues a token containing an expiry timestamp and an HMAC-SHA256 signature over that timestamp.
2. **Use the token** — call `/api/data` with the token in a request header. The server verifies the signature, checks expiry, and confirms the token hasn't been used before.
3. **Token is burned** — once used, the token is added to an in-memory blacklist and rejected on any subsequent request.

Token format: `exp=<unix_timestamp>~hmac=<sha256_hex>`

### Security properties

- **Time-limited** — tokens expire after 30 seconds (`TOKEN_TTL_SECONDS`).
- **One-time use** — each token is burned immediately after a successful request.
- **Tamper-proof** — the expiry is signed with HMAC-SHA256; any modification invalidates the signature.
- **Constant-time comparison** — signature verification uses `crypto.timingSafeEqual` to prevent timing attacks.
- **Header-based, not URL-based** — session key and tokens travel in headers (`X-Session-Key`, `X-Request-Token`), never in query strings, so they don't leak into browser history, server logs, or the `Referer` header.
- **Browser blocking** — plain navigational browser requests (e.g. typing the URL in the address bar) are rejected before token checks even run.

## Requirements

- Node.js 16+
- npm

## Setup

```bash
npm install
```

## Running

```bash
npm start
```

For auto-restart on file changes during development:

```bash
npm run dev
```

The server listens on `http://localhost:5000`.

## API Reference

### `GET /auth/token`

Issues a new token. Requires the session key in a header.

**Headers**

| Header          | Value               |
|-----------------|---------------------|
| `X-Session-Key` | `my-session-abc123` |

**Response**

```json
{
  "status": "success",
  "token": "exp=1755600000~hmac=...",
  "exp": 1755600000,
  "expires_in": 30
}
```

### `GET /api/data`

Protected endpoint. Requires a valid, unused, unexpired token.

**Headers**

| Header            | Value                        |
|-------------------|-------------------------------|
| `X-Request-Token`  | Token returned by `/auth/token` |

**Response (success)**

```json
{
  "status": "success",
  "data": { "...": "..." }
}
```

**Response (failure)** — `403 Unauthorized`

```json
{
  "status": "failed",
  "message": "Unauthorized",
  "reason": "Token expired 5s ago",
  "code": 403
}
```

Possible rejection reasons: `No token provided`, `Malformed token`, `Token expired ...`, `Invalid HMAC signature`, `Token already used`.

## Test client

Open [`index.html`](index.html) in a browser (or serve it separately) to try the flow interactively:

- **Fetch Data** — full correct flow: get a token, then use it.
- **Try Direct** — calls `/api/data` with no token, to see it get rejected.
- **Try Reused Token** — replays a token that was already used, to see it get rejected.

Open the Network tab in dev tools to inspect the `X-Session-Key` and `X-Request-Token` headers.

## Configuration

All configuration lives at the top of [`server.js`](server.js):

| Constant             | Description                              | Default                          |
|-----------------------|-------------------------------------------|-----------------------------------|
| `HMAC_SECRET`          | Secret key used to sign/verify tokens     | `your-super-secret-key-change-this` |
| `TOKEN_TTL_SECONDS`    | Token lifetime in seconds                 | `30`                              |
| `SESSION_KEY`          | Key required to request a token           | `my-session-abc123`               |
| `PORT`                 | Port the server listens on                | `5000`                            |

> ⚠️ **Before deploying anywhere real:** replace `HMAC_SECRET` and `SESSION_KEY` with strong, randomly generated values loaded from environment variables — never commit real secrets to source control. Also restrict `Access-Control-Allow-Origin` (currently `*`) to your actual frontend origin(s).

## Known limitations

This is a demonstration/reference implementation, not production-hardened:

- Used tokens are stored in an in-memory `Set` and cleared every 5 minutes — this won't scale across multiple server instances and resets on restart.
- Secrets are hardcoded in `server.js` instead of being loaded from environment variables.
- CORS is wide open (`Access-Control-Allow-Origin: *`).
- No rate limiting on `/auth/token`, so it's vulnerable to brute-forcing the session key.
- No HTTPS/TLS termination — deploy behind a reverse proxy (e.g. Nginx, Caddy) that terminates TLS in production.

## License

Not specified.
