# PHANTOM license server (SENASURU ADMIN)

This is a starter backend for issuing and validating access keys for an app or service **you own**. It is not a Free Fire modification, cheat, injector, anti-cheat bypass, or game-panel integration.

## Run locally
1. Install Node.js 20 or newer.
2. Copy `.env.example` to `.env`.
3. Set `ADMIN_TOKEN` to a long, random secret (at least 32 characters). Keep it private.
4. In this folder run:
   ```bash
   npm install
   npm start
   ```
5. Open `http://localhost:3000` and paste the same `ADMIN_TOKEN` into the admin access field.

## API
- `GET /api/health` — health check.
- `GET /api/admin/keys` — list keys (admin bearer token required).
- `POST /api/admin/keys` with `{"days":1}`, `{"days":7}`, or `{"days":30}` — generate a key. The full key is returned once only.
- `POST /api/admin/keys/:id/revoke` — revoke a key.
- `POST /api/validate` with `{"key":"..."}` — validate a key for your own app/service.

Admin requests require:
`Authorization: Bearer YOUR_ADMIN_TOKEN`

## Before public deployment
- Deploy only over HTTPS.
- Use a hosting provider with persistent disk/storage for the SQLite database, or migrate to a managed database.
- Set `ADMIN_TOKEN` as a hosting-provider secret; never commit `.env`.
- Add rate limiting, audit logs, backups, monitoring, and stronger admin identity/authentication before real customers use it.
- Do not expose the admin token in a public client app or browser code. This starter dashboard asks the admin to paste it for demonstration; for production, put admin authentication behind a secure server-side session.
- The server must be the authority for validation; never trust a client-only “valid” flag.
