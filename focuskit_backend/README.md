# FocusKit Secure Backend

This backend adds secure server auth + per-user state sync for the FocusKit frontend.

## Features
- Session auth via **httpOnly cookie** (`fk_session`)
- Register / login / logout / profile update
- Per-user app state storage (`/api/state`)
- Security headers via `helmet`
- Rate limiting (`global` + stricter `auth`)
- CORS restricted to your frontend origin

## API
- `GET /api/health`
- `POST /api/auth/register` `{ name, email, password, bio? }`
- `POST /api/auth/login` `{ email, password }`
- `POST /api/auth/logout`
- `GET /api/auth/me`
- `PUT /api/auth/profile` `{ name?, bio? }`
- `GET /api/state`
- `PUT /api/state` `{ state: <json> }`

## Local run
1. Copy `.env.example` to `.env`
2. Set `FRONTEND_ORIGIN` to your frontend URL
3. Install and run:

```bash
npm install
npm run dev
```

Default backend URL: `http://localhost:8787`

## Frontend secure build
Use:
- `focuskit_versions/focuskit_v4_backend_secure.html`
- `focuskit_versions/backend-bridge.js`

Set API endpoint before loading bridge:

```html
<script>
  window.FOCUSKIT_API_BASE = 'https://api.your-domain.tld';
</script>
<script src="./backend-bridge.js"></script>
```

## Production security checklist
- Run backend only behind HTTPS (Cloudflare proxy, Caddy, Nginx, etc.)
- Set `NODE_ENV=production`
- Set exact `FRONTEND_ORIGIN` (no wildcard)
- Keep `.env` secret, never commit
- Back up `data.json` or move to managed DB
- Add reverse-proxy rate limits / WAF on top of app limits

## Cloudflare setup pattern
- Host static frontend on **Cloudflare Pages**
- Host Node backend on your VPS (`api.your-domain.tld`)
- Put the API subdomain behind Cloudflare proxy (orange cloud)
- Enable TLS Full (strict)
- Restrict CORS in backend to the Pages domain

This gives public frontend + secured backend auth/state.
