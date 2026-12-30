# Deploy notes (StrangerChat)

Hosted on Render as a free Web Service.

- Build: `npm install`
- Start: `npm start` (binds 0.0.0.0:$PORT)
- Required env vars: `ADMIN_PASSWORD`, `BAN_SALT`
- Runtime data lives in `data/db.json`. The Render free plan has an ephemeral
  filesystem, so reports/bans/blocks reset whenever the service restarts,
  redeploys or spins down after 15 minutes of no traffic.
