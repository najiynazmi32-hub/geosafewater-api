# GeoSafeWater v2 REST API

Cloud-hosted Node.js / Express REST API powering the **GeoSafeWater** Android application (*Keselamatan Sungai, Lata & Air Terjun*). It serves 263 monitored river, cascade, and waterfall sites alongside user authentication, hazard reporting, and report comments backed by PostgreSQL.

## Live Deployment

- **Base URL:** `https://geosafewater-api.onrender.com`
- **Health Check:** `GET https://geosafewater-api.onrender.com/`
- **Sites List:** `GET https://geosafewater-api.onrender.com/api/places`

> **Cold-start note:** This API runs on Render's Free Tier (Singapore). After 15 minutes of inactivity, the service spins down and the first request may take up to **~60 seconds** to wake up. The Android client (`ApiClient.java`) sets 90-second (`90000` ms) connection and read timeouts to handle this wake-up delay without timing out.

## Tech Stack

- **Backend:** Node.js, Express
- **Database:** PostgreSQL hosted on Neon (`ap-southeast-1`, Singapore) using a pooled TLS connection (`sslmode=verify-full`)
- **Hosting:** Render (Web Service, Free Tier)
- **Mobile Client:** Android (Java, `com.example.geosafewater`)

## Repository Structure

```text
.
├── .env.example        # Environment variable template (no real secrets)
├── .gitignore          # Excludes .env, node_modules, and local files
├── package.json        # Dependencies and npm start script
├── package-lock.json   # Locked dependency tree
└── server.js           # Express server, PostgreSQL pool setup, and API routes
```

## Database Schema (`public`)

- `places` — 263 monitored water sites
- `place_osm_mapping` — OpenStreetMap mapping records for sites
- `hazard_reports` — User-submitted water hazard reports
- `report_comments` — Comments linked to hazard reports
- `users` — Registered user accounts

## Key API Endpoints

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Health check returning API status and database name |
| `GET` | `/api/places` | Returns the JSON list of all 263 monitored sites |
| `[METHOD]` | `[ROUTE]` | *(Optional: copy any additional auth, report, or comment routes from `server.js` here)* |

Example health-check response:

```json
{
  "status": "OK",
  "service": "GeoSafeWater v2 REST API",
  "database": "geosafewater_v2_db"
}
```

## Environment Variables

Configure these values in Render (or inside a local `.env` file for development):

| Variable | Description |
| :--- | :--- |
| `DATABASE_URL` | Neon pooled PostgreSQL connection string (`-pooler` host, ending with `?sslmode=verify-full`) |
| `TOKEN_SECRET` | 64-character random hex secret (`node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`) |
| `ADMIN_ACCESS_CODE` | Private code required for admin-level access |
| `DB_SSL` | Set to `true` for TLS connections when running without `DATABASE_URL` |

For local-only PostgreSQL setups where `DATABASE_URL` is not set, `server.js` falls back to `DB_HOST`, `DB_PORT`, `DB_USER`, `DB_PASSWORD`, and `DB_NAME`.

## Running Locally

1. Clone the repository and install packages:
   ```bash
   npm install
   ```
2. Copy `.env.example` to `.env` and fill in your own database and secret values.
3. Start the server:
   ```bash
   npm start
   ```
4. Open `http://localhost:3000/` (or your configured port) to confirm the health check responds with `"status": "OK"`.

## Security

- Secrets and live database credentials are injected via Render environment variables and excluded from version control via `.gitignore`.
- Never commit `.env` files, real passwords, or live admin access codes to this repository.
