require("dotenv").config();
const crypto = require("crypto");
const express = require("express");
const cors = require("cors");
const { Pool } = require("pg");

const TOKEN_SECRET = process.env.TOKEN_SECRET || "";
const ADMIN_ACCESS_CODE = String(process.env.ADMIN_ACCESS_CODE || "").trim();
const TOKEN_TTL_SECONDS = 7 * 24 * 60 * 60; // 7 days
const SCRYPT_KEYLEN = 64;

if (TOKEN_SECRET.length < 32) {
  console.error("Startup error: TOKEN_SECRET must be set in .env (at least 32 characters).");
  process.exit(1);
}
if (!ADMIN_ACCESS_CODE) {
  console.error("Startup error: ADMIN_ACCESS_CODE must be set in .env.");
  process.exit(1);
}

const app = express();
app.disable("x-powered-by");
app.use(cors());
app.use(express.json({ limit: "256kb" }));

const pool = process.env.DATABASE_URL
  ? new Pool({
      connectionString: process.env.DATABASE_URL,
    })
  : new Pool({
      host: process.env.DB_HOST || 'localhost',
      port: Number(process.env.DB_PORT || 5432),
      user: process.env.DB_USER || 'postgres',
      password: process.env.DB_PASSWORD,
      database: process.env.DB_NAME || 'geosafewater_v2_db',
      ssl: process.env.DB_SSL === 'true' ? true : false,
    });

function normalizeStatus(raw) {
  if (raw == null || String(raw).trim() === "") return null;
  const s = String(raw).trim().toUpperCase();
  if (s === "SAFE" || s === "SELAMAT" || s === "OPEN") return "SAFE";
  if (s === "CAUTION" || s === "BERJAGA-JAGA" || s === "ALERT") return "CAUTION";
  if (s === "DANGER" || s === "BAHAYA" || s === "CLOSED") return "DANGER";
  return undefined;
}

function normalizeCategory(raw) {
  const s = String(raw || "LATA").trim().toUpperCase();
  return s === "SUNGAI" || s === "RIVER" ? "SUNGAI" : "LATA";
}

function hashPassword(password) {
  return new Promise((resolve, reject) => {
    const salt = crypto.randomBytes(16).toString("hex");
    crypto.scrypt(String(password), salt, SCRYPT_KEYLEN, (err, derivedKey) => {
      if (err) return reject(err);
      resolve(`scrypt$${salt}$${derivedKey.toString("hex")}`);
    });
  });
}

function verifyPassword(password, storedHash) {
  return new Promise((resolve) => {
    if (typeof storedHash !== "string" || !storedHash.startsWith("scrypt$")) {
      return resolve(false);
    }
    const parts = storedHash.split("$");
    if (parts.length !== 3) return resolve(false);
    const [, salt, expectedHex] = parts;
    if (!/^[0-9a-f]+$/i.test(salt) || !/^[0-9a-f]+$/i.test(expectedHex)) {
      return resolve(false);
    }
    const expectedBuf = Buffer.from(expectedHex, "hex");
    crypto.scrypt(String(password), salt, expectedBuf.length, (err, derivedKey) => {
      if (err || derivedKey.length !== expectedBuf.length) return resolve(false);
      resolve(crypto.timingSafeEqual(derivedKey, expectedBuf));
    });
  });
}

function verifyAccessCode(entered) {
  const expected = ADMIN_ACCESS_CODE.toUpperCase();
  const actual = String(entered || "").trim().toUpperCase();
  if (!expected || !actual) return false;
  const expectedDigest = crypto.createHash("sha256").update(expected).digest();
  const actualDigest = crypto.createHash("sha256").update(actual).digest();
  return crypto.timingSafeEqual(expectedDigest, actualDigest);
}

function signToken(user) {
  const headerB64 = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    sub: user.user_id,
    name: user.full_name,
    email: user.email,
    role: user.role,
    lang: user.preferred_lang,
    iat: now,
    exp: now + TOKEN_TTL_SECONDS,
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const sigB64 = crypto
    .createHmac("sha256", TOKEN_SECRET)
    .update(`${headerB64}.${payloadB64}`)
    .digest("base64url");
  return `${headerB64}.${payloadB64}.${sigB64}`;
}

function verifyToken(token) {
  if (typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts;
  if (![headerB64, payloadB64, sigB64].every((p) => /^[A-Za-z0-9_-]+$/.test(p))) {
    return null;
  }
  const expectedSig = crypto
    .createHmac("sha256", TOKEN_SECRET)
    .update(`${headerB64}.${payloadB64}`)
    .digest();
  const actualSig = Buffer.from(sigB64, "base64url");
  if (expectedSig.length !== actualSig.length || !crypto.timingSafeEqual(expectedSig, actualSig)) {
    return null;
  }
  try {
    const header = JSON.parse(Buffer.from(headerB64, "base64url").toString("utf8"));
    if (header.alg !== "HS256" || header.typ !== "JWT") return null;
    const payload = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8"));
    const now = Math.floor(Date.now() / 1000);
    if (!Number.isInteger(payload.sub) || typeof payload.exp !== "number" || payload.exp <= now) {
      return null;
    }
    if (payload.role !== "PUBLIC" && payload.role !== "ADMIN") return null;
    return payload;
  } catch {
    return null;
  }
}

async function requireAuth(req, res, next) {
  try {
    const authHeader = req.get("Authorization") || "";
    const match = authHeader.match(/^Bearer\s+(\S+)$/i);
    if (!match) {
      return res.status(401).json({ error: "Authentication required." });
    }
    const payload = verifyToken(match[1]);
    if (!payload) {
      return res.status(401).json({ error: "Invalid or expired token." });
    }
    const result = await pool.query(
      `SELECT user_id, full_name, email, role, preferred_lang
       FROM users WHERE user_id = $1`,
      [payload.sub]
    );
    if (result.rows.length === 0) {
      return res.status(401).json({ error: "Account not found." });
    }
    req.user = result.rows[0];
    return next();
  } catch (err) {
    return handleDbError(res, err);
  }
}

function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== "ADMIN") {
    return res.status(403).json({ error: "Administration access required." });
  }
  return next();
}

function handleDbError(res, err) {
  if (err && err.code === "23505") {
    return res.status(409).json({ error: "Record already exists (duplicate entry)." });
  }
  if (err && err.code === "23514") {
    return res.status(400).json({ error: "Value outside allowed range or constraint." });
  }
  if (err && err.code === "23503") {
    return res.status(400).json({ error: "Referenced record does not exist or is still linked." });
  }
  if (err && err.code === "22P02") {
    return res.status(400).json({ error: "Invalid input format." });
  }
  console.error("Database error:", err);
  return res.status(500).json({ error: "Internal server error." });
}

app.get("/", (req, res) => {
  res.json({
    status: "OK",
    service: "GeoSafeWater v2 REST API",
    database: process.env.DB_NAME || "geosafewater_v2_db",
  });
});

// 1. SIGNUP (PUBLIC or ADMIN with ADMIN_ACCESS_CODE from .env)
app.post("/api/auth/signup", async (req, res) => {
  try {
    const { full_name, email, password, role = "PUBLIC", access_code = "", preferred_lang = "en" } = req.body || {};
    const cleanName = String(full_name || "").trim();
    const cleanEmail = String(email || "").trim().toLowerCase();
    const cleanPassword = String(password || "");
    if (!cleanName || !cleanEmail || !cleanPassword) {
      return res.status(400).json({ error: "full_name, email, and password are required." });
    }
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(cleanEmail)) {
      return res.status(400).json({ error: "Please enter a valid email address." });
    }
    if (cleanPassword.length < 8) {
      return res.status(400).json({ error: "Password must be at least 8 characters." });
    }
    const cleanRole = String(role).trim().toUpperCase();
    if (cleanRole !== "PUBLIC" && cleanRole !== "ADMIN") {
      return res.status(400).json({ error: "Role must be PUBLIC or ADMIN." });
    }
    if (cleanRole === "ADMIN" && !verifyAccessCode(access_code)) {
      return res.status(403).json({ error: "Invalid Administration access code." });
    }
    const cleanLang = String(preferred_lang).trim().toLowerCase() === "ms" ? "ms" : "en";
    const passwordHash = await hashPassword(cleanPassword);
    const result = await pool.query(
      `INSERT INTO users (full_name, email, password_hash, role, preferred_lang)
       VALUES ($1, $2, $3, $4, $5)
       RETURNING user_id, full_name, email, role, preferred_lang`,
      [cleanName, cleanEmail, passwordHash, cleanRole, cleanLang]
    );
    const user = result.rows[0];
    return res.status(201).json({ token: signToken(user), user });
  } catch (err) {
    return handleDbError(res, err);
  }
});

// 2. LOGIN (ADMIN always requires ADMIN_ACCESS_CODE)
app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password, role, access_code = "" } = req.body || {};
    const cleanEmail = String(email || "").trim().toLowerCase();
    const cleanPassword = String(password || "");
    if (!cleanEmail || !cleanPassword) {
      return res.status(400).json({ error: "email and password are required." });
    }
    const result = await pool.query(
      `SELECT user_id, full_name, email, role, preferred_lang, password_hash
       FROM users WHERE email = $1`,
      [cleanEmail]
    );
    if (result.rows.length === 0) {
      return res.status(401).json({ error: "Invalid email or password." });
    }
    const row = result.rows[0];
    const passwordOk = await verifyPassword(cleanPassword, row.password_hash);
    if (!passwordOk) {
      return res.status(401).json({ error: "Invalid email or password." });
    }
    if (role && String(role).trim().toUpperCase() !== row.role) {
      return res.status(403).json({ error: `Account is registered as ${row.role}, not ${role}.` });
    }
    if (row.role === "ADMIN" && !verifyAccessCode(access_code)) {
      return res.status(403).json({ error: "Invalid or missing Administration access code." });
    }
    const user = {
      user_id: row.user_id,
      full_name: row.full_name,
      email: row.email,
      role: row.role,
      preferred_lang: row.preferred_lang,
    };
    return res.json({ token: signToken(user), user });
  } catch (err) {
    return handleDbError(res, err);
  }
});

// 2b. VERIFY ACTIVE SESSION TOKEN
app.get("/api/auth/me", requireAuth, (req, res) => {
  return res.json({ user: req.user });
});

// 3. GET PLACES (?category=LATA|SUNGAI&region=...&monitoring_type=...&community=true&search=...)
app.get("/api/places", async (req, res) => {
  try {
    const conditions = [];
    const params = [];
    if (req.query.category && String(req.query.category).trim().toUpperCase() !== "ALL") {
      const rawCat = String(req.query.category).trim().toUpperCase();
      if (!["LATA", "SUNGAI", "RIVER"].includes(rawCat)) {
        return res.status(400).json({ error: "Invalid category. Use LATA, SUNGAI, or ALL." });
      }
      params.push(normalizeCategory(rawCat));
      conditions.push(`p.category = $${params.length}`);
    }
    if (req.query.region && req.query.region !== "All Regions") {
      params.push(String(req.query.region).trim());
      conditions.push(`p.region = $${params.length}`);
    }
    if (req.query.monitoring_type) {
      params.push(String(req.query.monitoring_type).trim().toUpperCase());
      conditions.push(`p.monitoring_type = $${params.length}`);
    }
    if (req.query.community === "true") {
      conditions.push(`p.is_community_pin = TRUE`);
    }
    if (req.query.search && req.query.search.trim() !== "") {
      params.push(`%${req.query.search.trim().toLowerCase()}%`);
      conditions.push(
        `(LOWER(p.name) LIKE $${params.length} OR LOWER(p.state) LIKE $${params.length} OR LOWER(p.category) LIKE $${params.length})`
      );
    }
    const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(" AND ")}` : "";
    const result = await pool.query(
      `SELECT p.*, COUNT(r.report_id)::int AS report_count
       FROM places p
       LEFT JOIN hazard_reports r ON p.place_id = r.place_id
       ${whereClause}
       GROUP BY p.place_id
       ORDER BY p.place_id ASC`,
      params
    );
    return res.json(result.rows);
  } catch (err) {
    return handleDbError(res, err);
  }
});

// 4. GET SINGLE PLACE
app.get("/api/places/:id", async (req, res) => {
  try {
    const placeId = Number(req.params.id);
    if (!Number.isInteger(placeId) || placeId <= 0) {
      return res.status(400).json({ error: "Invalid place ID." });
    }
    const result = await pool.query(
      `SELECT p.*, COUNT(r.report_id)::int AS report_count
       FROM places p LEFT JOIN hazard_reports r ON p.place_id = r.place_id
       WHERE p.place_id = $1 GROUP BY p.place_id`,
      [placeId]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: "Place not found." });
    return res.json(result.rows[0]);
  } catch (err) {
    return handleDbError(res, err);
  }
});

// 5. CREATE COMMUNITY VGI PIN (authenticated; submitted_by comes from token)
app.post("/api/places/pins", requireAuth, async (req, res) => {
  try {
    const {
      name,
      category = "LATA",
      state = "Community Pin",
      region = "Peninsular",
      latitude,
      longitude,
      description = "Community-submitted unmonitored site.",
    } = req.body || {};
    const cleanName = String(name || "").replace(/[|;]/g, " ").replace(/\s+/g, " ").trim();
    const lat = Number(latitude);
    const lng = Number(longitude);
    if (!cleanName || !Number.isFinite(lat) || !Number.isFinite(lng)) {
      return res.status(400).json({ error: "name, latitude, and longitude are required." });
    }
    if (lat < 0.8 || lat > 7.5 || lng < 99.5 || lng > 119.5) {
      return res.status(400).json({ error: "Coordinates must be within Malaysia (lat 0.8-7.5, lng 99.5-119.5)." });
    }
    const result = await pool.query(
      `INSERT INTO places
         (name, category, state, region, monitoring_type, latitude, longitude, trailhead_lat, trailhead_lng,
          safety_status, description, latest_report_note, jps_threshold, caretaker_agency, ranger_phone,
          is_community_pin, pin_verified, submitted_by)
       VALUES ($1, $2, $3, $4, 'UNMONITORED', $5, $6, NULL, NULL,
               'SAFE', $7, 'Unverified community pin. Exercise caution.', NULL, 'Community / Unmonitored', '999',
               TRUE, FALSE, $8)
       RETURNING *`,
      [cleanName, normalizeCategory(category), String(state).trim(), String(region).trim(), lat, lng, String(description).trim(), req.user.user_id]
    );
    return res.status(201).json(result.rows[0]);
  } catch (err) {
    return handleDbError(res, err);
  }
});

// 6. ADMIN UPDATE PLACE STATUS & NOTE
app.put("/api/admin/places/:id", requireAuth, requireAdmin, async (req, res) => {
  try {
    const placeId = Number(req.params.id);
    if (!Number.isInteger(placeId) || placeId <= 0) {
      return res.status(400).json({ error: "Invalid place ID." });
    }
    const body = req.body ?? {};
    const rawStatus = body.safety_status !== undefined ? body.safety_status : body.status;
    const normalizedStatus = normalizeStatus(rawStatus);
    if (normalizedStatus === undefined) {
      return res.status(400).json({ error: "Invalid status. Use SAFE, CAUTION, or DANGER." });
    }
    const note = body.latest_report_note !== undefined ? body.latest_report_note : body.note;
    const { weather_forecast, jps_threshold, advisory_ms, advisory_en, pin_verified } = body;
    const result = await pool.query(
      `UPDATE places
       SET safety_status      = COALESCE($1, safety_status),
           latest_report_note = COALESCE($2, latest_report_note),
           weather_forecast   = COALESCE($3, weather_forecast),
           jps_threshold      = COALESCE($4, jps_threshold),
           advisory_ms        = COALESCE($5, advisory_ms),
           advisory_en        = COALESCE($6, advisory_en),
           pin_verified       = COALESCE($7, pin_verified),
           updated_at         = CURRENT_TIMESTAMP
       WHERE place_id = $8 RETURNING *`,
      [
        normalizedStatus,
        note !== undefined ? String(note).trim() : null,
        weather_forecast !== undefined ? String(weather_forecast).trim() : null,
        jps_threshold !== undefined ? String(jps_threshold).trim() : null,
        advisory_ms !== undefined ? String(advisory_ms).trim() : null,
        advisory_en !== undefined ? String(advisory_en).trim() : null,
        typeof pin_verified === "boolean" ? pin_verified : null,
        placeId,
      ]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: "Place not found." });
    return res.json(result.rows[0]);
  } catch (err) {
    return handleDbError(res, err);
  }
});

// 7. ADMIN APPROVE COMMUNITY PIN
app.put("/api/admin/places/:id/verify", requireAuth, requireAdmin, async (req, res) => {
  try {
    const placeId = Number(req.params.id);
    if (!Number.isInteger(placeId) || placeId <= 0) {
      return res.status(400).json({ error: "Invalid place ID." });
    }
    const result = await pool.query(
      `UPDATE places SET pin_verified = TRUE, updated_at = CURRENT_TIMESTAMP WHERE place_id = $1 RETURNING *`,
      [placeId]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: "Place not found." });
    return res.json(result.rows[0]);
  } catch (err) {
    return handleDbError(res, err);
  }
});

// 8. ADMIN REMOVE COMMUNITY PIN (core places protected)
app.delete("/api/admin/places/:id", requireAuth, requireAdmin, async (req, res) => {
  try {
    const placeId = Number(req.params.id);
    if (!Number.isInteger(placeId) || placeId <= 0) {
      return res.status(400).json({ error: "Invalid place ID." });
    }
    const result = await pool.query(
      `DELETE FROM places WHERE place_id = $1 AND is_community_pin = TRUE RETURNING place_id, name`,
      [placeId]
    );
    if (result.rows.length === 0) {
      return res.status(404).json({ error: "Community pin not found (core places cannot be deleted)." });
    }
    return res.json({ deleted: true, place: result.rows[0] });
  } catch (err) {
    return handleDbError(res, err);
  }
});

// 9. GET ALL HAZARD REPORTS WITH NESTED COMMENTS
app.get("/api/reports", async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT r.*, u.full_name AS reporter_name,
        COALESCE(
          (SELECT json_agg(json_build_object(
            'comment_id', c.comment_id,
            'author_name', c.author_name,
            'comment_text', c.comment_text,
            'created_at', to_char(c.created_at AT TIME ZONE 'Asia/Kuala_Lumpur' AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
          ) ORDER BY c.created_at ASC)
          FROM report_comments c WHERE c.report_id = r.report_id),
          '[]'::json
        ) AS comments
      FROM hazard_reports r
      LEFT JOIN users u ON r.submitted_by = u.user_id
      ORDER BY r.created_at DESC
    `);
    return res.json(result.rows);
  } catch (err) {
    return handleDbError(res, err);
  }
});

// 10. CREATE HAZARD REPORT (authenticated; submitted_by comes from token)
app.post("/api/reports", requireAuth, async (req, res) => {
  try {
    const {
      place_id = null,
      hazard_type,
      location_name,
      description,
      latitude = null,
      longitude = null,
      media_status = "No media attached",
      created_at_label = null,
    } = req.body || {};
    if (!hazard_type || !location_name || !description) {
      return res.status(400).json({ error: "hazard_type, location_name, and description are required." });
    }
    let parsedPlaceId = null;
    if (place_id !== null && place_id !== undefined && String(place_id).trim() !== "") {
      const n = Number(place_id);
      if (!Number.isInteger(n) || n <= 0) {
        return res.status(400).json({ error: "place_id must be a positive integer." });
      }
      parsedPlaceId = n;
    }
    let lat = null;
    if (latitude !== null && latitude !== undefined && String(latitude).trim() !== "") {
      const n = Number(latitude);
      if (!Number.isFinite(n) || n < -90 || n > 90) {
        return res.status(400).json({ error: "Invalid latitude." });
      }
      lat = n;
    }
    let lng = null;
    if (longitude !== null && longitude !== undefined && String(longitude).trim() !== "") {
      const n = Number(longitude);
      if (!Number.isFinite(n) || n < -180 || n > 180) {
        return res.status(400).json({ error: "Invalid longitude." });
      }
      lng = n;
    }
    const result = await pool.query(
      `INSERT INTO hazard_reports
         (place_id, hazard_type, location_name, description, latitude, longitude, media_status, submitted_by, created_at_label)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       RETURNING *`,
      [
        parsedPlaceId,
        String(hazard_type).trim(),
        String(location_name).trim(),
        String(description).trim(),
        lat,
        lng,
        String(media_status).trim(),
        req.user.user_id,
        created_at_label ? String(created_at_label).trim() : null,
      ]
    );
    return res.status(201).json(result.rows[0]);
  } catch (err) {
    return handleDbError(res, err);
  }
});

// 11. CONFIRM / UPVOTE REPORT (authenticated)
app.post("/api/reports/:id/confirm", requireAuth, async (req, res) => {
  try {
    const reportId = Number(req.params.id);
    if (!Number.isInteger(reportId) || reportId <= 0) {
      return res.status(400).json({ error: "Invalid report ID." });
    }
    const result = await pool.query(
      `UPDATE hazard_reports SET confirm_count = confirm_count + 1 WHERE report_id = $1 RETURNING *`,
      [reportId]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: "Report not found." });
    return res.json(result.rows[0]);
  } catch (err) {
    return handleDbError(res, err);
  }
});

// 12. MARK REPORT RESOLVED (admin only)
app.put("/api/reports/:id/resolve", requireAuth, requireAdmin, async (req, res) => {
  try {
    const reportId = Number(req.params.id);
    if (!Number.isInteger(reportId) || reportId <= 0) {
      return res.status(400).json({ error: "Invalid report ID." });
    }
    const result = await pool.query(
      `UPDATE hazard_reports SET status = 'RESOLVED' WHERE report_id = $1 RETURNING *`,
      [reportId]
    );
    if (result.rows.length === 0) return res.status(404).json({ error: "Report not found." });
    return res.json(result.rows[0]);
  } catch (err) {
    return handleDbError(res, err);
  }
});

// 13. ADD COMMENT TO REPORT (authenticated; user_id & author_name come from token)
app.post("/api/reports/:id/comments", requireAuth, async (req, res) => {
  try {
    const reportId = Number(req.params.id);
    if (!Number.isInteger(reportId) || reportId <= 0) {
      return res.status(400).json({ error: "Invalid report ID." });
    }
    const { comment_text } = req.body || {};
    if (!comment_text || String(comment_text).trim() === "") {
      return res.status(400).json({ error: "comment_text is required." });
    }
    const result = await pool.query(
      `INSERT INTO report_comments (report_id, user_id, author_name, comment_text)
       VALUES ($1, $2, $3, $4) RETURNING *`,
      [reportId, req.user.user_id, req.user.full_name, String(comment_text).trim()]
    );
    return res.status(201).json(result.rows[0]);
  } catch (err) {
    return handleDbError(res, err);
  }
});

// 14. LIVE WEATHER PROXY
app.get("/api/weather", async (req, res) => {
  try {
    const rawLat = req.query.lat;
    const rawLng = req.query.lng;
    if (
      typeof rawLat !== "string" ||
      typeof rawLng !== "string" ||
      rawLat.trim() === "" ||
      rawLng.trim() === ""
    ) {
      return res.status(400).json({ error: "Valid lat and lng query parameters are required." });
    }
    const lat = Number(rawLat);
    const lng = Number(rawLng);
    if (!Number.isFinite(lat) || !Number.isFinite(lng) || lat < -90 || lat > 90 || lng < -180 || lng > 180) {
      return res.status(400).json({ error: "lat must be -90 to 90 and lng must be -180 to 180." });
    }

    const url =
      `https://api.open-meteo.com/v1/forecast?latitude=${lat}&longitude=${lng}` +
      `&current=temperature_2m,precipitation,rain,weather_code,wind_speed_10m` +
      `&hourly=precipitation_probability&forecast_hours=3&timezone=Asia%2FKuala_Lumpur`;

    const response = await fetch(url, { signal: AbortSignal.timeout(8000) });
    const data = await response.json().catch(() => null);
    if (!response.ok || !data || data.error) {
      return res.status(502).json({ error: "Upstream weather service error." });
    }
    return res.json(data);
  } catch (err) {
    if (err && err.name === "TimeoutError") {
      return res.status(504).json({ error: "Weather service timed out." });
    }
    console.error("Weather proxy error:", err);
    return res.status(502).json({ error: "Failed to fetch Open-Meteo weather." });
  }
});

app.use((req, res) => {
  return res.status(404).json({ error: "Endpoint not found." });
});

app.use((err, req, res, next) => {
  if (err && err.type === "entity.parse.failed") {
    return res.status(400).json({ error: "Invalid JSON request body." });
  }
  if (err && err.type === "entity.too.large") {
    return res.status(413).json({ error: "Request body is too large." });
  }
  console.error("Unhandled error:", err);
  return res.status(500).json({ error: "Internal server error." });
});

const PORT = Number(process.env.PORT || 3000);
app.listen(PORT, "0.0.0.0", () => {
  console.log(`GeoSafeWater v2 REST API running on http://localhost:${PORT}`);
});