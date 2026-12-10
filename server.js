import express from "express";
import mysql from "mysql2/promise";
import { createHash, randomBytes, scrypt as scryptCallback, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scrypt = promisify(scryptCallback);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = Number(process.env.PORT || 3000);
const SESSION_COOKIE = "pk_admin";
const SESSION_SECONDS = 12 * 60 * 60;
const MAX_LOGIN_ATTEMPTS = 5;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const ALLOWED_COLLECTIONS = new Set(["products", "categories", "units", "price_logs", "settings"]);

if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL is required to start the price-management service.");
}

const dbUrl = new URL(process.env.DATABASE_URL);
const pool = mysql.createPool({
  host: dbUrl.hostname,
  port: Number(dbUrl.port || 3306),
  user: decodeURIComponent(dbUrl.username),
  password: decodeURIComponent(dbUrl.password),
  database: decodeURIComponent(dbUrl.pathname.replace(/^\//, "")),
  waitForConnections: true,
  connectionLimit: 10,
  maxIdle: 4,
  idleTimeout: 240000,
  queueLimit: 0,
  charset: "utf8mb4",
  timezone: "Z",
  ssl: { minVersion: "TLSv1.2" }
});

app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use((req, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
  res.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (req.path.startsWith("/api/")) res.setHeader("Cache-Control", "no-store");
  next();
});
app.use(express.json({ limit: "256kb" }));

function jsonData(value) {
  try { return JSON.parse(value); } catch { return {}; }
}

function documentId(value) {
  const id = String(value || "");
  if (!id || id.length > 191 || /[\u0000-\u001f/]/.test(id)) {
    const error = new Error("معرّف المستند غير صالح.");
    error.status = 400;
    throw error;
  }
  return id;
}

function collectionName(value) {
  if (!ALLOWED_COLLECTIONS.has(value)) {
    const error = new Error("هذا المسار غير متاح.");
    error.status = 404;
    throw error;
  }
  return value;
}

function cookieValue(req, name) {
  const cookies = (req.headers.cookie || "").split(";");
  for (const cookie of cookies) {
    const index = cookie.indexOf("=");
    if (index < 0) continue;
    if (cookie.slice(0, index).trim() === name) return decodeURIComponent(cookie.slice(index + 1).trim());
  }
  return "";
}

function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

function requestMarker(req, res, next) {
  if (req.get("X-Requested-With") !== "PrintKhana") {
    return res.status(403).json({ error: "request_rejected", message: "تعذّر قبول الطلب." });
  }
  next();
}

async function currentAdmin(req) {
  const token = cookieValue(req, SESSION_COOKIE);
  if (!token || token.length > 256) return false;
  const [rows] = await pool.execute(
    "SELECT token_hash FROM admin_sessions WHERE token_hash = ? AND expires_at > UTC_TIMESTAMP() LIMIT 1",
    [sha256(token)]
  );
  return rows.length > 0;
}

async function requireAdmin(req, res, next) {
  try {
    if (!(await currentAdmin(req))) {
      return res.status(401).json({ error: "admin_required", message: "يتطلب هذا الإجراء صلاحية المدير." });
    }
    next();
  } catch (error) {
    next(error);
  }
}

async function initializeDatabase() {
  await pool.query(`CREATE TABLE IF NOT EXISTS app_documents (
    collection_name VARCHAR(40) NOT NULL,
    document_id VARCHAR(191) NOT NULL,
    document_data LONGTEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (collection_name, document_id),
    KEY idx_app_documents_collection (collection_name)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci`);

  await pool.query(`CREATE TABLE IF NOT EXISTS admin_security (
    id TINYINT UNSIGNED NOT NULL PRIMARY KEY,
    pin_salt CHAR(32) NOT NULL,
    pin_hash CHAR(128) NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  await pool.query(`CREATE TABLE IF NOT EXISTS admin_sessions (
    token_hash CHAR(64) NOT NULL PRIMARY KEY,
    expires_at DATETIME NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    KEY idx_admin_sessions_expiry (expires_at)
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  await pool.query(`CREATE TABLE IF NOT EXISTS admin_login_attempts (
    ip_key CHAR(64) NOT NULL PRIMARY KEY,
    window_started_at DATETIME NOT NULL,
    failed_attempts INT UNSIGNED NOT NULL DEFAULT 0
  ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`);

  const [settings] = await pool.execute(
    "SELECT document_id, document_data FROM app_documents WHERE collection_name = 'settings' AND document_id = 'general' LIMIT 1"
  );
  if (settings.length === 0) {
    await pool.execute(
      "INSERT IGNORE INTO app_documents (collection_name, document_id, document_data) VALUES ('settings', 'general', ?)",
      [JSON.stringify({ adminInitialized: true })]
    );
  } else {
    const settingsData = jsonData(settings[0].document_data);
    if (Object.hasOwn(settingsData, "exchangeRate")) {
      delete settingsData.exchangeRate;
      await pool.execute(
        "UPDATE app_documents SET document_data = ? WHERE collection_name = 'settings' AND document_id = 'general'",
        [JSON.stringify(settingsData)]
      );
    }
  }

  const [adminRows] = await pool.execute("SELECT id FROM admin_security WHERE id = 1 LIMIT 1");
  if (adminRows.length === 0) {
    const initialPin = process.env.ADMIN_PIN;
    if (!initialPin || initialPin.length < 4 || initialPin.length > 64) {
      throw new Error("ADMIN_PIN must be configured as a value from 4 to 64 characters before the first start.");
    }
    const salt = randomBytes(16).toString("hex");
    const hash = (await scrypt(initialPin, salt, 64)).toString("hex");
    await pool.execute(
      "INSERT IGNORE INTO admin_security (id, pin_salt, pin_hash) VALUES (1, ?, ?)",
      [salt, hash]
    );
  }

  await pool.execute("DELETE FROM admin_sessions WHERE expires_at <= UTC_TIMESTAMP()");
}

async function checkPin(pin) {
  const [rows] = await pool.execute("SELECT pin_salt, pin_hash FROM admin_security WHERE id = 1 LIMIT 1");
  if (!rows.length) return false;
  const actual = await scrypt(String(pin), rows[0].pin_salt, 64);
  const expected = Buffer.from(rows[0].pin_hash, "hex");
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

async function loginLimit(req) {
  const ip = String(req.ip || req.socket.remoteAddress || "unknown").slice(0, 128);
  const key = sha256(ip);
  const [rows] = await pool.execute(
    "SELECT window_started_at, failed_attempts, (window_started_at <= UTC_TIMESTAMP() - INTERVAL 15 MINUTE) AS expired FROM admin_login_attempts WHERE ip_key = ? LIMIT 1",
    [key]
  );
  if (!rows.length || Number(rows[0].expired) === 1) return { key, blocked: false };
  return { key, blocked: Number(rows[0].failed_attempts) >= MAX_LOGIN_ATTEMPTS };
}

async function recordFailedLogin(key) {
  await pool.execute(
    `INSERT INTO admin_login_attempts (ip_key, window_started_at, failed_attempts)
     VALUES (?, UTC_TIMESTAMP(), 1)
     ON DUPLICATE KEY UPDATE
       failed_attempts = IF(window_started_at <= UTC_TIMESTAMP() - INTERVAL 15 MINUTE, 1, failed_attempts + 1),
       window_started_at = IF(window_started_at <= UTC_TIMESTAMP() - INTERVAL 15 MINUTE, UTC_TIMESTAMP(), window_started_at)`,
    [key]
  );
}

function setSessionCookie(res, token) {
  res.setHeader("Set-Cookie", `${SESSION_COOKIE}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=${SESSION_SECONDS}`);
}

function clearSessionCookie(res) {
  res.setHeader("Set-Cookie", `${SESSION_COOKIE}=; HttpOnly; Secure; SameSite=None; Path=/; Max-Age=0`);
}

function validateDocument(name, id, data) {
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    const error = new Error("محتوى البيانات غير صالح.");
    error.status = 400;
    throw error;
  }
  if (name === "products") {
    if (typeof data.code !== "string" || !data.code.trim() || data.code.length > 80 || typeof data.name !== "string" || !data.name.trim() || data.name.length > 180) {
      const error = new Error("أدخل رمزاً واسماً صالحين للمنتج."); error.status = 400; throw error;
    }
    if (!data.categoryId || !data.unitId || !["USD", "IQD"].includes(data.currency)) {
      const error = new Error("التصنيف والوحدة والعملة حقول إلزامية."); error.status = 400; throw error;
    }
    if (data.price !== null && data.price !== undefined && (!Number.isFinite(Number(data.price)) || Number(data.price) < 0)) {
      const error = new Error("سعر المنتج غير صالح."); error.status = 400; throw error;
    }
    if (!Array.isArray(data.options) || data.options.some(option => !option || typeof option.label !== "string" || (option.price !== null && option.price !== undefined && (!Number.isFinite(Number(option.price)) || Number(option.price) < 0)))) {
      const error = new Error("خيارات المنتج غير صالحة."); error.status = 400; throw error;
    }
  }
  if (name === "categories" && (typeof data.name !== "string" || !data.name.trim() || data.name.length > 120)) {
    const error = new Error("اسم التصنيف غير صالح."); error.status = 400; throw error;
  }
  if (name === "units" && (typeof data.name !== "string" || !data.name.trim() || data.name.length > 80 || typeof data.symbol !== "string" || !data.symbol.trim() || data.symbol.length > 24)) {
    const error = new Error("اسم الوحدة أو رمزها غير صالح."); error.status = 400; throw error;
  }
  const serialized = JSON.stringify(data);
  if (serialized.length > 200000) {
    const error = new Error("حجم البيانات أكبر من المسموح."); error.status = 413; throw error;
  }
}

async function saveDocument(name, id, incoming, merge) {
  const [rows] = await pool.execute(
    "SELECT document_data FROM app_documents WHERE collection_name = ? AND document_id = ? LIMIT 1",
    [name, id]
  );
  const oldData = rows.length ? jsonData(rows[0].document_data) : {};
  const nextData = merge ? { ...oldData, ...incoming } : incoming;
  if (name === "settings" && id === "general" && Object.hasOwn(nextData, "exchangeRate")) {
    delete nextData.exchangeRate;
  }
  validateDocument(name, id, nextData);

  if (name === "products") {
    const [products] = await pool.execute(
      "SELECT document_id, document_data FROM app_documents WHERE collection_name = 'products' AND document_id <> ?",
      [id]
    );
    const duplicate = products.some(row => String(jsonData(row.document_data).code || "").toLowerCase() === nextData.code.trim().toLowerCase());
    if (duplicate) {
      const error = new Error("رمز المنتج مستخدم لمنتج آخر."); error.status = 409; throw error;
    }
  }

  await pool.execute(
    `INSERT INTO app_documents (collection_name, document_id, document_data)
     VALUES (?, ?, ?)
     ON DUPLICATE KEY UPDATE document_data = VALUES(document_data)`,
    [name, id, JSON.stringify(nextData)]
  );
  return nextData;
}

app.get("/api/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.status(200).json({ ok: true });
  } catch {
    res.status(503).json({ ok: false });
  }
});

app.get("/api/auth/me", async (req, res, next) => {
  try { res.json({ authenticated: await currentAdmin(req) }); } catch (error) { next(error); }
});

app.post("/api/admin/login", requestMarker, async (req, res, next) => {
  try {
    const pin = typeof req.body?.pin === "string" ? req.body.pin : "";
    const limit = await loginLimit(req);
    if (limit.blocked) {
      return res.status(429).json({ error: "too_many_requests", message: "تجاوزت عدد المحاولات. انتظر 15 دقيقة ثم حاول مجدداً." });
    }
    if (!(await checkPin(pin))) {
      await recordFailedLogin(limit.key);
      return res.status(401).json({ error: "wrong_pin", message: "رمز الدخول غير صحيح." });
    }
    await pool.execute("DELETE FROM admin_login_attempts WHERE ip_key = ?", [limit.key]);
    const token = randomBytes(32).toString("base64url");
    const expires = new Date(Date.now() + SESSION_SECONDS * 1000);
    await pool.execute("INSERT INTO admin_sessions (token_hash, expires_at) VALUES (?, ?)", [sha256(token), expires]);
    setSessionCookie(res, token);
    res.json({ authenticated: true });
  } catch (error) { next(error); }
});

app.post("/api/admin/logout", requestMarker, async (req, res, next) => {
  try {
    const token = cookieValue(req, SESSION_COOKIE);
    if (token) await pool.execute("DELETE FROM admin_sessions WHERE token_hash = ?", [sha256(token)]);
    clearSessionCookie(res);
    res.json({ authenticated: false });
  } catch (error) { next(error); }
});

app.post("/api/admin/change-pin", requestMarker, requireAdmin, async (req, res, next) => {
  try {
    const newPin = typeof req.body?.newPin === "string" ? req.body.newPin : "";
    if (newPin.length < 4 || newPin.length > 64) {
      return res.status(400).json({ error: "invalid_pin", message: "يجب أن يتكون الرمز من 4 إلى 64 حرفاً." });
    }
    const salt = randomBytes(16).toString("hex");
    const hash = (await scrypt(newPin, salt, 64)).toString("hex");
    await pool.execute("UPDATE admin_security SET pin_salt = ?, pin_hash = ? WHERE id = 1", [salt, hash]);
    res.json({ changed: true });
  } catch (error) { next(error); }
});

app.get("/api/:collection", async (req, res, next) => {
  try {
    const name = collectionName(req.params.collection);
    const admin = await currentAdmin(req);
    if (name === "price_logs" && !admin) return res.json([]);
    const [rows] = await pool.execute(
      "SELECT document_id, document_data FROM app_documents WHERE collection_name = ? ORDER BY document_id",
      [name]
    );
    let results = rows.map(row => ({ id: row.document_id, ...jsonData(row.document_data) }));
    if (name === "products" && !admin) results = results.filter(product => product.active !== false);
    res.json(results);
  } catch (error) { next(error); }
});

app.get("/api/:collection/:id", async (req, res, next) => {
  try {
    const name = collectionName(req.params.collection);
    const id = documentId(req.params.id);
    const admin = await currentAdmin(req);
    if (name === "price_logs" && !admin) return res.status(404).json(null);
    const [rows] = await pool.execute(
      "SELECT document_data FROM app_documents WHERE collection_name = ? AND document_id = ? LIMIT 1",
      [name, id]
    );
    if (!rows.length) {
      if (name === "settings" && id === "general") return res.json({ id: "general", adminInitialized: true });
      return res.status(404).json(null);
    }
    const data = jsonData(rows[0].document_data);
    if (name === "products" && !admin && data.active === false) return res.status(404).json(null);
    res.json({ id, ...data });
  } catch (error) { next(error); }
});

app.put("/api/:collection/:id", requestMarker, requireAdmin, async (req, res, next) => {
  try {
    const name = collectionName(req.params.collection);
    const id = documentId(req.params.id);
    const data = await saveDocument(name, id, req.body, false);
    res.json({ id, ...data });
  } catch (error) { next(error); }
});

app.patch("/api/:collection/:id", requestMarker, requireAdmin, async (req, res, next) => {
  try {
    const name = collectionName(req.params.collection);
    const id = documentId(req.params.id);
    const data = await saveDocument(name, id, req.body, true);
    res.json({ id, ...data });
  } catch (error) { next(error); }
});

app.delete("/api/:collection/:id", requestMarker, requireAdmin, async (req, res, next) => {
  try {
    const name = collectionName(req.params.collection);
    const id = documentId(req.params.id);
    const [exists] = await pool.execute(
      "SELECT document_id FROM app_documents WHERE collection_name = ? AND document_id = ? LIMIT 1",
      [name, id]
    );
    if (name === "categories" && exists.length) {
      const [categories] = await pool.execute("SELECT document_data FROM app_documents WHERE collection_name = 'categories'");
      const hasChild = categories.some(row => jsonData(row.document_data).parentId === id);
      const [products] = await pool.execute("SELECT document_data FROM app_documents WHERE collection_name = 'products'");
      const inUse = products.some(row => {
        const product = jsonData(row.document_data);
        return product.categoryId === id || product.subCategoryId === id;
      });
      if (hasChild || inUse) return res.status(409).json({ error: "category_in_use", message: "لا يمكن حذف تصنيف مرتبط ببيانات أخرى." });
    }
    if (name === "units" && exists.length) {
      const [products] = await pool.execute("SELECT document_data FROM app_documents WHERE collection_name = 'products'");
      if (products.some(row => jsonData(row.document_data).unitId === id)) {
        return res.status(409).json({ error: "unit_in_use", message: "لا يمكن حذف وحدة مستخدمة في منتج." });
      }
    }
    await pool.execute("DELETE FROM app_documents WHERE collection_name = ? AND document_id = ?", [name, id]);
    res.json({ deleted: true });
  } catch (error) { next(error); }
});

app.use(express.static(path.join(__dirname, "public"), { etag: true, maxAge: "1h" }));
app.get(/.*/, (req, res, next) => {
  if (req.path.startsWith("/api/")) return res.status(404).json({ error: "not_found" });
  res.sendFile(path.join(__dirname, "public", "index.html"), error => error && next(error));
});

app.use((error, _req, res, _next) => {
  console.error("Request failed:", error?.message || "unknown error");
  const status = Number(error?.status) || 500;
  const message = status < 500 ? error.message : "حدث خطأ في الخادم. حاول مجدداً.";
  if (!res.headersSent) res.status(status).json({ error: "request_failed", message });
});

await initializeDatabase();
app.listen(PORT, "0.0.0.0", () => console.log(`PrintKhana service listening on ${PORT}`));
