// API de Cantuta Group: cuenta de acceso + inventario compartido entre dispositivos.
// Los datos viven en Netlify Blobs (almacenamiento del propio sitio, sin base de datos externa).
import { getStore } from "@netlify/blobs";
import { randomBytes, scrypt, timingSafeEqual, createHmac } from "node:crypto";
import { promisify } from "node:util";

const scryptAsync = promisify(scrypt);
const store = () => getStore({ name: "cantuta", consistency: "strong" });
const MAX_BYTES = 5_500_000; // las funciones de Netlify admiten ~6 MB por petición
const TOKEN_DAYS = 30;

const json = (status, body) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });

const b64 = (s) => Buffer.from(s).toString("base64url");
const hashPw = async (pw, salt) => (await scryptAsync(pw, Buffer.from(salt, "hex"), 64)).toString("hex");
const same = (a, b) => {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && timingSafeEqual(x, y);
};

async function getSecret(s) {
  let sec = await s.get("secret");
  if (!sec) { sec = randomBytes(32).toString("hex"); await s.set("secret", sec); }
  return sec;
}
async function makeToken(s, user) {
  const payload = b64(JSON.stringify({ u: user, exp: Date.now() + TOKEN_DAYS * 864e5 }));
  const sig = createHmac("sha256", await getSecret(s)).update(payload).digest("base64url");
  return payload + "." + sig;
}
async function readToken(s, req) {
  const h = req.headers.get("authorization") || "";
  const t = h.startsWith("Bearer ") ? h.slice(7) : "";
  const [payload, sig] = t.split(".");
  if (!payload || !sig) return null;
  const good = createHmac("sha256", await getSecret(s)).update(payload).digest("base64url");
  if (!same(sig, good)) return null;
  try {
    const p = JSON.parse(Buffer.from(payload, "base64url").toString());
    return p.exp > Date.now() ? p.u : null;
  } catch { return null; }
}

function validDb(db) {
  if (!db || typeof db !== "object" || db.version !== 1 || !db.settings || !db.seq) return false;
  return ["products", "contacts", "receipts", "orders", "deliveries", "moves", "adjustments"].every((k) => Array.isArray(db[k]));
}

async function checkThrottle(s) {
  const t = (await s.get("throttle", { type: "json" })) || { fails: 0, until: 0 };
  return t.until > Date.now() ? Math.ceil((t.until - Date.now()) / 1000) : 0;
}
async function failLogin(s) {
  const t = (await s.get("throttle", { type: "json" })) || { fails: 0, until: 0 };
  t.fails += 1;
  if (t.fails >= 5) t.until = Date.now() + Math.min(t.fails - 4, 15) * 60_000;
  await s.setJSON("throttle", t);
}

export default async (req) => {
  const s = store();
  const url = new URL(req.url);
  const route = url.pathname.replace(/^\/api\/?/, "").replace(/\/$/, "");

  try {
    if (route === "status" && req.method === "GET") {
      const acc = await s.get("account", { type: "json" });
      return json(200, { configured: !!acc });
    }

    if (route === "setup" && req.method === "POST") {
      if (await s.get("account", { type: "json" })) return json(409, { error: "La cuenta ya fue creada. Inicia sesión." });
      const { user, password, db } = await req.json();
      const u = String(user || "").trim();
      if (!u || u.length > 60) return json(400, { error: "Ingresa un usuario de hasta 60 caracteres." });
      if (String(password || "").length < 8) return json(400, { error: "La contraseña debe tener al menos 8 caracteres." });
      if (!validDb(db)) return json(400, { error: "Datos iniciales inválidos." });
      const salt = randomBytes(16).toString("hex");
      await s.setJSON("account", { user: u, salt, hash: await hashPw(password, salt) });
      await s.setJSON("db", { rev: 1, db });
      return json(200, { token: await makeToken(s, u), user: u });
    }

    if (route === "login" && req.method === "POST") {
      const wait = await checkThrottle(s);
      if (wait) return json(429, { error: `Demasiados intentos. Espera ${wait} s e inténtalo de nuevo.` });
      const acc = await s.get("account", { type: "json" });
      if (!acc) return json(409, { error: "Aún no hay cuenta. Recarga la página para crearla." });
      const { user, password } = await req.json();
      const ok = String(user || "").trim() === acc.user && same(await hashPw(String(password || ""), acc.salt), acc.hash);
      if (!ok) { await failLogin(s); return json(401, { error: "Usuario o contraseña incorrectos." }); }
      await s.setJSON("throttle", { fails: 0, until: 0 });
      return json(200, { token: await makeToken(s, acc.user), user: acc.user });
    }

    // Desde aquí se requiere sesión
    const who = await readToken(s, req);
    if (!who) return json(401, { error: "Sesión no válida." });

    if (route === "data" && req.method === "GET") {
      const rec = (await s.get("db", { type: "json" })) || { rev: 0, db: null };
      if (url.searchParams.get("rev") === String(rec.rev)) return json(200, { unchanged: true, rev: rec.rev, user: who });
      return json(200, { rev: rec.rev, db: rec.db, user: who });
    }

    if (route === "data" && req.method === "PUT") {
      const raw = await req.text();
      if (raw.length > MAX_BYTES) return json(413, { error: "Los datos superan el límite (5 MB). Quita imágenes grandes de los productos." });
      const { baseRev, db } = JSON.parse(raw);
      if (!validDb(db)) return json(400, { error: "Datos inválidos." });
      const rec = (await s.get("db", { type: "json" })) || { rev: 0, db: null };
      if (Number(baseRev) !== rec.rev) return json(409, { error: "conflict", rev: rec.rev, db: rec.db });
      const next = { rev: rec.rev + 1, db };
      await s.setJSON("db", next);
      return json(200, { rev: next.rev });
    }

    if (route === "credentials" && req.method === "POST") {
      const acc = await s.get("account", { type: "json" });
      const { currentPassword, user, newPassword } = await req.json();
      if (!same(await hashPw(String(currentPassword || ""), acc.salt), acc.hash)) return json(401, { error: "Contraseña actual incorrecta." });
      const u = String(user || "").trim();
      if (!u || u.length > 60) return json(400, { error: "Ingresa un usuario de hasta 60 caracteres." });
      const pw = newPassword ? String(newPassword) : String(currentPassword);
      if (pw.length < 8) return json(400, { error: "La contraseña debe tener al menos 8 caracteres." });
      const salt = randomBytes(16).toString("hex");
      await s.setJSON("account", { user: u, salt, hash: await hashPw(pw, salt) });
      await s.set("secret", randomBytes(32).toString("hex")); // cierra las sesiones abiertas en otros celulares
      return json(200, { ok: true });
    }

    return json(404, { error: "No encontrado." });
  } catch (e) {
    console.error(e);
    return json(500, { error: "Error del servidor." });
  }
};

export const config = { path: "/api/*" };
