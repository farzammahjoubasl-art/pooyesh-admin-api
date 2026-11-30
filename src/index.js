
const COOKIE = "pa_admin";
const SESSION_MS = 8 * 60 * 60 * 1000;

const DEFAULTS = {
  companyTitle: "شرکت راه و ساختمانی",
  brandName: "پویش ابنیه تبریز",
  slogan: "مهندسی . ساخت . توسعه",
  heroTitle: "ساختن آینده، با مهندسی امروز.",
  heroDescription: "از ایده و طراحی تا اجرا و تحویل؛ همراه مطمئن شما در مسیر ساخت فضاهایی ماندگار، ایمن و ارزشمند.",
  aboutTitle: "هر پروژه، امضای مهندسی ماست.",
  aboutText: "در پویش ابنیه تبریز، ساخت‌وساز ترکیبی از دانش فنی، طراحی سنجیده و اجرای مسئولانه است.",
  phone: "",
  email: "",
  address: "تبریز و مناطق اطراف",
  logoDataUrl: "",
  ceoName: "",
  ceoRole: "",
  ceoMessage: "",
  ceoImageDataUrl: "",
  services: [],
  projects: []
};

const HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "x-frame-options": "DENY"
};

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { ...HEADERS, ...extra }
  });
}

function getCookie(request) {
  const raw = request.headers.get("Cookie") || "";
  const item = raw.split(";").map(x => x.trim())
    .find(x => x.startsWith(COOKIE + "="));
  if (!item) return "";
  try {
    return decodeURIComponent(item.slice(COOKIE.length + 1));
  } catch {
    return "";
  }
}

function validOrigin(request) {
  const origin = request.headers.get("Origin");
  if (!origin) return false;
  try {
    return new URL(origin).host === new URL(request.url).host;
  } catch {
    return false;
  }
}

function b64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-")
    .replace(/\//g, "_").replace(/=+$/g, "");
}

function unb64url(s) {
  const v = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(v + "=".repeat((4 - v.length % 4) % 4));
  return Uint8Array.from(bin, c => c.charCodeAt(0));
}

async function hmac(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return b64url(new Uint8Array(
    await crypto.subtle.sign(
      "HMAC", key, new TextEncoder().encode(value)
    )
  ));
}

async function newSession(username, secret) {
  const payload = b64url(new TextEncoder().encode(JSON.stringify({
    u: username,
    exp: Date.now() + SESSION_MS
  })));
  return payload + "." + await hmac(payload, secret);
}

async function isAdmin(request, env) {
  try {
    if (!env.SESSION_SECRET || env.SESSION_SECRET.length < 32)
      return false;

    const parts = getCookie(request).split(".");
    if (parts.length !== 2) return false;

    const [payload, signature] = parts;
    const expected = await hmac(payload, env.SESSION_SECRET);
    if (signature.length !== expected.length) return false;

    let mismatch = 0;
    for (let i = 0; i < expected.length; i++) {
      mismatch |= signature.charCodeAt(i) ^ expected.charCodeAt(i);
    }
    if (mismatch) return false;

    const data = JSON.parse(
      new TextDecoder().decode(unb64url(payload))
    );

    return data.u === env.ADMIN_USERNAME &&
      Number(data.exp) > Date.now();
  } catch {
    return false;
  }
}

async function readJson(request, max = 950000) {
  const raw = await request.text();
  if (raw.length > max)
    throw new Error("حجم درخواست بیش از حد مجاز است.");
  try {
    return JSON.parse(raw || "{}");
  } catch {
    throw new Error("ساختار اطلاعات نامعتبر است.");
  }
}

async function getContent(env) {
  const saved = await env.POOYESH_KV.get("site-content", "json");
  return { ...DEFAULTS, ...(saved || {}) };
}

async function handleLogin(request, env) {
  if (request.method !== "POST")
    return json({ error: "روش درخواست مجاز نیست." }, 405);

  if (!validOrigin(request))
    return json({ error: "درخواست نامعتبر است." }, 403);

  if (!env.ADMIN_USERNAME || !env.ADMIN_PASSWORD ||
      !env.SESSION_SECRET || env.SESSION_SECRET.length < 32) {
    return json({ error: "تنظیمات امنیتی مدیر کامل نیست." }, 503);
  }

  let body;
  try {
    body = await readJson(request, 4096);
  } catch (e) {
    return json({ error: e.message }, 400);
  }

  const username = String(body.username || "");
  const password = String(body.password || "");

  if (username !== env.ADMIN_USERNAME ||
      password !== env.ADMIN_PASSWORD) {
    return json({ error: "نام کاربری یا رمز عبور اشتباه است." }, 401);
  }

  const token = await newSession(username, env.SESSION_SECRET);

  return json({ ok: true }, 200, {
    "set-cookie":
      `${COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=28800`
  });
}

async function handleContent(request, env) {
  if (!(await isAdmin(request, env))) {
    return json({ error: "ابتدا وارد پنل مدیریت شوید." }, 401);
  }

  if (request.method === "GET") {
    return json(await getContent(env));
  }

  if (request.method !== "PUT") {
    return json({ error: "روش درخواست مجاز نیست." }, 405);
  }

  if (!validOrigin(request)) {
    return json({ error: "درخواست نامعتبر است." }, 403);
  }

  let incoming;
  try {
    incoming = await readJson(request);
  } catch (e) {
    return json({ error: e.message }, 400);
  }

  if (!incoming || typeof incoming !== "object" ||
      Array.isArray(incoming)) {
    return json({ error: "اطلاعات ارسالی نامعتبر است." }, 400);
  }

  const allowed = [
    "companyTitle", "brandName", "slogan",
    "heroTitle", "heroDescription",
    "aboutTitle", "aboutText",
    "phone", "email", "address",
    "logoDataUrl", "ceoName", "ceoRole",
    "ceoMessage", "ceoImageDataUrl",
    "services", "projects"
  ];

  const previous = await getContent(env);
  const updated = { ...previous };

  for (const key of allowed) {
    if (incoming[key] !== undefined) {
      updated[key] = incoming[key];
    }
  }

  const textFields = [
    "companyTitle", "brandName", "slogan",
    "heroTitle", "heroDescription",
    "aboutTitle", "aboutText", "phone",
    "email", "address", "ceoName",
    "ceoRole", "ceoMessage"
  ];

  for (const key of textFields) {
    if (typeof updated[key] !== "string" ||
        updated[key].length > 12000) {
      return json({ error: "فیلد متنی نامعتبر است: " + key }, 400);
    }
  }

  for (const key of ["services", "projects"]) {
    if (!Array.isArray(updated[key]) ||
        updated[key].length > 100) {
      return json({ error: "فهرست خدمات یا پروژه‌ها نامعتبر است." }, 400);
    }
  }

  if (typeof updated.logoDataUrl !== "string" ||
      updated.logoDataUrl.length > 850000 ||
      (updated.logoDataUrl &&
       !/^data:image\/(png|jpeg|webp);base64,/.test(updated.logoDataUrl))) {
    return json({ error: "لوگو نامعتبر یا بیش از حد حجیم است." }, 400);
  }

  if (typeof updated.ceoImageDataUrl !== "string" ||
      updated.ceoImageDataUrl.length > 570000 ||
      (updated.ceoImageDataUrl &&
       !/^data:image\/(png|jpeg|webp);base64,/.test(updated.ceoImageDataUrl))) {
    return json({ error: "عکس مدیرعامل نامعتبر یا بیش از حد حجیم است." }, 400);
  }

  await env.POOYESH_KV.put(
    "site-content",
    JSON.stringify(updated)
  );

  return json({
    ok: true,
    savedAt: new Date().toISOString()
  });
}

export default {
  async fetch(request, env) {
    try {
      if (!env.POOYESH_KV) {
        return json({
          error: "اتصال KV با نام POOYESH_KV تنظیم نشده است."
        }, 500);
      }

      const url = new URL(request.url);
      const path = url.pathname;

      if (path === "/api/site-content" &&
          request.method === "GET") {
        return json(await getContent(env), 200, {
          "cache-control": "public, max-age=60"
        });
      }

      if (path === "/api/admin/session" &&
          request.method === "GET") {
        return json({
          authenticated: await isAdmin(request, env)
        });
      }

      if (path === "/api/admin/login") {
        return handleLogin(request, env);
      }

      if (path === "/api/admin/content") {
        return handleContent(request, env);
      }

      if (path === "/api/admin/logout") {
        if (request.method !== "POST") {
          return json({ error: "روش درخواست مجاز نیست." }, 405);
        }

        if (!validOrigin(request)) {
          return json({ error: "درخواست نامعتبر است." }, 403);
        }

        return json({ ok: true }, 200, {
          "set-cookie":
            `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`
        });
      }

      return json({ error: "آدرس موردنظر پیدا نشد." }, 404);

    } catch (error) {
      return json({
        error: "خطای داخلی سرور رخ داد."
      }, 500);
    }
  }
};
