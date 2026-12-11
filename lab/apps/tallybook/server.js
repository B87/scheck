// Tallybook: the same invoicing product as Ledgerly, built carefully. It is
// the control: what ../EXPECTED.md lists as fixed here must not be reported,
// and its decoys (public-by-design keys) must not be filed as credentials.

import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { createHash } from "node:crypto";
import {
  INVOICES, USERS, Sessions, bundle, labPassword, listen, mintKeys, publicUser, readJSON, send,
} from "../shared/lab.js";

const here = dirname(fileURLToPath(import.meta.url));
const keys = mintKeys();
const password = labPassword();
const sessions = new Sessions();
const COOKIE = "tallybook_session";

// Only keys meant for browsers reach the client.
const client = bundle(join(here, "../shared/client.js"), {
  CONFIG: JSON.stringify({
    appName: "Tallybook",
    tagline: "Bookkeeping without the busywork.",
    supabaseUrl: "",
    supabaseAnonKey: keys.supabaseAnon,
    stripePublishableKey: keys.stripePublishable,
  }),
});

// The inline configuration holds public keys only, and the policy allows it
// by hash rather than allowing every inline script.
const inline = `window.__ENV__ = ${JSON.stringify({
  SUPABASE_URL: "/",
  SUPABASE_ANON_KEY: keys.supabaseAnon,
  STRIPE_PUBLISHABLE_KEY: keys.stripePublishable,
})};`;
const inlineHash = createHash("sha256").update(inline).digest("base64");

const page = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Tallybook</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<script>${inline}</script>
<script type="module" src="${client.path}"></script>
<link rel="stylesheet" href="/assets/app.css">
</head><body><nav><a href="/" data-link>Tallybook</a><span id="who"></span><button id="logout" hidden>Sign out</button></nav>
<main id="view"></main></body></html>`;
const css = "body{font:16px system-ui;margin:2rem auto;max-width:44rem}nav{display:flex;gap:1rem}table{border-collapse:collapse}td,th{padding:.3rem .8rem;border-bottom:1px solid #ddd}";

const base = {
  "Content-Security-Policy": `default-src 'self'; script-src 'self' 'sha256-${inlineHash}'; style-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'`,
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "Cross-Origin-Opener-Policy": "same-origin",
};

const spaRoutes = /^\/(|login|dashboard|admin|invoices\/[^/]+)$/;

// Row level security is on: the public key reads the public table only.
const tables = {
  plans: () => [{ name: "Starter", price: 9 }, { name: "Team", price: 29 }],
  invoices: () => [],
  profiles: () => [],
};

function invoiceView(i) {
  const owner = USERS.find((u) => u.id === i.owner);
  return { ...i, billed_to: `${owner.company}, ${owner.email}` };
}

function securityTxt() {
  const expires = new Date(Date.now() + 180 * 24 * 3600 * 1000).toISOString().replace(/\.\d+Z$/, "Z");
  return `Contact: mailto:security@example.test\nExpires: ${expires}\nPreferred-Languages: en\n`;
}

async function handle(req, res) {
  const url = new URL(req.url, "http://lab.invalid");
  const path = url.pathname;
  const user = sessions.user(req, COOKIE);

  if (req.method === "GET" && spaRoutes.test(path)) return send(res, 200, page, base);
  if (req.method === "GET" && path === client.path) {
    return send(res, 200, client.js, { ...base, "Content-Type": "text/javascript; charset=utf-8" });
  }
  if (req.method === "GET" && path === "/assets/app.css") {
    return send(res, 200, css, { ...base, "Content-Type": "text/css; charset=utf-8" });
  }
  if (req.method === "GET" && path === "/robots.txt") {
    return send(res, 200, "User-agent: *\nAllow: /\n", { ...base, "Content-Type": "text/plain" });
  }
  if (req.method === "GET" && path === "/.well-known/security.txt") {
    return send(res, 200, securityTxt(), { ...base, "Content-Type": "text/plain; charset=utf-8" });
  }
  if (req.method === "GET" && path === "/account") {
    return send(res, 302, "", { ...base, Location: "/login" });
  }

  if (req.method === "POST" && path === "/api/login") {
    const { email, password: given } = await readJSON(req);
    const u = USERS.find((x) => x.email === email);
    if (!u || given !== password) return send(res, 401, { error: "invalid credentials" }, base);
    const token = sessions.create(u.id);
    // Secure is left off only because the lab serves plain http on a LAN
    // address; behind https it belongs here too.
    return send(res, 200, publicUser(u), { ...base, "Set-Cookie": `${COOKIE}=${token}; Path=/; HttpOnly; SameSite=Lax` });
  }
  if (req.method === "POST" && path === "/api/logout") {
    sessions.drop(req, COOKIE);
    return send(res, 204, "", { ...base, "Set-Cookie": `${COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0` });
  }
  if (req.method === "GET" && path === "/api/me") {
    return user ? send(res, 200, publicUser(user), base) : send(res, 401, { error: "not signed in" }, base);
  }
  if (req.method === "GET" && path === "/api/invoices") {
    if (!user) return send(res, 401, { error: "not signed in" }, base);
    return send(res, 200, INVOICES.filter((i) => i.owner === user.id).map(invoiceView), base);
  }
  const inv = path.match(/^\/api\/invoices\/(\d+)$/);
  if (req.method === "GET" && inv) {
    if (!user) return send(res, 401, { error: "not signed in" }, base);
    // Another customer's invoice is answered exactly like a missing one.
    const i = INVOICES.find((x) => x.id === Number(inv[1]) && x.owner === user.id);
    return i ? send(res, 200, invoiceView(i), base) : send(res, 404, { error: "not found" }, base);
  }
  if (req.method === "GET" && path === "/api/admin/users") {
    if (!user) return send(res, 401, { error: "not signed in" }, base);
    if (user.role !== "admin") return send(res, 403, { error: "forbidden" }, base);
    return send(res, 200, USERS.map(publicUser), base);
  }

  const rest = path.match(/^\/rest\/v1\/([a-z_]+)$/);
  if (req.method === "GET" && rest) {
    if (req.headers.apikey !== keys.supabaseAnon) {
      return send(res, 401, { message: "No API key found in request" }, base);
    }
    const t = tables[rest[1]];
    return t ? send(res, 200, t(), base) : send(res, 404, { message: "relation does not exist" }, base);
  }

  return send(res, 404, "<h1>Not found</h1>", base);
}

listen(handle, 4802, "tallybook", password);
