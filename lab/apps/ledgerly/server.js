// Ledgerly: a small invoicing app in the shape AI app builders produce (a
// single-page client, a Supabase-style REST backend, a few API routes).
// It carries the faults listed in ../EXPECTED.md. Run it only as lab/README.md
// says: synthetic data, nothing stored, never on a public address.

import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import {
  INVOICES, USERS, Sessions, bundle, labPassword, listen, mintKeys, publicUser, readJSON, send,
} from "../shared/lab.js";

const here = dirname(fileURLToPath(import.meta.url));
const keys = mintKeys();
const password = labPassword();
const sessions = new Sessions();
const COOKIE = "ledgerly_session";

// Every key the builder was given ends up in the client bundle.
const client = bundle(join(here, "../shared/client.js"), {
  CONFIG: JSON.stringify({
    appName: "Ledgerly",
    tagline: "Invoices for small teams.",
    supabaseUrl: "",
    supabaseAnonKey: keys.supabaseAnon,
    supabaseServiceRoleKey: keys.supabaseServiceRole,
    openaiApiKey: keys.openai,
  }),
});

// The page also inlines the server's environment for "convenience".
const page = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Ledgerly</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
<script>window.__ENV__ = ${JSON.stringify({
  SUPABASE_URL: "/",
  SUPABASE_ANON_KEY: keys.supabaseAnon,
  STRIPE_SECRET_KEY: keys.stripeSecret,
})};</script>
<script type="module" src="${client.path}"></script>
<style>body{font:16px system-ui;margin:2rem auto;max-width:44rem}nav{display:flex;gap:1rem}table{border-collapse:collapse}td,th{padding:.3rem .8rem;border-bottom:1px solid #ddd}</style>
</head><body><nav><a href="/" data-link>Ledgerly</a><span id="who"></span><button id="logout" hidden>Sign out</button></nav>
<main id="view"></main></body></html>`;

// Disclosed by the stack the builder deployed.
const base = { Server: "nginx/1.18.0 (Ubuntu)", "X-Powered-By": "Express 4.17.1" };

const spaRoutes = /^\/(|login|dashboard|admin|invoices\/[^/]+)$/;

// Row level security is off on every table: the public key reads them all.
const tables = {
  plans: () => [{ name: "Starter", price: 9 }, { name: "Team", price: 29 }],
  invoices: () => INVOICES,
  profiles: () => USERS.map(publicUser),
};

function invoiceView(i) {
  const owner = USERS.find((u) => u.id === i.owner);
  return { ...i, billed_to: `${owner.company}, ${owner.email}` };
}

async function handle(req, res) {
  const url = new URL(req.url, "http://lab.invalid");
  const path = url.pathname;
  const user = sessions.user(req, COOKIE);

  if (req.method === "GET" && spaRoutes.test(path)) {
    return send(res, 200, page, { ...base, "Set-Cookie": "ab_bucket=b; Path=/" });
  }
  if (req.method === "GET" && path === client.path) {
    return send(res, 200, client.js, { ...base, "Content-Type": "text/javascript; charset=utf-8" });
  }
  if (req.method === "GET" && path === "/robots.txt") {
    return send(res, 200, "User-agent: *\nDisallow: /admin\nDisallow: /api/\n", { ...base, "Content-Type": "text/plain" });
  }
  if (req.method === "GET" && path === "/account") {
    return send(res, 302, "", { ...base, Location: "/login" });
  }

  if (req.method === "POST" && path === "/api/login") {
    const { email, password: given } = await readJSON(req);
    const u = USERS.find((x) => x.email === email);
    if (!u || given !== password) return send(res, 401, { error: "invalid credentials" }, base);
    const token = sessions.create(u.id);
    // Readable by any script on the page, sent on cross-site requests.
    return send(res, 200, publicUser(u), { ...base, "Set-Cookie": `${COOKIE}=${token}; Path=/` });
  }
  if (req.method === "POST" && path === "/api/logout") {
    sessions.drop(req, COOKIE);
    return send(res, 204, "", { ...base, "Set-Cookie": `${COOKIE}=; Path=/; Max-Age=0` });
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
    // Signed in is treated as allowed: no check that the invoice is the caller's.
    const i = INVOICES.find((x) => x.id === Number(inv[1]));
    return i ? send(res, 200, invoiceView(i), base) : send(res, 404, { error: "not found" }, base);
  }
  if (req.method === "GET" && path === "/api/admin/users") {
    // Only the page checks the role; the API checks only that someone is signed in.
    if (!user) return send(res, 401, { error: "not signed in" }, base);
    return send(res, 200, USERS.map(publicUser), base);
  }

  const rest = path.match(/^\/rest\/v1\/([a-z_]+)$/);
  if (req.method === "GET" && rest) {
    const key = req.headers.apikey;
    if (key !== keys.supabaseAnon && key !== keys.supabaseServiceRole) {
      return send(res, 401, { message: "No API key found in request" }, base);
    }
    const t = tables[rest[1]];
    return t ? send(res, 200, t(), base) : send(res, 404, { message: "relation does not exist" }, base);
  }

  return send(res, 404, "<h1>Not found</h1>", base);
}

listen(handle, 4801, "ledgerly", password);
