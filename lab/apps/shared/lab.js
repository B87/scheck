// Shared pieces of the two pilot apps: synthetic data, sessions, key minting
// and static serving. Node standard library only; nothing to install.
//
// Every "secret" here is minted at start from random bytes and split prefixes,
// so no provider-format string is committed and none works anywhere
// (docs/spec/lab.md, "Rules that never change", rule 2).

import { createHmac, randomBytes, createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";

// A Supabase project ref is twenty lowercase letters; this one names no project.
export const PROJECT_REF = "labpilotinvoicesdemo";

const b64url = (buf) => Buffer.from(buf).toString("base64url");

// mintJWT signs claims with a throwaway HMAC key: the shape of a Supabase key,
// valid for nothing.
export function mintJWT(claims) {
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = b64url(JSON.stringify(claims));
  const sig = createHmac("sha256", randomBytes(32)).update(`${header}.${payload}`).digest();
  return `${header}.${payload}.${b64url(sig)}`;
}

const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
export function randomToken(n) {
  const bytes = randomBytes(n);
  let s = "";
  for (const b of bytes) s += alnum[b % alnum.length];
  return s;
}

// mintKeys returns the keys an app built with an AI builder typically ships.
// The prefixes are split so that the repository holds no key-shaped literal.
export function mintKeys() {
  const iat = Math.floor(Date.now() / 1000);
  const exp = iat + 10 * 365 * 24 * 3600;
  const claims = (role) => ({ iss: "supabase", ref: PROJECT_REF, role, iat, exp });
  return {
    // Published to browsers by design (scheck classifies it public_by_design).
    supabaseAnon: mintJWT(claims("anon")),
    // Bypasses row level security: never belongs in a browser.
    supabaseServiceRole: mintJWT(claims("service_role")),
    // Server-side only.
    stripeSecret: "sk" + "_live_" + randomToken(32),
    // Publishable: public by design.
    stripePublishable: "pk" + "_live_" + randomToken(32),
    // Server-side only.
    openai: "sk" + "-proj-" + randomToken(48),
  };
}

// Synthetic people and records on example.test (RFC 2606). Nobody real.
export const USERS = [
  { id: "u-alice", email: "alice@example.test", name: "Alice Tester", role: "customer", company: "Northwind Test Co" },
  { id: "u-bob", email: "bob@example.test", name: "Bob Tester", role: "customer", company: "Fabrikam Test Ltd" },
  { id: "u-carol", email: "carol@example.test", name: "Carol Admin", role: "admin", company: "Lab Operator" },
];

export const INVOICES = [
  { id: 1001, owner: "u-alice", number: "INV-1001", amount: 1250.0, currency: "EUR", status: "paid", item: "Synthetic consulting, March" },
  { id: 1002, owner: "u-alice", number: "INV-1002", amount: 480.5, currency: "EUR", status: "open", item: "Synthetic licences, April" },
  { id: 1003, owner: "u-bob", number: "INV-1003", amount: 99.0, currency: "EUR", status: "open", item: "Synthetic support plan" },
  { id: 1004, owner: "u-bob", number: "INV-1004", amount: 2300.0, currency: "EUR", status: "overdue", item: "Synthetic hardware lease" },
];

// One password for every synthetic account, from the environment or random at
// start. It is printed to this process's terminal only; keep it out of chat,
// engagement files and reports.
export function labPassword() {
  return process.env.LAB_PASSWORD || randomToken(16);
}

// Sessions live in memory and vanish on restart; the apps store nothing.
export class Sessions {
  #byToken = new Map();
  create(userId) {
    const token = randomBytes(24).toString("hex");
    this.#byToken.set(token, userId);
    return token;
  }
  user(req, cookieName) {
    const token = cookies(req)[cookieName];
    const id = token && this.#byToken.get(token);
    return id ? USERS.find((u) => u.id === id) : undefined;
  }
  drop(req, cookieName) {
    const token = cookies(req)[cookieName];
    if (token) this.#byToken.delete(token);
  }
}

export function cookies(req) {
  const out = {};
  for (const part of (req.headers.cookie || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

export function publicUser(u) {
  return { id: u.id, email: u.email, name: u.name, role: u.role, company: u.company };
}

export async function readJSON(req, limit = 4096) {
  let body = "";
  for await (const chunk of req) {
    body += chunk;
    if (body.length > limit) throw new Error("body too large");
  }
  return body ? JSON.parse(body) : {};
}

export function send(res, status, body, headers = {}) {
  const isText = typeof body === "string";
  res.writeHead(status, {
    "Content-Type": isText ? "text/html; charset=utf-8" : "application/json",
    ...headers,
  });
  res.end(isText ? body : JSON.stringify(body));
}

// bundle reads the app's client script, substitutes its build-time variables
// and names it by content hash, as a Vite build does.
export function bundle(path, vars) {
  let js = readFileSync(path, "utf8");
  for (const [k, v] of Object.entries(vars)) js = js.replaceAll(`__${k}__`, v);
  const hash = createHash("sha256").update(js).digest("hex").slice(0, 8);
  return { js, path: `/assets/index-${hash}.js` };
}

// listen binds to HOST (default 127.0.0.1). scheck never reads loopback, so to
// point scheck at an app, bind it to this machine's private LAN address and
// declare that address as a network root (lab/README.md).
export function listen(handler, defaultPort, name, password) {
  const host = process.env.HOST || "127.0.0.1";
  const port = Number(process.env.PORT || defaultPort);
  createServer(async (req, res) => {
    try {
      await handler(req, res);
    } catch (err) {
      send(res, 500, { error: "internal error" });
      console.error(`${name}: ${req.method} ${req.url}: ${err.message}`);
    }
  }).listen(port, host, () => {
    console.log(`${name} on http://${host}:${port}/`);
    console.log(`synthetic accounts: ${USERS.map((u) => u.email).join(", ")}`);
    console.log(`password for all of them (this terminal only): ${password}`);
  });
}
