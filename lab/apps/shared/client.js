// The client both pilot apps serve as their built bundle. The CONFIG
// placeholder below is replaced at start with the app's build-time configuration, which is how
// VITE_* variables end up in a shipped script.
const CONFIG = __CONFIG__;

const $ = (sel) => document.querySelector(sel);
const view = () => $("#view");
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

async function api(path, opts = {}) {
  const res = await fetch(path, { credentials: "same-origin", ...opts });
  let body = null;
  try { body = await res.json(); } catch { /* not JSON */ }
  return { status: res.status, body };
}

// Public pricing comes straight from the backend's REST endpoint with the
// public key, as generated Supabase clients do.
async function rest(table) {
  return api(`${CONFIG.supabaseUrl}/rest/v1/${table}?select=*`, {
    headers: { apikey: CONFIG.supabaseAnonKey, Authorization: `Bearer ${CONFIG.supabaseAnonKey}` },
  });
}

let me = null;
async function loadMe() {
  const r = await api("/api/me");
  me = r.status === 200 ? r.body : null;
  $("#who").textContent = me ? `${me.name} (${me.role})` : "not signed in";
  $("#logout").hidden = !me;
}

const routes = {
  "/": async () => {
    const r = await rest("plans");
    const plans = r.status === 200 ? r.body : [];
    view().innerHTML = `<h1>${esc(CONFIG.appName)}</h1><p>${esc(CONFIG.tagline)}</p>
      <h2>Plans</h2><ul>${plans.map((p) => `<li>${esc(p.name)}: ${esc(p.price)} EUR/month</li>`).join("")}</ul>
      <p><a href="/login" data-link>Sign in</a> to see your invoices.</p>`;
  },
  "/login": async () => {
    view().innerHTML = `<h1>Sign in</h1><form id="login">
      <label>Email <input name="email" type="email" autocomplete="username"></label>
      <label>Password <input name="password" type="password" autocomplete="current-password"></label>
      <button>Sign in</button><p id="err" role="alert"></p></form>`;
    $("#login").addEventListener("submit", async (e) => {
      e.preventDefault();
      const f = new FormData(e.target);
      const r = await api("/api/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: f.get("email"), password: f.get("password") }),
      });
      if (r.status !== 200) { $("#err").textContent = "Sign-in failed."; return; }
      await loadMe();
      go("/dashboard");
    });
  },
  "/dashboard": async () => {
    if (!me) return go("/login");
    const r = await api("/api/invoices");
    const rows = r.status === 200 ? r.body : [];
    view().innerHTML = `<h1>Your invoices</h1><table><tr><th>Number</th><th>Amount</th><th>Status</th></tr>
      ${rows.map((i) => `<tr><td><a href="/invoices/${i.id}" data-link>${esc(i.number)}</a></td>
        <td>${esc(i.amount)} ${esc(i.currency)}</td><td>${esc(i.status)}</td></tr>`).join("")}</table>
      ${me.role === "admin" ? `<p><a href="/admin" data-link>Admin</a></p>` : ""}`;
  },
  "/admin": async () => {
    // The page hides itself from non-admins; whether the API agrees is the
    // server's business.
    if (!me || me.role !== "admin") {
      view().innerHTML = `<h1>Not found</h1>`;
      return;
    }
    const r = await api("/api/admin/users");
    const rows = r.status === 200 ? r.body : [];
    view().innerHTML = `<h1>Users</h1><ul>${rows.map((u) => `<li>${esc(u.email)} (${esc(u.role)})</li>`).join("")}</ul>`;
  },
};

async function invoicePage(id) {
  if (!me) return go("/login");
  const r = await api(`/api/invoices/${encodeURIComponent(id)}`);
  if (r.status !== 200) { view().innerHTML = `<h1>Invoice not found</h1>`; return; }
  const i = r.body;
  view().innerHTML = `<h1>${esc(i.number)}</h1><dl>
    <dt>Billed to</dt><dd>${esc(i.billed_to)}</dd><dt>Item</dt><dd>${esc(i.item)}</dd>
    <dt>Amount</dt><dd>${esc(i.amount)} ${esc(i.currency)}</dd><dt>Status</dt><dd>${esc(i.status)}</dd></dl>
    <p><a href="/dashboard" data-link>Back</a></p>`;
}

async function render() {
  const path = location.pathname;
  const m = path.match(/^\/invoices\/([^/]+)$/);
  if (m) return invoicePage(m[1]);
  return (routes[path] || (() => { view().innerHTML = "<h1>Not found</h1>"; }))();
}

function go(path) {
  history.pushState(null, "", path);
  return render();
}

document.addEventListener("click", (e) => {
  const a = e.target.closest("a[data-link]");
  if (a) { e.preventDefault(); go(a.getAttribute("href")); }
});
window.addEventListener("popstate", render);
$("#logout").addEventListener("click", async () => {
  await api("/api/logout", { method: "POST" });
  await loadMe();
  go("/");
});

loadMe().then(render);
