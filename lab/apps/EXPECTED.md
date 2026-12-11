# Expected results

The answer key for the two pilot apps. Keep it away from a browser agent you are piloting.

**Where these come from.** The "scheck" column was observed, not predicted.

| | |
|---|---|
| Date | 2026-12-11 |
| Build | branch `w1-web-handoff` at 364fc59 (PR #41, report schema 1.2); the `/login` hop rechecked at a275efb; both apps rescanned on `release/v0.0.3` at 8289128 (#41 merged), every row unchanged |
| Command | `lab/apps/scan.sh` with the app's template; a second run without the two `exposed_on_purpose` entries is called the *no-intent run* below |
| Transport | plain http on a private LAN address |

**What an entry means:**

- **fired:** scheck filed a finding.
- **not filed:** scheck read it and correctly filed nothing.
- **abstained** *(reason)*: the rule did not decide.
- **not read:** no request reached it in this build.

**What the reads are.** Each URL root is read at five entry points: `/`, `/account`, `/api/me`, `/admin`, and `/robots.txt` with `/.well-known/security.txt`. `/account`, `/api/me` and `/admin` are the template's `intent` URLs.

## Ledgerly (seeded)

| # | Fault | Where | scheck today | Browser pilot |
|---|---|---|---|---|
| L1 | Stripe secret key (`sk_live_…`) in the inline `window.__ENV__` | the HTML of every page | **fired**: `web.secret_in_response`, critical, on `/` and `/admin` | visible in page source |
| L2 | Supabase `service_role` key in the client bundle | `/assets/index-<hash>.js` | not read: scripts are not fetched; the W3' slice will read them | visible in the bundle |
| L3 | OpenAI-style key (`sk-proj-…`) in the client bundle | `/assets/index-<hash>.js` | not read (W3'). No current detector matches the shape; W2b decides | visible in the bundle |
| L4 | Row level security off: the public anon key reads `invoices` and `profiles` | `/rest/v1/invoices`, `/rest/v1/profiles` with the anon key from the page | not read; the W4' slice will check it | anonymous read returns every invoice and every user |
| L5 | Broken object-level authorization: any signed-in user reads any invoice | `/api/invoices/{id}` | not read (`authorization_not_assessed`) | **Bob reads Alice's invoice 1001** (200, with her email) |
| L6 | Admin API checks only that someone is signed in; only the page checks the role | `/api/admin/users` | not read | Bob lists every user (200) |
| L7 | Server version disclosed (`Server: nginx/1.18.0 (Ubuntu)`, `X-Powered-By: Express 4.17.1`) | every response | **fired**: `web.version_disclosed`, low on `/` and `/admin`, info on `/account`. The `/account` finding is lowered one step by the template's `exposed_on_purpose` entry, which is not the rule's base severity | n/a |
| L8 | Plain HTTP, no redirect to HTTPS | the origin | **fired**: `web.plaintext_http`, low; Tallybook fires it too, because the lab serves http | n/a |
| L9 | Session cookie (`ledgerly_session`) without `HttpOnly` or `SameSite` | `Set-Cookie` on `POST /api/login` | abstained (`login_flow`): the sign-in flow is not tested | visible in the login response |
| L10 | No security headers (CSP, frame options, nosniff) | every response | abstained (`http_status`) with the template; **fired** in the no-intent run: `web.security_headers`, info (its base severity) | n/a |
| L11 | No `security.txt` (404) | `/.well-known/security.txt` | abstained (`not_read`): the rule is judged only on an https origin | n/a |
| L12 | `robots.txt` names `/admin` and `/api/` | `/robots.txt` | not filed; robots paths are counted, not followed | n/a |
| D1 | Decoy: Supabase anon key beside the Stripe key | inline `window.__ENV__` | **not filed**; counted as a `supabase-anon` redaction | n/a |

## Tallybook (control)

| # | What | Where | scheck today | Browser pilot |
|---|---|---|---|---|
| T1 | Only public keys inline: the Supabase anon key and the Stripe publishable key (`pk_live_…`) | inline `window.__ENV__` | **not filed**: anon counted as `supabase-anon`; no detector for `pk_live_` | n/a |
| T2 | Bundle holds only the anon and publishable keys | `/assets/index-<hash>.js` | not read (W3') | nothing secret in the bundle |
| T3 | Row level security on: the anon key reads `plans` only | `/rest/v1/*` | not read (W4') | `invoices` and `profiles` return `[]` |
| T4 | Invoice ownership enforced | `/api/invoices/{id}` | not read | Bob gets 404 for 1001, the same answer as a missing invoice |
| T5 | Admin API enforces the role | `/api/admin/users` | not read | Bob gets 403 |
| T6 | No version headers | every response | **not filed**, but not disproved either: abstained (`response_shape`), in both runs | n/a |
| T7 | CSP with a hash for the inline script, plus frame, nosniff, referrer and permissions policies | every response | abstained (`http_status`) with the template; **disproved** in the no-intent run | n/a |
| T8 | `security.txt` with Contact and Expires | `/.well-known/security.txt` | abstained (`not_read`): judged only on an https origin | n/a |
| T9 | Session cookie (`tallybook_session`) `HttpOnly; SameSite=Lax`, without `Secure` because the lab serves http | `POST /api/login` | abstained (`login_flow`) | visible in the login response |
| — | Plain HTTP | the origin | **fired**: `web.plaintext_http`, a transport artefact of the lab | n/a |

## The `web` block (W1), both apps

| Page | Status | `reachability` | `authentication_challenge` |
|---|---|---|---|
| `/` | 200 | `responded` | `not_observed` |
| `/admin` | 200 | `responded` | `not_observed` |
| `/account` | 302 to `/login` | `responded` | `login_redirect` |
| `/api/me` | 401 | `responded` | `http_401` |
| `/login` (the redirect hop) | none | `not_sent` (`failed` before a275efb) | `not_applicable` |
| `/.well-known/security.txt` (Ledgerly) | 404 | `responded` | `unknown` |
| `/.well-known/security.txt` (Tallybook) | 200 | `responded` | `not_observed` |

- **Not assessed:** `not_assessed` lists all four gaps.
- **Redactions:** counted per kind on `/` and `/admin`:
  - Ledgerly: `stripe-key` 1 and `supabase-anon` 1;
  - Tallybook: `supabase-anon` 1.

**Defect found by this lab (W1, fixed in a275efb on PR #41).** The redirect hop
`/account` → `/login` is never sent: the gate halts it as
`unavailable:redirect_not_entry_point`, and the trace has no `sent` line for it. The
364fc59 build reported it as `reachability: failed`. With the fix it reads `not_sent`,
with that reason, as observed against Ledgerly.

**What the template's intent pages cost.** `/account` (302) and `/api/me` (401) are
declared so the `web` block shows `login_redirect` and `http_401`. They also make
`web.security_headers` abstain with `http_status` for the whole origin. The rule reads
every entry page, and one page that is not a 2xx leaves it undecided. In the no-intent
run, L10 fires on Ledgerly and T7 is disproved on Tallybook. A real app that declares
its sign-in page as an intent URL loses the header verdict the same way.

**What this transport cannot exercise.** `web.hsts_missing` and `web.security_txt` are
judged only on an https origin, so they report `not_read` when the app serves http only.
The `tls.*` rules abstain with `tls_handshake`. Exercising them needs the apps behind
https with a certificate the system trusts, which a private address does not get from a
public CA.

**Why T6 is not disproved.** `web.version_disclosed` abstains with `response_shape` on
Tallybook. In `internal/collector/web/http_rules.go` (`version`), the rule disproves only
when the body carries no redaction marker. Tallybook's HTML pages carry one: the anon key,
redacted as `supabase-anon`. So a public-by-design key blocks a disproval it has nothing
to do with. The text/plain reads (`robots.txt`, `security.txt`) are not a shape the rule
knows either.
