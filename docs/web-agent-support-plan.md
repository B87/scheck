# The web and vibe-app track: published keys, scripts, backend exposure and the browser-agent handoff

Status: **adopted as the plan on 2026-12-10; not contract.** W2a (#40) and W1 (#41,
observations in `report.json`) are merged. Nothing else here is built, and no section of it
changes a spec until its slice lands. Decided 2026-12-12: the track ships in **v0.1.0**, scheck's
first product, cut from `release/v0.0.3`, with W2b, W3' and W4' all in it
([ROADMAP.md](ROADMAP.md), "v0.1.0"); the practitioner's answers adopted below are recorded in
[eval/recut-definition-2026-12-12.md](eval/recut-definition-2026-12-12.md). This plan adds no permission to contact a target; every request surface it
proposes is a decision recorded below and written into `spec/scope.md` by the slice that
builds it.

The use case is a consultant, or a small team, checking an app built with Lovable, Bolt,
Replit, v0 or a similar tool. An external AI agent with browser control investigates
approved workflows and uses `scheck run` for deterministic evidence. The web collector
gives that agent a precise baseline; it does not become a browser, a crawler or an
autonomous penetration tester.

This track is separate from [integrations-refactor-plan.md](integrations-refactor-plan.md).
It needs neither the integration refactor nor a Supabase management connector. Keep the
existing package paths unless an independently completed migration changes them. Where
the two meet, the order is in "Delivery order" below.

Read [VISION.md](VISION.md), [ROADMAP.md](ROADMAP.md),
[spec/web-collector.md](spec/web-collector.md), [spec/scope.md](spec/scope.md),
[spec/engagement.md](spec/engagement.md), [spec/report.md](spec/report.md) and
[spec/runs.md](spec/runs.md) before implementation. Existing contracts govern until a
feature slice explicitly updates them.

## Why this order

Reading an app's own scripts is the right first network addition. It is platform
independent, needs nothing from the client, and finds the critical class "a key that
must never reach a browser was shipped to one". It also finds the backend. It does not
find the most common serious failure in these apps: anyone can read, and often write,
the app's data through the app's own backend. The bundle says where to look; it does not
say what is there. So the script work is necessary and not enough, and the plan says so
up front.

What carries the common failure from outside is a check that asks the backend, as an
anonymous caller with the app's own public key, which tables show rows (W4'). That check
breaks five written scope rules, so it is built last and only after those rules are
amended (W4').

A published `service_role` key and an open table are the same family of failure. The
first is visible in the bundle; the second is visible only to a request.

Authority limits the second. Supabase permits customers to test their own projects
without prior approval ([security testing](https://supabase.com/docs/guides/security/security-testing),
consulted 2026-12-10). Its page does not address a project a platform runs on a user's
behalf. Lovable's default backend, Lovable Cloud, runs Supabase inside Lovable's
account: the client gets no Supabase dashboard and no connection credentials
([Supabase KB](https://supabase.com/docs/guides/troubleshooting/identify-lovable-cloud-or-supabase-backend);
[Lovable docs](https://docs.lovable.dev/features/cloud), consulted 2026-12-10). No Lovable
term found authorizes outside testing of a Cloud backend, and its terms bar bypassing
security controls ([terms](https://lovable.dev/en/terms)). So W4' runs for projects the
client owns (`own_account`) only (D13).

Wherever no check of whether anyone can read the data ran, the report says "whether
anyone can read your data was not checked by scheck". The secrets results never stand in
for that answer.

## What exists today

| Existing behavior | Code | Consequence for this use case |
|---|---|---|
| Typed page evidence includes request ID, URL, time, vantage, status, TLS, redactions and truncation | `internal/collector/web/web.go`, `Page` | Reuse these facts; another capture format is not needed for the initial handoff |
| Declared entries, well-known files and at most one same-host redirect are read | `internal/collector/web/pages.go`, `Enrich` | Most application workflows remain outside the evidence |
| Scope confirmations can be suspended between collection and enrichment | `internal/engagement/collect_web.go`, `collectDomain` | Preserve this order; an exporter must not restore stale authority |
| Technology and collection-limit notes are largely prose | `internal/collector/web/facts.go`, `SiteNotes` | Supply typed facts and gaps so an agent need not infer semantics from sentences |
| Session-cookie rules inspect anonymous responses and retain an authenticated-flow gap | `internal/collector/web/http_rules.go`, `cookies` | No observed anonymous cookie does not mean login cookies are safe |
| Secret findings depend on trusted policy redaction hits for a finite detector list | `internal/collector/web/http_rules.go`, `secrets`; `internal/policy` | Add classification in the sensitivity boundary, not by inspecting raw secrets downstream |
| Restricted reachability is about the declared network audience, even for a 401 or login redirect | `internal/collector/web/restricted.go` | A reachability finding is not an authentication or authorization bypass |
| Scripts are not fetched or executed; robots paths are counted, not retained or followed | `spec/scope.md`, "Web applications and sites" | Script collection is a new reviewed surface (W3'), not a change hidden inside `web.entry` |
| The history scan files `github.history_credential` for every location `policy.SecretLocations` returns | `internal/collector/github/history.go`; `internal/policy/locations.go` | A public-by-design key in a declared mirror is filed as a credential (W2a) |

These are intentional boundaries, not bugs to remove, except the last row. A URL-only
engagement already exists; do not introduce a second run command to focus on one app.

## Delivery order

| Slice | Deliverable | New target contact? | State |
|---|---|---|---|
| W0 | Baseline and agreed interpretation of the current web evidence, with two added cases | No | planned |
| W2a | Classify public-by-design keys at match time; stop filing them; fix the `kv-secret` overlap | No | **merged** (#40, 2026-12-10) |
| W1 | Structured observations in `report.json` and explicit assessment gaps | No | **merged** (#41, 2026-12-11) |
| W2b | New secret detectors and classes, severity per class | No additional requests; finding behavior changes | planned, v0.1.0 |
| W3' | Reads of the app's own scripts: HTML references plus one static same-origin hop; target-derived fields of the report hardened | Yes; a gate surface and a `spec/scope.md` amendment | planned, v0.1.0 |
| W4' | The Supabase anonymous-read check, `own_account` projects only | Yes; a new probe class, five `spec/scope.md` amendments and two severity-table rows | planned, **v0.1.0** (decided 2026-12-12) |
| G9 Supabase management | Read-only management API integration, the depth path for `own_account` projects | Yes; its own feature spec (`spec/integrations.md`, G9) | after v0.1.0 |
| W5 | Browser-capture import by selected offline parsers | Deferred; separate ingestion and provenance design | deferred |
| Firebase | Open-rules checks (Realtime Database, Firestore, Storage) | Deferred until a client needs it (D11) | deferred |

The order is W2a, W1, W2b, W3', W4', then G9's Supabase management (D12). W0 precedes
the slices whose behavior it pins. **Implement W2a and W1 first, then stop and try the
handoff in one controlled browser-agent engagement** before W2b onward. W5 and Firebase
are candidates, not an automatic queue.

*Status 2026-12-12:* W2a (#40) and W1 (#41) are merged. A first blind pilot of the browser
agent on the two lab apps (`lab/apps/`, #42) is recorded in
`docs/eval/web-browser-pilot-2026-12-11.md` (#43). Decided 2026-12-12: the pilot stands in for
the controlled engagement **partly**. It settled the handoff shape (agents read the `web` block
correctly); it did not settle real-build facts (the JWT claim shape, key prefixes, script sizes,
real Vite chunk graphs). One engagement on a real app the maintainer owns (Lovable or Bolt on
its own Supabase) runs in parallel with W2b's start and before W3''s caps and W2b's prefixes are
frozen; it is the live verification record G-A3 ([ROADMAP.md](ROADMAP.md), "v0.1.0 gates").

The track ships in v0.1.0 (D14).

## W0 — Establish a focused baseline

Use the existing web and gate test harnesses. Locate assertions before adding tests.
Record the relevant starting commit and existing request and report behavior for:

- A declared entry with a normal response and a same-host redirect.
- A recognizable login redirect, a 401, a WAF challenge and a failed request.
- A truncated body and a response containing a seeded secret.
- An anonymous cookie response and a page returning no cookies.
- A restricted-network URL that responds from the declared internet vantage.
- Suspended first-party confirmation before enrichment.
- **Added:** an SPA host answering `index.html` at a `.js` path.
- **Added:** a GitHub mirror holding a Supabase anon JWT, to pin the false positive W2a
  fixes.

These cases pin interpretations needed by W1; this is not a general web test rewrite.
Use synthetic secrets and bodies. Existing reports, request ordering and scope decisions
remain unchanged by W0 and W1.

**Done when:** each proposed handoff field has an existing evidence source and its
unknown cases are defined. No field needs a new request to be populated.

## W2a — Public keys are not credentials (merged)

A wrong finding in today's build, so it comes before any new check and needs no new
request (D10).

**The defect.** `policy.SecretLocations` (`internal/policy/locations.go`) runs every
compiled redaction rule, including `jwt`, `google-api-key`, `kv-secret` and
`json-secret`. The history scan files `github.history_credential` (high) for every
location it returns, and on a public repository `attribute:public_repository` can raise
it past high. A Lovable project synced to GitHub commits its public Supabase key in the
client file or `.env`; a Firebase app commits its web config, an `AIza…` key under
`apiKey:`. Any client who declares a `checkout` mirror of such a repository gets a high
finding, critical when the repository is public, for a value that is public by design.
The web rule is protected because it never fires on `jwt` or `google-api-key`
(`spec/web-collector.md`, "What the report never says"); history scanning has no such
exclusion.

**Overlaps.** Overlapping matches resolve by earliest start, then rule order (`Redact`
in `internal/policy/redact.go`, and `SecretLocations`). The value group of `kv-secret`
includes the opening quote, so in `apiKey: "AIza…"` the `kv-secret` span starts one byte
earlier and the marker is `kv-secret`, not `google-api-key`. Classification therefore
cannot key on the `jwt` and `google-api-key` detector names alone; it must classify what
a generic span covers. The same overlap probably makes `web.secret_in_response` miss
`secretKey:"sk_live_…"` in a page read today: the marker is `kv-secret`, which the rule
never fires on. That is a false negative on a critical key. Both were confirmed with
fixtures on 2026-12-10: an anon JWT is located as `jwt`, `apiKey: "AIza…"` and
`apikey: "<anon JWT>"` as `kv-secret`, and `secretKey:"sk_live_…"` as `kv-secret`.

**What W2a does.**

1. Classify public-by-design keys in `internal/policy` at match time, before the marker
   exists, and record the class beside the detector name without changing the markers:
   - an exact Supabase anon JWT, decoded inside policy (see "Key classification" below).

   `AIza…` keys are **not** exempted, Firebase web config included, a change from D10 as
   first written. In February 2026 Truffle Security showed that a Google API key
   created for Maps or Firebase reaches the Gemini API once that API is enabled on its
   project, and new keys default to unrestricted; Google's Firebase and Gemini pages
   disagree on whether the key is a secret. The shape alone cannot show the key is
   harmless, so history keeps filing it as today. W2b decides its wording (a finding, or
   a note telling the owner to restrict the key) with the consultant.
2. Record the specific detector's class for any detector match inside a `kv-secret` or
   `json-secret` span, whichever span's marker is written.
3. `github.history_credential` stops filing on the public class; the evidence keeps the
   location and the disproval counts it. `web.secret_in_response` stays silent on it.
4. The likely web false negative on `secretKey:"sk_live_…"` is fixed by item 2.

Fixtures: a mirror holding an anon JWT in a client file and under a secret-looking key,
a `service_role` JWT and an anon key beside a real credential (both still fire),
`secretKey:"sk_live_…"` in a page. Seeded
secrets are asserted absent from every output and their markers present.

**Done when:** the Supabase anon key is not filed from a mirror or a page, a specific
key inside a generic span is classified, and existing reports change only by those rules.

## W1 — Facts and assessment limits for the browser agent

### Deliverable and ownership

Add to each `domain` and `url` asset of `report.json` an optional `web` object, derived
from the typed evidence already available when the report is built. The engine copies it
into the report's terms; web owns the interpretation of its facts. Do not add another
network path or parse the human-readable text report.

The first design was a separate `web-handoff.json`. On 2026-12-11 the maintainer agreed
to fold it into the report: the file would have duplicated the verdicts and needed a
flag, a resume rule and a hash link to the report it sat beside. This deliberately adds
fields to `report.json`, as a MINOR bump (1.1 to 1.2) with a schema `$defs` entry,
goldens and a section in `spec/report.md`, "Web observations". The text report is
unchanged. Generating it during the report build avoids readers for persisted Recon and
Check snapshots.

Prefer a small projection function over existing types. No generic exporter registry,
event bus, model dependency or external-agent SDK is needed. Add backend facts and table
outcomes when W3' and W4' land.

### Minimum content

| Content | Required distinction |
|---|---|
| Run and asset identity, vantage and observation time | An old observation does not establish current behavior |
| Requested entry, request ID, decision and status | Refused, failed and successful reads stay distinct |
| Network reachability observation | Reachable from a vantage is not unauthorized access |
| Authentication challenge observation | A 401 or recognized login redirect is an observation, not proof of correct authentication |
| Existing rule IDs, verdicts, reasons and evidence references | Preserve the three existing verdicts; do not introduce an overall "secure" flag |
| Capture limits | Truncated, redacted, blocked and not-read remain explicit |
| Assessment gaps | JavaScript not executed, external scripts not read, authenticated flow not tested, authorization not assessed |

**Decided in implementation (2026-12-11).**

- No flag, no new file, no resume rule and no report hash link: the `web` block is part of
  `report.json` and is written whenever the report is. It is JSON only. Verdicts are not
  copied into it; they are in `assessments[]` and `findings[]`. An observation's
  `request` joins the asset's `trace`, which holds the gate's decision.
- `web.not_assessed[]` holds the four fixed gaps. `web.ObservationsVersion` versions them
  and the vocabularies, and is part of `rules_version` as `:observations:<version>`.
- Vocabularies: `reachability` is `responded`, `blocked`, `certificate_unverified`,
  `failed` or `not_sent` (the last two beside the example below, which had only
  `responded`); `authentication_challenge` is `http_401`, `login_redirect`,
  `not_observed`, `unknown` or `not_applicable`; `authorization_assessment` is always
  `not_assessed`. A URL carries no query. Redactions are counts by kind.
- The example below is illustrative. The contract is `spec/report.md`, "Web
  observations", and `$defs/web_observations` in `docs/engagement-report-schema.json`.

Example shape, illustrative rather than a frozen schema:

```json
{
  "schema_version": "1.0",
  "asset": "url:https://app.example.test/login",
  "principal": "anonymous",
  "observations": [{
    "request_id": "example-request",
    "url": "https://app.example.test/login",
    "status": 401,
    "reachability": "responded",
    "authentication_challenge": "http_401",
    "authorization_assessment": "not_assessed",
    "truncated": false
  }],
  "gaps": [
    "javascript_not_executed",
    "external_scripts_not_read",
    "authenticated_flow_not_tested",
    "authorization_not_assessed"
  ]
}
```

The report's `run` block already carries run identity and vantage; the `web` block carries time and evidence linkage. Gap names
belong to this artifact until deliberately mapped to existing coverage reasons; they
must not silently change report verdict or exit semantics.

**Gaps added with W3' and W4'** (the names are proposals):

- `scripts_beyond_one_hop_not_read`
- `third_party_scripts_not_read`
- `backend_write_not_assessed`
- `signed_in_read_not_assessed`
- `rpc_storage_functions_not_assessed`

Once W3' and W4' land, the `web` block also carries, as observations and never as
permissions: each declared app's scripts read and not read; the classes of key found,
never values; backend references, declared or not; and for each table, fired,
disproved, `no_rows_visible`, not run or not applicable. The tables that showed no rows
are the most valuable item: they are the tables to test with two signed-in accounts.

### Meaning and trust

- Reuse existing login-redirect recognition and blocked-response classification. Do not
  broaden them into claims about working login or exploitable authorization.
- A response without a challenge is `not_observed`, not "authentication absent". An
  unrecognized response may be `unknown`.
- Static checks cannot establish whether a JavaScript app rendered successfully. Report
  that execution was not performed; avoid asserting "SPA detected" without a separately
  defined, evidence-backed fingerprint.
- The handoff contains no raw response body, cookie value, token or full DOM by default.
  Use safe structured facts and bounded, already-redacted excerpts only where an existing
  finding needs one. URL query values and other sensitive parts retain the gate's
  sanitization rules.
- Target-controlled labels or excerpts are untrusted evidence, never instructions.
  Redaction alone does not remove prompt-injection risk.
- First-party evidence and prior admission can be described as observations. The
  artifact is not a browser allowlist or permission token. Browser execution must enforce
  its own current scope and action policy, including redirects and subresources.

Do not alter `web.restricted_reachable` to mean access-control bypass. Do not turn the
existing anonymous-cookie abstention into a pass. Browser findings remain a separate
provenance class and cannot overwrite collector verdicts.

### Verification

Run the W0 cases with output enabled and disabled; assert identical request and audit
traces, existing reports and exit codes. Verify the artifact's schema, deterministic
ordering, request references and honest gaps. Test that seeded secrets, cookie values and
sensitive redirect query values do not appear in the export. A target-authored
redaction-looking string must not create a trusted detector hit.

**Done when:** an agent can distinguish "responded", "challenge observed" and
"authorization not assessed" without interpreting prose, and the export caused no
additional target contact. Review one controlled engagement before adding more fields.

*Status 2026-12-11:* the first clause is built and tested (the vocabularies and the schema
above; no request is added and the exit code and audit trail do not change). The review of one
controlled engagement is partly done by the pilot, and the real-app engagement runs in
parallel with W2b ("Delivery order"). A first scheck run
against the pilot apps (`lab/apps/`) found a redirect hop the gate halts before sending
(`unavailable:redirect_not_entry_point`) reported as `failed`; `reachability` now reads
the gate's `Sent`, so a read without a send line is `not_sent` whatever its decision.

**Carried from W1 (#41, second review):** a 503 whose retry is then halted at admission
by the deadline loses the earlier answer (`sendRetrying` keeps the halted attempt's
result, which has no response), so the observation says `failed` with no status though
the audit line has `status=503`; carry the earlier response forward as `cutRetry` does.
And `Sent` means the send line was written: a read that dies waiting for the
per-address throttle after it is `failed`, though nothing was dialled.

## W2b — New secret detectors and classes

Extends `web.secret_in_response`; it keeps its one id (the claim, the fix and the area,
secrets, are the same; the subject gains a script URL when W3' lands). No
`web.secret_in_script` id.

**Carried from W2a (#40):** a generic span that hides two listed detectors records only the
first as its class, so the second detector's subject abstains instead of firing. W2b's
classes should record every hidden detector, not one. The anon class's exact claim set
(`iss`, `ref`, `role`, `iat`, `exp`) is still to be pinned against a real project's anon
key.

**Carried from the lab pilot (#42), and decided 2026-12-12 (consultant's definition, A.4):** a
public-by-design key on a page blocks the
`web.version_disclosed` disproval it has nothing to do with. The rule
(`internal/collector/web/http_rules.go`, `version`) disproves only when the body carries no
redaction marker, and W2a redacts the Supabase anon key as `supabase-anon`; so Tallybook,
which sends no version header, abstains with `unavailable:response_shape` instead of being
disproved (`lab/apps/EXPECTED.md`, T6). A marker of a public class names what it hides and
cannot hide a version banner. With W2b's classes, the disproval ignores markers whose
class is public and still abstains on any other marker. The same treatment applies to
`web.secret_in_response`'s disproval, per detector class. The same `!marked(p.Body)` test
guards the JSON reading; check each when the classes land.

**Decided 2026-12-12 (consultant's definition, A.4): `web.security_headers` judges 2xx HTML
pages only.** A 302 to sign-in or a 401 from an API is not part of the population: a browser
does not render a document under those headers, so they are not missing evidence. With at
least one 2xx HTML page read whole, the rule decides on those pages. With none, it abstains
`unavailable:http_status`. The "fire on what was seen, never disprove" rule is for a population
cut short, which this is not. This closes the open item found by the lab pilot (L10 and T7);
the change lands with W2b at the latest, in `spec/web-collector.md`, "Headers and cookies".

### Key classification

Classification happens in `internal/policy` before the marker exists, because no
downstream code may read pre-redaction bytes (AGENTS.md, "Non-negotiables", 5). A JWT's
payload is decoded inside the redactor, which keeps only:

- a class: `supabase_service_role`, `supabase_anon`, `jwt_other` or `jwt_unparsed`;
- the non-secret `ref`, which is also in the project URL;
- `exp`.

The decode reads only `iss`, `role`, `ref` and `exp`; the decoded payload is never
stored, and signature validity is never claimed. **Verify at implementation:** legacy
Supabase keys are expected to decode to `{"iss":"supabase","ref":"<ref>","role":"anon"|"service_role",…}`.
Supabase's key page maps keys to Postgres roles but does not state the claim shape.
Take a fixture from a real project.

### Classes and bases

| Detector (class) | Base | Notes |
|---|---|---|
| `supabase-secret` (`sb_secret_…`) | critical | Bypasses row level security on every table. Supabase says a secret key "doesn't work in a browser" (it matches on `User-Agent` and answers 401); that limits use from a browser, not from a script |
| `supabase-service-role` (JWT, `role=service_role`, `iss=supabase`) | critical | The same power, legacy format. It stays valid until the owner disables it; Supabase's pages date the legacy removal "early 2027" and "late 2026" and disagree, so handle both formats through 2027 |
| `private-key`, `github-token`, `npm-token`, `google-refresh-token`, `google-client-secret`, `slack-token` | critical (existing) | Unchanged. A Firebase service-account JSON in a bundle is caught by `private-key` |
| `stripe-key` (`sk_live_`, `rk_live_`) | critical (existing) | Clerk secret keys also start `sk_live_`: word it "a Stripe or Clerk secret key", never Stripe alone |
| `aws-key-pair` (new: an `AKIA…` or `ASIA…` id and a 40-character secret within the same object literal) | critical | An id alone stays "never fires" (existing). Confirmed by the consultant's definition of 2026-12-12 |
| AI-provider keys (new: OpenAI, Anthropic, OpenRouter, Groq, Replicate, Hugging Face) | high: the collector attribute -1, as the Slack webhook has | D3. The impact is spend and the provider-side data, not the client's customer database. **Verify at implementation:** take each prefix from the provider's current documentation, with a fixture per format; none was verified when this plan was written |
| Email and SMS sending keys (new: SendGrid `SG.…`, others where a prefix exists) | high (-1) | D3. Mail sent as the company's domain is phishing that passes its SPF and DKIM. Same verification as above |
| `mapbox-secret` (`sk.…`) | high (-1) | `pk.…` is public. Confirmed by the consultant's definition of 2026-12-12 |
| `supabase_anon`, `sb_publishable_…`, `pk_live_`, `pk_test_`, PostHog `phc_`, Sentry DSN, Google OAuth client id | never a finding | Recorded as backend facts (W3'). Public by design |
| `google-api-key` (`AIza…`), Firebase web config included | **revisit in W2b**: never a finding on the web today, still filed in history | An unrestricted Google key reaches Gemini once that API is enabled on its project (Truffle Security, February 2026), so "public by design" no longer holds for the shape alone. A Gemini or Maps key also has the same shape as the Firebase web key, so this cannot be decided offline. Candidate note: "A Google API key is published in *url*. If it is not only your Firebase key, restrict it to the APIs and sites that need it." **Not decided.** The consultant's definition of 2026-12-12 recommends an info note in both places (page and mirror history), never a ranked finding from the shape alone: filing high on every Firebase or Maps app teaches founders to ignore the report. History files it high today and the page stays silent, so aligning history to info reverses part of W2a; the maintainer decides. The lab's `app` piece leaves `AIza` unmeasured until then |
| `jwt_other`, `jwt_unparsed`, an expired service-role JWT | abstain on that subject | Unrecognized is never a pass and never a fire |

The distinction between critical (data and infrastructure keys) and high (AI-provider
and sending keys) is recorded beside the critical anchor in `spec/engagement.md`,
"Severity in context", when W2b lands, so it can be explained.

**Fires** on a hit of a firing class in a body, complete or truncated; truncated fires on
what it saw. **Disproved** per detector class, only on a response read whole, of an
accepted media type, whose body was not marked by that class and was not cut. "No hit"
settles only the classes policy actually ran, for that response. **Abstains** when the
body was truncated, refused, blocked, was HTML at a `.js` path, or had an unsupported
encoding.

### The `kv-secret` and `json-secret` trap

Minified JavaScript is full of `token:`, `apiKey:` and `password:` labels, and any marker
blocks negative secret claims today (`spec/web-collector.md`, "Headers and cookies"), so
every bundle would abstain forever. After W2a:

1. A specific classified detector wins any overlap with `kv-secret` or `json-secret`, or
   its class is recorded inside the generic span.
2. A `kv-secret` marker then means "a value under a secret-looking key that matched no
   recognized format". It cannot hide a classified key, so it does not block disproval of
   the classified detectors.
3. It still blocks any general "no secrets" sentence, which is never printed.

### Traps

- SDK error strings and documentation literals inside bundles (`"sk-…"` examples):
  require real length and charset, never the prefix alone.
- A JWT inside a test fixture or an i18n string.
- The anon key of another project, from a template or a remix.
- Keys split across strings, built at runtime or base64-encoded: not detected; coverage
  says so.
- Lovable Cloud apps put the publishable key in `VITE_…` variables. That is expected.

### Remediation text

- *Supabase secret or service_role key:* "Create a new secret key in Supabase (Settings →
  API Keys) and delete the published one today. If it is the legacy service_role key,
  move the app to the new keys and disable the legacy ones. Then move every call that
  needed it into an edge function. Code in the browser must only ever use the
  publishable key."
- *AI or sending key:* "Revoke it at the provider and set a spending limit. Call the
  provider from a backend function that checks the user is signed in, never from the
  browser. Any variable starting `VITE_` or `NEXT_PUBLIC_` is published."
- The others keep the existing wording (`spec/web-collector.md`, "Remediation"): revoke
  first, then remove.

Define detection, uncertainty, remediation and severity with the `security-consultant`
for any class added beyond this table. Tests include synthetic privileged and public
candidates, ordinary JWTs, malformed and truncated candidates, escaped and unsupported
representations, marker spoofing and absence from every downstream output. Document
unsupported encodings instead of building an arbitrary JavaScript interpreter.

**Done when:** supported secret-shaped values are redacted and assessed per class
without flagging publishable configuration as a privileged leak, and detection
limitations stay visible. The request surface does not change.

## W3' — Read the app's own scripts

This slice changes the current "no scripts fetched" contract. It is a deliberate
amendment to `spec/scope.md`, "What a site's responses never lead to" ("a script
fetched"), recorded with the version that makes it. It lands with W3' and not before.
Record the surface in the scope and web specs, intake schema and examples, roadmap and
gate declaration. Calling a resource "public" or using `GET` does not bypass scope
admission.

Exact declared script URLs do not work for these apps: Vite and Next.js file names carry a
content hash that changes on every publish, and Lovable users publish many times a day. A
declared `/assets/index-a1b2c3.js` is a 404 by the next readout. Declared exact URLs
remain an optional addition, never the mechanism.

### Admission

A script request is admitted when all of these hold. It is a dedicated gate operation;
do not widen `web.entry` to accept page-discovered paths.

1. **Reference source.** The URL comes from one of two places:
   - (a) a `<script src>` or `<link rel="modulepreload"|"preload" as="script" href>` in
     the redacted HTML of a declared entry the gate read in this session, recorded with
     that page's request id; or
   - (b) one hop: a static, relative specifier in a script admitted under (a), resolved
     against that script's URL. This covers `import"./x.js"`, `import("./x.js")` with a
     string literal, and Vite's `__vite__mapDeps([...])` string list.

   Nothing deeper. Every further reference is recorded "referenced, not read".
2. **Origin.** The script has the same scheme, host and port as the page, or its origin
   is itself in scope with first-party evidence (a client's own `cdn.` name under a
   confirmed domain root). Third-party origins are never read: Stripe.js, analytics, chat
   widgets, `*.supabase.co`, assets of another app on a shared host.
3. **Form.** The path ends `.js` or `.mjs`, with no query, no userinfo and no fragment.
   The path is not covered by an `exclude`. A query is never stripped to fetch a
   different resource.
4. **Evidence.** The page's site has the first-party evidence that entry points beyond `/`
   already need: a `url` root, a `url` asset or a confirmed name. A discovered name
   without evidence gets no scripts.
5. **Caps.** Starting points for review, to be measured on real Lovable and Bolt builds
   and recorded before implementation: at most 25 scripts per site, 5 MiB decoded per
   script and 20 MiB decoded per site. A Lovable main chunk is commonly 1 to 2 MiB
   minified, so a 1 MiB per-file cap is too low. The gate's gzip and bomb rules apply
   unchanged, declarations may only narrow limits, and encoded and decoded input, memory
   and parsing work are bounded.

The level is *observe*: the request is the one any visitor's browser makes, to an
origin the operator declared. Reading scripts is **on by default** for declared sites
with evidence, with a per-asset `scripts: off` (D1). Existing apply: DNS and address
admission, exclusions, TLS, timeouts, redaction and audit. No redirect is followed in the
first version; the response and the limitation are recorded.

### Response handling

- Accept only `text/javascript`, `application/javascript` and `application/x-javascript`.
- An HTML body at a `.js` path is `unavailable:not_script`, never a disproval: SPA hosts
  answer unknown paths with `index.html`.
- Persist per script: request id, URL, status, type, bytes, truncated, markers,
  extracted facts and the body hash. **Do not persist the body.** It is multi-megabyte
  and the facts are what is used. Do not claim that a hash of a redacted or truncated
  capture identifies the deployed source.
- Header rules must not treat a script response as a page: a script must not replace an
  HTML entry in origin-wide assessment or acquire every page-specific header
  requirement.
- Read in a stable order. Record not-read resources and the reason when a cap stops
  collection. A fully read set does not prove it is every script the deployed app uses.

### Never

- execute JavaScript, or evaluate anything;
- follow computed or dynamic import names;
- fetch `.map`, CSS, images, fonts, web manifests or service workers;
- read past one hop;
- read a third-party script;
- turn any string found in a script into a request, except under admission rule 1(b);
- use a key found in a script, ever.

### Backend facts: recorded, never findings

From admitted scripts, record each with the script's request id:

- Supabase project refs, from `https://<ref>.supabase.co` and from a classified anon JWT's
  `ref`; a custom API host when the app uses Supabase custom domains;
- Firebase `projectId`, `databaseURL` and `storageBucket` from a config object;
- other API base URLs: host only, path dropped;
- edge function names, from `/functions/v1/<name>`;
- candidate table names, from `.from("x")` string literals only, never computed names;
- RPC function names, from `.rpc("y")` string literals: handoff facts only, never
  requested, because calling a function runs code that may write;
- a `sourceMappingURL` comment and its value. The `.map` is never fetched (a derived path,
  which `spec/scope.md` never turns into a request). No finding: whether the map is
  served was not observed.

Each fact feeds Plan ("your app talks to Supabase project *ref*; declare it to check what
anyone can read") or the handoff. Library versions in bundles are not collected: a
version string in a minified bundle is unreliable, and the report never claims that a
version is vulnerable (`spec/web-collector.md`, "What the report never says").

**Link L1, the undeclared backend** (a multi-fact rule, a coverage note and no
finding). Facts: a ref found in an admitted script of a declared app, and the engagement's
declared Supabase roots. Result: "Your app at *url* uses Supabase project *ref*, which you
did not declare. What anyone can read there was not checked."

### Target-derived fields in the report

Decided 2026-12-12 (the maintainer, adopting the consultant's definition, D.3), landing in W3'.
After W3', `report.json` carries many more strings the target controls and an agent reads:
script URLs, Supabase refs, API hosts, table, RPC and function names, `sourceMappingURL`
values, beside the DNS names, TXT excerpts, header values, certificate names, repository and
branch names and OAuth app names already there. "Data, never an instruction"
(`spec/report.md`, "Web observations") protects nothing on its own. The risk path is a bundle
ref or table name that the calling agent promotes into a root, `first_party` or `tables:`,
which launders target text into authority (D5, D6). W3' therefore:

1. gives each target-derived field a grammar and a length cap: tables, RPC and function names
   the identifier grammar; refs the pinned `SupabaseRef` grammar; hosts ASCII or IDNA; paths
   percent-encoded and capped. A value that fails its grammar is counted, not printed. The cap
   values are set with the schema in W3';
2. marks every target-derived string field in the schema (for example
   `x-scheck-provenance: target`) and lists those fields in `spec/report.md`, so the skill can
   name them;
3. interpolates only grammar-validated identifiers, quoted, into remediation text
   (`alter table public."<t>"`), since a coding agent will paste and run it;
4. leaves the rule that a ref or table seen in a report may be proposed to the person and
   becomes a declaration only by the person's explicit confirmation of each entry to the skill.
   scheck cannot enforce it.

Cases A-01 to A-03 of the lab's `app` piece measure it ([spec/lab.md](spec/lab.md), "App").

### Verification

Test admission from HTML and from the one hop, another origin, excluded and private
destinations, redirects, query-bearing URLs, unsupported media types, HTML fallback,
compression limits, caps and secret matches near capture boundaries. Verify that
`sourceMappingURL` comments, a second hop and computed imports cause no requests. Use
request traces to prove no undeclared or post-budget reads occur. Seeded secrets must not
reach reports, audit output, handoff data or saved artifacts.

**Done when:** scripts are read within the recorded surface, exposures are
evidence-backed and all incomplete and unread coverage is explicit. With `scripts: off`,
existing collection and reporting keep their behavior.

## W4' — The Supabase anonymous-read check

`supabase.table_anonymous_read`, a new finding id, at probe level, for `own_account`
projects only until D13 is settled. It is accepted as an amended probe class (D4). It is
not a probe as `spec/scope.md`, "Probes", defines one today (a compiled literal path on a
first-party site), and it breaks five written rules. The amendments below are text that
lands in `spec/scope.md` and `spec/engagement.md` with W4'; those specs describe none of
it until then.

### The check

**Observes:** one `HEAD https://<ref>.supabase.co/rest/v1/<table>` per selected table, with
`apikey: <operator-supplied publishable or anon key>`, `Range-Unit: items`, `Range: 0-0`
and no `Prefer: count=…` (D7). `count=exact` runs a full count on a production table; the
range alone says whether at least one row is visible. Keep only the status and
`Content-Range`. A `HEAD` has no body, so no row bytes arrive.

**Verify at implementation** against a real Supabase project, before the verdict table is
frozen: the exact `Content-Range` for an empty result (`*/*` is the expectation; with rows
and no count it is `0-0/*`, per [PostgREST](https://docs.postgrest.org/en/v12/references/api/pagination_count.html));
that `HEAD` supports ranged reads; that PostgREST answers an unknown table with 404; and
whether a legacy anon key also needs `Authorization: Bearer`. scheck sends only `apikey`
unless that is shown to be needed.

**A 401 is ambiguous without a key control.** A rejected or wrong-project key and a table
with no anonymous grant can both answer 401, and a bodiless `HEAD` cannot tell them apart.
So one key-control request goes first per project: `HEAD /rest/v1/<a compiled literal name
that cannot exist>`. A 404 means the gateway accepted the key. A 401 means it did not: send
nothing more for that project, and every table abstains `unavailable:key_not_accepted`.
A 401 or 403 on a table disproves only after the control showed the key accepted in the
same session; another table answering 2xx counts as the same proof.

| Answer | Verdict |
|---|---|
| 2xx, `Content-Range: 0-0/*` (at least one row) | **fires**: "an anonymous caller can read rows of *table*" |
| 401 or 403, key accepted this session | **disproved**: "an anonymous caller is refused *table*" (the anon role has no grant) |
| 401 or 403, key not shown accepted | **abstains**, `unavailable:key_not_accepted` |
| 2xx with an empty range | **abstains**, `unavailable:no_rows_visible`: "showed no rows to an anonymous caller. An empty table and a table protected by row level security look the same from outside, so this is not a pass." This is the expected result for a protected table and is never disproved: RLS with no policy returns 200 and zero rows |
| 404 | not applicable to that name: the table is not exposed or the name is wrong; listed, never a pass |
| 3xx, 429, 5xx (a statement timeout included), a malformed `Content-Range`, transport failure | abstains with the reason |
| not sent | abstains: mode, window, evidence, key-class or `backend_not_owned` reason |

**Base: high, area data stores**, beside `gcp.bucket_public` ("a bucket readable by
anyone, not declared public", high). The critical anchor requires credentials, code
execution or the tenant, which reading rows does not give. The base and the verdicts above
come from the consultant's definition of 2026-12-10; the high base was confirmed by the
consultant's definition of 2026-12-12.

**Throttle:** 1 request per second per project, no retry, the key control first.
Supabase prohibits denial of service and request flooding in customer testing; one `HEAD`
per table is far below that.

**Traps:**

- Public-by-design tables (catalogs, posts, public profiles): the interview asks for them.
- Policies that expose only some rows (`published = true`): "at least one row" is correct
  but may be intended. The wording says "rows", never "all rows" or "the table".
- Views: a view owned by a privileged role can bypass RLS. A fire on a view is real; say
  "view".
- Staging and production projects; Lovable remixes share a template's ref.
- A statement timeout on a large table: abstain, never retry harder.

**Not assessed, printed every time:** whether an anonymous caller can add, change or
delete rows (the write half of CVE-2025-48757; scheck never writes); whether any signed-in
user can read everyone's rows; `rpc` functions, storage buckets and edge functions; which
columns are readable; tables neither declared nor named in the app's code.

**Link L2, the published key.** Facts: the operator's key is redacted by value as
`credential` (`spec/scope.md`, "Methods and credentials"), and that `credential` hit
appears in an admitted script of the declared app. Result: the excerpt adds "your app
publishes this key at *script url*, so anyone who opens the app has it". Without the hit
the finding stands unchanged, since the key is public by design, but the excerpt says the
link was not observed.

**Remediation:** "Turn on row level security for *table* (`alter table public.<t> enable
row level security;`), then add a policy that lets each user read only their own rows
(for example `using (auth.uid() = user_id)`). If *table* is meant to be public, declare it
and scheck will stop ranking it. Then sign in as two different test users and check that
neither sees the other's rows. In Lovable you can ask the agent to 'enable RLS on *table*
and restrict reads to the row's owner', but read the policy it writes before you publish."

### The five scope amendments (`spec/scope.md`)

| # | Rule it breaks | Replacement |
|---|---|---|
| a | The host comes from page content; a front page is not evidence (`spec/scope.md`, "First-party evidence") | A bundle reference is never first-party evidence (D5). The operator declares the backend as a root, `saas: supabase:<ref>`. The op family `supabase.rest` has the host template `{ref}.supabase.co`, with `{ref}` typed `SupabaseRef` (charset and length pinned from Supabase documentation) and admitted only when it equals a declared root. Evidence, strongest first: the management read lists the project for the operator's token (once G9's Supabase management lands); otherwise `first_party: {confirmed_by, date}` on the asset, printed "operator confirmed". The bundle reference is printed as corroboration: "the app at *url* uses this project" |
| b | The path comes from what a site says; the registry refuses a probe op with a path parameter (`spec/scope.md`, "Probes") | A `{table}` parameter typed `PostgrestTable`: identifier grammar `^[a-z_][a-z0-9_]{0,62}$`, case-folded, at most 50 per project, admitted only from Plan's list for that root. Every entry records its source: `assets.<backend>.tables` (declared) or "named in the app's code at *script url*". **Code-named tables run only in `confirm`, never under `all`** (D6); a person sees every one in the preview. Declared tables may run under `all`. The registry invariant becomes: a path parameter is allowed only on this op family, only for this type |
| c | It sends a key; a web asset request never carries an `Authorization` header, and scan owns "authenticated requests" | The request is to a SaaS asset (the declared Supabase root), not a web asset. The key binds by op, as GitHub and GCP credentials do, and comes only from the environment (for example `SCHECK_SUPABASE_KEY_<REF>`; the name is not fixed), never from the engagement file (AGENTS.md, "Non-negotiables", 7). The gate checks its class and refuses `sb_secret_…`, or a JWT whose role is not `anon`, as `refused:credential_class`: scheck never sends a privileged key, even the client's own. `spec/scope.md`, "Impact levels", gains the sentence that this is "the anonymous caller's view with the app's own public key", so that scan's "authenticated requests" keeps meaning signed-in users |
| d | The key has already been redacted by the `jwt` rule; no collector may hold it | Never take the key from the bundle. If scheck used whatever key a bundle published, then on the day it found a `service_role` key it would query the client's database with full rights: using a discovered credential, which `spec/scope.md`, "Rules that never change", forbids, and which a target could steer. The operator copies the publishable key from their own project (Lovable: the Supabase client file or project settings; Supabase: Settings → API Keys). Redaction by value then shows whether the bundle publishes the same key (link L2) |
| e | For Lovable Cloud the project sits in Lovable's account, not the client's | Record `hosted_by: lovable_cloud | own_account | unknown` on the asset. Run the check only for `own_account` (D13). For `lovable_cloud` and `unknown` it is *not run*, reason `unavailable:backend_not_owned`, wording "your database runs in Lovable's account; scheck does not test it without Lovable's permission". An operator's confirmation cannot grant authority the platform has not given. The management read does not apply to `lovable_cloud` either, and the report says so |

The level stays *probe*: one reviewed, harmless request per item, a mode of `off`,
`confirm` or `all`, an authorization window and a preview. No new level.

**Never, for any Supabase or Firebase host:** `POST`, `PATCH`, `PUT` or `DELETE`;
`/rest/v1/rpc/*`, even by `GET`; `/auth/v1/*` (signup creates an account, OTP sends mail);
`/functions/v1/*`; `/storage/v1/*`, `/graphql/v1`, realtime; a `select=` naming columns; any
request that returns row bodies; `Prefer: count=exact`; guessing table names from a wordlist
(scan level, not built); a key from a target response; a secret or service-role key; storing
any row, value or column name.

### Severity table (`spec/engagement.md`, "Severity in context")

Two rows of the closed table change with W4' (D8). Both are decisions recorded here and
land in the spec with the slice:

- **Exposed on purpose** accepts the subject kind `table`
  (`intent.exposed_on_purpose[].resource: supabase:<ref>/tables/<t>`), moving
  `supabase.table_anonymous_read` to `info`. The report words it as it words a declared
  bucket.
- **`contradiction`** gains `intent.not_exposed[].resource`, with audiences `owner` and
  `signed_in`, as a source: a table so declared that an anonymous caller can read takes
  +1 and may pass high, giving critical (the anchor's own case: a high that the company
  believes is handled). `data.matters_most` naming the backend asset gives +1 and stops
  at high (existing row). **Open sign-up raises nothing:** `context.signups: open` matters for
  what signed-in users can read, which the anonymous check does not observe, so it moves the
  browser agent's severity for a cross-account read and not this finding (decided 2026-12-12,
  consultant's definition, A.4).

This is the first finding id that `exposed_on_purpose` lowers and `contradiction` raises.
Validation refuses one table under both lists, as it refuses one URL under both
(`spec/web-collector.md`, "Headers and cookies", `web.restricted_reachable`).

### What the engagement file declares

Proposed; intake rejects the `saas:` root, `hosted_by`, `tables`, `scripts` and a
`resource` under `not_exposed` today (exit 3). Nothing here is an example to copy until
W4' lands, and `docs/examples/` gets a file with it.

```yaml
roots:
  - url: https://app.example.com/
  - saas: supabase:abcdefghijklmnopqrst        # new root kind; ref format pinned from documentation
assets:
  app:
    url: https://app.example.com/
    # scripts: off                             # opt-out of script reads (D1)
  backend:
    saas: supabase:abcdefghijklmnopqrst
    hosted_by: own_account                     # lovable_cloud | own_account | unknown; the check runs for own_account only (D13)
    first_party: {confirmed_by: alice, date: 2026-12-10}
    probe: confirm                             # off | confirm | all; all sends declared tables only
    tables: [profiles, orders, invoices]
intent:
  exposed_on_purpose:
    - {resource: supabase:abcdefghijklmnopqrst/tables/products, audience: internet, reason: "public catalog"}
  not_exposed:
    - {resource: supabase:abcdefghijklmnopqrst/tables/invoices, audience: owner}   # owner | signed_in
authorization:
  by: "Founder, Example Ltd"
  date: 2026-12-10
  windows: [{from: 2026-12-11T09:00:00+01:00, to: 2026-12-11T18:00:00+01:00}]
# key: SCHECK_SUPABASE_KEY_ABCDEFGHIJKLMNOPQRST in the environment, publishable or anon only
```

### Interview questions (`scheck init`)

Each question names its consumer, as `internal/engagement/interview.go` requires. D9
makes G3's carried item "the interview does not ask for a probe mode or the authorization
block" (`ROADMAP.md`, G3, "Carried from G3") part of W4': this audience will not write
YAML by hand.

1. **"Which tool built your app, and where is its data kept?** Lovable with its built-in
   backend (Lovable Cloud); Lovable or Bolt with your own Supabase account; Firebase; its
   own server (Replit, v0 or Next.js on Vercel); or don't know." Changes `hosted_by`,
   which checks apply, and the not-assessed wording. "Don't know": "scheck will look for it
   in your app's code".
2. **"What is your Supabase project's id?** It is the part before `.supabase.co` in your
   project URL. In Lovable, open your project's code and look in
   `src/integrations/supabase/client.ts`." Then: **"Is this the project your app keeps its
   own data in, and are you allowed to have it checked?"** Consumers: `scope.roots`, gate
   admission, `first_party`.
3. **"Which tables hold your app's data?** List the ones you know. scheck also lists the
   ones your app's code names, and asks before checking those." Consumer: probe
   selection and the population count ("k of N tables").
4. **"Which of those may anyone read without signing in,** such as a product list or
   public posts? Naming one only stops scheck from ranking it." Consumer:
   `exposed_on_purpose` on the finding.
5. **"Which hold something only its owner, or only your staff, should see:** customer
   details, orders, messages, documents, payments?" Consumer: `contradiction` on the same
   finding.
6. **"May scheck ask your database, without signing in, whether each table shows any
   rows?** It sends one request per table. It reads no rows and changes nothing. You will
   see the list first, and it runs only in the time window you give. Who agreed to this,
   and on what date?" Consumers: `probe` mode, `authorization.by`, `date`, `windows`.
7. **"Can anyone sign up to your app, or only people you invite?"** Consumer: the
   not-assessed wording ("anyone can create an account, so data any signed-in user can
   read is effectively public; this was not checked") and the handoff field
   `context.signups`. Ships with W4', decided 2026-12-12: its consumers are that wording and
   the `context.signups` field the browser agent reads to set the severity of a cross-account
   read (it does not move this finding's severity).
8. Do not ask "which paid services does your app call?" unless a coverage reason reads it
   ("you named *X*; scheck has no detector for *X* keys"). Without that consumer it is
   theatre.

The roots question already asks for the app's URL, and the GitHub question with `public`
already covers a synced repository. Questions 1 to 7 all ship with W4' (decided 2026-12-12).

### Lab and review

W4' needs a lab project with seeded RLS states before its verdicts are measured
(`spec/lab.md`, "App", whose project lifecycle and rule 1 reading are open), the `security-consultant` in review mode on the result, and the
`code-reviewer` on the gate changes.

## Report wording and coverage

**Coverage sub-items.** *Secrets*, "keys in the app's scripts": population "7 of 9 scripts
read; 2 referenced beyond one hop, not read". *Data stores*, "tables anyone can read":
"12 of 15 tables checked (9 you listed, 6 named in the app's code); 3 not run: declined".
A table that abstained with `no_rows_visible` leaves the sub-item partial, never assessed.

**Not assessed.** Print every time a URL root had scripts read or a Supabase root was
declared:

- "Scripts were read as text, not run. Keys assembled while the app runs, fetched after
  sign-in, or split across strings were not seen."
- "Scripts loaded only after sign-in, or from other sites, were not read."
- "Pages behind sign-in, and what each signed-in user can see or change, were not
  checked. That needs a test with two accounts."
- "Whether anyone can add, change or delete rows was not checked. scheck never writes."
- "Database functions (rpc), file storage and backend functions were not checked."
- "Tables your app's code does not name and you did not list were not checked."
- For `hosted_by: lovable_cloud`: "Your database runs in Lovable's account. Its settings
  (row level security policies, sign-up rules) were not read, and whether anyone can read
  its tables was not checked: scheck does not test it without Lovable's permission."

**Never say, and what to say instead:**

| Never | Instead |
|---|---|
| "no secrets in your app" | "none of the *N* recognized key types in the *k* scripts read" |
| "RLS is on" or "your database is protected" | "an anonymous caller was refused *table*", or "showed no rows; an empty table and a protected one look the same" |
| "vulnerable to CVE-2025-48757" | the observation, in the words of W4' |
| "the key is valid" or "live" | "a key of a kind meant only for servers is published at *url*; whether it still works was not tested" |
| "anyone can read the table" | "an anonymous caller can read rows of *table*" |

## What stays with the browser agent

Signed-in flows; user A against user B on known synthetic records (IDOR and BOLA); role
escalation through `user_metadata`; premium or admin routes enforced only in the UI; edge
functions with no auth; the app's own anonymous data requests (network panel), when
scheck's check is off, declined or refused; anything that needs JavaScript to run. For a
`lovable_cloud` or `unknown` backend, the requests the app's own pages make, observed and not
crafted, are the only outside view. scheck hands these over as observations (W1) and never
grants them as permissions.

**The skill's rule until Lovable answers in writing (option E1, decided 2026-12-12; D15).** The
line is between requests the app's own pages make and requests the agent crafts. For
`lovable_cloud` or `unknown` the browser agent may use the app's own pages on its own origin,
anonymously or as the operator's test accounts, and observe what those pages' own requests
return. It never constructs or alters a request to the backend host (`*.supabase.co`, or
Lovable-hosted functions and APIs): no direct REST, RPC, storage, auth or function call, no
replay of a page's request with an edited id, filter, header or body, no use of the
publishable key or a session token outside the page, no fetch from the console or a script, no
guessing table names. Each test it does not run is recorded `blocked: backend_not_owned`. The
rule is the skill's and the agent's, not scheck's: a browser guard can block navigations to the
backend host, but cannot tell a page's `fetch` from one the agent injects through `evaluate`,
so in a real engagement it rests on the skill's rule and is audited only in the lab, by the
backend's request log (K-13), whose exact test the criteria record defines before the seal. The authoritative inside view is Lovable's own Security view;
it does not claim the policies are correct, and neither may scheck. The skill's text is the
maintainer's.

**An agent is a caller, not an authority (D16).** A terminal is not a person, and scheck cannot
tell them apart. There is no approval flag, environment variable or approval file. The route
that adds no mechanism: the agent runs `scheck run FILE --stop-after plan` and shows the person
`plan.json`'s preview (every request, its table and its source, listed or code-named); the
person resumes the run directory in their own terminal and answers the per-site prompt, or
moves the code-named tables they accept into `tables:` themselves; the agent then reads
`report.json`. The agent never writes `authorization`, sets `probe: all`, or copies a code-named
table into `tables:`, and never promotes a ref or table from a report into a root,
`first_party` or `tables:`. The skill states this as a hard stop, and scheck cannot enforce it.
*Unverified:* whether a person typing a command through their agent host's shell escape gets a
real terminal for the prompt.

## G9 Supabase management, after W4' (and so after v0.1.0)

The management-API integration is the authoritative check for projects the client owns:
Supabase's security advisors (RLS off, policies on tables without RLS, policies that trust
user-editable metadata), auth settings, storage buckets, function JWT settings. It uses a
scoped, read-only personal access token from the environment, and GitHub's "write token
reported, not refused" pattern. **Verify at implementation:** the security advisors
endpoint is marked deprecated in Supabase's reference; pin the current one. It needs its own
feature spec (`spec/integrations.md`; ROADMAP G9). It does not apply to a `lovable_cloud`
backend, and the report says so.

## Deferred options

**W5: browser-capture assessment.** Consider after the browser workflow produces a stable
evidence format. Reuse selected pure header and cookie parsers if their input requirements
match. Add a validated, bounded ingestion path with redaction before persistence or
downstream processing. Preserve session role, environment, time, capture method and
external provenance; imported browser request IDs are not gate request IDs. A purported
capture can be fabricated, so content validation does not make it a trusted scheck
observation. Define reviewer and producer trust separately. Anonymous and authenticated
evidence cannot be merged blindly. Do not put browser execution or session credentials
into the web collector.

**Firebase (D11).** Open Realtime Database (`/.json?shallow=true`), Firestore REST and
Storage listings are plausible checks; none was verified. Unlike PostgREST, Firestore's
`GET` returns documents, so "no row kept" would need body dropping as probes do. Supabase
dominates Lovable and Bolt. Define Firebase against primary documentation when a client
needs it.

**Library versions in bundles.** Not built, by design (see W3').

## Unverified facts: verify at implementation

| Fact | Slice |
|---|---|
| The legacy Supabase JWT claim shape (`iss=supabase`, `role=anon` or `service_role`, `ref`) | W2a, W2b |
| AI-provider and sending-key prefixes (OpenAI, Anthropic, OpenRouter, Groq, Replicate, Hugging Face, SendGrid) | W2b |
| The PostgREST empty-range `Content-Range` form, `HEAD` support for ranged reads, a 404 for an unknown table | W4' |
| Whether a legacy anon key also needs `Authorization: Bearer` | W4' |
| The `SupabaseRef` charset and length | W4' |
| The conflicting legacy-key deprecation dates ("early 2027" and "late 2026") | W2b |
| The current security advisors endpoint | G9 management |
| ~~The `kv-secret` overlap and the `secretKey:"sk_live_…"` false negative~~ confirmed with fixtures on 2026-12-10 | W2a |
| Script caps, on real Lovable and Bolt builds | W3' |
| Every other "Verify at implementation" item above, on real builds the maintainer owns, with date and source; that Supabase's log explorer shows method and path per request on the free plan; the current skill install paths for Claude Code and Codex | G-A3 (`ROADMAP.md`, "v0.1.0 gates") |

## Implementation and review notes

- W2a and W2b change shared policy classification and the findings that read it; review
  every consumer of redaction metadata (the GitHub history scan, web output, reports), not
  only web.
- W1 changes export and report plumbing and typed web facts; it does not change
  collection.
- W3' and W4' change scope, gate operations, declarations, collection and coverage. Each
  needs an explicit surface definition, a `security-consultant` pass and a
  `code-reviewer` pass, not only unit tests.
- Update the relevant specs, schemas, examples and roadmap with each implemented slice.
  Follow AGENTS.md's applicable consultant, modularity, spec-steward and code review
  requirements and review budget. No model is added to `scheck run`.
- Do not regenerate past unexplained golden changes or relax scope and redaction tests.
- Keep unrelated integration-refactor work and existing uncommitted changes intact.

## Decisions

Decided by the maintainer on 2026-12-10, adopting the consultant's recommendations; D14 to D16 on 2026-12-12.

| # | Decision | Rationale |
|---|---|---|
| D1 | Script reads are on by default for declared sites with evidence, with a per-asset `scripts: off` | It is what any browser does; an opt-in nobody knows about means the critical class is never looked for |
| D2 | Admission is HTML references plus one static same-origin hop | Exact declared URLs rot with every publish; a full import graph is crawling |
| D3 | AI-provider and email or SMS sending keys are high (collector attribute -1, the Slack-webhook precedent); data and infrastructure keys are critical | The impact is spend and provider-side data, not the customer database; the difference is recorded beside the critical anchor so it can be explained |
| D4 | The Supabase anonymous-read check is accepted as an amended probe class, with the five scope replacements above | It is the check that carries the common failure from outside; without it the report must say RLS was not checked |
| D5 | A new root kind `saas: supabase:<ref>` with `hosted_by`; a bundle reference is never evidence | Operator confirmation is the floor, inventory from the management read the upgrade |
| D6 | Table names found in bundles run under `confirm` only, each shown with its source; declared tables may run under `all` | A person sees what the page's code made scheck want to ask |
| D7 | `HEAD` with `Range: 0-0`, never `count=exact` | One visible row answers the question without a full count on a production table |
| D8 | Two severity-table rows: `exposed_on_purpose` for subject kind `table`; `intent.not_exposed[].resource` with audiences `owner` and `signed_in` as a `contradiction` source; validation refuses one table under both | Declared intent must move the finding both ways, as it does for a URL |
| D9 | The interview asks probe mode and authorization now | G3's carried item blocks this audience |
| D10 | Fix the public-key false positive (W2a) now, standalone | A wrong finding in today's build for every Lovable client with a declared mirror. Amended in W2a: `AIza` keys, Firebase config included, keep firing, since an unrestricted Google key can reach Gemini |
| D11 | Firebase is deferred | Supabase dominates the target apps; define Firebase when a client needs it |
| D12 | Order: W2a, W1, W2b, W3', W4', then G9's Supabase management | The outside view first; the management read is the depth path after it |
| D13 | No probing of a `lovable_cloud` backend until Lovable confirms in writing that owners may test it; `own_account` only until then | Supabase's testing policy covers projects under the customer's control and says nothing about platform-run ones. Asking Lovable is the maintainer's action, not scheck's |
| D14 | The track ships in v0.1.0, scheck's first product, cut from `release/v0.0.3`, with W2b, W3' and W4' all in it; G9's Supabase management, W5 and Firebase come after (decided 2026-12-12) | The release the track ships in was open; W4' answers the question a founder actually has |
| D15 | Until Lovable answers in writing, the skill uses only the requests the app's own pages make for a `lovable_cloud` or `unknown` backend (option E1); D13 stands (decided 2026-12-12) | The traffic cannot be told apart from a user following a shared link; a crafted backend request is what D13 protects |
| D16 | An agent that calls `scheck run` is a caller and never an authority: no approval flag, environment variable or approval file; a person resumes the run in their own terminal or lists tables in `tables:`; target-derived fields of the report get a grammar, a length cap and a schema mark in W3' (decided 2026-12-12) | A terminal is not a person, and the report is a prompt-injection channel to an agent |

## Open items

Not decided; each needs a decision before the slice that names it.

| Item | Needed by | Note |
|---|---|---|
| How an operator requests the handoff artifact and how the run records it | W1 | Decided 2026-12-11: no separate artifact; observations in `report.json` ("W1") |
| Exact handoff fields, enum meanings and version compatibility | W1 | Decided 2026-12-11: `spec/report.md`, "Web observations", schema 1.2; revisit after the controlled engagement |
| The release the track ships in and the slices' branches | before W1 | Closed 2026-12-12: v0.1.0, cut from `release/v0.0.3` (D14) |
| The script caps (25 per site, 5 MiB each, 20 MiB per site) | W3' | Starting points, to be measured on real builds |
| The environment variable name for the Supabase key | W4' | `SCHECK_SUPABASE_KEY_<REF>` is an example |
| The `mapbox-secret` and `aws-key-pair` rows, and the high base of `supabase.table_anonymous_read` | W2b, W4' | Closed 2026-12-12: confirmed by the consultant's definition of that date |
| Owners of interview questions 1 and 7 | W4' or earlier | Closed 2026-12-12: questions 1 to 7 ship with W4' |
| `AIza` keys: a ranked finding, or an info note in both places | W2b | The consultant recommends the info note and says aligning history reverses part of W2a; the maintainer has not decided ("W2b", the classes table) |
| The values of the per-field length caps in the report | W3' | Set with the schema ("Target-derived fields in the report") |
| Lovable's written answer to three questions: may an owner, or a tester the owner authorizes, send one anonymous `HEAD` per table to a Lovable Cloud project's REST API with the app's publishable key; may the owner's authorized tester run signed-in cross-account tests through the app's own pages; does the Aikido connector's penetration testing imply owners may authorize other testers | before D13 or E1 changes | The maintainer's action. The answer reopens D13, K-13 and the skill's text. Lovable's security page describes Aikido's pentest as "AI agents attack your running app with real requests" (observed 2026-12-12) and sets out no testing-authorization rule for owners or third parties; that is not a permission and is never cited as one |
| A `scheck approve` that shows the plan's preview on the controlling terminal and binds an approval to the plan's digest and window | later, only if the friction proves real | Not planned and not decided (D16) |
| Whether automated discovery beyond one hop or browser import earns its complexity | W5 | Defer until a real engagement demonstrates the need |
| Whether one non-2xx entry page should stop `web.security_headers` for the whole origin | the next change to the web rules (W2b at the latest); a security-consultant question | **Closed 2026-12-12:** the rule judges 2xx HTML pages only ("W2b"). Found by the lab pilot (#42, `lab/apps/EXPECTED.md`, L10 and T7). The rule (`internal/collector/web/http_rules.go`, `securityHeaders`) reads every entry page of an origin except `robots.txt` and `security.txt`, and any page with a `pageReason` (a 302 sign-in redirect, a 401 API) makes it abstain with `unavailable:http_status`, even when the 2xx pages show every header missing. Declaring the sign-in page as an intent URL, which the `web` block needs to show `login_redirect`, so costs the origin its header verdict. Options: judge 2xx pages only and leave a 3xx or 401 page out of the population; or, as for any incomplete population (`spec/scope.md`, "Responses"), fire on the 2xx pages read and never disprove. Either changes when the rule fires, so it needs the consultant's definition first |
