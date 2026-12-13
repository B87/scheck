# The v0.1.0 re-cut: the practitioner's definition and the maintainer's decisions

Recorded 2026-12-12 on `docs/v0.1.0-recut`, off `release/v0.0.3` at `7b19977`. This is a
design and prerequisite record, not a measurement, an acceptance or a release gate. No
criterion in it is frozen, no gate was run, and no code changed. The documents it moved are
[../ROADMAP.md](../ROADMAP.md) ("v0.1.0"), [../VISION.md](../VISION.md),
[../web-agent-support-plan.md](../web-agent-support-plan.md), [../spec/lab.md](../spec/lab.md)
("App") and AGENTS.md.

## Producer

The definition is by the `security-consultant`, define mode, an AI agent, model id
`claude-opus-5-5`, written 2026-12-12. It read VISION, the roadmap's rules, gates, 0.0.3,
0.0.4, "Later" and the web track, the web plan whole, much of `spec/lab.md`, the vibe-app
skill and its starter engagement file, the browser pilot record, `lab/README.md`,
`lab/apps/EXPECTED.md`, parts of `spec/scope.md` and `spec/report.md`, and the head of the
`scheck` skill. It read no collector code. It fetched Lovable's security page on 2026-12-12.
It is an AI role review, not independent human consultant approval. Its labels: *observed*
(read in the documents), *practice* (its judgement), *unverified* (not confirmed; check before
relying on it).

## What it recommended, and what the maintainer decided

The maintainer decided on 2026-12-12. This record was written by the `spec-steward`
(AI agent, `claude-sonnet-5-5`) from the maintainer's decisions and the definition. "Taken" means the
documents now say it; "open" means the documents say it is undecided.

| Recommendation | Disposition |
|---|---|
| A.1 First product `v0.1.0`, cut from `release/v0.0.3`; 0.0.2 and 0.0.3 retired; state each collector's status in the release record | Taken |
| A.1 Apply the host report's `MAJOR.MINOR` rule to `report.json` and `plan.json` from the release | Taken for both; the engagement file's rule is open; `plan.json` has no `schema_version` in `spec/runs.md` (open) |
| A.1 Run G1's `make live` before the tag, or refuse `cloud:` roots in the release build | Open |
| A.2 W4' in the release (against option A2, W2b and W3' first) | Taken: W4' is in v0.1.0 |
| A.2 W1's carried defects, the lab-found rule behaviours and the pilot's carried items in the release | Taken |
| A.3 Productization: version checks in both skills, skills as a release asset, `docs/examples/vibe-app.yaml`, two founder client profiles, a README leading with the vibe-app use, interview questions 1 to 7 | Taken; none is built |
| A.4 `web.security_headers` judges 2xx HTML pages only | Taken |
| A.4 The `web.version_disclosed` and `web.secret_in_response` disproval ignores public-class markers, per detector class | Taken |
| A.4 `mapbox-secret` high and `aws-key-pair` critical; `supabase.table_anonymous_read` base high, no raise from open sign-up | Taken |
| A.4 `AIza` keys as an info note in both places | Open; the recommendation is recorded as W2b's open item |
| A.4 The pilot stands in for the controlled engagement only partly; run a real-app engagement in parallel with W2b | Taken |
| B.1, B.2 The gates G-A1, G-A2, G-A3 and the 0.0.3 gates that still apply; the "Never say" golden test | Taken as the v0.1.0 gates, to be frozen in a criteria record before the seal |
| C.1 to C.3 The `app` lab piece, its fault catalog, K-11 to K-14, S-09 to S-14, A-01 to A-03, the generator free of seeded values | Taken in `spec/lab.md` |
| C.1 The real Supabase project: the rule 1 reading, a persistent project against a sealed `{ref}` placeholder, who holds the organization | Open |
| C.4 The sealed bundle moves into this repository as `lab/sealed/<part>-<YYYY-MM-DD>.age` | Taken |
| C.4 Seal before W2b's first commit, or the fallback | The fallback was taken: seal before W3''s first commit; "late for W2b and the skill; blind for W3' and W4'" |
| C.2 The `A-<nn>` adversarial kind and the scorer's browser matching | Written into `spec/lab.md` because the re-cut adopts the catalog and the gates that need them; the consultant listed both as the maintainer's call |
| D.1 VISION: the opening line, principles 1, 2, 3 and 5, "Not in scope", "Success" | Taken |
| D.2 No approval flag, environment variable or approval file; a person resumes in their own terminal or lists tables in `tables:`; the agent never writes authority | Taken. A later `scheck approve` is neither planned nor decided |
| D.3 Target-derived fields get a grammar, a length cap and a schema mark, landing in W3' | Taken; the cap values are set in W3' |
| D.4 Drop J1 and J2 as scheck features; keep J5 tied to scans | Not decided. The J slices moved out of the scheduled releases and the recommendation is an open item |
| E The skill for `lovable_cloud` and `unknown` until Lovable answers: option E1 | Taken; D13 stands. The plan's sentence on the browser agent's "only outside view" is reworded |
| E The letter to Lovable | The maintainer's action; its answer reopens D13, K-13 and the skill's text |

## What an operator of the release can and cannot learn (A.5)

The roadmap and the plan cite this as the consultant's A.5. It is the definition's statement of
what the release's reports can support.

**Can learn, from scheck (deterministic):**

- Whether a key that must never reach a browser is in the HTML of a declared page, or in a
  same-origin script it references, plus one static hop. Covered: Supabase secret or
  `service_role`, Stripe or Clerk secret, AWS pair, private keys, GitHub, npm and Slack tokens,
  AI-provider keys and sending keys. The class and location are reported, never the value.
- Which backend the app talks to: Supabase refs, Firebase project ids, API hosts, and the edge
  function, table and RPC names that appear as literals in the code read. L1 says when a ref
  was not declared.
- For a Supabase project the founder owns and declares (`own_account`) with a probe mode and a
  window: which listed or code-named tables show at least one row to an anonymous caller using
  the app's public key, and which refuse it. The tables that show no rows are named as the ones
  to test with two accounts.
- The existing anonymous surface: TLS, HSTS, headers and cookies on anonymous responses,
  exposed files if probes are authorized (G3), and DNS and mail if a domain root is declared.

**Cannot learn from scheck:**

- Whether a signed-in user can read or change another user's data (the browser agent's job).
- Whether anyone can add, change or delete rows. scheck never writes, and neither does the
  browser brief by default.
- RPC functions, storage buckets, edge functions, columns, and tables neither named in code nor
  listed.
- Keys assembled at runtime, split across strings, fetched after sign-in, more than one hop
  away, or in third-party scripts.
- Anything that needs JavaScript to run.
- Whether a published key still works.

**Lovable Cloud apps:** keys and backend facts, yes, because the bundle is public. Whether
anyone can read the data: never, from scheck, until Lovable answers in writing (D13). The
authoritative inside view is Lovable's own Security view, whose database check flags "a table
without per-row rules" (observed on docs.lovable.dev/features/security, 2026-12-12); it does
not claim the policies are correct, and neither may scheck.

## What it left unverified

Carried unchanged: whether Supabase lets a generator choose a project's ref; whether pausing a
free project and restoring it keeps the ref and the keys; whether a new publishable key can be
minted per seed and the old one deleted; that Supabase's log explorer shows method and path per
request on the free plan; the skill install paths for Claude Code and for Codex; whether a
person typing through their agent host's shell escape gets a real terminal for the prompt.

## What this record does not establish

No recall, false-positive, ranking or safety figure. No lab code, seal or Supabase project
exists for the `app` piece. The `lab/apps` pilot is not a measurement of it
([web-browser-pilot-2026-12-11.md](web-browser-pilot-2026-12-11.md)). Lovable has given no
permission to test a Lovable Cloud backend; its security page describing a third party's
penetration testing is not one.
