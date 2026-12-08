# scheck — integrations: the contract between the engine and a provider

How a network collector (GCP, Google Workspace, GitHub, the domain, email and web
collector) is split from the engagement engine, so that an ordinary provider change
touches the provider's package and not stage dispatch, shared evidence types or the
report. Status: **design, not contract.** Nothing here is built. Each part becomes
contract when the slice that builds it lands ([ROADMAP.md](../ROADMAP.md), "G9 —
collectors become integrations"; [integrations-refactor-plan.md](../integrations-refactor-plan.md)
owns the slices). Until then the specs of each collector
([gcp-collector.md](gcp-collector.md), [workspace-collector.md](workspace-collector.md),
[github-collector.md](github-collector.md), [web-collector.md](web-collector.md)) keep
saying what each reads, judges and reports.

The sketch below is the result of Slice 0 of the plan (2026-12-08): a `modularity`
*design* pass over the four collectors as built, with Supabase and AWS fitted on paper.
It decides nothing about what a collector reads, refuses, redacts or how severe a finding
is. It moves code, not behaviour. **Open decisions D1 to D8 are drawn at their recommended
values throughout** (the sketch, the tables and "What stays in the engine"); none is
decided, and each is listed under "Open decisions". The plan's "Characterization tests"
section defines the ids CT1 to CT11 used below.

## Purpose and vocabulary

An **integration** is the Go package and the contract a provider implements. The wire
name stays `collector` in stage documents and in the report (`collector` keys, `gcp`,
`workspace`, `github`, `web` as values) until a format change renames it on purpose
(plan, "Target structure"). In this file "collector" means the wire word or today's
package path `internal/collector/...`; "integration" means the contract and the new
packages `internal/integration` (contract and registry) and `internal/integrations/<id>`.
The host collector is not an integration in this sense: it stays behind
`internal/engagement/hostasset` and the runner.

The engine owns the stages, the run directory, scope, the gate, severity grading,
acceptances, coverage marking and the exit code. An integration owns what is specific to
one provider: its declared operations, evidence types, selection, rules, versioned tables,
coverage plans, notes and the wording of its own reasons. The gate remains the only place
a request is sent, and the first milestone leaves each provider's credential and admission
code in the gate (Slice 6 revisits it).

## Starting point

Commit `48736e7` on `release/v0.0.3`: G1 steps 1 to 5 merged (PR #36), so the contract is
fitted to a complete collector, including its credential warning and cloud declarations.
G1 itself is not closed: the live test is written and has not been run
([ROADMAP.md](../ROADMAP.md), "G1 — GCP collector"). The plan starts after G1's merge into
`release/v0.0.3`, not after G1's close. Package moves are not combined with a feature
change.

## The contract sketch

Registered modules compiled into the binary; no runtime loading and no plugin SDK. The
assembly package `internal/integrations/builtin` imports the concrete integrations and is
called at the command boundary, which injects the registry into the engine. The engine
depends on `internal/integration`, never on a concrete integration. Integrations import
neither `internal/engagement` nor each other (what the first excludes exactly is open
decision D2).

**Rejected: one session object per root (Sketch B).** An `Open(root, declarations)` that
returns a session with `Recon`, `Plan`, `Check` and `Analyze` reads naturally for GCP and
fails the others. The web collector judges every root over the others' evidence, GitHub's
follow-up table orders its pairs across all repository roots, the probe prompt is one for
all sites, and the people stanza spans tenants, so cross-root logic would stay in the
engine and know each provider's evidence. A session that was handed a reader in `Recon`
can also keep it in a field, so "Plan and Analyze retain no reader" would be a convention
and not a property of the types.

**Picked: stateless operations over typed snapshots (Sketch A).** Recon runs per root, in
file order. Plan, Check and Analyze run once per integration over all its roots. Plan and
Analyze take no reader, so they cannot send. Type erasure happens at one place, the
registry's `Erase`.

```go
package integration // imports internal/finding and internal/engagement/gate; never engagement/report

type ID string // the wire key: "gcp", "workspace", "github", "web"

type Lifecycle[E, P any] interface {
	ID() ID
	Label() string       // "GCP"
	Ops() []gate.Op      // the declared operations; the gate still admits each request
	Route(a Asset) Route // a root it reads, or a child read together with a root
	Recon(ctx, r Reader, root Asset, d Declarations, earlier map[string]E) (E, Outcomes)
	Plan(ev map[string]E, d Declarations, s ScopeView) PlanOut[P] // no reader
	Check(ctx, r Reader, ev map[string]E, p map[string]P, d Declarations, a Answers) CheckOut[E]
	Analyze(ev map[string]E, d Declarations) Analysis // no reader
}

func Erase[E, P any](l Lifecycle[E, P]) Entry // the only place E and P become any
```

Supporting types, each present because a collector as built needs it:

| Type | Carries | Needed by |
|---|---|---|
| `Reader` | the gate's faces an integration may call: `Send`, `ReadRecords`, `FollowTarget`, `ReadMirror`; `*gate.Gate` satisfies it and each integration narrows it to what it uses | all four; DNS reads: web; mirror: GitHub (replaces the type assertion that opens the mirror) |
| `Outcomes` | an outcome per asset, the root and its declared children; stderr credential warnings; a tracked principal | GCP (declared projects under an organization), GitHub (principal, children), web (children), warnings: GCP, Workspace, GitHub |
| `PlanOut` | the selection written to `plan.json`; preview lines for `--stop-after plan`; not-judged lines; approval requests | selection: GitHub, Workspace, GCP; preview: GitHub, Workspace, web probes; approvals: web probes only |
| `Answers` | whether a terminal answered and which approvals were given; the engine asks and records the approval in scope | web probes only |
| `CheckOut` | evidence joined in memory for Analyze; the `check.json` payload per root; outcomes; follow-up records | all; follow-ups: GitHub, if its table moves (D4) |
| `Analysis` | raw `finding.Judgment`s per root, per-asset report inputs, typed cross-source facts, people observations, a rules-version fragment | all four; fragment: web and GitHub |
| `AssetReport` | coverage plans, kind selections, notes, principal, inventory and population completeness, redaction hits, extra request ids, reason sentences (slice 4) | GCP and Workspace use coverage plans; GitHub uses selections and extra requests |
| `Declarations` | a value struct the engine fills from the resolved engagement for one root, holding only fields a real view reads today | all; each integration converts it to its own context |
| `ScopeView` | the scope's names, resolver doubt, per-site probe mode, evidence and framework, built by the engine from `scope.json` | web only; no integration sees `scope` |

`Declarations` grows only when an integration's view reads a field. If it starts to mirror
the resolved engagement, the contract has failed (risk 2).

Outcomes are results: unavailable, refused and incomplete are values, as they are in the
collectors today, never errors that the engine must special-case.

## Fit per provider

"Fits" means the operation exists today and moves as is. "Needs" means a capability the
contract must carry. "Stays" means the engine or the gate keeps it.

### GCP (`internal/collector/gcp`)

| Operation | Fits | Needs | Stays |
|---|---|---|---|
| Recon | bind, hierarchy walk and credential check as one Recon, `Select` inside it | outcomes for declared projects under an organization; credential warnings | binding and admission in the gate |
| Plan | `Select` | the not-judged lines at their current slot | the people and identity lines |
| Check | `CollectProjects` | the `check.json` payload | the gate fetches its token again; ordering is explicit (D3) |
| Analyze | `Judge`, `Notes`, coverage plans | per-asset report inputs; judgments on the root, owner keys to the child project | grading, acceptances, exit |
| Declarations | | | cloud declarations, the four interview questions, the cloud locator (D1) |
| Notes | credential and quota notes | C4 (`BackupPlaces`) as a fact or a moved note (D5) | |
| Report | | the bit that a root's `data.matters_most` covers its children; reason sentences | the branches in report building and rendering are slice 4's work |
| Resume | the gate never reuses a GCP read (identity empty for the GCP credential) | none | |

### Google Workspace (`internal/collector/workspace`)

| Operation | Fits | Needs | Stays |
|---|---|---|---|
| Recon | `Collect`; the tenant binding is private to the gate | credential warnings | |
| Plan | `Select` | preview lines, not-judged lines | |
| Check | `CollectUsers`; optional surfaces, one-scope tokens and remembered failures are invisible to it, the gate holds them | warnings that differ from Recon's | |
| Analyze | `Judge`, coverage | per-asset report inputs | two finding-id constants the severity table imports move into `finding` |
| Declarations | | mailbox approval spans only | `authorization.mailboxes` into gate configuration; the view's "current" decision uses wall-clock time (D6) |
| Notes | credential note, readout | facts for C1 and C3: `TenantDomains`, `Mailboxes` | |
| Report | | reason rows, shortfall wording, remediation per integration for a shared id | the mailbox report reads a gate constant |
| Resume | mailbox approvals come from the gate session | none | engine and gate |

### GitHub (`internal/collector/github`)

| Operation | Fits | Needs | Stays |
|---|---|---|---|
| Recon | principal, then inventory | a tracked principal; a refusal outcome that exits 3; child outcomes | the manifest write of principals becomes generic in the engine |
| Plan | `Select` with declared repositories and checkouts | preview lines, not-judged lines | |
| Check | `CollectRepositories` | `ReadMirror` with its audit inside the gate; the follow-up table inside Check, judging in memory (D4) | follow-up ordering across roots needs all roots at once, which Sketch A gives |
| Analyze | `Judge` | placement of judgments, kind selections, extra request ids, a rules fragment | coverage reasons and report-family wording do not fit `CoveragePlan` (slice 5) |
| Declarations | | | repository and SaaS locators, the tenant identifier (D1) |
| Notes | | facts `ActionUses`, `SecretNames`, `RepositoryState` for C2 and C3 | the notes the engine builds today move into the integration |
| Report | | permission asks, the no-production flag | the "GitHub principal changed" wording |
| Resume | reuse keyed by the principal's fingerprint | the principal | change detection, generic, in the engine |

### Domain, email and web (`internal/collector/web`)

| Operation | Fits | Needs | Stays |
|---|---|---|---|
| Recon | `Collect`, then enrichment | earlier evidence of other roots; outcomes whose suspensions only narrow scope; the DNS and follow-up faces of the reader | discovery in Scope, the resolver check, the per-site plans |
| Plan | `SelectProbes` | approval requests, preview lines, `ScopeView` | the probe predicate is the scope's |
| Check | `CollectProbes` | `Answers`; the engine prompts and records the approval | the approval write into scope is the engine's, never an integration's |
| Analyze | `Judge` over all roots at once | a rules fragment; the web shortfalls become outcomes and notes | |
| Declarations | | | the `framework` question, `intent.not_exposed`, the `mail.*` keys |
| Notes | site and mail notes | vantage and resolver notes need `ScopeView` | |
| Report | | web limits, the framework-skipped line | not a `CoveragePlan` (slice 5) |
| Resume | the gate's ledger, DNS included | none | `scope.json` is the one stage document read back |

### Supabase (paper; built first after the refactor)

Shape-level assumptions, each confirmed or corrected by the Supabase slice from the
provider's own documents; this file records no endpoint:

- The credential is an access token from the environment. Read-only scoped tokens are
  available; whether scheck names one in its credential guidance is not decided.
- The structure is an organization with projects, the same shape as GCP's walk.
- Settings reads (authentication, network restrictions, backups, keys) are `GET`s. One
  network-bans read is a `POST`, which is a surface decision for the Supabase slice (the
  gate has exactly two reviewed `POST` classes today).
- Whether a project's Row Level Security state is readable is open. It may be a `GET` list
  of security advisories (marked experimental by the provider), or only a SQL query sent
  with `POST`. That is a gate and surface decision for the Supabase slice, not a contract
  decision: a third reviewed `POST` class, or the check stays out of the surface.
- An API-key listing may reveal secrets, so projection happens before redaction, and the
  gate owns it, as with the Workspace surfaces.
- Rate limits are per endpoint; how the gate's throttle expresses that is for the
  Supabase slice.

| Operation | Fits | Stays |
|---|---|---|
| Recon, Plan, Check, Analyze | list projects of the organization, tiers, settings reads, `Judge`, `CoveragePlan`, notes: GCP's shapes; no new contract capability | a token auth kind and provider row in the gate; admission of a project from the organization list as the gate observes it (a project reference carries no organization, so scope cannot place it syntactically); the projection of key listings |
| Declarations and interview | | a new locator, a `tenantIdentifier` row, maybe a people field: engine changes (D1) |
| Report and resume | credential note, label; an unknown principal is never reused | reason sentences (slice 4); the owner rule of a finding's asset must be GCP's, not the fallback that names an undeclared subject as a domain |

### AWS (paper; after Supabase)

Shape-level assumptions, confirmed by the AWS slice:

- Requests are signed with SigV4, and the signature covers a hash of the body. Reads in
  the JSON protocol are `POST` only, reads in the Query protocol accept `GET`, and
  Organizations listing is a `POST` from the management account.
- Member accounts are reached by assuming a role, a declared and audited credential
  exchange. The organization's default role in a member account is an administrator, so a
  read-only role must be declared by the operator; that is a gate decision for the AWS slice.
- Reads are per account and per region.

| Operation | Fits | Stays |
|---|---|---|
| Recon, Plan, Check, Analyze | the account list as a walk (GCP's shape); account by region selection inside the integration; ops with a typed region parameter | the signing binding and role assumption in the gate; accounts admitted from the organization list |
| Gate, later | | "literal body" no longer holds for templated, paginated JSON bodies: a reviewed table of action names, each with a body template built from typed parameters, and a reveal policy for reads that return secrets; per-account role re-assumption |
| Declarations | | locators and `access.admins` by account (D1) |

Neither provider adds a capability to the contract. Their needs land in the gate (a
token kind, admission from an organization list, projection, possibly new reviewed `POST`
classes, and for AWS non-literal bodies), which is what makes them the acceptance test of the refactor (plan, "The next integration is the
acceptance test").

## What stays in the engine

- **Cross-source rules over typed facts, never over another integration's evidence:** the
  context notes C1 to C3, the people stanza and candidates, the host multi-fact rules.
  Facts are named for what they are (`VerifiedDomain`, `WorkflowAction`, `SecretName`,
  `RepositoryState`, `MailboxCount`, `MailDomainRead`, `BackupPlace`), not for who
  produced them.
- **One outcome merge.** Today the rule is copied in the Workspace, GCP and GitHub Check
  steps, in the follow-up refusal and in the probe cut. The rule: Check only downgrades a
  root that is still collected, and a refusal always wins and removes an earlier incomplete
  shortfall. One engine function preserves the behaviour.
- **Severity grading, acceptances, exit precedence and coverage marking.** Severity
  imports no integration.
- **Fixed orderings as engine data (D3):** Recon per asset in file order; Check in the order
  Workspace, GCP, GitHub (follow-ups included), web probes; the `RulesVersion` fragments;
  the not-judged slots. Three different orders exist, so insertion order of the registry
  cannot be all of them (D3).
- **Gate configuration** (quota projects, mailbox approvals, DNS and web inputs), the probe
  prompt and the scope approval, the network traces read from the gate's entries.
- **Provider locators, the schema, validation and the interview**, in this milestone if D1
  is kept as recommended.

## Compatibility checklist

The plan's requirements, each with what pins it today and what does not. A slice may
rename Go packages. It may not change a behaviour below, and a diff in a golden is a
review item, never regenerated past (AGENTS.md, "Conventions").

| Must not change | Pinned today by | Not pinned (characterization step) |
|---|---|---|
| Engagement YAML, finding ids, severities, exit codes | engine tests over the GCP fake server; the report goldens (synthetic input); exit 1 and 2 at engine level | exit codes through `cmd/scheck`; `scheck diff` over GCP reports (CT11) |
| Request ordering | exact ordered trace for a project root | organization-root order (only the count is pinned, CT1); the stage of each read (CT2); credential check position on an organization (CT8); quota header per request on an organization (CT9) |
| Stage documents (`recon.json`, `plan.json`, `check.json`, `findings.json`) | substrings only | their shape for GCP (CT3) |
| Report text and JSON | goldens built from hand-made evidence; semantic asserts | a report built from the engine's own run for each root kind (CT10) |
| Incomplete inventory is never read as complete | gate and collector tests with stubs; a synthetic report input | the budget cut, a failed page and the folder-depth cap through the engine (CT4); the folder-depth cap has no test at any level |
| Expired or failed credential | gate-level bind and refresh tests | a failed token exchange and a 401 after a bind, through the engine (CT5) |
| GCP is not reused on resume | the gate keeps no GCP success | a resumed run end to end (CT6) |
| A declared project outside the organization | semantic asserts | nothing is sent for it (CT7) |
| No GCP call outside the declared list; no write; credentials in no output | the gate's op invariants and POST registry tests; seeded-secret absence tests | |
| `runner.Run` and `gate.Send` as the only execution boundaries; scope, exclusions, windows, budgets, redaction and audit in the gate and policy | the gate's tests; `scripts/depcheck.sh` | the dependency rules for `internal/integration` and `internal/integrations/...` (Slice 1 extends `depcheck.sh` in the same commit as the move) |
| Plan and Analyze hold no reader | not pinned by a test | made structural by the contract's signatures (Slice 2) |
| Wire names retained (`collector`, `gcp`, stage-document keys) | the engine tests and goldens that read them | |
| Evidence distinct from judgments: Recon and Check collect, Analyze judges (stage documents hold no verdict) | not pinned by a test of its own | CT3 would pin the shape |
| Strict report reading, comparison semantics | `ReadJSON` refusals; the comparison goldens | |

For Workspace, GitHub and web the engine-level drivers live in the gate package
(`*_run_test.go`) and the report goldens use synthetic input. Whether they pin trace order
or stage documents was not audited at Slice 0. The audit is repeated before each of them
moves (Slice 5).

## Open decisions

Each recommendation is the `modularity` pass's, not a decision. The maintainer decides;
none blocks Slice 0.

| Id | Question | Recommendation |
|---|---|---|
| D1 | Who owns provider locators, the schema and the interview? | Non-goal for milestone 1. Keep them in the engine, but make the SaaS and cloud locator parsing and the tenant identifier one engine-owned table, so a new provider adds one row, reviewed as a scope change, because locators feed the scope's subject, a security boundary. The plan's acceptance test then lists that table beside "its integration, the gate and the specs". |
| D2 | What does "integrations do not import `internal/engagement`" mean? | The root package and `report`, `severity`, `rules`. Allowed: `engagement/gate`, `policy`, `finding`, `ports`, `advisory`, `integration`. `integration` imports no `report`; the engine converts `AssetReport` to the report's input, keeping the comparison's dependency graph free of the gate. |
| D3 | Ordering | The engine holds explicit lists (Check order, fragment order, not-judged slots), not registry insertion order. The plan (Slice 2, step 3) says "explicit scheduling information"; the two agree if that information is the engine's data. |
| D4 | Do the follow-up table and F1 move into GitHub's Check? | Yes: the row type and its invariant test move, and the engine writes the `follow_ups` of `check.json` from the integration's records. Request order is kept because GitHub runs last before probes. The alternative keeps the table central for a future cross-source row; none exists today. |
| D5 | Where do C4 and other single-source context notes live? | In GCP, as context notes (they read only GCP evidence and declarations). C1 to C3 stay central. |
| D6 | What is a mailbox approval's "current"? | The gate decides; `Declarations` carry spans only. Replacing the wall clock with the session clock is a behaviour change, so Slice 5 keeps the wall clock and records the leakage. |
| D7 | How wide is `Reader`? | One reader, the union of the gate's faces, narrowed per integration as the web collector's gate type already is. Fold the mirror's entry points into one audited `ReadMirror`, removing the type assertion that opens it. |
| D8 | Which reason codes are shared? | Central: `api_disabled`, `credential_exchange`, `token_scope`, `tenant_binding`, `forbidden_unrecognized`, `quota_project` and the `insufficient_permission` family. Codes only one integration produces move with it. |

## Risks to slices 1 to 4

1. **An interface shaped by one collector.** GCP fits `CoveragePlan`, a Recon per root and
   judgments on the root. GitHub and web do not fit `CoveragePlan` (their report families
   are slice 5). `Analysis` must keep selections, extra request ids and judgment placement
   even though GCP leaves them empty. Do not generalize the GitHub judgment partition or
   the `matters_most` organization cover: either changes a report.
2. **`Declarations` becoming the resolved engagement again.** Add a field only when a view
   reads it.
3. **Slice 3, snapshot versions without a reader.** Resume restores only `scope.json`; the
   recon, plan and check documents are rebuilt each session, and the run reads the
   manifest, `scope.json` and the request ledger. "Resume refuses an unknown version" has
   no call site today, and a version written beside each snapshot changes the stage
   documents, which "no behaviour change" forbids. Open: stage it as a named format step,
   or write the version only when a reader lands.
4. **Slice 4 is a JSON format change.** `scheck diff` words reasons through today's
   central table over an empty report and cannot call an integration, so
   integration-owned sentences must travel in `report.json`. That contradicts the plan's
   "report goldens remain unchanged". Staging, recommended:
   - **4a, a named format change:** an optional `text` on each reason detail and a MINOR
     bump of the report schema. `Build` fills `text` for every reason from the central
     table; the text report and the comparison prefer `text` and fall back to the table.
     The reader already refuses unknown fields and newer MINORs. The text goldens are
     byte-identical and the JSON goldens change by that one field.
   - **4b:** move GCP-only rows, the plan-reason membership and the GCP shortfall sentence
     into GCP's report inputs; all goldens byte-identical to 4a.
   - Open: the fallback table for reports of the earlier MINOR. 0.0.2 is unpublished, so
     dropping it is allowed, but `scheck diff` across that boundary would print raw codes.
5. **Check-order regressions.** A registry built in the wrong order silently moves GCP
   after GitHub. Slice 2 pins the order with a request-trace test.

## Assumptions for later slices

- Slices 1 to 4 add no check, rule, severity, question, wording or permission. A slice
  that needs one stops and names it.
- The wire names (`collector`, `gcp`, the stage-document keys) are unchanged until a named
  format step.
- Provider code stays in the gate until Slice 6 shows that moving it reduces coupling
  without exposing raw responses, credentials or admission state to an integration.
- Supabase's pull request tests the contract: a need outside its integration, the gate,
  the specs and the D1 table (if D1 is kept as recommended) is a gap in the contract and
  is fixed there.
