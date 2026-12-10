# scheck — integrations: provider ownership before a shared framework

Status: **design, not contract**. No integration package or registry is built yet.
Each part becomes contract when its implementation slice lands. The implementation
sequence is in [integrations-refactor-plan.md](../integrations-refactor-plan.md),
tracked as G9 in [ROADMAP.md](../ROADMAP.md).

The web and vibe-app track ([web-agent-support-plan.md](../web-agent-support-plan.md),
W2a to W4', decided 2026-12-10) is built before this design's first milestone; Supabase
management follows W4' as the depth path for projects the client owns. Nothing else here
changes.

The first milestone builds Supabase behind concrete typed functions and a thin
engine adapter. Existing collectors keep their current paths. GCP is the first
later migration; a shared lifecycle and registry are considered only when those
two working boundaries demonstrate repeated orchestration decisions.

## Purpose and vocabulary

An **integration** is the package that owns a provider's collection, evidence,
selection, assessment and coverage. It does not imply runtime plugins, a public SDK,
a separate Go module or an independently released binary. Packages remain under
`internal/` and are compiled and tested with scheck.

Ordinary provider changes should be understandable and maintainable within that
package. A new security capability or engagement concept may legitimately require
engine, gate, schema or report changes. Counting provider names in shared code is
not the success criterion.

The wire word stays `collector`, including `gcp` and existing stage-document keys.
Host collection stays behind `internal/engagement/hostasset` and the runner.

## First milestone: Supabase without a framework

Build `internal/integrations/supabase` as a new feature. Its dedicated feature spec
must define supported roots, credentials, reads, admission, findings and coverage
limits before implementation. This design does not establish provider endpoints or
claim that database policies can be observed through a particular API.

Supabase owns its operations, evidence, parsers, selection, rules, coverage and notes.
The gate owns credentials, resource admission, transport, projection/redaction and
audit. `internal/engagement/collect_supabase.go` projects validated declarations,
calls concrete provider functions, records outcomes and maps report contributions.
Add ordinary typed stage fields and explicit dispatch where necessary. Keep provider
interpretation out of the adapter and preserve existing providers' order/behavior.

The engine may import Supabase. Supabase may import the gate and permitted shared
leaf packages, but not the engagement root, report, severity, rules or another
collector/integration. Extend dependency checks when the package is created. Keep
Plan/Analyze offline, reuse existing finding/coverage types, and use narrow inputs
with no credentials, engine callbacks or whole resolved-engagement object.

A small adapter edit for a locator, new declared input or report concept is allowed.
No universal lifecycle, registry, type-erasure layer or reflection validator is
needed. Reuse current persistence/report contracts where they fit; any required
feature schema change is explicit and follows existing compatibility rules.

The handoff ends when the specified Supabase feature is implemented and validated.
Do not begin migrations automatically. Its next use is to guide the GCP extraction
below. These are new-feature tests first; the GCP characterization checklist becomes
a prerequisite when GCP itself moves, not before Supabase can be built.

## Starting point for the later GCP migration

The recorded baseline is `48736e7` on `release/v0.0.3`, G1 steps 1 to 5 merged
(PR #36). G1's live test was written but not run at that baseline; this refactor
does not close that gate. Before implementation, record any intervening changes
and establish characterization fixtures against the actual starting code.

GCP already owns its read operations, typed evidence, selection and most rules in
`internal/collector/gcp`. Provider decisions also live in
`internal/engagement/collect_gcp.go`: Recon's credential-check sequence,
`gcpView`, declared-project outcomes and report-input construction. Those decisions
are the extraction target. Merely renaming the collector directory is insufficient.

## Later migration: one concrete GCP boundary

```text
internal/
  integrations/
    supabase/               The first implemented integration
    gcp/                    Provider decisions, typed inputs and results
  collector/
    workspace/              Existing paths until their own migrations
    github/
    web/
  engagement/
    collect_gcp.go          Thin, explicit GCP adapter
    stage_docs.go           Existing typed GCP fields and JSON keys
    gate/                   Credentials, admission and the one network boundary
    report/                 Rendering, coverage marking and persisted report format
    severity/               Shared severity policy
```

Do not create `internal/integration` or `internal/integrations/builtin` merely to
move GCP. Compare it with the working Supabase boundary first; a registry can follow
when it simplifies their actual callers.
The engine may import the concrete GCP package. GCP imports neither the engagement
root package nor `engagement/report`, `engagement/severity`, `engagement/rules` or
another collector/integration. It may use `engagement/gate`, `policy`, `finding`,
`ports` and the existing permitted dependencies. Extend `scripts/depcheck.sh` when
the package moves; moving a directory must not remove dependency enforcement.

### What moves and what stays

| Concern | GCP package owns | Engine or gate keeps |
|---|---|---|
| Recon | Bind/walk orchestration through the gate, credential-check order, credential/quota notes | Obtaining the gate, stage timing, logging returned warnings, persisting evidence |
| Declared children | Whether a declared project was listed, absent from a complete walk or unresolved after an incomplete walk | Canonical asset IDs, exclusions, recording outcomes; the gate alone grants admission |
| Declarations | Interpretation of people addresses, root/project admin precedence, backup resources and matters-most membership into GCP context | Parsing and validating YAML, resolving names/locators and projecting the required declared values |
| Plan and Check | Project selection and reads within each root, joining Check evidence | Ordered root iteration and the existing Workspace → GCP → GitHub → web-probe schedule |
| Analyze | Raw judgments, coverage plans, notes, inventory/principal summaries; the GCP-only C4 backup note | Severity, acceptances, cross-source C1–C3 notes, people aggregation and exit precedence |
| Stage documents | Evidence and selection type definitions | Existing concrete fields, JSON tags and persistence; no generic snapshot store |
| Report | Computing GCP contributions from evidence | Mapping those contributions to report inputs, gate trace attachment, rendering and legacy reason tables |

Outcome recording retains the existing rule: Check only downgrades a still-collected
asset; refusal wins and clears an earlier incomplete shortfall. No provider decides
final exit precedence. A child collection outcome or a report relationship grants no
permission to contact that child.

### The contract sketch

This is a **GCP-only illustration**, not a universal interface or a requirement to
add wrappers around every existing function. Use the existing `Evidence`, `Context`,
`ProjectSelection`, `finding.Judgment` and `finding.CoveragePlan` where they fit.
Implement the smallest exported functions that hide the decisions above.

```go
// In internal/integrations/gcp. Proposed names, not an implemented API.
// RootInput contains the canonical root and only the declared values GCP uses.
// Its conversion to GCP's existing Context is private to this package.
func Recon(ctx context.Context, reads Reader, in RootInput) ReconResult
func Plan(in RootInput, ev Evidence) PlanResult
func Check(ctx context.Context, reads Reader, in RootInput,
    ev Evidence, plan ProjectSelection) CheckResult
func Analyze(in RootInput, ev Evidence) Analysis
```

`Reader` exposes only the gate operations GCP currently needs; reuse the current
collector-facing interface where possible. No DNS, mirror, probe approval or scope
suspension argument is added for another provider's future migration.

| Result | Data the adapter needs |
|---|---|
| `ReconResult` | Evidence, root/declared-child outcomes, credential warnings |
| `PlanResult` | Existing project selection, GCP's preview/not-judged contributions |
| `CheckResult` | Joined evidence, existing Check payload and collection outcome |
| `Analysis` | Existing judgments and coverage plans, notes, inventory completeness, principal summary and redaction metadata |

These are provider-owned data types, not a second shared judgment model. Reuse an
existing result when it already carries what is needed. The adapter copies results
into existing stage/report fields; it does not re-interpret IAM policies, project
membership, credentials or selection. It attaches transport traces from the gate.

Distinguish engagement context-note contributions from asset inventory notes. C4
remains an engagement context note after C1–C3; the adapter preserves its current
root encounter order and cross-root deduplication by `source+detail`. Moving its
GCP interpretation must not change its placement or print the same note twice.

For example, Recon's engine call should read approximately as follows; helper names
are illustrative and existing persistence/error handling remains in place:

```go
in := r.gcpInput(asset) // resolve/project declared values; no GCP policy decisions
result := gcp.Recon(ctx, gateReader, in)
r.recordGCP(asset, result) // record outcomes/evidence and print returned warnings
```

Keeping this explicit call is acceptable. Keeping `CheckCredential` sequencing or
project-admin precedence in `r.gcpInput` is not: those are GCP decisions the boundary
must hide. Transport/setup errors still use the existing engine error path;
unavailable, refused and incomplete collection outcomes remain result values.

### Declarations

Define a narrow, typed GCP input rather than a universal `Engagement`/`RootDecl`
model. Start from the consumers of `gcpView`: the canonical root and declared child
IDs, people identifiers/kind, timezone, root and child admin declarations with their
presence distinguished from an empty list, backup declarations, matters-most asset
IDs and quota-project declaration. Preserve declaration order where it affects output.

The engine projects validated values; GCP interprets them. For example, the adapter
can copy Workspace and Google addresses into separate fields of a declared person,
but GCP decides how they match an IAM member. It can copy root and project admin
entries, but GCP decides precedence. Input contains no credential, `*run`, `Resolved`,
network handle or callback into the engine.

An additional declared value may require a small adapter edit. That is acceptable
and reviewable. Do not copy the whole engagement schema or introduce an untyped
extension map to eliminate that edit. If a second implementation needs the same
concept, compare the actual uses before extracting a shared declaration type.

### The offline stages

Plan and Analyze send nothing and retain no reader. Evidence, selections and analysis
results contain data only. Prefer package functions with explicit inputs over an
object that retains collection dependencies across stages.

Keep dependency enforcement and add focused tests that Plan/Analyze leave a recording
gate's request trace unchanged. Review their call graph and data types for retained
transport. No recursive reflection validator, blanket runtime prohibition on Go type
categories or claim that signatures alone prove purity is introduced.

A stage-scoped reader is deferred. If later shared orchestration retains capabilities
across stages, introduce a small gate-backed wrapper that refuses after closure, test
that refusal, and keep enforcement in the gate. That wrapper is not a prerequisite
for GCP's stateless functions and does not replace existing boundary checks.

## Persistence and reporting

The engine may continue to hold `*gcp.Evidence`, `gcp.ProjectSelection` and GCP Check
payloads in its existing typed stage structures. It stores them without inspecting
provider internals. Keeping these fields avoids generic type erasure and compatibility
serialization machinery for a single migrated provider.

Do not add snapshot versions: there is no consumer of Recon/Plan/Check snapshots on
resume today. Resume restores scope and rebuilds those stages. Decide versioning and
strict decoding when a persisted snapshot gains a reader; preserve all existing run,
ledger and report compatibility checks in the meantime.

GCP computes its report contribution; the adapter maps it to the report's existing
input. A simple field mapping is acceptable. A mapping that re-evaluates GCP evidence
means a decision has not moved far enough. The report and `scheck diff` continue to
read persisted report data without importing GCP or contacting a target.

Keep the then-current report schema and reason tables during the GCP extraction. Existing
GCP-specific ownership/matters-most report branches may remain, with tests preserving
their behavior. This is a declared limit of the GCP migration: some new reason codes or
report concepts still require shared changes. It does not justify leaving GCP's
ordinary evidence-to-coverage calculations in the engine.

Moving provider reason wording out of shared tables is a separate Slice 4 decision.
If undertaken, the report must persist the wording so archived comparisons never
call an integration. That requires an explicit schema change and a decision about
older reports; it is not bundled with extraction or required before Supabase.

## Existing collectors constrain later work

These behaviors must survive a future common contract. They do not all need to be
parameters of GCP's functions.

| Provider | Constraint when its orchestration moves |
|---|---|
| Workspace | Optional surfaces and per-mailbox tokens stay private to the gate; approvals and tenant binding retain their current semantics, including the current clock behavior |
| GitHub | Principal tracking and refusal outcomes; follow-up ordering across repository roots; audited mirror reads; selections and judgment placement in the report |
| Web | `Collect` → synchronous suspension of confirmations in live and persisted scope → enrichment; scope observations in Recon, Plan and Analyze; cross-root evidence for judgments; one probe approval flow |

Web stays on its current path during Supabase implementation and GCP migration. Returning suspensions only after
Recon is too late. Before changing that path, add CT12 and choose a mechanism that
applies narrowing before enrichment; do not make a GCP interface carry a speculative
`Narrower`. Scope widening remains exclusively governed by existing scope rules.

Ordered root slices or explicit ordered engine loops preserve request order. Maps
are for lookup, not request iteration. Preserve Check order, rules-version fragment
order and not-judged output order independently; they differ today. If a registry is
later introduced, static assembly must declare these orders and validate membership,
with request-trace tests preserving the actual sequence. No scheduling framework is
needed while the existing explicit calls remain.

## When to introduce shared machinery

Build Supabase first, then use its working adapter when extracting GCP. AWS remains
a separately scoped future feature; it is not part of this implementation handoff.

During GCP's migration, compare its actual adapter with Supabase's. If both repeat
the same orchestration knowledge, extract that part into `internal/integration` and,
if useful, assemble a small static registry in `internal/integrations/builtin`. Keep
provider evidence typed; any necessary type erasure belongs at that one boundary.
If explicit calls remain clearer, retain them and record why. Do not implement and
maintain two framework alternatives in parallel.

Before fixing a shared interface, check it against the Workspace, GitHub and web
constraints above. This prevents a GCP-shaped interface from becoming mandatory for
all providers, without requiring every optional capability up front. Migrate existing
collectors one at a time after the boundary earns its cost.

AWS's signing, role assumption and account/region requirements may justify gate work.
No external provider can bypass admission, redaction or audit. A genuinely new shared
capability can change core code; this is not automatically a failure of modularity.

## Deferred decisions and their triggers

| Decision | Trigger | Default until then |
|---|---|---|
| Shared lifecycle, registry and generic snapshot boundary | GCP and Supabase implementations reveal repeated orchestration decisions | Concrete functions and explicit adapters |
| Shared declaration domains | Two providers consume the same declaration semantics | Narrow provider-owned inputs |
| Snapshot versions and decoding | A persisted snapshot gains a reader | Current stage shapes, no extra version field |
| Report reason text in JSON | Provider wording ownership is implemented in Slice 4 | Existing schema and central reason tables |
| Stage-scoped reader | Shared orchestration introduces retained collection capabilities | Stateless functions, dependency checks and offline-stage tests |
| Provider internals leaving the gate | A concrete extension, such as AWS, demonstrates coupling that a private gate implementation cannot resolve cleanly | Existing gate ownership, shared Google credential loader retained |

Provider locators, schema validation and interview questions remain engine-owned.
Moving them into a registry or converting them to a table is not required for this
refactor. Cross-source rules stay in the engine and consume small typed facts;
integrations do not inspect each other's evidence.

## Compatibility checklist

The plan's CT1–CT12 inventory records the observed test gaps. Establish the baseline
before moving code, then preserve request/audit order, credential behavior, refusal,
incomplete inventory, no-contact scope decisions, redaction, stage shapes, report
text/JSON and exit behavior. Existing goldens are reviewed, not regenerated past.

GCP never reuses a prior success on resume. The two reviewed read-only POST classes
and literal bodies, gate-observed hierarchy admission, same-project child admission,
quota headers and credential checks remain unchanged. The host runner, canary,
elevation and exact write allowances are outside this refactor.

No new read, rule, severity, permission, interview question or operator wording lands
as part of the extraction. The later GCP migration succeeds when its provider
decisions are local and the remaining engine adapter only projects, calls, records
and maps. Supabase adds new
behavior under its feature spec; migration compatibility rules do not prohibit that
feature, and the feature is not permission to change existing collector behavior.
