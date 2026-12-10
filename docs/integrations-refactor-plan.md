# Introduce integrations with Supabase, then migrate existing collectors

Status: design only; implementation not started. **Build Supabase first among the
providers**, using a concrete provider package and a thin engine adapter. GCP is the
first later migration. Decided 2026-12-10: the web and vibe-app track
([web-agent-support-plan.md](web-agent-support-plan.md), W2a, W1, W2b, W3', W4') is built
first, and this plan's Supabase work follows W4' as the depth path for projects the client
owns.
The boundary is described in [spec/integrations.md](spec/integrations.md), tracked in
[ROADMAP.md](ROADMAP.md), G9.

## Implementation handoff and stop condition

The next implementation work is the web and vibe-app track, W2a then W1, W2b, W3' and W4'
([web-agent-support-plan.md](web-agent-support-plan.md), decided 2026-12-10). **S1–S3
below, define, build and validate Supabase, follow W4'**: the management integration is
the depth path for `own_account` projects, and W4' fixes the outside view and the
`spec/scope.md` amendments it shares with S1. This plan's content is otherwise unchanged.
Do not execute the later GCP/refactor slices as part of that task. Do not build AWS,
migrate another collector or create a universal framework merely because this file
records possible future work.

Read AGENTS.md, VISION, ROADMAP and the integration design before changing code.
Use existing behavior and interfaces where they suffice. The API sketches are
illustrations, not a requirement to create forwarding wrappers. Resolve actual
implementation choices while preserving the gate's enforcement responsibilities.

Supabase is a new feature, so its read surface, credentials, checks and coverage need
a dedicated feature spec before those choices are implemented. This architecture
plan does not authorize an arbitrary API surface or assume that RLS is observable.
Follow the repository's feature-definition and review process for those decisions.

Stop after S3 and report the implemented surface, test results, coverage limitations,
remaining engine wiring and any demonstrated pressure for shared abstractions.
The product's next new provider remains AWS; the first migration candidate is GCP.
Neither starts automatically. Prefer shipping the useful integration over refining
an unused framework.

## Objective

Give Supabase ownership of its collection, evidence, selection, assessment and
coverage from the start. Use that working implementation to guide GCP's later
extraction. Existing collectors continue running on their current paths during this
work. Ordinary provider changes should become local; necessary gate, schema and
shared report changes remain explicit.

An integration is an internal Go package compiled into scheck, not a runtime plugin,
a public SDK or an independently released binary. No registry is required yet.

## First milestone structure

```text
internal/
  integrations/supabase/   Supabase decisions, typed inputs, evidence and results
  collector/               GCP, Workspace, GitHub and web retain their current paths
  engagement/
    collect_supabase.go    Explicit adapter: project inputs, call, record, map
    stage_docs.go          Concrete Supabase fields if required by its feature spec
    gate/                  Credentials, admission, transport, redaction and audit
    report/                Shared rendering and report contract
    severity/              Shared grading
```

Do not create `internal/integration` or `internal/integrations/builtin` yet. Supabase
may use the gate and permitted shared leaf packages but imports neither the
engagement root, report, severity, rules nor another integration/collector. The
engine may import Supabase. Extend dependency enforcement when the package is added.
Keep host collection behind `hostasset`.

## S1 — Define the Supabase feature and its narrow boundary

1. Specify the supported roots, credential source, permitted reads, resource
   admission, findings and explicit coverage gaps using verified provider evidence.
   Use the security-consultant for feature definition as AGENTS.md requires.
2. Define only the typed inputs consumed by those checks. Engine parsing/validation
   stays central; Supabase interprets the declarations for its own rules.
3. List the necessary engine changes: locator/schema validation, stage dispatch,
   persistence, report inputs and operator guidance. These are allowed wiring and
   shared-contract changes, not a reason to invent extension hooks.
4. Identify gate changes for authentication, request admission, projection and
   response handling. Review each new surface explicitly; no unrestricted client
   reaches the integration. A feature requiring an unapproved read stays unbuilt
   until its surface decision is recorded.

**Done when:** a Supabase feature spec defines what will be read and reported, and
its implementation/test slices are bounded. Do not infer the feature from the
GCP API shape or promise complete coverage of a platform based on metadata alone.

## S2 — Implement Supabase through explicit typed calls

1. Place provider operations, evidence, parsing, selection, rules, coverage and
   notes in `internal/integrations/supabase`. Keep transport, credentials and
   admission in the gate.
2. Use concrete functions for collecting, planning and assessing as needed by the
   feature. Plan/Analyze receive and retain no reader. Reuse shared judgments and
   coverage types; do not copy a common model into new provider-specific equivalents.
3. Keep `collect_supabase.go` small: project validated input, invoke the provider,
   record outcomes, map report contributions and attach gate traces. Provider
   algorithms and rule interpretation belong in Supabase.
4. Add explicit dispatch and typed stage fields where needed. Choose and test the
   new integration's execution position without reordering existing providers.
5. Reuse the current report schema where it represents the feature accurately.
   Any required format change is named, tested and versioned under the existing
   report rules; do not add fields just to support a future plugin framework.

**Done when:** the specified Supabase feature runs through the engagement stages
and gate with honest partial/refused outcomes. Existing collectors retain their
behavior. No generic lifecycle, type-erasure layer, reflection validator or new
snapshot-version system is required.

## S3 — Validate the feature and stop

Use deterministic fake-provider tests for the specified surface: scope and child
admission, exclusions, credential failure, redaction/projection, pagination/budgets,
partial evidence, request ordering, stage/report output and resume behavior. Choose
reuse semantics explicitly in the Supabase spec; do not inherit GCP's policy by
accident. Run normal regression and required repository checks. Live acceptance, if
required by the feature spec, remains separately authorized and recorded.

Demonstrate maintainability without adding test-only product features: trace where
one existing Supabase rule and one selection or declaration-interpretation decision
would change. Their algorithms should live in the Supabase package. Document any
adapter edits genuinely required by new inputs or shared report concepts.

**Done when:** S1's feature acceptance criteria and repository checks pass, and the
provider boundary hides real decisions. Report any unmet live gate honestly. Stop
here; a directory plus forwarding functions alone does not establish a useful boundary.

## Later work — candidates, not an implementation queue

The GCP slices below preserve the existing extraction analysis for use after
Supabase works. They are not prerequisites for Supabase. Decide whether to start
GCP from the actual Supabase implementation; assess further migrations separately.

## Compatibility and security requirements for later migrations

- Preserve YAML, commands, finding IDs, severity, exits, report text/JSON, stage
  shapes and request ordering. No format change in the GCP extraction.
- Keep the runner as the sole host execution boundary and the gate as the sole
  network boundary. Integrations name declared operations, not arbitrary requests.
- Keep scope, exclusions, windows, budgets, credential attachment, redaction,
  truncation, projection and audit in the existing enforcement path.
- Recon and Check collect; Analyze judges. Plan and Analyze receive and retain no
  reader. Evidence/results remain data, not sessions containing transport.
- Preserve GCP's no-reuse behavior on resume, credential checks and quota handling.
  Persisted evidence cannot restore credentials or resource admission.
- Preserve strict report reading and comparison semantics; an unsupported value
  must not become empty successful evidence.
- Preserve the host canary, runner rules and exact integration-test write allowances.

Governing documents: [VISION.md](VISION.md), [spec/scope.md](spec/scope.md),
[spec/runs.md](spec/runs.md), [spec/report.md](spec/report.md),
[spec/engagement.md](spec/engagement.md) and [spec/gcp-collector.md](spec/gcp-collector.md).

## Slice 0 — Establish the baseline

The recorded starting commit is `48736e7` (`release/v0.0.3`, PR #36), G1 steps 1–5.
The design baseline is recorded; implementation and characterization work remain.
G1's live-test gate was not run at that baseline and is not closed by this refactor.

Before starting implementation, record intervening changes and the actual starting
commit. Check the existing four collectors for constraints on the extraction, as
listed in the spec. Preserve those constraints without turning every special case
into an argument of GCP's API. Keep package moves separate from behavior changes.

**Done when:** baseline, ownership boundaries, compatibility gaps and implementation
sequence are explicit. No universal contract must be approved to finish this step.

## Characterization tests — before GCP moves

Use the existing `gcpRun`/`fakeGoogle` harness in
`internal/engagement/collect_gcp_test.go`. CT1–CT10 cover the recorded GCP gaps;
check current tests before adding duplicates. Establish these on the old paths in
one test-only commit or pull request. CT11 is optional. CT12 is due before web
orchestration changes, not a blocker for an isolated GCP extraction.

Use deterministic traces and normalize only legitimate runtime metadata. Run the
new ordering tests repeatedly (`-race -count=20`) to establish a stable baseline;
run other targeted tests and the normal required checks without adding redundant
repeat loops. Never widen assertions to conceal a changed read or claim.

| Id | Test |
|---|---|
| CT1 | The organization root's full ordered trace (only the count, 39, is pinned today) |
| CT2 | The ordered `(op, asset, stage, decision)` tuples of `audit.jsonl`, for a project root and an organization root |
| CT3 | The shape of `recon.json`, `plan.json`, `check.json` and `findings.json` for GCP, volatile fields normalised (a golden or a recursive key and type comparison) |
| CT4 | Incomplete inventory through the engine: the request budget cut, a failed list page, and the folder-depth cap (which has no test at any level) |
| CT5 | A failed token exchange (the fake already returns `invalid_grant`, no test uses it) and a 401 after a successful bind, with the trace, status, reason, exit and the audit line |
| CT6 | Resume of a GCP run: the second session sends the same ordered trace, calls the token endpoint again, and rewrites `recon.json` (needs a resume entry point in the harness) |
| CT7 | A declared project outside the organization: nothing is sent for it |
| CT8 | The credential check's position on an organization root, and the cap of 100 projects through the engine |
| CT9 | The quota project header on every request of an organization root |
| CT10 | One report built from the engine's own run for each root kind (the `gcp-*` goldens use hand-made evidence) |
| CT11 | Optional: an exit code through `cmd/scheck` and one `scheck diff` pair over GCP reports |
| CT12 | The web collector's Recon sequence through the engine: `Collect`, then a provider fingerprint suspends an operator's confirmation, then enrichment's read of a confirmed path on that name is refused (`address_moved`) while the front-page allowance still holds. The scope narrowing and the suspension list are unit-tested today; their order in Recon is not. It lands before web orchestration moves, or earlier if a shared change affects this sequence |


Before each later collector moves, audit its engine-level coverage in the same way.
The simplification removes framework machinery, not scope or compatibility tests.

## Slice 1 — Move GCP into `internal/integrations/gcp`

1. Move the current GCP operations, evidence, selection, rules, tables, coverage and
   tests together, retaining their function signatures.
2. Update imports and code-path references in specs, AGENTS.md and the scheck skill.
3. Extend `scripts/depcheck.sh` in the same commit to cover both collector and
   integration paths. Preserve existing restrictions.
4. Leave credentials, binding, admission and the shared Google credential loader in
   the gate. Do not introduce a registry or rename wire keys.

**Done when:** package location changes, behavior and dependency restrictions do not.
This slice alone is not the useful milestone; the following extraction must follow.

## Slice 2 — Move GCP decisions behind typed functions

Keep `internal/engagement/collect_gcp.go` as the explicit engine adapter. Move its
provider decisions into the GCP package rather than replacing it with registry dispatch.

| Current decision | Destination | What the adapter still does |
|---|---|---|
| Recon's walk → selection → credential-check sequence and credential/quota notes | GCP Recon function | Obtain gate, call, record evidence, log returned warnings |
| `gcpView` interpretation of people, project admins, backups and matters-most | Private GCP context conversion | Project validated declared values into a narrow GCP input |
| `placeGCPProjects` interpretation of whole/partial inventory | GCP child-outcome calculation | Apply outcomes to canonical asset records |
| `planGCP`/`checkGCP` provider work | GCP Plan/Check functions, reusing existing selection/collection code | Iterate roots in order, record existing plan/check payloads |
| GCP `Judge`, coverage and single-provider notes including C4 | GCP Analyze result | Apply shared grading and contribute to report inputs |

Use the concrete GCP function sketch in the spec as an illustration. Exact exported
names are implementation choices; do not wrap an existing function solely to give it
a lifecycle name. Keep `Evidence`, `ProjectSelection` and existing finding types.
No `Lifecycle[E,P]`, `Erase`, universal declaration model or capability union.

The narrow input must distinguish a declaration's absence from an explicitly empty
value. The adapter copies canonical IDs and declared values; it must not decide
project-admin precedence or how addresses match IAM members. An extra input field
may require an explicit adapter edit. Do not pass `*run`, `Resolved`, credentials or
callbacks to avoid such edits.

Plan/Analyze have no reader. Use stateless functions, dependency restrictions,
call-graph review and focused tests that offline stages send no requests. Do not
build a runtime reflection validator. A closable stage reader is deferred unless a
later shared orchestration design actually retains collection capabilities.

Keep root iteration and Check scheduling explicit in the engine. Preserve Workspace
→ GCP → GitHub → web probes, the existing rules-version fragments and not-judged
line order. Preserve existing engine/setup error handling. Collection refusals and
partial results remain data; outcome recording preserves refusal precedence.

**Done when:** changing GCP's collection sequence, selection, declaration interpretation
or child-outcome logic requires no corresponding algorithm change in the engine.
A typed call or value projection may remain. Characterization traces stay unchanged.

## Slice 3 — Return GCP assessment and report contributions

1. Have GCP compute its raw judgments, coverage plans, notes, inventory/population
   completeness, principal summary and redaction metadata from its evidence.
2. Map those results to the existing report input in the adapter. Attach the gate's
   transport trace there. Reuse `finding.Judgment` and `finding.CoveragePlan` rather
   than inventing alternative shared representations.
3. Keep grading, acceptances, coverage marking and exit precedence central. Keep
   cross-source C1–C3 notes and people aggregation in the engine; providers expose
   small typed facts rather than inspect each other's evidence.
   Keep C4 contributions distinct from asset inventory notes, preserving their
   engagement-level position after C1–C3, root order and `source+detail` deduplication.
4. Retain the current typed GCP fields in `stage_docs.go`, JSON tags and Check
   payloads. Storage may name GCP types but must not interpret their internals.
5. Keep report reason tables, existing finding-owner/matters-most relationship
   handling and the report schema unchanged. These remaining shared decisions are
   an explicit limitation, not a hidden promise of total package independence.

No generic snapshot store, compatibility serializer, `any` payload or snapshot
version is needed. A versioning policy is decided when a snapshot gets a reader;
existing run/ledger/report strictness stays in force.

**Done when:** ordinary GCP evidence-to-judgment/coverage/summary logic lives in GCP,
and the adapter only maps its results. Stage, text and JSON fixtures remain unchanged.
A new reason code or shared report concept may still require a report edit.

## GCP migration success criteria

**CT and Slices 1–3 complete the later GCP migration.** Compare its boundary with
the working Supabase integration. Stop after the extraction and validation; Slices
4–6 remain optional decisions, not a commitment to finish an architectural program.

The milestone is reviewable through these concrete change scenarios:

| Change scenario (not implemented by this refactor) | Expected edit locations |
|---|---|
| Change project-selection priority or an existing rule over existing evidence | GCP implementation, its tests and spec |
| Change how declared admin entries are interpreted | GCP context conversion, its tests and spec |
| Add a declared value consumed by GCP | Schema/validation if needed, narrow input projection and GCP consumer |
| Add a new API read requiring admission or credentials | GCP and the gate, with security specs and tests |
| Add a new shared coverage/report concept | GCP contribution and the shared report contract |

Review the resulting adapter for decisions rather than line count. It may name GCP,
loop over roots and map fields. It must not walk inventory to decide child outcomes,
reconstruct credential warnings, interpret IAM policies or rebuild GCP context rules.

## Slice 4 — Optional report wording ownership

This slice starts when moving provider reason wording has a concrete maintenance
benefit. It does not block Supabase or require moving every report branch at once.

Today `scheck diff` obtains some wording from central reason tables. To move those
sentences into integrations while keeping archived reports independent of them:

1. Decide and document the persisted representation and older-report fallback.
2. Make a separate named schema change, for example an optional reason `text` field
   with a MINOR bump. Keep current reader rejection rules; update JSON fixtures
   deliberately and keep operator wording unchanged.
3. Only then move GCP's reason rows into its supplied report data. Text and comparison
   output must remain unchanged, and no archived report calls an integration.

**Done when:** the selected provider wording is owned locally and persisted with a
reviewed compatibility policy. Until this slice starts, keep the current tables.

## Slice 5 — Learn the shared boundary from a second integration

Once Supabase works and GCP is being migrated, compare their concrete typed
adapters. This is the earliest point to commit to a shared lifecycle; a similar
name or paper sketch is insufficient evidence. During that migration:

1. Identify repeated orchestration decisions, not merely similar function names.
2. If a common contract simplifies both, extract only that contract and a small
   static registry. Create `internal/integration` and `integrations/builtin` then,
   with assembly at the command boundary. Otherwise keep explicit adapters and
   record the reason; the feature is not blocked by a purity goal.
3. Before fixing the shared interface, check the spec's concrete Workspace, GitHub
   and web constraints. In particular, preserve web's mid-Recon suspension and
   GitHub's cross-root follow-up ordering. Do not force them into a per-root session.
4. If introducing registry dispatch, validate duplicate IDs, routing and declared
   ops before contact. Declare the independent execution/output orders in static
   assembly, validate membership and pin actual request order with tests.
5. Migrate Workspace, GitHub and web one at a time when the demonstrated boundary
   helps them. CT12 precedes changes to web's sequence. Keep hostasset separate.

Any necessary type erasure stays at the assembly/serialization boundary. A universal
engagement view, reflection validator or generic optional-capability framework is
not a default part of this step.

**Done when:** the shared boundary adopted, if any, reduces repeated decisions and
works for concrete callers. A new provider may still introduce a genuine shared
concept requiring a core change. Do not expand an interface only to forbid that edit.

## Slice 6 — Revisit provider-specific gate internals when needed

Use a concrete extension, such as AWS signing/role assumption, to decide whether
provider code in the gate needs better encapsulation. A private implementation
inside the gate is an acceptable final result.

- Preserve one admission/send path, gate-observed hierarchy/resource membership,
  redaction, projection, audit and credential isolation.
- Keep the Google credential loader shared with Workspace.
- Any new authentication exchange or POST shape is separately declared and reviewed
  in the provider feature, never smuggled into this refactor.
- Move privileged code outside the gate only if it reduces coupling without exposing
  raw responses, credentials or mutable admission state to collection/rule code.
  Update security specs and dependency checks together; no broad import exemptions.

**Done when:** a demonstrated coupling problem is resolved while enforcement stays
central. No move is required merely to put every provider file in one directory.

## Verification and review

For a migration, compare request/audit traces, stage shapes, judgments, reports
and exits against its baseline. For Supabase, test the specified new behavior and
regressions in existing collectors. Verify refusal, exclusions, incomplete evidence,
redaction, expiry and resume in both cases. Run the repository's required `make check`,
dependency checks and race tests. Structural migrations need no live target reads;
Supabase's feature spec determines its own acceptance requirements.

Use the spec-steward to sync docs. Use modularity review when fixing a new interface;
follow the repository's code-reviewer timing and one-review-per-slice budget. The
Supabase feature needs the consultant/client passes applicable to new checks
and operator interaction. A later structural migration does not add those passes
unless it changes that behavior. Never regenerate past an unexplained golden
difference.

No code, package or schema is created by this planning change. The spec, plan,
roadmap and AGENTS.md planned-layout rows must agree on what is deferred.
