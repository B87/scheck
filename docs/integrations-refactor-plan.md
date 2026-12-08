# Refactor collectors into integrations, starting with GCP

Status: proposed implementation plan; no refactoring implemented by this document.
Written: 2026-12-08.

## Objective

Make each integration own its collection, assessment, evidence and coverage so that
ordinary provider changes do not require edits throughout the engagement engine and
report. Start with GCP, prove the contract with the other existing collectors, and
preserve the current security boundaries.

Use explicitly registered modules compiled into the binary. Runtime plugins,
third-party installation, new checks, new permissions and host redesign are outside
this refactor.

The first milestone keeps GCP's credential and admission implementation inside the
gate. Moving that implementation is a later design checkpoint, not a prerequisite
for useful modularity.

The refactor starts after G1 (`g1-gcp-collector`) is merged into `release/v0.0.3`,
so that the contract is fitted to a complete collector, including its credential
warning and declarations (G1 step 5), and so that no G1 review has to tell a moved
line from a changed one. It is its own slice and its own pull request.

The project is in beta, so package names and layout may change freely: the move
from `internal/collector/` to `internal/integrations/` is accepted churn. What a
slice preserves is behaviour, so that a deterministic comparison can show nothing
else changed; a deliberate format change is its own step, named as one.

## Target structure

```text
internal/
  integration/             Contracts and registry
  integrations/
    builtin/               Explicit assembly, injected by the CLI
    gcp/                   GCP lifecycle, evidence, rules and coverage
    workspace/             Subsequent migration
    github/                Subsequent migration
    web/                   Subsequent migration

  engagement/              Stage coordination and cross-integration rules
    gate/                   Transport, credentials and admission
    report/                 Rendering and coverage aggregation
    severity/               Shared severity policy
```

The engine depends on integration contracts. The assembly package imports concrete
integrations and is used at the command/application boundary. Integrations do not
import `internal/engagement` or one another.

Create packages only in their implementation slice. Keep the existing host
collector behind `internal/engagement/hostasset`.

Vocabulary: "integration" names the Go packages and the contract. The wire name
`collector` in stage documents and reports stays until a format change renames it
on purpose; the specs say which word means what, so the two do not drift.

## Compatibility and security requirements

- Preserve engagement YAML, command behavior, finding IDs, severity, exit codes,
  report JSON/text, stage output shapes and request ordering.
- Retain existing wire names such as `collector` and `gcp`. Renaming Go packages
  does not require changing public formats.
- Preserve `runner.Run` as the host execution boundary and `gate.Send` as the
  network execution boundary. Integrations name declared operations; they do not
  receive unrestricted HTTP clients or construct arbitrary requests.
- Keep scope, exclusions, authorization windows, budgets, credential attachment,
  redaction, truncation and audit enforced by the gate and policy packages.
- Keep evidence distinct from judgments. Recon and Check collect; Analyze judges.
- Plan and Analyze receive no reader and must not retain one through a
  network-capable session.
- Preserve GCP's explicit no-reuse behavior on resume. Persisted evidence never
  restores credentials, hierarchy admission or permission to contact a resource.
- Preserve strict report reading and comparison semantics. Do not silently drop
  unknown fields or interpret unsupported evidence as an empty successful read.

Governing documents: [VISION.md](VISION.md), [ROADMAP.md](ROADMAP.md),
[scope.md](spec/scope.md), [runs.md](spec/runs.md), [report.md](spec/report.md),
[engagement.md](spec/engagement.md) and [gcp-collector.md](spec/gcp-collector.md).

## Slice 0 — Establish the baseline

Start from a stable commit of the current G1 work. At planning time the working
tree contains active Compute and Cloud SQL changes; do not combine those feature
changes with package moves.

1. Identify the starting commit and the G1 steps it includes.
2. Record existing deterministic fixture outputs: requests, stage documents,
   judgments, reports and exits.
3. Identify tests covering project roots, organization roots, excluded projects,
   incomplete inventory, expired credentials and resume.
4. Record the implementation slices and ownership decisions in the roadmap and an
   architecture spec before implementation, and update the Layout tables in
   `AGENTS.md`, which fix package locations ahead of their slices.
5. Design the contract with the `modularity` subagent in *design* mode, before any
   interface is fixed. Sketch how each existing network collector maps onto the four
   operations, not GCP alone: Workspace (optional surfaces, per-mailbox approvals,
   tenant binding), GitHub (repository selection, follow-ups, the mirror) and web
   (discovery, DNS, probes and their approval). Then fit AWS on paper (accounts
   under an organization, STS role assumption, per-region reads) as a later
   consumer, and Supabase (a Management API token, organization and projects,
   database and API settings) as the one built first. A capability the sketches
   need goes in the contract; one only a
   hypothetical provider needs does not.

**Done when:** the starting commit, the compatibility checklist and the contract
sketch, fitted on paper to all four collectors, Supabase and AWS, are explicit.

## Slice 1 — Move GCP into `internal/integrations/gcp`

Perform the package move while retaining existing function signatures and behavior.

1. Move GCP operations, evidence, selection, rules, tables, coverage and tests
   together from `internal/collector/gcp`.
2. Update imports and documentation references: the specs cite code paths, the
   `AGENTS.md` Layout tables and the `scheck` skill name them. Run the
   `spec-steward` in *audit* after the move.
3. Leave GCP's credential, binding and admission implementation in the gate.
4. Extend `scripts/depcheck.sh` immediately to cover both old collectors and new
   integrations. A directory move must not remove dependency enforcement.

**Done when:** GCP behaves identically under its new path and retains the same
dependency restrictions.

## Slice 2 — Introduce the registry and GCP lifecycle contract

Add a small `internal/integration` contract and an explicit registry. Construct the
built-in registry at the command/application boundary and inject it into the
engagement engine.

| Operation | Inputs and responsibility |
|---|---|
| Recon | Declared root, declaration view and gate-backed reader → evidence and collection outcome |
| Plan | Evidence and declarations → selection, preview and limitations |
| Check | Evidence, plan and gate-backed reader → additional evidence and outcome |
| Analyze | Evidence and declarations → existing `finding.Judgment`, coverage and notes |

1. Move GCP-specific lifecycle work from `internal/engagement/collect_gcp.go` into
   the integration, including context conversion and outcomes for declared
   projects beneath an organization.
2. Replace GCP branches in stage dispatch and `judge.go` with registry dispatch.
3. Preserve the Workspace → GCP → GitHub Check order through explicit scheduling
   information; credential lifetime must not become an accidental ordering change.
   Before fixing the contract, check it against Workspace's lifecycle as well
   (Slice 0's sketch): an interface shaped by one collector is the risk this slice
   carries.
4. Pass narrow declaration views instead of `*run` or the whole `Resolved` object.
   Keep GCP-specific context construction inside GCP.
5. Validate registrations before target contact: duplicate IDs, ambiguous routing
   and invalid operation declarations must fail explicitly.
6. Preserve unavailable, refused and incomplete collection outcomes as results;
   do not turn each into an orchestration exception.

**Done when:** a GCP collection or assessment sequence change no longer needs a
GCP branch in the engine.

## Slice 3 — Remove concrete GCP types from shared stage state

Separate in-memory module state from persisted stage documents.

1. Give GCP ownership of its typed evidence and plan serialization.
2. Have the engine store and route module snapshots without inspecting GCP
   policies, projects or service accounts.
3. Use a compatibility serializer to retain the current `recon.json`, `plan.json`
   and `check.json` keys and shapes. Do not introduce a new disk format solely to
   simplify Go types.
4. Keep decoding strict wherever snapshots are read. Unsupported formats or
   malformed payloads must not become empty evidence.
5. Give each integration's snapshot its own format version, written beside it.
   Resume and `ReadReport` refuse a version they do not know, by name, rather than
   decoding it as best they can.
6. Keep concrete types within the integration. Any type erasure belongs at the
   registry or serialization boundary, not throughout the implementation.
7. Keep evidence format, collection semantics and assessment rules conceptually
   separate. This refactor does not relax current reuse or build-version checks.

**Done when:** shared stage structures no longer import GCP evidence types, while
existing stage-format fixtures still pass.

## Slice 4 — Remove GCP-specific report and relationship handling

Have the integration supply complete common inputs:

- Judgments and coverage plans.
- Collection and population completeness.
- Principal descriptions and notes.
- Finding ownership and collection relationships.
- Plan previews and reasons for checks not being selected.

Use these inputs to remove GCP branches from report building, rendering and the
“data that matters most” handling. Distinguish collection relationships from
authorization: a report relationship grants no scope.

Reuse `finding.Judgment` and `finding.CoveragePlan`. Final severity, acceptances,
exit precedence and coverage marking remain centrally governed. The report must
remain independent of concrete integrations, including when reading an archived
report for `scheck diff`.

A consequence: any text an integration supplies (reason sentences, coverage
groups and sub-items, not-judged lines, notes) is written into `report.json` when
the report is built. `report.ReadJSON` and `scheck diff` read it from there and
never call an integration, so an archived report reads the same after the
integration that wrote it changes or is removed. Today some of that text lives in
central tables (the reason table in `internal/engagement/report/text.go`); moving a
row into an integration moves it into the report as data.

**Done when:** adding a GCP rule or coverage group requires no GCP-specific renderer
change, and report goldens remain unchanged.

## Slice 5 — Prove the contract with the remaining collectors

Migrate one integration per implementation slice, in this order:

1. **Workspace:** validates optional surfaces, tenant binding and mailbox
   authorization.
2. **GitHub:** validates repository selection, follow-ups, mirrors and principal
   changes.
3. **Web:** validates discovery, DNS, entry points and probe approval.

Add contract capabilities only when a migration demonstrates the need. Do not
design a universal plugin interface around hypothetical providers. Cross-source
rules remain in the engagement layer and consume small typed facts rather than
importing another integration's evidence implementation.

Keep host collection behind `hostasset`; its runner boundary does not need to
change to achieve modular network integrations.

**Done when:** all network collectors use registry dispatch and own their
provider-specific behavior in their integration directories.

## Slice 6 — Revisit provider-specific gate internals

After at least two integrations exercise the lifecycle contract, assess whether
GCP's gate implementation benefits from a trusted provider adapter. This is a
separate design checkpoint and may proceed before all Slice 5 migrations finish.

1. First encapsulate the GCP implementation behind a narrow, private interface
   inside the gate.
2. Move it under `integrations/gcp/access` only if that reduces coupling without
   exposing raw-response handling, credentials or mutable admission state to
   collection and assessment code.
3. Preserve gate ownership of transport, audit, redaction and final enforcement.
   Authentication exchanges remain declared, audited operations.
4. Keep the shared Google credential loader shared with Workspace.
5. Keep resource admission based on gate-observed evidence, including hierarchy
   walks and same-project resource lists. A collector cannot assert membership.
6. Preserve the reviewed POST classes and literal bodies. A provider adapter
   cannot approve arbitrary HTTP requests or label an unreviewed POST safe.
7. Update the security specs and dependency checks together with any boundary
   relocation. Do not grant the entire integrations tree privileged imports.

A private implementation inside the gate is an acceptable outcome if extraction
would create a wide callback interface or weaken encapsulation.

**Done when:** ordinary provider extensions are localized, while new security
capabilities still receive explicit boundary review.

## The next integration is the acceptance test

Do not build another integration before Slices 0–4 to strengthen the contract. Four
network collectors already differ in credentials, binding, selection, optional
surfaces and approvals; Slice 0 fits the contract to them, and to Supabase and AWS
on paper. A fifth collector built on the old shape would be one more migration, and
it would add engine branches the refactor then removes.

Build Supabase on the contract after the first milestone (decided 2026-12-08),
then AWS. Supabase's pull request is the measure of the refactor: a Supabase rule,
read or coverage group that needs a change outside its integration, the gate and
the specs names a gap in the contract, fixed there, not worked around in the
engine. It suits that role because it is small, can be live-tested and seeded in
the lab on a free project, and is the first provider outside Google and GitHub: its
own credential (a Management API access token from the environment), an
organization with projects, and settings whose risks sit in data access (Row Level
Security, the API keys' reach, network restrictions, backups). The roadmap entry
that adds it fixes its checks with the `security-consultant`, as for any collector.

AWS follows on the same contract. It asks what Supabase does not: a signed-request
gate binding (SigV4, STS role assumption), accounts under an organization and
per-region reads. That makes it the provider for Slice 6's question about moving
provider code out of the gate. `docs/ROADMAP.md` names AWS as the next collector
after GCP; Slice 0's roadmap entry records the new order.

## Verification and review

For each implementation slice:

- Use existing behavior tests and add targeted compatibility tests where the new
  boundary introduces risk.
- Compare deterministic request traces, judgments, stage snapshots, reports and
  exits. Account only for legitimate runtime metadata differences; do not widen
  tolerances to hide changed observations or claims.
- Verify no-contact intake, exclusions, redaction, refusals, incomplete coverage,
  token expiry and resume behavior.
- Run `make check`, including its dependency checks and race tests.
- Use the spec-steward to sync documentation before checks and review.
- Run the required fresh code-reviewer after checks pass and before committing.
  Follow the repository review budget: one review per slice; one additional round
  only for reproduced security-boundary must-fixes, scoped to those fixes; no
  third round.
- Use modularity review when a new interface is fixed or a migration exposes
  duplicated structure. Consultant/client review is needed only if the scope
  expands into new checks, judgments or operator wording.

Live target reads are unnecessary for this refactor. Do not change host integration
test write tolerances. No behavior changes should be hidden in regenerated goldens.

## First milestone and success criteria

**Slices 0–4 are the first milestone.** GCP owns its lifecycle, evidence and report
inputs while the existing gate continues to own credentials and admission.

The practical success criterion is that a normal GCP rule or collection change
touches the GCP integration, its tests and its spec, without new provider branches
in stage dispatch, shared evidence structures or rendering. A genuinely new
security capability or shared report concept may still require a core change.

The plan does not require runtime loading, a public plugin SDK, a new engagement
format or new security checks.
