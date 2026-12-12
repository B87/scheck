# Evaluation records

Recorded evidence: frozen criteria, evaluation results and release acceptance passes.
Records are appended to, never rewritten, so they cite documents as they were when the
record was made. Before 2026-10-06 that meant `docs/SPEC.md`, `docs/ROADMAP-0.0.1.md` and
`docs/ROADMAP-RESEARCH.md`; read them at the record's commit in git history. Their
contracts now live in `docs/spec/` (`host-collector.md`, `model.md`, `bounded.md`).

| Record | What it is |
|---|---|
| `acceptance-0.0.1.md` | The 0.0.1 release acceptance pass |
| `phase2-criteria.md` | The criteria the model path was judged against, frozen before the run |
| `phase2-results.md` | The model path's evaluation: failed, so no model assesses a host |
| `results-*.md`, `results-*.json` | The raw records behind `phase2-results.md` |
| `lab-0.0.2-domain.md` | The 0.0.2 lab's domain part: where its sealed labels are, their hash, the seeder and the false-positive target |
| `e5-closing-review-2026-10-10.md` | E5 whole-slice offline review, wording fixes and pending token/lab/live acceptance prerequisites |
| `e5-credential-decision-2026-10-10.md` | Owner-approved unranked credential warning, offline verification and honest postimplementation evaluation plan |
| `e6-authentication-definition-2026-10-10.md` | Targeted AI authentication DEFINE contract for E6 step 1; no measurements or acceptance |
| `e6-definition-2026-10-10.md` | E6 AI definition and wording reviews, the missed historical lab seal, and pending independent evaluation prerequisites; no measurements or acceptance |
| `e6-identity-definition-2026-10-10.md` | Targeted E6 step-3 AI parser, privilege, date and coverage DEFINE contract; implementation and verification pending |
| `e6-identity-verification-2026-10-10.md` | E6 step-3 offline rule verification, projection/login corrections and fresh follow-up review; no live or independent acceptance |
| `e6-inventory-review-2026-10-10.md` | E6 step-2 AI consultant/client/modularity reviews, software-check status and deferred report wording; no live or independent acceptance |
| `e6-inventory-verification-2026-10-10.md` | E6 step-2 adversarial cursor/refresh corrections, green final offline checks and fresh follow-up review; no live or independent acceptance |
| `e6-two-step-definition-2026-10-11.md` | Targeted E6 step-4 AI DEFINE contract for observed 2-step verification; no software tests, measurements or acceptance |
| `e6-two-step-verification-2026-10-11.md` | E6 step-4 implementation, DEFINE differences, AI consultant/client/modularity reviews, adversarial corrections, green offline checks and fresh follow-up review; no live or independent acceptance |
| `e6-oauth-definition-2026-10-11.md` | Targeted E6 step-5 AI DEFINE contract for optional OAuth grant metadata; no software tests, measurements or acceptance |
| `e6-oauth-verification-2026-10-11.md` | E6 step-5 implementation, DEFINE differences, AI consultant/client/modularity reviews, adversarial corrections, green offline checks and fresh follow-up review; no live or independent acceptance |
| `e6-forwarding-definition-2026-10-11.md` | Targeted E6 step-6 AI DEFINE contract for optional Gmail forwarding metadata and the owner's decisions; no software tests, measurements or acceptance |
| `e6-forwarding-verification-2026-10-11.md` | E6 step-6 implementation, DEFINE differences, AI consultant/client/modularity reviews, green offline checks; adversarial review pending; no live or independent acceptance |
| `e6-mailbox-authorization-2026-10-11.md` | E6 mailbox-authorization gate, offline only: fake servers and unit tests, green `make check`; release gate 11 not accepted; no live tenant and no independent acceptance |
| `e6-decisions-2026-10-12.md` | Owner decisions of 2026-10-12: S7 is a coverage gap, not exit 2; `directory_oauth` needs no `authorization.mailboxes` entry. No code change, no acceptance pass, no live tenant |
| `e6-closing-review-2026-10-12.md` | E6 step 7: offline reviews, documentation drift fixes, and attributed live measurements on one authorized tenant. Not acceptance; recall, false positives and the E3 seal were not passed |
| `e6-federation-2026-10-18.md` | Owner decision to build option A of the E6 step 4 federation blocker (`access.mfa[i].sign_in`), the AI DEFINE and client interview pass, first adversarial review fixes; re-review pending; offline only, no live tenant, no acceptance |
| `deferred-gates-0.0.2-2026-10-25.md` | The 0.0.2 gates: none run, merged into `main` without them on 2026-10-24; the lab gates deferred to v1.0.0 on 2026-10-25; what remains unmeasured. Not an acceptance |
| `web-browser-pilot-2026-12-11.md` | The web track's first blind browser-agent pilot: the app-assessment skill on the two lab apps, scored against `lab/apps/EXPECTED.md`; Ledgerly 6 found, 1 not tested; Tallybook no false positive. One run per app, not sealed, not an acceptance |
| `recut-definition-2026-12-12.md` | The v0.1.0 re-cut: the `security-consultant`'s definition (AI, `claude-opus-5-5`) for the vibe-coded app check, each recommendation with the maintainer's disposition, and what stays open. No measurement, gate or acceptance; criteria not frozen |

New releases add `acceptance-<version>.md` (see `../RELEASING.md`), and any model
feature that becomes a default adds its frozen criteria and results here first.
