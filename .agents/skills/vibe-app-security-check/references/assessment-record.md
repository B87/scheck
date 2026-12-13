# Companion assessment record

Use this format for the external browser-agent workflow. It is not a scheck schema,
an import feature or a replacement for the CLI's immutable run/report artifacts.
The skill does not provide a parser or claim machine validation of this worksheet.

Copy `assets/assessment.yaml` to the private assessment output directory. Set actual
timestamps with timezone offsets, and preserve unknown values. Keep identifiers stable
within an assessment. New retests link to previous cases without rewriting their
observations. Treat paths, hashes and timestamps as provenance, not proof that an
untrusted imported artifact is authentic.

## Accounts and expectations

Accounts contain an alias, role and isolated context reference. Never include a
password, token or personal browser-profile path. Record how identity was verified
in the case. The operator supplies known synthetic resources and their ownership.

An expectation has `id`, `statement` and `source`. It is a business-rule declaration,
not evidence that the rule is enforced. Example: “Customers can only view invoices
for their own company,” declared by the app owner.

## Cases

Use a case record for every planned test, including unexecuted tests:

```yaml
id: CASE-001
expectation_id: EXPECT-001
actor: customer-b
resource: operator-supplied-synthetic-invoice-a
preconditions:
  - customer-a can read this synthetic invoice
  - customer-b is verified in a separate isolated browser context
actions: []                 # Exact approved steps, filled from the real test.
expected: customer-b is denied access to customer-a's synthetic invoice
observed: null
observed_at: null
outcome: not_run
reason: test has not started
evidence_refs: []
previous_case: null
retest_result: null
```

`outcome` is one of:

| Value | Meaning |
|---|---|
| `expected_behavior` | This particular completed case met its expectation; no global security claim |
| `unexpected_behavior` | Observations contradict the stated expectation; assess evidence before raising a finding |
| `inconclusive` | Attempted, but identity, control, response or other required evidence was insufficient |
| `blocked` | Missing permission, isolation, scope enforcement, data handling or capability prevented execution. On a `lovable_cloud` or `unknown` backend, a test that needs a request built or altered by the agent is `blocked` with reason `backend_not_owned` |
| `not_run` | Not attempted, for a recorded reason |

For a retest use `retest_result`: `still_observed`, `no_longer_observed`,
`inconclusive` or `not_retested`. `no_longer_observed` requires the relevant case to
complete with verified identity, usable positive controls and comparable conditions.
Explain environment/version changes. It is a case-specific observation, not a claim
that every instance is fixed.

## Evidence

Each entry has `id`, `producer` (`scheck`, `browser_tool` or `operator`),
`observed_at`, `asset`, `actor` where relevant, `description`, `path_or_reference`,
and `limitations`. Use a relative artifact path or a precise existing report/request
reference. Distinguish browser actions/captures from scheck gate request IDs.
A case planned from `assets[].web` cites the observation's `request` id (also listed
in `scheck.web_observation_refs`); the observation is scheck's, the case's result is
the browser's.

Keep screenshot/response references only when those artifacts really exist and have
been sanitized. If the browser exposes no network data, do not claim a status, body
or request trace from a visual result. Omitted unsafe captures must be noted as a gap.
Never store credentials or customer data merely to make evidence look complete.

## Browser findings

Each browser finding has:

- `id`, `title`, `case_refs`, `evidence_refs` and affected `asset`/`roles`.
- `expected`, `observed` and exact `reproduction_steps`.
- `impact` and `proposed_severity` with a reason; this is the agent's judgment.
- `validation_state`: `candidate`, `reproduced` or `human_reviewed`.
- `limitations`, `remediation` and `verification_steps`.
- `reviewer`, `reviewed_at` and `review_disposition` only after a real human review.

A human-reviewed finding may be accepted, rejected or need more evidence; review
alone does not make it valid. Keep a rejected candidate's disposition rather than
silently rewriting history. Do not label the agent itself as a human reviewer.

## Customer-facing draft

Write `review.md` with:

1. App/environment/version, scope, dates and assessment methods.
2. Prioritized findings with provenance and validation state visible.
3. Expectation/case outcomes, including blocked, unrun and inconclusive cases.
4. Fix guidance and concrete verification criteria.
5. Coverage limitations and pending consultant review.

Reference original scheck findings by rule, asset and subject. Preserve their severity
and coverage; any different consultant/agent interpretation is labeled separately.
Do not represent the external assessment's model/browser traffic in scheck's own
`egress` field: it accounts only for what the CLI did. State external data handling
and evidence provenance in the companion report instead.
