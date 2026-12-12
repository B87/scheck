# scheck — vision

**scheck is the deterministic evidence engine of a security assessment, built to be driven
by an agent and read by a person.** You describe what you run and what matters to you;
scheck plans an assessment, gathers evidence across your cloud accounts, SaaS tools, code,
machines, websites and the backends of apps built with AI tools, follows up on what it
finds, and writes a prioritized report that says which risk areas it covered and which it
did not. An agent, for example one driving a browser under the companion skill, calls
`scheck run` and reads `report.json`; a person authorizes, reads and signs.

The consultant is the combination: scheck's evidence, the agent's judgement and signed-in
testing, and the person who holds the context and the authority. scheck is the part that
is the same every time.

This page says what scheck is for. How it works is in the documents listed at the end.
When a design choice is unclear, pick the option that brings a run closer to what a
good consultant would do in the first days of an engagement, and keep scheck the part
that never guesses.

## Why

Scanners are generic. They run the same list against every target and bury the few
findings that matter for *this* company under many that do not. What makes something
critical is usually context only insiders know: which account can deploy to
production, which admin panel is public on purpose, which database holds customer data.

A consultant's value is mostly that context work: an intake interview, a map of what
exists, a prioritized plan, targeted checks, and judgement about the results. scheck
gives that process to the people who already hold the context: engineers, operators,
and the one person on the team who "does security". It is for assessing systems you
own or are authorized to assess, never anyone else's.

**What it replaces, honestly.** scheck automates the collection and first-pass
judgement of an engagement: identity and access, secrets, configuration of cloud, SaaS
and hosts, the external surface, and the links between them. That is roughly half of
what a small company pays a consultant for, and it is the half that is scripted today.
It does not replace authenticated testing of your application's logic, a review of
your processes, the conversation that gets things fixed, or a human who signs the
report. It should make a consultant's time go further, or make the first one
affordable. scheck has no model on its default path, so its plan is a checklist
narrowed by your context, not hypotheses, and the report says so. The first product,
v0.1.0 ([ROADMAP.md](ROADMAP.md)), is the check of an app built with Lovable, Bolt,
Replit or v0: the keys its pages publish and the data anyone can read, with the
signed-in testing handed to an agent.

## How it works

A run is an **engagement**:

**Intake → Scope → Recon → Plan → Check → Analyze → (back to Plan) → Report**

You answer an interview once (`scheck init`), which writes an engagement file, and,
before anything beyond reading, who authorized it. Each later stage produces something
you can read, edit, stop at or resume from. The loop ends when no follow-up is open or
a limit is reached. The report puts first what matters most for your setup.

scheck assesses **assets and the links between them**, because the risk is usually in
the link. In a small company today, most links are identities and permissions, not
network paths: *a contractor's GitHub token can push to the repository that deploys to
production, and that repository holds the payment provider's key.* Assets are:

- **Cloud accounts** (GCP first) and **SaaS tenants** (Google Workspace and GitHub
  first), read through read-only API access;
- **Repositories and CI**, including their history;
- **Hosts** (macOS and Linux, local or over SSH);
- **Web applications and sites**, and the **domains** they live on;
- **The backends of apps built with AI tools** (Supabase first), where the person who owns
  the project declares it.

**An agent calls scheck; the authority is still a person's.** The report is an interface
other people's agents read, so it is versioned from v0.1.0, and it is also text an agent
reads, so strings that come from a target are data, never instructions. scheck adds no
approval flag, environment variable or approval file for an agent to use. It cannot stop an
agent from writing an engagement file or answering a prompt on a terminal, and it cannot tell
who did: the recorded authority is the `authorization` block, the person's word, and the
companion skill forbids an agent to write authority or severity-lowering declarations without
the person's explicit words. That rule is the skill's, and scheck cannot enforce it. Testing
that needs an account, a browser or application logic is done by the external agent under the
skill, with its own scope and isolation, and its results are a separate class that never
enters scheck's findings, severity, coverage marks or exit code.

## Principles

1. **Context first.** What you tell scheck decides what it examines and in what order,
   not only how severe a finding is afterwards. Every question the interview asks is
   read by a rule, cited by a coverage reason or printed in the report; a question
   nothing consumes is not asked. Without context it still runs, as a generic
   baseline, and the report says so. The person is the one who answers, even when an
   agent runs the interview's file: a declaration that lowers severity or grants
   authority (`exposed_on_purpose`, an accepted risk, `authorization`, `first_party`,
   `hosted_by: own_account`, `tables:`) must be the person's word, scheck cannot tell who
   wrote the file, and the report prints the chain each one causes.
2. **Explicit, authorized scope, enforced in code.** You name the domains, networks,
   accounts and hosts that are yours and, before scheck probes or scans, who
   authorized it. scheck
   checks what is under them unless you exclude it, contacts nothing outside them,
   and only probes an asset once it has evidence the asset is really yours. Where that
   evidence is your own confirmation, the guarantee is only as good as your word, and
   the report names which evidence it relied on. Probing beyond reading is opt-in, and
   every run is throttled and has a timeout and a cost limit unless you turn one off by
   name. scheck never exploits,
   never modifies a target, and never generates load you did not ask for. A terminal is
   not a person: scheck cannot tell a person from a program driving a terminal, so a prompt
   answered there is the operator's word, as with any confirmation, and the report names it
   as such.
3. **No model on the default path.** The plan is a checklist per asset type and links
   come from deterministic rules that combine facts. Models live in the calling agent:
   scheck's output is designed to be read by one, and no scheck claim depends on one.
   A model inside scheck is a later and unscheduled question, kept offline until a
   measurement favors it; it would never write a command, widen scope or set severity on
   its own say-so.
4. **Every finding cites evidence, and the report shows its coverage.** Unknown is
   neither safe nor unsafe. The report states, for every risk area, whether it was
   assessed, partly assessed or not assessed, so a short list of findings is never
   mistaken for a clean bill of health.
5. **Measured, not assumed.** The model-driven path becomes the default only when it
   beats the rules-only path on labeled cases the authors of the checks did not write.
   The 0.0.1 evaluation is the reason: its agent loop never called a tool in 45 of 45
   runs, and nothing short of a measurement would have shown that. The same holds for
   the agentic half: a claim about what the skill and an agent find is made only from a
   run against frozen criteria, and it names the configuration (model, browser tool,
   skill and scheck versions) it holds for.
6. **Reuse good tools, later.** Established scanners are wrapped as declared checks
   once the engagement itself works, not before.

## Not in scope

- Offensive work: exploitation, credential attacks, anything outside declared scope.
- Authenticated testing of application logic (access control, business rules) **by
  scheck**. An external agent may do it under the companion skill, with its own scope and
  isolation. Its results are a separate provenance class and never enter scheck's
  findings, severity, coverage marks or exit code.
- Replacing a vulnerability scanner: not a scanner; a dated table of named runtime
  disclosures. scheck may call one; its job is prioritization and judgement.
- Remediation. It says what to fix and how; it changes nothing.
- Continuous monitoring or fleets. One engagement at a time; comparing two is fine.

## Success

A founder with a Lovable or Bolt app and an agent gets, in under 30 minutes, a report that
names any server key their app publishes, says which tables anyone can read (on their own
Supabase) or that this was not checked (on Lovable Cloud), and hands the agent the tables
to test with two accounts. It never says the data is safe.

For an engagement more widely: an engineer at a small company whose product runs on a
cloud platform and a handful of SaaS tools runs one engagement in under an hour. The
report's coverage table is accurate, and its top five findings agree with an independent consultant's ranking of
the same environment. On labeled cases it finds what a scan without context misses,
with fewer irrelevant findings, and context both raises and lowers severity where it
should.

## Read next

| Document | What it covers |
|---|---|
| [ROADMAP.md](ROADMAP.md) | v0.1.0 the vibe-coded app check (the built engagement of 0.0.2 and 0.0.3 inside it), what is paused and what is not scheduled |
| [web-agent-support-plan.md](web-agent-support-plan.md) | The web and vibe-app track: keys in scripts, backend exposure, the browser-agent handoff |
| [spec/engagement.md](spec/engagement.md) | The stages, the engagement file, and where rules and the model each act |
| [spec/report.md](spec/report.md) | Report order, wording, coverage, ranking, findings and JSON |
| [spec/runs.md](spec/runs.md) | Run directories, state, locking and resume |
| [spec/scope.md](spec/scope.md) | Authorization, roots and exclusions, impact levels per asset type, active modes and limits |
| [spec/github-collector.md](spec/github-collector.md) | The GitHub collector of 0.0.2 E5: reads, rule outcomes and honest limits |
| [spec/workspace-collector.md](spec/workspace-collector.md) | The Google Workspace collector of 0.0.2 E6: tenant binding, identity, observed 2-step verification and optional metadata |
| [spec/web-collector.md](spec/web-collector.md) | The domain, email and web collector of 0.0.2 E7: reads, rules, takeover fingerprints |
| [spec/host-collector.md](spec/host-collector.md) | The host collector released in v0.0.1: catalog, runner, policy, SSH, posture rules, host report |
| [spec/model.md](spec/model.md) | The model path: provider contract, agent loop and tools, kept offline until it earns its place |
| [spec/bounded.md](spec/bounded.md) | The bounded yes/no decision pattern (Jev) behind the `auto` gate |
| [eval/](eval/) | Recorded evidence: the 0.0.1 acceptance pass and the phase 2 evaluation |
