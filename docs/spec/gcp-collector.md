# scheck — Google Cloud (GCP) collector specification

The collector for `cloud: gcp:` roots (`internal/collector/gcp`, 0.0.3 G1): what it
reads, what each rule fires on, is disproved by and abstains on, its base severity, and
what the report never claims. Status: design. It becomes contract as each step of G1
lands ([ROADMAP.md](../ROADMAP.md), "G1 — GCP collector"). Steps 1 to 5 are built, so
what this file states as decided is contract, except what it marks *unconfirmed* or "to
verify in the live test": the `make live` test is written and has not been run. Step 1 is built: the gate's binding (`internal/engagement/gate/gcp.go`), the
root bind, the organization's hierarchy walk, Recon wiring and the report's area predicate. Step 2
is built: the `getIamPolicy` class, the policy, service account and key reads, the IAM rules
(`iam.go`, `keys.go`, `policy.go`, `tables.go`), Plan's project order and Check's reads
(`selection.go`), the coverage plans (`coverage_plan.go`) and their engagement wiring
(`internal/engagement/collect_gcp.go`). Step 3 is built: the Compute and Cloud SQL lists
(`compute.go`), the two firewall rules (`firewall.go`), the three Cloud SQL rules (`sql.go`)
and the shared port list `internal/ports`. Step 4 is built: the Cloud Storage, Cloud Logging and
Organization Policy reads, the two storage rules (`storage.go`), the three audit log rules
(`logging.go`) and `data.backups[].resource`. Step 5 is built: the credential check
(`credential.go`), the cloud declarations (`people[].google`, `access.admins` for a cloud root,
`assets.<cloud root>.quota_project`, `intent.exposed_on_purpose[].resource`, an accepted risk's
cloud subject), the four interview questions, the context note C4, the coverage wording, the
example `docs/examples/gcp.yaml` and `test/live/gcp_test.go`. "As built in step 2", "As built in
step 3", "As built in step 4" and "As built in step 5" say where the build settles what this
file leaves open.

The maintainer decided its shape on 2026-12-08, from a `security-consultant` define pass
of that day (rules, severities, coverage, wording, questions), a `modularity` design pass
(the gate and the collector's package), and research of the providers' own documents
("Provider references"). Where a decision of 2026-12-08 differs from those passes, the
decision is what this file says, and "Open decisions" lists what is still open.

The gate owns admission, sending, credentials, redaction and persistence
([scope.md](scope.md#the-scope-gate)). Engagement supplies the declarations the rules
read and the severity adjustments ([engagement.md](engagement.md), "People", "Admins",
"Cloud resources", "Severity in context"), and remains the only report author;
[report.md](report.md) and [runs.md](runs.md) govern the report and resume. The
Google Workspace collector shares the credential file loader
([workspace-collector.md](workspace-collector.md#credential-files-and-profiles)) and
nothing else.

**Build order** (one branch, one commit per step, one pull request into
`release/v0.0.3`; decided 2026-12-08):

| Step | Delivers |
|---|---|
| 0 | this specification and the documents that agree with it |
| 1 | the gate binding, the root bind, the organization's project list, Recon wiring, the report's area predicate; no rules |
| 2 | the IAM rules: public bindings, service account roles, the identity ids on the cloud asset, personal accounts, no organization, keys |
| 3 | firewall and Cloud SQL rules |
| 4 | storage, backups and logging rules |
| 5 | the credential warning, the declarations and the interview, coverage wording, the example under `docs/examples/`, the `make live` test (written; run only by the maintainer). Built |

**As built in step 2** (2026-12-08; each is the implementing session's, for the maintainer
to confirm):

- *The `POST` registry.* `gate.PostClass` holds one class, `getIamPolicy`: its literal body,
  the three Resource Manager URLs, `GCPADC` and the cited document; step 5 added the second class,
  `testIamPermissions` ("As built in step 5"). The gate sends the class's body
  with `Content-Type: application/json`; an op names the class, never a body.
- *Admission.* A folder's policy is admitted only for a folder the organization's walk
  returned; a key list only for a service account the same project's current account list
  returned, in this gate session (`refused:tenant_binding` otherwise). Re-reading the list's
  first page starts the set again.
- *Order and budget.* Check reads the organization's and each active folder's policy, then each
  selected project in Plan's order: its policy, its account list to the last page, then each
  account's keys (a disabled account's keys are not read). Plan's tiers (`TiersVersion`) are
  `data.matters_most`, declared assets, then the rest by project id; the `data.backups` tier is
  step 4's. There is no project cap; `RequestBudget` (4,000) counts
  Recon's sent requests too, and a cut is `limit_reached` with the selection line.
- *Absent arrays.* A policy's absent `bindings` or `auditConfigs`, and an absent `members`, are
  empty, as a list's absent array is (the gate's list rule); `null` or another shape leaves the
  policy not whole. A key list is one unpaged response whose absent `keys` is empty.
- *Fire before abstain.* A member with one grant that holds at the read fires, whatever
  conditions its other grants carry; it abstains only when no grant can be shown to hold.
- *Ownership.* A judgment about one project under an organization root belongs to the asset
  that declares that project, else to the root; identity and personal-account judgments belong
  to the root. `data.matters_most` naming an organization root also moves its declared
  projects' findings (`internal/engagement/adjust.go`).
- *Not yet read.* `gcp.sa_editor`'s `attribute:runs_workload` was never applied in step 2
  (step 3 applies it from the instance lists). The scanning credential's own key
  is not marked: the bind summary does not carry `private_key_id` (a redaction hit there would
  drop the principal). `PrivilegedRolesVersion`'s `object_delete` list is step 4's.
  `people[].google` and `access.admins` for a cloud root are step 5's ("As built in step 5").
- *Coverage.* The Cloud configuration plan has three groups ("Access granted to anyone on the
  project, folder or organization"; "Administrator roles held by service accounts, including
  the default ones"; "Long-lived service account keys and their age") and names buckets,
  databases and firewall rules as not read; "administrator roles held by people" is the
  Identity plan's group "GCP administrator roles held by people (Owner and Editor)", beside
  "GCP personal Google accounts and projects outside an organization". The plan's `Builds`
  takes `cloud.admin_people`, `cloud.admin_service_accounts` and `cloud.keys` off the Cloud
  configuration row's fixed list when every asset feeding the row judges them
  ([report.md](report.md), "Coverage").
- *Reason codes.* `unavailable:gcp_evidence`, `unavailable:gcp_inventory`,
  `unavailable:iam_condition`, `unavailable:group_members`,
  `unavailable:inherited_policy_not_read`, `unavailable:admins_not_declared` and
  `unavailable:people_not_declared`, in the report's reason table.
- *Subjects.* The kinds `cloud_level`, `cloud_member` and `service_account`. An account list
  that failed abstains on `gcp:<project>/serviceAccounts`; a disproval over every level ("nobody
  holds Owner or Editor", "no personal account") has no subject.
- *The people rules over the whole root.* The three identity ids and
  `gcp.personal_account_member` fire per holder on what was read, and give one judgment with
  no subject per id over the root. It is a disproval only when nobody was found and nothing
  stopped one; otherwise it abstains, whoever fired, and its "Not checked" line names, in one
  sentence, each level whose policy read failed or was not whole, each level Check did not
  reach, a hierarchy walk or selection that stopped short, the count of projects an exclude
  entry dropped, and each level where a member of a kind scheck does not recognise holds any
  role. Its reason is the first failed read's (a permission, say), else
  `unavailable:gcp_inventory` for an unread or excluded project, else `unavailable:gcp_evidence`.
  `identity.unexpected_admin`'s abstains `unavailable:admins_not_declared` when a level read has
  no `access.admins` entry deciding it, and is a disproval only when `access.admins` says
  who may hold the roles ("As built in step 5"). `identity.unattributed_admin`'s over the
  root abstains `unavailable:people_not_declared` when no `people` entry gives an address, as
  Plan's not-judged line says, even when nobody holds Owner or Editor. An exclusion drop changes only these judgments over the root: it does not make
  the root's population incomplete for the per-level rules, which judge the levels read.
- *Federated principals are not recognised in G1.* A member that is not `user:`, `group:`,
  `domain:`, `serviceAccount:`, `deleted:`, `allUsers` or `allAuthenticatedUsers` (a Workforce or
  Workload Identity Federation `principal://` or `principalSet://`, or any other prefix) stops
  the people rules' disproval over the root, as above; the member's value is not echoed in that
  judgment. The public and service account rules keep deciding the level: an allow policy writes
  anyone only as `allUsers` or `allAuthenticatedUsers`, and a service account only as
  `serviceAccount:` (*unconfirmed*: Google's principal identifiers list other forms for deny
  and principal access boundary policies; to verify in the live test, and if an allow policy
  carries one, those rules stop disproving too), so such a member is in neither population (a
  policy with one is still whole). `gcp.project_without_organization`'s list of Owners names
  such a member as written, escaped when printed, as every member it lists. A redacted member
  leaves the policy not whole, as before.
- *"Checked:" lines.* A coverage group's "Checked: … on <levels>" counts only the levels whose
  policy read was answered; a refused read is not counted, and "the organization" is said only
  when its own read was answered.
- *Recognized absence.* A service account's and a key's absent `disabled` means false (decided
  2026-12-08, from Google's proto3 JSON mapping; to confirm in the live test). A `disabled` that
  is present and not a boolean (`null` included) is not recognized: the key rule abstains
  `unavailable:gcp_evidence` for that account.
- *Not yet built.* The excerpt "a service account of the excluded project <id>" ("Roots and
  binding", "Exclusion"): a binding that names such an account is judged where it is bound,
  without the words (carried in [ROADMAP.md](../ROADMAP.md), G1).

**As built in step 3** (2026-12-08; each is the implementing session's, for the maintainer
to confirm):

- *The shared port list (open decision 7, closed).* A standard-library leaf,
  `internal/ports` (`Version` `ports:2026-12-08`), holds each service's key, name, protocol,
  ports and whether it has no sign-in by default. R6's remote-administration rows and R1's
  database ports read it (`SensitiveServicesVersion` and `DatabasesVersion` compose its
  version; the host rules' wording and verdicts are unchanged); process names, activators
  and fixes stay in `internal/engagement/rules`. The collector's `PortsVersion`
  (`gcp-ports:2026-12-08:` + the list's version) adds SSH (tcp 22) and the breadth threshold.
  The `unauthenticated_default` raise follows the shared flag, so it also applies to the
  kubelet's read-only port 10255, not only to the Docker API without TLS and etcd. A row
  with no port (Jupyter) never reaches a firewall excerpt.
- *Reads.* `compute.googleapis.com` and `sqladmin.googleapis.com` join provider `"gcp"`. Per
  project, after the keys: firewall rules, instances, forwarding rules, Cloud SQL instances;
  each a `GET` list of at most 10 pages, admitted for projects the walk returned (or the
  project root), with no new `POST` class. `gcp.instances` asks for `maxResults=100`, not
  500, so a page of kept fields stays under the 1 MiB read cap; `gcp.sql_instances` sends no
  `maxResults`. An aggregated list is flattened across its scopes in sorted order. A scope
  warning other than `NO_RESULTS_ON_PAGE` on an empty scope (`scope_warning`), a non-empty
  `unreachables`, or a Cloud SQL `warnings` array (`provider_warning`) marks the population
  incomplete; `unreachables` and `warnings` are read for that and not kept.
- *A failure is the family's.* A Compute or Cloud SQL read that fails (`SERVICE_DISABLED`
  with the project's number is `unavailable:api_disabled`, the legacy `accessNotConfigured`
  carrying the same `ErrorInfo` included) leaves that family's rules abstaining on
  `gcp:<project>/firewalls` or `gcp:<project>/sql`; it does not change the root's population,
  the selection or the IAM rules. Only a cut that ends every later read stops Check.
- *Absent fields.* No row is added to the recognized-absence table. An absent array is
  empty as the gate's list rule reads it (`sourceRanges`, `destinationRanges`, `targetTags`,
  `tags.items`, `accessConfigs`, `ipv6AccessConfigs`, `serviceAccounts`, `allowed`, `denied`; no target is every instance, as
  Google documents); `authorizedNetworks` stays unknown when absent. An absent firewall
  `disabled`, `ipv4Enabled`, `sslMode` with no `requireSsl`, `backupConfiguration`, its
  `enabled` or `instanceType` abstains. `requireSsl: true` with no `sslMode` abstains too
  (only the documented `ENCRYPTED_ONLY` and `TRUSTED_CLIENT_CERTIFICATE_REQUIRED` disprove).
- *Breadth.* A source of `/8` or shorter counts only when it is not wholly inside private or
  reserved space (`0/8`, `10/8`, `127/8`, `100.64/10`, `169.254/16`, `172.16/12`,
  `192.168/16`, `fc00::/7`, `fe80::/10`, `::1/128`): `10.0.0.0/8` is the company's own
  network, not a wide range of the internet. The same test decides
  `gcp.sql_public_authorized_networks`. *Spec problem:* "a prefix of `/8` or shorter" read
  literally fires on `10.0.0.0/8`.
- *Deny precedence.* A deny overrides only with a strictly lower priority number; a deny at
  the same priority, or one scheck does not fully recognize, makes the rule abstain
  (`unavailable:gcp_evidence`). *Spec problem:* the spec names only the lower-number case.
- *Populations.* A firewall list not read whole: no rule of it fires or is disproved (a deny
  may be unseen), and the project abstains. An instance list not read whole: a rule may fire
  on an instance it saw, never disproves. Under an organization root the network join needs
  every project's instance list: any project not read, excluded, cut by the budget, or with
  an instance list not whole (an API off included) stops a dormant, no-external-address or
  stopped-only disproval (`unavailable:gcp_inventory`, worded as a Shared VPC possibility).
  A project root joins its own instances only. *Spec gap:* a project root that is a Shared
  VPC host cannot see its service projects' instances; its dormant disproval rests on its
  own list.
- *Stopped instances.* An access config on a stopped or suspended instance counts as an
  external address: the readout's "once it starts" line names it.
- *IP versions* (review, 2026-12-08). An interface records an external IPv4 address
  (`accessConfigs[]`: type `ONE_TO_ONE_NAT`, or an IPv4 `natIP`) and an external IPv6
  address (`ipv6AccessConfigs[]`: type `DIRECT_IPV6`, or an `externalIpv6`) apart, and
  `ipv6AccessConfigs[].type` is kept for it (the type names are the Compute API
  reference's; the live test confirms them, and an unrecognized type is unknown). An IPv4 source range is matched only against
  IPv4 exposure and an IPv6 one only against IPv6, in deny precedence too: a deny on
  `0.0.0.0/0` blocks only the IPv4 path. An absent `ipv6AccessConfigs` is none, as an
  absent `accessConfigs` is; a list or entry of another shape, or an entry with neither
  type nor address, is unknown and abstains (`unavailable:gcp_evidence`). The excerpts say
  "an external IPv4 address" or "an external IPv6 address" when the rule opens one version
  only.
- *Destination ranges* (review, 2026-12-08). `destinationRanges` is kept. A deny that
  carries it never counts as blocking (which instance holds which address is not read);
  a finding that fires names each such deny of higher precedence under "Not checked". An
  allow that carries it abstains `unavailable:destination_ranges` for every running
  instance with an external address it would otherwise reach; its dormant, stopped-only
  and no-external-address disprovals do not depend on the destination and stand (the
  stopped-only readout then says the rule "may" reach the instance "if it holds an address
  in" the ranges).
- *Shapes scheck does not read.* `allowed` or `sourceRanges` of another shape, or an
  `allowed` entry that is not an object, makes the rule unknown, never "opens nothing".
  An instance whose `status` is not in either class, or whose service accounts were not
  read, leaves `gcp.sa_editor`'s workload view not whole, so the "Not checked" line says
  the raise was not applied.
- *Forwarding rules.* Read only for projects whose instances the rule reaches without an
  external address; an external rule (scheme absent, `EXTERNAL` or `EXTERNAL_MANAGED`)
  carrying a table port abstains `unavailable:external_load_balancer`, and a forwarding list
  not read whole abstains with its reason.
- *A rule with no source field* (none of `sourceRanges`, `sourceTags`,
  `sourceServiceAccounts`) abstains only when, read from everywhere, it would open a table
  port; otherwise it is not a candidate.
- *Shared VPC host not read.* One abstention per host project, on
  `gcp:<host>/firewalls`, "<n> instances use a network of <host>, whose firewall rules were
  not read" (`unavailable:shared_vpc_host`).
- *Citations.* A firewall judgment cites its project's firewall list read, the instance list
  reads of its own project and of each project with an instance on its network, and the
  forwarding list reads a disproval rests on; never every project's.
- *`runs_workload`.* `gcp.sa_editor` gets `attribute:runs_workload` when a running instance
  (as for the firewall rules) runs as the account with the `cloud-platform` scope, citing
  that instance list; when no such instance was seen and not every instance list of the
  root was read whole, the "Not checked" line says the raise was not applied.
- *Cloud SQL.* A read replica is disproved for backups ("its primary's backups are what
  count"); an `instanceType` other than `CLOUD_SQL_INSTANCE` and `READ_REPLICA_INSTANCE`
  abstains. `attribute:public_ip_direct` needs `ipv4Enabled: true` and a recognized
  authorized network. `gcp.sql_backups_disabled`'s excerpt names point-in-time recovery and
  deletion protection when they are off or not returned, and shows each
  `data.backups[].where` as written ("You declared backups at …, not verified"); the
  `data.backups[].resource` locator is step 4's. A project read whole with no Cloud SQL
  instance leaves the database groups not applicable, and each such group says why on its
  row: "Google listed no Cloud SQL instance in <the project p | n projects>." (the
  sub-item's `detail`, from the group's `Absent` line).
- *Coverage.* The Cloud configuration plan gains "Databases with a public address or
  authorized networks open to anyone" and "Network firewall rules open to the whole
  internet" (with the standing `hierarchical_firewall` gap, which names organization,
  folder and network firewall policies). Each family's "Checked:" names only the projects
  whose own list was answered (firewall rules for the firewall group, Cloud SQL for the
  database and backup groups), and says "Checked: nothing" when none was. `Builds` takes
  `cloud.databases` and `cloud.firewall` off the fixed list; "Storage buckets" stays unread.
  A Data stores and backups plan holds "Backups of cloud databases" (named so until step 4
  adds the declared buckets); `data.backups` stays on that row's fixed list. The report's
  network-collector predicate (`internal/engagement/report/areas.go`, `judged`) now includes
  the Data stores and backups area, which only a cloud asset's plan feeds.
- *Reason codes.* `unavailable:instance_status`, `unavailable:shared_vpc_host`,
  `unavailable:external_load_balancer`, `unavailable:hierarchical_firewall` and
  `unavailable:destination_ranges`, in the
  report's reason table; `unavailable:api_disabled`'s phrase now covers the project read.
- *Seeded values.* A canary in a dropped field (a firewall's `description`, an instance's
  `metadata`, a Cloud SQL `rootPassword`, labels, an authorized network's `name`) never
  reaches redaction and is asserted absent with no marker; a seed in a kept field
  (`sourceTags`, `authorizedNetworks[].value`) is redacted, its marker present, and the
  rules over it never disprove.

**As built in step 4** (2026-12-08; each is the implementing session's, for the maintainer
to confirm):

- *Reads.* `storage.googleapis.com`, `logging.googleapis.com` and `orgpolicy.googleapis.com`
  join provider `"gcp"`; no `POST` class is added. Per project, after the keys: the bucket
  list (`gcp.buckets`, `projection=full`, `maxResults=100` so a page of kept fields stays
  under the 1 MiB read cap), each listed bucket's policy (`gcp.bucket_iam`, version 3, only
  `bindings.*` kept), then the step 3 lists, then the sinks and the exclusions
  (`gcp.logging_sinks`, `gcp.logging_exclusions`). The gate admits a bucket only from the
  same project's current bucket list (a new first page replaces the admitted set; a name
  that is not a bucket name is refused at bind, a new `GCPBucket` parameter type). The
  effective public access prevention (`gcp.org_policy_pap`, `spec.rules.enforce` and a rule's `condition` as presence kept)
  is read only for a project with an organization or folder parent that holds a bucket whose
  own setting is not `enforced`. A rule's `condition` is kept as presence only: the op keeps
  `spec.rules.condition.presence_only`, a field no condition has, so the gate projects a
  condition to `{}` (`null` stays `null`) and none of its expression, title or description
  reaches redaction. A bucket's `versioning` and `retentionPolicy` are kept whole (`enabled`;
  the period, lock and effective time), so a value of another shape reaches the reader, which
  leaves it unknown, instead of being projected away and read as absent.
- *Kept and dropped.* A bucket keeps its name, uniform access, public access prevention,
  versioning, retention period and lock, soft-delete period and the `entity` of each ACL
  and default object ACL entry; labels, owner, location, an ACL entry's `email`, `domain` and
  `projectTeam`, and project numbers are dropped. The kept `entity` itself names a principal
  (`user-<email>`, `group-<email>`, `domain-<domain>`, `project-<team>-<number>`), and it is
  redacted as every kept field is. A sink keeps its name, `disabled`, `filter` and its exclusions' name, filter and
  `disabled`; its destination, writer identity and description are dropped. *Spec problem:*
  the read table and "Pages" keep a sink's `filter`, the drop list drops it; the build keeps
  it (the `_Default` sink's filter is what tells an edited sink), redacted as every kept
  field is.
- *Recognized absence* (decided 2026-12-08 by the maintainer, as for `disabled` in step 2:
  Google leaves out a field holding its default value). A bucket's absent `versioning` means
  versioning is off, its absent `retentionPolicy` no retention policy, and a sink's or an
  exclusion's absent `disabled` enabled ("Recognized absence is a table"; each to confirm
  in the live test). A present value of another shape (`null`, a string, `versioning: {}`
  without `enabled`, a redacted period) stays unknown and the rule abstains. An absent
  `filter` on a sink or exclusion stays unknown: on a sink it means every log, a semantic
  default, not a false one. So `gcp.backup_bucket_unprotected` fires on a declared bucket
  that returns neither field, and `gcp.audit_logs_excluded` fires on an exclusion with no
  `disabled` and a recognized Data Access filter (subject to the sinks that may keep the
  logs). The readout line says "N buckets have neither versioning nor a retention policy;
  none of them was declared as holding backups", counting only buckets whose settings were
  recognized. An ACL is known empty when absent only on a bucket with uniform access
  explicitly on.
- *Public access prevention.* `enforced` on the bucket disproves (worded "has no effect;
  remove it" when a public grant is present). `inherited`, and `unspecified` read as
  `inherited`, fire with no organization; under an organization or folder the effective
  policy decides: every rule `enforce: true` disproves, every rule `enforce: false` fires,
  anything else (mixed, no rules, a rule with a `condition`, which may not apply to the
  project, redacted, the read refused) abstains `unavailable:public_access_prevention`,
  naming `roles/orgpolicy.policyViewer`. An absent setting with a public grant abstains.
  With no public grant seen, a disproval needs the bucket policy whole, no uninterpreted
  condition, the ACLs known and every level above read whole (below); when one of those is
  missing, prevention `enforced` on the bucket, or by an effective policy read as enforced,
  still disproves, worded on prevention ("no grant or ACL entry can give allUsers or
  allAuthenticatedUsers access"), not on the absence of a binding.
- *Grants on the levels above a bucket.* A bucket inherits its project's policy, and under
  an organization root its folders' and the organization's. `gcp.bucket_public` reads every
  level step 2 read in that chain: a public member holding, on any of them, a role of the
  bucket-role table (`BucketRolesVersion` `gcp-bucket-roles:2026-12-08.2`) fires the bucket
  as a grant on the bucket does, its excerpt naming the level ("… on gcp:example-prod, which
  every bucket in example-prod inherits"), subject to public access prevention as above. A
  role on the table's new `nonObjectRoles` list (the Cloud Run and Cloud Functions invokers,
  Browser, Security Reviewer) reaches no object and is passed over; any other role (a basic
  role, whose access reaches objects through the convenience members of a bucket's own
  policy, a custom role, any other predefined one) is not recognized either way and the
  rule abstains `unavailable:gcp_evidence`; a conditional public grant there abstains
  `unavailable:iam_condition`. A disproval needs every level in the chain read whole, with
  no member of a kind scheck does not recognise holding a role there (a stricter reading
  than `gcp.public_binding`'s); otherwise the rule abstains with the first level's reason: a
  read's own (a permission), `unavailable:gcp_evidence` for a policy not whole or an
  unrecognized member, `unavailable:inherited_policy_not_read` on a project root with a
  folder or organization parent, else the cut's reason or `unavailable:gcp_inventory`. A
  judgment that nothing is public cites every level's read; one that fires, only the
  levels holding the grant.
- *Object ACLs.* Objects' own ACLs are not read. A bucket without uniform access gets a "Not
  checked" line on its judgment, and the group the standing gap
  `unavailable:object_acls`; a project root's inherited gap, which names more, wins when
  both apply.
- *Declared backups.* `data.backups[].resource` is built here: the locator
  `gcp:<project-id>/<kind>/<name>`, of kind `buckets` or `sql`, may name a project outside
  scope (a declaration, as `account` is); one scheck cannot parse, a wildcard, a missing
  part, another kind or an invalid name exits 3 at intake. *Spec problem:* engagement.md,
  "Cloud resources", gave the locator to step 5; "As built in step 3" and ROADMAP to step
  4. `exposed_on_purpose[].resource`, `accepted_risks[].subject` on a cloud resource and C4
  are step 5's, built ("As built in step 5"). Plan reads the project holding a declared resource right after
  `data.matters_most` (`TiersVersion` `gcp-project-tiers:2026-12-08.2`). The rule judges
  only buckets so named under the root: one missing from a whole list, or a list not whole,
  abstains; a project outside the root is not judged. The raise `workload_can_delete` reads
  an `object_delete` role held by a service account that is not a Google service agent on
  the bucket's or the project's policy, not on a folder or the organization. Every other
  bucket is counted in the readout line, never judged. The data row's declaration says
  whether the bucket was in its project's list, absent from a whole list, in a list not
  read whole, or outside scope; a Cloud SQL resource is shown as declared.
- *Audit logs.* The `_Default` sink's filter is recognized only as exactly Google's default
  set of six `NOT LOG_ID(...)` terms (Provider references, 19), or that set with `NOT
  LOG_ID("cloudaudit.googleapis.com/data_access")` added (which drops). An exclusion filter
  is read as AND-joined terms; an `OR`, a parenthesis, a redaction or a term scheck does not
  read makes it `unavailable:filter_not_recognized`. "Another sink keeps them" is read as:
  an enabled sink other than `_Required` and `_Default`, with no matching exclusion of its
  own and a filter that selects every Data Access log (empty, or only terms naming that
  log), disproves a drop, with "Not checked" naming its destination and retention as not
  read; a sink whose filter may match some of them, or whose `disabled` is not a boolean,
  abstains `unavailable:filter_not_recognized`. A `logName` equality is read only when it
  names a log of the project judged (`projects/<this project>/logs/<id>`); one naming
  another project's log is not recognized, in an exclusion and in a sink, so a sink that
  keeps another project's Data Access logs never disproves a drop here. The `logName:`
  substring form names no project and is read as before. A project-level exclusion with the same name as
  one on `_Default` is judged once, as the sink's. `neverAuditTypes` ships empty
  (`LogFiltersVersion` `gcp-log-filters:2026-12-08.2`, `.2` for the `logName` reading above). The Cloud SQL service name in the
  Data Access check, `cloudsql.googleapis.com`, is to confirm in the live test.
- *A failure is the family's.* A bucket list, sink list or exclusion list refused, cut, or
  `SERVICE_DISABLED` (`unavailable:api_disabled`) leaves only that family's rules
  abstaining on `gcp:<project>/buckets` or `gcp:<project>/sinks`; a cut list fires on what
  it saw and is never disproved.
- *Coverage.* The cloud group "Access granted to anyone on the project, folder or
  organization" becomes "Storage buckets, and access granted to anyone on the project,
  folder or organization" and takes `gcp.bucket_public`; `Builds` takes
  `cloud.public_storage` off the fixed list (its buckets are judged), and the unread
  sub-item "Disk snapshots and images" keeps the snapshots its words name. The data group becomes "Backups of cloud
  databases and declared backup buckets"; `data.backups` stays on the fixed list (where
  backups are kept, and whether they restore, are not read). A Logging and incident
  readiness plan, "Cloud audit log configuration", takes `logging.cloud_audit`; the report's
  predicate (`areas.go`, `judged`) admits the logging area only for an asset whose plan
  feeds it, so a Workspace tenant does not. *Spec problem:* report.md words the fixed list
  as this version's; its text was left unchanged to keep the other goldens.
- *Subject kinds.* `bucket`, `audit_exemption` and `log_route` join `finding.SubjectKinds`
  and the report schema.
- *Reason codes.* `unavailable:public_access_prevention`, `unavailable:object_acls` and
  `unavailable:filter_not_recognized`, in the report's reason table.
- *Mixed rows.* Beside a GCP root, a judged Workspace tenant gets no sub-item in the
  Logging row (its limits are the fixed list, as when it is alone), and `logging.cloud_audit`
  stays on that list, since not every asset feeding the row judges it.
- *Remediation.* `gcp.bucket_public`'s fix tells the operator to declare a public bucket
  under `intent.exposed_on_purpose`, whose `resource` key is step 5's ("As built in step 5").
- *Severity.* `gcp.bucket_public`'s `exposure` move is step 5's `exposed_on_purpose[].resource`
  ("As built in step 5").

**As built in step 5** (2026-12-08; each is the implementing session's, for the maintainer
to confirm, except where the text says decided):

- *A project root's inherited roles* (from the slice-closing review, 2026-12-08). A project
  root whose parent is a folder or an organization, or whose parent is unknown, inherits
  roles and audit configuration granted above it, which are read only under an
  organization root. The people rules (`identity.*` over the cloud asset,
  `gcp.personal_account_member`) and the audit-log rules therefore never disprove over
  such a root: their root judgment abstains `unavailable:inherited_policy_not_read`,
  while a person its `access.admins` entry lists is still disproved. Without it, an
  Owner grant moved from the project to the organization made `scheck diff` call the
  earlier finding fixed. Declare the organization as the root to have these judged.
- *The second `POST` class.* `testIamPermissions` is the registry's second and last class
  (`gate.TestIAMPermissions`, `CredentialPermissionsVersion` `gcp-credential-permissions:2026-12-08`).
  The op `gcp.credential_test` goes to `https://cloudresourcemanager.googleapis.com/v3/projects/{project}:testIamPermissions`
  only: the organization is not tested (the spec called it unconfirmed). Its body is the literal
  JSON of the 14 permissions in the order of "The credential check", and a test pins it against
  the list the collector reads. `checkGCPOp` requires that the op keep only `permissions` and
  have a project subject. It is admitted as the project's policy read is: under a project root,
  its own project, with the caller naming none; under an organization root, only a project the
  whole walk returned, active and not excluded. The invariants test requires exactly two
  classes. A 403 on it is classified `insufficient_permission:resourcemanager.projects.get`
  (Browser); *unconfirmed*, a live pin.
- *The credential check.* It runs in Recon after the bind and the walk, in Plan's project order
  (`gcp.Select`), for at most the first 100 projects; the rest are "not tested" and make the
  combined outcome `unknown`. It counts against `RequestBudget` and stops on a read that ends
  the session. The answer is read strictly: an absent `permissions` is none held; `null`, a
  non-array, a name that is not on the gate's list, a redaction, a cut body or a status other
  than 200 is `unknown`. Only names from the gate's literal list are printed, so no string the
  target returned reaches the note. The outcomes are `beyond_reads`, `none_observed` and
  `unknown`, combined as the worst (`beyond_reads`, then `unknown`, then `none_observed`). The
  notes are unranked: no severity, acceptance, ranking, coverage or exit code. A
  `gcp_credential_warning` is also logged to stderr as `warning:` in Recon, as Workspace's is,
  and printed in the report's header as "Warning", a `gcp_credential` as "Credential", as GitHub's
  and Workspace's are. No note says "read-only".
- *The quota project.* `assets.<cloud root>.quota_project` is checked at intake: only on a cloud
  root's own `assets` entry, a GCP project id, equal to the project root or under the
  organization root, not excluded; otherwise exit 3. The gate takes it as `Config.QuotaProjects`,
  by root, and attaches `X-Goog-User-Project` only to GCP reads, never to the token exchange,
  and only once the session admits the project: a project root's own project (so its bind
  carries it), and under an organization root only a project the walk returned active. So under
  an organization root the organization's own bind read never carries it, nor do the walk's pages
  until one of them returns the declared project; every walk page after that one does (decided
  2026-12-08: kept, since the project is then in scope and it can only help a user credential's
  walk; a gate test pins it). If Resource Manager needs a quota project for a user credential on
  the bind or the walk's first pages, `quota_project` cannot help; the live test logs it and does
  not assert it. The audit entry carries the field `quota_project`. The credential file's
  `quota_project_id` is never sent (tested). Under an organization root a `gcp_inventory` note
  says reads were charged to the quota project from the moment the walk returned it, the walk's
  later pages included, and the organization's own read and the pages before not; or that the
  walk did not return it.
- *Declarations.* `people[].google` is one namespace with `workspace`: an address appears once
  across both, and a `user:` member is attributed over both. A key of `access.admins` may be a
  cloud root (as written, or by its `assets` name); a cloud asset that is not a root is refused;
  a person listed for one needs a `workspace` or `google` address. Under an organization root a
  project root's own entry decides the roles on that project (`ProjectAdmins`), the organization's
  entry decides every other level. A project root with no entry does not borrow an organization
  root's: its binding does not say which organization holds it. This is how the build reads
  "else the organization's" ("People with primitive roles"); it is for the maintainer to
  confirm. `intent.exposed_on_purpose[].resource` takes exactly one of `url` and `resource`, a
  bucket only, under a cloud root and not excluded, with the wording of "Cloud resources" in
  engagement.md; a duplicate resource is refused. `intent.not_exposed` refuses `resource` (the
  spec was silent; a public bucket is reported whether or not it is declared not exposed). A
  resource entry is no web entry point and no input to a web rule. The severity table's
  `exposed_on_purpose` row moves a resource only for a definition whose subject kind is `bucket`
  (so `gcp.backup_bucket_unprotected`, whose subject has the same form, is not lowered), and
  words it "You declared this bucket public on purpose: <reason>". An accepted risk's `subject`
  for a cloud kind is parsed per kind: `cloud_level`, `cloud_member` (a `serviceAccount:` member
  only), `service_account`, `firewall`, `sql_instance`, `bucket`, `audit_exemption` (a user,
  group, service account or domain checked in lowercase; any other member Google returns is
  accepted as written when it holds no `/` or space) and `log_route` (`sinks/_default`,
  `sinks/_default/exclusions/<n>`, `exclusions/<n>`). A `folders/` or `organizations/` level is
  accepted only with an organization root; a project must fall under a cloud root and no
  exclude. The subject must also lie in the entry's `asset`, as the report pairs them (decided
  2026-12-08): with a project as the asset, a subject in that project only; with an organization
  root, a subject in a project under it, in a folder, or on that organization (not another
  organization's number). A cloud subject on an asset that is not a cloud root or project is
  refused too. Each exits 3 at intake. Intake tells that a project is under an organization only
  by locator: which organization holds a project is read in Recon. A test parses every subject the
  GCP goldens print and checks it against the asset the golden pairs it with.
- *Rules.* `identity.unexpected_admin` fires on an active grant at a level whose deciding entry
  (the project's own, else the root's) does not list the person; it is a disproval only when
  every grant is at a level that lists them and settled; it abstains `unavailable:admins_not_declared`
  when a grant's level has no entry, and with its own reason when a grant scheck cannot settle
  (a condition) is at an unlisted level. It is not disproved either while a level whose deciding
  entry does not list the person was not read whole, or a part of the root never read (a folder,
  a project cut, excluded or not walked) is decided by an entry that does not list them: it
  abstains with that level's or part's reason, as a grant there was not seen (decided
  2026-12-08). A whole domain holding a role, with `access.admins` declared, makes the root
  judgment abstain `unavailable:people_not_declared` ("which of them are expected was not
  judged") whoever else holds one, so a listed user's disproval beside it never leaves the rule
  complete (decided 2026-12-08; a group abstains on its own subject). The readout lists an
  administrator named in `access.admins` that was not seen holding Owner or Editor, only when
  every level was read whole and no group or whole domain holds either role (the person may hold
  one through it); it is not a finding. `data.matters_most` raising the cloud area was built in step 2.
- *Context note C4* is built in `internal/engagement/notes.go` from `gcp.BackupPlaces`
  (`storage.go`), only on a complete bucket list, or a Cloud SQL list that was read and names an
  instance. Wording: "`data.backups[i]` names bucket X in <project>, and the bucket list for
  <project> has no such bucket." and "`data.backups[i]` names bucket X in <project>, which also
  holds a Cloud SQL instance. Your backups are in the same project as the database they back up;
  one compromised Owner can delete both." (the sentence of this file kept, after the fact it rests
  on).
- *Coverage wording.* The identity group's limit reads "attributed by the Workspace and Google
  addresses under people, against who access.admins says should hold them. Not checked: the
  members of groups". The two lines that always print are carried in the cloud row's reason
  (`CoveragePlan.RowAlso`), the report having no plan-fed "Not checked" list. The report's
  reason phrase for `unavailable:admins_not_declared` is "access.admins names nobody for this
  cloud root or project, so an expected administrator cannot be told from an unexpected one".
  `gcp.bucket_public`'s remediation names `resource: gcp:<project>/buckets/<bucket>`. The
  inventory note's "Read as ..." line says: "A token with the cloud-platform scope can do more
  than scheck sends; the credential note says which of the write permissions scheck tested it
  holds."
- *Plan's not-judged lines* (`gcp.NotJudged`): "`identity.unexpected_admin` on `<asset>` will not
  be judged: `access.admins` has no entry for it, so scheck cannot tell an expected Owner or
  Editor from an unexpected one."; when only project roots under an organization have entries,
  "`identity.unexpected_admin` on `<asset>` will be judged only for roles on <projects>:
  `access.admins` has no entry for the root itself, so Owner or Editor held anywhere else in it is
  not judged expected or unexpected."; "`identity.unattributed_admin` on `<asset>` will not be
  judged: no `people` entry gives a Workspace or Google address, so scheck cannot say whose the
  accounts holding Owner or Editor are."; and for a project root with a parent, the line about
  roles granted above it.
- *The interview* asks four questions, only when the file names a cloud root; none contacts
  anything. Their wording and consumers are in engagement.md, "Intake"; the `client` subagent
  played two operators on them on 2026-12-08, and its three points are in the wording: where to
  look in the console (Q1, Q2), both `where:` forms and people only (Q2), and that Cloud SQL's
  automatic backups are not a bucket (Q3). `data.backups` answered "unknown" records nothing, as a
  blank answer does; the report's backups coverage says what it could not check (decided
  2026-12-08, closing that part of open decision 20).
- *Report schema.* The note `kind` enum gains `gcp_credential`, `gcp_credential_warning` and
  `context_backups`. `SchemaVersion` is not bumped: the engagement report is unpublished, and
  step 1 added `gcp_inventory` without one.
- *The live test* (`test/live/gcp_test.go`, build tag `live`, `make live`; written, not run).
  It needs `SCHECK_LIVE=1` and `SCHECK_LIVE_GCP_PROJECT` (it skips without it), and takes
  `SCHECK_LIVE_GCP_ORGANIZATION`, `SCHECK_LIVE_GCP_PLAIN_BUCKET` and `SCHECK_LIVE_GCP_QUOTA`. It
  goes only through the gate with `gcp.Ops`. It asserts: the project root binds;
  `testIamPermissions` with the 14 permissions in one call answers 200 in a recognized shape;
  with Security Reviewer and Browser no read is refused for a permission except
  `gcp.org_policy_pap`; a service account never meets `unavailable:quota_project` (logged for a
  user credential); no 403 lacks a recognized `ErrorInfo` reason (`forbidden_unrecognized`);
  `quota_project` is in the audit only when declared; no service account, key, sink or
  exclusion carries an explicit `disabled: false`; a plain bucket has neither `versioning` nor
  `retentionPolicy`; the organization binds with Browser. It logs and does not assert: project
  exclusions against the `_Default` sink's; the read-only scope per API; page-size maxima,
  aggregated keys, the empty-scope warning and `unreachables`; `projection=full` and
  `objectRetention`; rate-limit headers; deny policies and conditions in `testIamPermissions`;
  the effective organization policy with no `rules`; whether an organization's bind or walk
  needs a quota project for a user credential.
- *Not built, carried* ([ROADMAP.md](../ROADMAP.md), G1). The eight not-judged items of
  "Reporting and coverage" beyond organization policies (acting as a service account, workload
  identity, VM metadata, Cloud Run and Functions invokers, access to other resources, GKE, API
  keys, billing) are not on the report's fixed list, which prints in every report and so changes
  the other goldens. `testIamPermissions` on an organization is not sent. The unknown note
  names the first project not answered, not each.

G1 has no blind development measurement: the lab's GCP part is not sealed before G1's
first commit, and a seal made after G1's code exists is not blind for G1 (decided
2026-12-08; [lab.md](lab.md), "Sealing").

## Boundary

Every target operation is a compiled request through the gate's one `Send`. The methods
are `GET`, two reviewed read-only `POST` classes, and the credential exchange:

| Class | Request | Body |
|---|---|---|
| `getIamPolicy` | `POST` to the project, folder or organization (`cloudresourcemanager.googleapis.com/v3/{resource}:getIamPolicy`) | the literal `{"options":{"requestedPolicyVersion":3}}` |
| `testIamPermissions` | `POST` to a project (`…/projects/{project}:testIamPermissions`); the organization is not tested | the literal `{"permissions":[…]}` of "The credential check", fixed by `CredentialPermissionsVersion` |
| credential exchange | `POST` to `https://oauth2.googleapis.com/token`, private, as Workspace's baseline exchange | built by the gate; never evidence |

The two reviewed classes are registry entries, each with a literal body template and a
cited provider document ([scope.md](scope.md#methods-and-credentials)). The registry's
invariants test rejects a `POST` op outside these classes, a body that is not a literal
from the registry, and a class with no citation. A collector never supplies a body, and
no request body is built from a target's response. `getIamPolicy` and
`testIamPermissions` are `POST` because the provider defines them so; neither changes
anything.

What the collector never does: use an SDK, a subprocess, `gcloud` or the metadata
server; impersonate a service account; call an endpoint that takes the token in the URL
(tokeninfo) or an identity endpoint to learn who the credential is (no "whoami"); write
anything, enable an API, create a sink or change a policy; list or read the objects in a
bucket, a database's contents, or an instance's metadata values; connect to an instance
or a database. Whatever a rule would need that is not on the declared list is *not
read*, and coverage says so.

**Cloud Asset Inventory is not used in G1** (decided 2026-12-08). Its IAM policy data
"can be delayed by approximately 36 hours" [32]; whether its resource `data` carries the
same fields as each service's own API is unverified; and it needs the Cloud Asset
Viewer role, Service Usage Consumer and the API enabled in a quota project [33]. Each
configuration read below is the service's own current `GET` list. Whether G2 adopts the
inventory is G2's decision ([ROADMAP.md](../ROADMAP.md), "G2").

Consequence, decided with it: the IAM policies of resources other than buckets (BigQuery
datasets, disk images and snapshots, secrets, Cloud Run services and the rest) are not
read in G1. `gcp.public_binding` judges project, folder and organization policies, and
`gcp.bucket_public` judges buckets; the other resource types are on the fixed
not-judged list ("Reporting and coverage"). Shared disk images (F-GCP-21 of
[lab.md](lab.md)) move there.

## Credentials

**Restricted ADC.** The credential is the file `GOOGLE_APPLICATION_CREDENTIALS` names,
otherwise the conventional local application default credentials file, of type
`authorized_user` or `service_account` only
([workspace-collector.md](workspace-collector.md#credential-files-and-profiles)). It
never comes from the engagement file. The gate alone holds keys, refresh tokens, client
secrets, assertions and access tokens (a service account's assertion is signed as Google documents [30]). The file loader is the one Workspace uses
(`googleKey`, split in G1 step 1 from Workspace's grant: profile, delegated subject and
profile scopes stay Workspace's). `SCHECK_WORKSPACE_SUBJECT` is never read for GCP: a
service account's assertion carries no `sub`. No other credential source is supported:
no external-account federation, no executable provider, no impersonation file.

There is no separate environment variable for GCP (decided 2026-12-08): the file
`GOOGLE_APPLICATION_CREDENTIALS` names, or the conventional local file that `gcloud`
writes, is shared with Workspace.

**The token's scope is `https://www.googleapis.com/auth/cloud-platform`.** The
read-only scope `cloud-platform.read-only` is documented for Resource Manager, Logging
and Cloud Storage bucket reads, and not for Compute, Cloud SQL Admin, IAM, the bucket
IAM and ACL reads, or Organization Policy [20]. A credential that reads all of them
carries the full scope, so read-only is not a property of the token. It is enforced by
the gate (the declared list of ops, with no caller-supplied body and the two reviewed
`POST` classes) and by the roles granted to the credential. The operator is told so
plainly: a token with this scope can do more than scheck sends. *To verify in the live
test (`make live`):* whether the read-only scope is accepted by each API; if it is,
prefer it.

**Quota project** (decided 2026-12-08). scheck sends no `x-goog-user-project` header
unless the engagement file sets `assets.<cloud root>.quota_project: <project-id>`. The value
must be a project under that root and not excluded, or intake exits 3. It is a scope
decision recorded in the file and the audit log, never a credential. The quota project
named in the credential file (`quota_project_id`) is never used, even when it is in scope.
Sending the header needs `serviceusage.services.use` on that project [21], which neither
recommended role holds. With a service account no quota project is needed, since its own
project is charged [21]. With a user credential, an API that requires one answers
`USER_PROJECT_DENIED` or names the missing quota project; the sub-items it stops carry
`unavailable:quota_project`, whose detail says to use a service account or set
`quota_project`. Google does not publish which APIs need the header, so *to verify in the
live test:* which of the declared reads do for a user credential. The header is sent as "As
built in step 5" says: on GCP reads only, never on the token exchange, and only once the
session admits the project.

**Recommended roles.** The credential holds **Security Reviewer** (`roles/iam.securityReviewer`)
and **Browser** (`roles/browser`) on the root: the project, or the organization for an
organization root. Security Reviewer holds the list and policy reads below
(`resourcemanager.projects.getIamPolicy`, `folders.getIamPolicy`,
`organizations.getIamPolicy`, `resourcemanager.projects.list`, `folders.list`,
`storage.buckets.list`, `storage.buckets.getIamPolicy`, `cloudsql.instances.list`,
`compute.firewalls.list`, `compute.instances.list`, `compute.forwardingRules.list`,
`iam.serviceAccounts.list`, `iam.serviceAccountKeys.list`, `logging.sinks.list`)
[26]. It does not hold `resourcemanager.projects.get`, `resourcemanager.folders.get`,
`storage.buckets.get`, `cloudsql.instances.get` or `orgpolicy.policies.get` [26]. Browser
adds `resourcemanager.projects.get` and `folders.get`, which the root bind and the
project's `parent` need [27] [28]. No Cloud Asset role is recommended.

The effective Organization Policy of a bucket's public access prevention
(`gcp.org_policy_pap`) needs `orgpolicy.policies.get` [16], which Security Reviewer does
not hold [26]. It is an optional extra grant, `roles/orgpolicy.policyViewer` being the likely
candidate (*unconfirmed: to verify against the roles reference and in the live test*).
Without it, `gcp.bucket_public` abstains on a bucket whose own setting is `inherited`
under an organization, and says which role would let scheck read it.

*To verify in the live test:* that Security Reviewer plus Browser grant every read of
"Reads and projections" for a service account and for a user credential; whether
`organizations.get` is in Browser (the organization root's bind); whether
`projection=full` on the bucket list needs `storage.buckets.get`; and the permission the
aggregated Compute lists require (the roles above hold `compute.instances.list` and
`compute.forwardingRules.list`).

A service must be enabled in the project for its reads to answer. scheck never enables
one: it writes nothing ("Errors").

### The credential check

scheck does not refuse a credential that can write, and does not rank it
([scope.md](scope.md#methods-and-credentials)). It reports it as an unranked run note,
like GitHub's and Workspace's ([github-collector.md](github-collector.md#principal-and-resume)):
the grants describe the assessment's set-up, not the client's posture, and a ranked
finding would sit in "Fix these first" and vanish when the operator deletes the key. The
posture risk is caught elsewhere, since the scanning principal is exempt from nothing:
a human holding Owner fires `identity.unexpected_admin` or is a declared admin's note,
a service account holding Owner fires `gcp.sa_owner`, and its key fires
`gcp.sa_key_user_managed`.

It is observed with no write: `testIamPermissions` with the literal list of write
permissions below, sent in Recon once for each project the run reads (decided 2026-12-08;
under an organization root, for each project the hierarchy walk returned). It is sent after
the root bind and the walk, in Plan's project order, for at most the first 100 projects ("As
built in step 5"). The response is the subset the caller holds; no role is needed to test
permissions [29]. Whether the organization accepts the call is *unconfirmed* and the
organization is not tested.

| Permission tested (`CredentialPermissionsVersion`) | Why it is on the list |
|---|---|
| `resourcemanager.projects.setIamPolicy`, `resourcemanager.projects.delete` | change who has access; delete the project |
| `iam.serviceAccountKeys.create`, `iam.serviceAccounts.actAs`, `iam.serviceAccounts.getAccessToken` | become any service account it can reach |
| `storage.buckets.setIamPolicy`, `storage.objects.delete` | make a bucket public; delete its objects |
| `storage.objects.get`, `secretmanager.versions.access` | read the data in buckets and secrets |
| `compute.firewalls.update`, `compute.instances.setMetadata` | open the network; run code on a VM |
| `cloudsql.instances.update`, `cloudsql.instances.delete` | reconfigure or delete a database |
| `logging.sinks.update` | change where logs go |

Outcomes:

- `beyond_reads`, note kind `gcp_credential_warning`: at least one listed permission came
  back. The note names those permissions (they are literals, safe to print), says scheck
  sent only its declared reads and that effective write access beyond the list was not
  tested, recommends a dedicated credential with the recommended roles, and says to
  delete a key made for the assessment when it ends. `storage.objects.get` and
  `secretmanager.versions.access` get their own sentence, naming only the projects whose own
  answer held one: "In <projects> this credential can read the data in buckets or secrets;
  scheck did not".
- `none_observed`: none came back. The note says so and that this is not a statement
  that the credential is read-only; it never says "read-only".
- `unknown`: the call failed, was refused, was cut or returned an unrecognized body, or a
  selected project was not tested. The note says write capability was not determined and
  names the first project that was not answered. A failed call is never "read-only".

The note is unranked: no severity, no acceptance, no part of the ranking, coverage or
exit code. *To verify in the live test:* the most permissions one call accepts (the list
above has 14), whether the answer accounts for deny policies and conditions, and that each
permission resolves at a project as written.

As GitHub's, the warning is the note kind `gcp_credential_warning` and the other two
outcomes are the note kind `gcp_credential` (decided 2026-12-08). With several projects the
outcomes combine as the worst: `beyond_reads` if any, else `unknown` if any, else
`none_observed`. A `beyond_reads` note lists each project with the permissions it holds; a
`none_observed` note names the projects (by count above ten); an `unknown` note names the first
project not answered.

## Roots and binding

A root is `cloud: gcp:<project-id>` (canonical id `cloud:gcp:<project-id>`) or
`cloud: gcp:organizations/<id>` ([engagement.md](engagement.md), "Identity, references
and validation"; [scope.md](scope.md#what-is-in-scope)).

**Project root.** `Bind` reads the project (`gcp.root_project`, `GET cloudresourcemanager.googleapis.com/v3/projects/{project}`).
It requires the response's `projectId` to equal the declared id and keeps the project
number (from `name`, `projects/{number}`), the `state` and the kind of `parent`
(`organizations/…`, `folders/…` or none). A project whose `state` is not `ACTIVE` is not read: `unavailable:project_inactive`
(decided 2026-12-08). The number is how an error's `consumer`
is matched to the project ("Errors"). Under a project root the gate admits only
requests whose `{project}` equals the root.

**Organization root.** `Bind` reads the organization (`gcp.root_organization`,
`GET cloudresourcemanager.googleapis.com/v3/organizations/{organization}`; *unconfirmed*: its permission and whether
Browser holds it, "Credentials"). Recon then walks the hierarchy: the organization's
direct projects and folders (`GET /v3/projects?parent=organizations/N`,
`GET /v3/folders?parent=organizations/N`), and for each folder the same, to any depth.
The gate holds the result in its session: the set of project ids the walk returned, and
the set of folder ids, each after the exclusion drop below. A per-project read under an
organization asset is refused (`refused:tenant_binding`) unless its project is in that
set, and a folder policy read unless its folder is. Membership is decided in the gate
alone, never by the engagement or the collector, because `Under` of a locator places
any `gcp:` project under any organization root.

**Exclusion.** `exclude: - cloud: gcp:<project-id>` is accepted when an organization root
exists ([engagement.md](engagement.md), "Validation"). The project list is a list of
excludable items keyed by `projectId`. An excluded project is dropped before storage and
the audit records the count ([scope.md](scope.md#responses), "Exclusion in responses");
it is never bound, so no later request names it. Until the list has been read whole, no
per-project read is sent (`unavailable:exclusion_unknown`), as for Workspace users. A
binding elsewhere that names a service account of an excluded project
(`serviceAccount:x@<excluded>.iam.gserviceaccount.com`) is judged where it is bound,
as evidence, like an external group member: the excerpt says "a service account of the
excluded project <id>", and nothing about that account is read. The excluded project's
own resources are never contacted.

**A project declared and also under an organization root** is read once, with the
organization's root, as a GitHub repository under an organization is. A declared project
the organization's whole walk did not return is `unavailable:not_in_organization` (the
report's reason pattern needs the prefix), and the run is incomplete; when the walk was not
whole, the project carries its root's reason.

**Admission of parameters.** Every request takes only typed parameters, and a parameter
that names a target resource is admitted only from the *current list read of the same
project*, as Workspace's user key is admitted from its inventory:

| Parameter | Admitted when |
|---|---|
| project id | equals the project root; or is in the organization's project set held by the gate |
| folder id | is in the organization's folder set |
| organization id | equals the organization root |
| bucket name | is in the current bucket list read of the same project |
| service account email | is in the current service account list read of the same project |
| page cursor | was returned by the same op's previous page |

The names of the types are the implementation's (`GCPProject`, `GCPOrganization`,
`GCPParent`). The organization, and a project root's project, are filled by the gate from the
asset: a caller-supplied value is refused (`refused:tenant_binding`), including a correct one.
Under an organization root the collector names the project, as Workspace's collector names a
user key from its inventory, and the gate admits it only from the walk's set: only once the
walk has been read whole (otherwise `unavailable:exclusion_unknown`), and only for an
`ACTIVE` project (otherwise `unavailable:project_inactive`). A walk's `parent` is the
organization or a folder the walk returned. A root bind starts the session again: it forgets
the walk and the page cursors.

**The bind's answer.** The gate checks a root bind's response names the declared root
(the project's `projectId`, a `projects/<number>` name, a recognized `state` and `parent`;
the organization's `name`) and gives the collector a summary it writes instead of the
provider's body: the root, the project number, state and the parent's kind (`organization`,
`folder` or `none`, never its id), the credential's kind, a service account's email, and the
token's scopes when Google returned them. The summary is redacted as any body is; when a rule
matches it, the email is dropped and the scopes are marked unknown, the hit counted. A response
that names anything else binds nothing (`unavailable:tenant_binding`). Only a declared cloud
root is an asset of the gate: a request whose asset is not one is `refused:out_of_scope`. A
permission refusal always names a permission, from Google's error or, when it names none (and
for a 404 on a read asked to exist), the one the op needs.

**Subjects.** Every gate subject is `cloud:gcp:<project>` or
`cloud:gcp:organizations/<id>`. Buckets, firewall rules, keys and service accounts are
the judgments' subjects (`finding.Subject`), not the gate's.

**The shape of a run.** Recon binds the root, for an organization root reads the hierarchy,
and runs the credential check. Plan orders the projects and names the reads
that will not be made. Check reads each project, cheapest reads first. Analyze runs
`Judge`. A resume re-binds before it reuses anything.

**Limits** (decided 2026-12-08). There is no project cap below 100 projects. Above 100,
projects are read in tiers: `data.matters_most`, the `data.backups` project, declared
assets, then the rest by name, with the selection line [report.md](report.md) requires. Each
list is read for at most 10 pages. The compiled ceiling of provider `"gcp"` is the
Workspace provider's. A cut marks a kind `Sampled`, so no rule disproves from it. A key
list is one request per service account and a bucket's policy one per bucket, so a project's
cost grows with its resources; the request budget that bounds a run is fixed with these
numbers in step 1. Decided in step 1 (Open decision 25): one cloud root sends at most
4,000 requests in a run (`gcp.RequestBudget`, the GitHub collector's figure), counted on
requests the gate sent; a cut ends the walk `limit_reached` and the population is a lower
bound. The organization walk is breadth first and stops below Google's folder nesting limit
of 10 levels, marked `limit_reached` if it ever reaches it. No `pageSize` is sent while its
maximum is unconfirmed: Google's default page applies, at most 10 pages per list.

**Resume.** Answers to GCP reads are not reused on resume, as Workspace's are not
("Principal and resume"): a resume re-reads.

## Reads and projections

Cheapest reads come first: the root bind, the hierarchy (an organization root only), the
credential check, the policies of the levels read, then per project the service
accounts and their keys, buckets and their policies, firewall rules, instances and
forwarding rules, Cloud SQL instances, log sinks and the optional organization policy
read. Every op is a compiled request with typed parameters and a cursor; hosts are
`cloudresourcemanager.googleapis.com`, `compute.googleapis.com`,
`sqladmin.googleapis.com`, `storage.googleapis.com`, `iam.googleapis.com`,
`logging.googleapis.com` and `orgpolicy.googleapis.com` (step 1 pinned
`cloudresourcemanager.googleapis.com`, step 2 adds `iam.googleapis.com`, step 3
`compute.googleapis.com` and `sqladmin.googleapis.com`; each later step adds
its hosts to provider `"gcp"` with the ops that read them), under their own provider
`"gcp"` with its own throttle and ceiling, so a Workspace rate-limit stop does not stop
GCP. The token exchange stays on `oauth2.googleapis.com` under provider `"google"`.

| Op | Request | Paging | Kept fields | Permission | Ref |
|---|---|---|---|---|---|
| `gcp.root_project` | `GET cloudresourcemanager.googleapis.com/v3/projects/{project}` | none | `name`, `projectId`, `parent`, `state` | `resourcemanager.projects.get` | [1] [7] |
| `gcp.root_organization` | `GET cloudresourcemanager.googleapis.com/v3/organizations/{organization}` | none | `name`, `state` | `resourcemanager.organizations.get` (*unconfirmed*) | [7] |
| `gcp.projects` | `GET cloudresourcemanager.googleapis.com/v3/projects?parent={organizations/N or folders/N}` | `pageToken`; no `pageSize` sent | `name`, `projectId`, `parent`, `state` | `resourcemanager.projects.list` on the parent | [2] [7] |
| `gcp.folders` | `GET cloudresourcemanager.googleapis.com/v3/folders?parent={organizations/N or folders/N}` | as above | `name`, `parent`, `state` | `resourcemanager.folders.list` | [5] [7] |
| `gcp.project_iam`, `gcp.folder_iam`, `gcp.organization_iam` | `POST cloudresourcemanager.googleapis.com/v3/{resource}:getIamPolicy`, body `{"options":{"requestedPolicyVersion":3}}` | none | `bindings[].role`, `bindings[].members`, `bindings[].condition.expression`, `auditConfigs[].service`, `auditConfigs[].auditLogConfigs[].logType`, `auditConfigs[].auditLogConfigs[].exemptedMembers` | `resourcemanager.{projects,folders,organizations}.getIamPolicy` | [3] [4] [7] |
| `gcp.credential_test` | `POST cloudresourcemanager.googleapis.com/v3/projects/{project}:testIamPermissions`, body `{"permissions":[…]}` (a project only; the organization is not tested) | none | `permissions[]` | none required; Google's refusal is read as `insufficient_permission:resourcemanager.projects.get` (Browser), *unconfirmed* | [6] [29] |
| `gcp.firewalls` | `GET compute.googleapis.com/compute/v1/projects/{project}/global/firewalls` | `maxResults` 500, `pageToken` | `name`, `network`, `direction`, `priority`, `disabled`, `sourceRanges`, `sourceTags`, `sourceServiceAccounts`, `targetTags`, `targetServiceAccounts`, `destinationRanges`, `allowed[]` and `denied[]` with `IPProtocol` and `ports` | `compute.firewalls.list` | [9] |
| `gcp.instances` | `GET compute.googleapis.com/compute/v1/projects/{project}/aggregated/instances?returnPartialSuccess=true` | `maxResults` 100, `pageToken` | per scope: `name`, `zone`, `status`, `tags.items`, `networkInterfaces[].network`, `networkInterfaces[].accessConfigs[].natIP`, `…type`, `networkInterfaces[].ipv6AccessConfigs[].externalIpv6`, `…type`, `serviceAccounts[].email`, `serviceAccounts[].scopes`; the scope's `warning.code`; `unreachables` | `compute.instances.list` (*unconfirmed* for this call) | [9] |
| `gcp.forwarding_rules` | `GET compute.googleapis.com/compute/v1/projects/{project}/aggregated/forwardingRules?returnPartialSuccess=true` | as above | per scope: `name`, `loadBalancingScheme`, `IPProtocol`, `portRange`, `ports`, `allPorts`, the scope's `warning.code`; `unreachables` | `compute.forwardingRules.list` (*unconfirmed* for this call) | [9] |
| `gcp.sql_instances` | `GET sqladmin.googleapis.com/v1/projects/{project}/instances` | `pageToken`; no `maxResults` sent | `name`, `instanceType`, `settings.ipConfiguration.ipv4Enabled`, `….authorizedNetworks[].value`, `….sslMode`, `….requireSsl`, `….privateNetwork`, `settings.backupConfiguration.enabled`, `….pointInTimeRecoveryEnabled`, `settings.deletionProtectionEnabled` | `cloudsql.instances.list` | [10] |
| `gcp.buckets` | `GET storage.googleapis.com/storage/v1/b?project={project}&projection=full` | `maxResults` 100, `pageToken` | `name`, `iamConfiguration.uniformBucketLevelAccess.enabled`, `iamConfiguration.publicAccessPrevention`, `versioning` (whole: `enabled`), `retentionPolicy` (whole: `retentionPeriod`, `isLocked`, `effectiveTime`), `softDeletePolicy.retentionDurationSeconds`, `acl[].entity`, `defaultObjectAcl[].entity` | `storage.buckets.list`; `projection=full` *unconfirmed* | [11] [13] |
| `gcp.bucket_iam` | `GET storage.googleapis.com/storage/v1/b/{bucket}/iam?optionsRequestedPolicyVersion=3` | none | `bindings[].role`, `bindings[].members`, `bindings[].condition.expression` | `storage.buckets.getIamPolicy` | [12] |
| `gcp.service_accounts` | `GET iam.googleapis.com/v1/projects/{project}/serviceAccounts` | `pageSize` 100, `pageToken` | `email`, `disabled` | `iam.serviceAccounts.list` | [8] |
| `gcp.service_account_keys` | `GET iam.googleapis.com/v1/projects/{project}/serviceAccounts/{email}/keys?keyTypes=USER_MANAGED` | none | `keys[].name`, `keyType`, `keyOrigin`, `validAfterTime`, `validBeforeTime`, `disabled` | `iam.serviceAccountKeys.list` | [8] |
| `gcp.logging_sinks` | `GET logging.googleapis.com/v2/projects/{project}/sinks` | `pageToken`; no `pageSize` sent | `sinks[].name`, `disabled`, `filter`, `exclusions[].name`, `….filter`, `….disabled` | `logging.sinks.list` | [18] [19] |
| `gcp.logging_exclusions` | `GET logging.googleapis.com/v2/projects/{project}/exclusions` | `pageToken`; no `pageSize` sent | `exclusions[].name`, `….filter`, `….disabled` | `logging.exclusions.list` | [18] |
| `gcp.org_policy_pap` | `GET orgpolicy.googleapis.com/v2/projects/{project}/policies/storage.publicAccessPrevention:getEffectivePolicy` | none | `spec.rules[].enforce`, whether `spec.rules[].condition` is present (none of its text) | `orgpolicy.policies.get` (optional role) | [16] [17] |

Kept fields are what a rule reads: the projection is set by the gate for every GCP op, never by a collector. A field outside
the list never reaches redaction, the audit log or the evidence file; the kept fields are
redacted as every response is ([scope.md](scope.md#responses)).

What the projections drop on purpose:

- An instance's `metadata` (startup scripts and, sometimes, secrets), `labels` and
  addresses other than the external ones. The value-dropping projection is required
  though no G1 rule reads metadata; reading VM metadata for secrets is deferred to G4.
- A service account key's `privateKeyData` (it appears only in a create response [8]),
  and `keyAlgorithm`.
- Condition titles and descriptions (free text), a sink's destination and writer
  identity, a bucket's object listing (never read), a Cloud SQL instance's addresses,
  users, flags and labels.

**Pages.** A list stopped by its page cap, a cursor the response does not give, or a
response the gate cannot recognize makes the population incomplete ("Shared rules"). An
empty page that carries a next cursor is not the end. The aggregated Compute lists key
their items by scope. `returnPartialSuccess=true` is sent on both, a literal query value
of the op; a non-empty `unreachables` makes the population incomplete, so rules fire on
what was read and never disprove. A scope with the warning `NO_RESULTS_ON_PAGE` and no
items is empty (*unconfirmed* [9]: to verify in the live test); any other warning
(`UNREACHABLE` among them) leaves the population incomplete; a scope that holds items and
a warning keeps its items, and the population is incomplete. A sink's `filter` is a kept
field, redacted as every kept field is; its destination and writer identity are dropped.

**Recognized absence is a table, not a JSON default.** A field the provider omits when
false or empty is pinned per field, with its document; every field not in the table is
unknown when absent and the rule abstains. The Cloud SQL row below is proposed: no input
cites a provider document for it, so it is confirmed against the provider's document and a
live response before it counts. The bucket, sink and exclusion rows were decided on
2026-12-08 from the proto3 JSON mapping, as the `disabled` rows were, and stay on the live
test's list to confirm. Proto3 JSON drops false and empty
values, which is how "unknown" becomes "pass" if this is not pinned. A present value of
another shape is never absence: it stays unknown. A sink's or an exclusion's absent
`filter` is not in the table: on a sink it means every log, a semantic default.

| Absent field | Means | Document |
|---|---|---|
| a service account's `disabled` | the account is not disabled | Google's proto3 JSON mapping, which leaves out a field holding its default value (decided 2026-12-08); to confirm in the live test |
| a key's `disabled` | the key is not disabled | as above; to confirm in the live test |
| a bucket's `versioning` | versioning is off | the proto3 JSON mapping, as above (decided 2026-12-08); to confirm in the live test against [11] |
| a bucket's `retentionPolicy` | no retention policy | as above (decided 2026-12-08); to confirm in the live test against [11] |
| a log sink's `disabled` | the sink is enabled | as above (decided 2026-12-08); to confirm in the live test against [18] |
| a log exclusion's `disabled`, on a sink or at project level | the exclusion is enabled | as above (decided 2026-12-08); to confirm in the live test against [18] |
| `settings.ipConfiguration.authorizedNetworks` where `ipConfiguration` is present | no authorized network | to pin: [10] and a live response |

With `disabled` in the table, `gcp.sa_key_user_managed` fires on an active user-managed key
whose answer leaves `disabled` out, and Check reads the keys of an account whose answer leaves
it out. A `disabled` that is present and not a boolean (`null` included) is not recognized:
the rule abstains (`unavailable:gcp_evidence`) for that account.

*To pin in the live test before the rule that needs it can disprove:* whether a Cloud
SQL instance with no public address returns `ipv4Enabled: false` or omits it; whether a
firewall rule returns `disabled: false` or omits it, and, to confirm the table's rows,
that a service account, a key, a sink and an exclusion omit `disabled` when false and a
bucket omits `versioning` and `retentionPolicy` when off;
and whether `backupConfiguration.enabled`, `sslMode` and `softDeletePolicy` are returned
when off or default. Until a field is in the table, its absence abstains. A Cloud SQL
instance with no `backupConfiguration` is unknown, never "backups off".

## Errors

A response is classified by the provider's machine-readable reason, never by its
message. Newer APIs answer in the AIP-193 shape (`error.details[]` with an `ErrorInfo`
carrying `reason`, `domain` and `metadata`) [23], whose `reason` is stable while
`message` may change [22]; Cloud Storage answers in the older shape (`error.errors[].reason`)
[24]. The gate parses both, matches the reason names of [22] and [31], reads `metadata.consumer`, `metadata.service` and
`metadata.permission` before the body is replaced by a fixed message, and keeps nothing
else of an error body. Both reach the collector as a `Result`, never as a Go error. A 403
is classified by reason before it is read as a rate limit: Compute answers a rate limit
with a 403 `rateLimitExceeded` [25], and a missing permission is a 403 too.

| Response | Reason | Effect (draft names) |
|---|---|---|
| 403 `SERVICE_DISABLED`, `consumer` is the project being read | the service is not enabled in it | `unavailable:api_disabled`; that family abstains. The detail names the service and says: "if you do not use <service> in this project, this is expected. Enabling it is a change you make; scheck does not." |
| 403 `SERVICE_DISABLED`, `consumer` is another project (the quota project) | an API the reads need is off where the quota is charged | `unavailable:quota_project`; every GCP read of the session stops and the asset is not assessed. The detail names the consumer project and the service |
| `USER_PROJECT_DENIED`, or a user credential with no usable quota project | the quota project is missing or refused | `unavailable:quota_project`; the detail: "Google refused to charge these reads to a quota project. Use a service account credential, or name an in-scope quota project (`quota_project`); scheck never charges a project outside your roots." |
| 403 `IAM_PERMISSION_DENIED` (Storage `forbidden`, `insufficientPermissions`) | the credential lacks a permission | `insufficient_permission:<permission>`, the permission from `metadata.permission` when the provider names it; that family abstains. The detail names the role that grants it: Security Reviewer or Browser, or for `orgpolicy.policies.get` the role "Credentials" names |
| `ACCESS_TOKEN_SCOPE_INSUFFICIENT` | the token's scope does not cover the API | `unavailable:token_scope` (draft); that API family abstains |
| `RATE_LIMIT_EXCEEDED`; Storage 429 `usageLimits.rateLimitExceeded`; Compute 403 `rateLimitExceeded` | quota | `limit_reached`, exit 2 ([scope.md](scope.md#throttle-timeouts-and-retries)) |
| 403 with no recognized reason | unclassified | `unavailable:forbidden_unrecognized`; never read as "nothing there" |

No provider documents rate-limit headers for these APIs (*unconfirmed*); the throttle
follows the compiled ceiling of provider `"gcp"` ([scope.md](scope.md#methods-and-credentials)).
The `<api>` in a reason is the `metadata.service` value only when it is one of the
declared hosts' services; otherwise the reason has no `<api>`. *To verify in the live
test:* which consumer `SERVICE_DISABLED` names for a service account and for a user
credential, and whether a 403 with no `ErrorInfo` occurs.

Reason codes (decided 2026-12-08): `unavailable:api_disabled` for a service off in the
project being read, `unavailable:quota_project` for a problem with the quota or consumer
project, `unavailable:not_in_organization` and `unavailable:project_inactive` ("Roots and
binding"). Step 1 adopted `unavailable:token_scope` and `unavailable:forbidden_unrecognized`
and registered them in the report's reason table ([report.md](report.md), "Coverage"). A
`SERVICE_DISABLED` whose consumer the gate cannot match to the project read (its number is
not yet known, as on a root bind) is `unavailable:quota_project`, which stops every later GCP
read of the session. An error's `metadata.service` is kept only when it is one of provider
`"gcp"`'s pinned hosts, and `metadata.permission` only in the form `service.resource.verb`.

## Shared rules

**Populations.** A list stopped by its page cap, an unreadable next cursor, a budget cut
(`Sampled`) or an exclusion drop is incomplete. Over it a rule may fire and is never
disproved, and its counts read "at least" ([scope.md](scope.md#responses)).

**Standing gaps.** These leave their sub-item *partial* even when every rule decided,
as R7's `Gap` does ([report.md](report.md), "The Hosts row"):

| Gap | Applies when |
|---|---|
| `unavailable:inherited_policy_not_read` | a project root whose project has an organization or folder parent: the bindings and audit configuration above the project were not read |
| `unavailable:group_members` | a `group:` member holds a role a rule asks about; G1 does not expand groups (G4 does, through Cloud Identity) |
| `unavailable:iam_condition` | a conditional binding the rule cannot interpret. A pure expiry condition, `request.time < timestamp("<RFC 3339>")`, is interpreted: judged against the collection time of the policy read ("Time" in [engagement.md](engagement.md#severity-in-context)) |
| `unavailable:object_acls` | a bucket without uniform bucket-level access: single objects may be public through object ACLs, which are not read |
| `unavailable:hierarchical_firewall` | every root: a deny or allow in an organization or folder firewall policy, or in a project's global or regional network firewall policy, can change what a VPC rule lets through, and no read of those policies is declared in G1 |

**Service agents are not the company's accounts.** `ServiceAgentsVersion` is a versioned
table of member patterns that never fire a rule about the company's accounts:
`service-<n>@gcp-sa-*.iam.gserviceaccount.com`; `<n>@cloudservices.gserviceaccount.com`
(which holds Editor by default); `service-<n>@compute-system.iam.gserviceaccount.com`;
`service-<n>@container-engine-robot.iam.gserviceaccount.com`; and the other service agents
Google lists, verified against Google's list when the table is written. The default
compute service account (`<n>-compute@developer.gserviceaccount.com`), the App Engine
default service account (`<project>@appspot.gserviceaccount.com`) and the legacy
`<n>@cloudbuild.gserviceaccount.com` are the customer's and do fire. The readout lists
the agents it set aside, as the OAuth rule lists its set-aside apps.

**The scanning principal is not exempt.** Its own bindings and keys are judged like any
other member's. No read identifies it: the gate does not look it up ("Boundary").

**Attribution.** A `user:` member is attributed to a person by an exact, case-folded
match against `people[].workspace` and `people[].google`; display names are never used
([engagement.md](engagement.md), "People"). A `group:` member is never attributed; a
`domain:` member is a whole domain. A `serviceAccount:` member is not a person. A member
that starts with `deleted:` is a binding to an account that no longer exists: no rule fires
on it and no person is attributed to it. The readout lists it: "<role> on <level> is still
granted to a deleted account (<address>); remove the binding. If the account is restored
within 30 days, it gets the role back."

**Versioned data.** Each table is data with a version constant; a change to one changes
its version and invalidates a persisted judgment resting on the old one, as the
runtime table does ([host-collector.md](host-collector.md)):

| Table | Holds |
|---|---|
| `ServiceAgentsVersion` | the service-agent patterns above |
| `PortsVersion` | administration and database ports for the two firewall rules, and the source breadth threshold (a prefix of `/8` or shorter) |
| `PrivilegedRolesVersion` | two lists. **`control`**: roles that give control of the project or its credentials: `roles/owner`, `roles/editor`, `roles/resourcemanager.projectIamAdmin`, `roles/resourcemanager.folderAdmin`, `roles/resourcemanager.folderIamAdmin`, `roles/resourcemanager.organizationAdmin`, `roles/iam.securityAdmin`, `roles/iam.roleAdmin`, `roles/iam.serviceAccountAdmin`, `roles/iam.serviceAccountKeyAdmin`, `roles/iam.serviceAccountTokenCreator`, `roles/iam.workloadIdentityPoolAdmin`, `roles/secretmanager.secretAccessor`, `roles/secretmanager.admin`, and any predefined role (`roles/<service>.<name>`) whose `<name>` is `admin` or ends in `Admin`. Custom roles are never in it: their permissions are not read, so they are "not recognized". `iam.serviceAccountUser`, `iam.serviceAccountViewer` and `iam.securityReviewer` are not control. The token-creator and secret-accessor entries count at any level read. Used by `gcp.public_admin_binding` and by `gcp.sa_key_user_managed`'s `attribute:privileged_account`. **`object_delete`**: `roles/storage.objectAdmin`, `roles/storage.objectUser`, `roles/storage.admin`, `roles/storage.legacyBucketWriter`, `roles/storage.legacyBucketOwner`, `roles/editor`, `roles/owner`; used by `gcp.backup_bucket_unprotected`'s raise |
| `ConsumerDomainsVersion` | consumer Google account domains (`gmail.com`, `googlemail.com`) |
| `CredentialPermissionsVersion` | the permissions of "The credential check" |
| a bucket-role table | what a storage role allows, for the readout (name and rows fixed in step 4) |

**The port tables** (decided in step 3, open decision 7): `PortsVersion` is the collector's
own, and it reads the same ports as R1 (databases) and R6 (remote administration,
`internal/engagement/rules`) from one standard-library leaf, `internal/ports`, which both
import (no collector may import `internal/engagement`); SSH and the breadth threshold are
the collector's ("As built in step 3").

## Rules

Every rule returns shared `finding.Judgment` evidence with a declared subject and
`fired`, `disproved` or `abstained`. Missing, null, unfamiliar, denied, redacted or
truncated evidence is unknown. Definitions register from the collector beside `Judge`
through `finding.Register`; the collector adds no file under `internal/finding`. Base
severities are placed against the anchors of [engagement.md](engagement.md), "Severity
in context", and are the define pass's of 2026-12-08, adopted by the maintainer. A
raise is one of that table's rows or a collector's own `Attributes`; every attribute
below stops at high. No rule here can reach critical by a raise: G1 has no `contradiction`
source for a cloud resource.

**Subjects** (decided 2026-12-08). Everything is lowercase except a member's type prefix,
which is written as Google writes it (`user:`, `group:`, `domain:`, `serviceAccount:`); the
address part of a member is lowercased. A level is `gcp:<project-id>`,
`gcp:folders/<number>` or `gcp:organizations/<number>`. A member never contains `/`, so
every form parses without ambiguity. An acceptance names the exact subject
([engagement.md](engagement.md), "Accepted risks").

| Rule | Subject | Example |
|---|---|---|
| `gcp.bucket_public` | `gcp:<project>/buckets/<bucket>` | `gcp:example-prod/buckets/example-exports` |
| `gcp.public_admin_binding`, `gcp.public_binding` | the level | `gcp:example-prod`, `gcp:organizations/123456789012` |
| `gcp.sa_owner`, `gcp.sa_editor` | `<level>/members/serviceAccount:<email>` | `gcp:example-prod/members/serviceAccount:123-compute@developer.gserviceaccount.com` |
| `identity.unexpected_admin`, `identity.unattributed_admin`, `identity.external_admin` (cloud asset) | the bare lowercased address of a `user:` member, as on Workspace; `domain:<domain>` for a domain member. One finding per account per cloud asset; the excerpt lists every level and role where it is held | `alice@example.com`, `domain:example.com` |
| `gcp.personal_account_member` | the bare lowercased address: it is about the account, not a grant, so it ties with the identity ids; levels and roles go in the excerpt | `bob.dev@gmail.com` |
| `gcp.project_without_organization`, `gcp.data_access_logs_off` | `gcp:<project>` | `gcp:example-prod` |
| `gcp.sa_key_user_managed` | `gcp:<project>/serviceAccounts/<email>`, `<project>` the account's own | `gcp:example-prod/serviceAccounts/deploy@example-prod.iam.gserviceaccount.com` |
| `gcp.firewall_admin_port_open`, `gcp.firewall_db_port_open` | `gcp:<project>/firewalls/<rule>`, `<project>` owning the network (the Shared VPC host, below) | `gcp:example-prod/firewalls/default-allow-ssh` |
| `gcp.sql_public_authorized_networks`, `gcp.sql_ssl_not_required`, `gcp.sql_backups_disabled` | `gcp:<project>/sql/<instance>` | `gcp:example-prod/sql/main` |
| `gcp.backup_bucket_unprotected` | `gcp:<project>/buckets/<bucket>` | `gcp:example-backups/buckets/example-db-dumps` |
| `gcp.audit_exempted_member` | `<level>/auditConfigs/<service>/<member>`, `<service>` as written (`allServices`, `storage.googleapis.com`) | `gcp:example-prod/auditConfigs/storage.googleapis.com/serviceAccount:backup@example-prod.iam.gserviceaccount.com` |
| `gcp.audit_logs_excluded` | the `_Default` sink disabled or its filter: `gcp:<project>/sinks/_default`; an exclusion on it: `gcp:<project>/sinks/_default/exclusions/<name>`; a project-level exclusion: `gcp:<project>/exclusions/<name>`. If the live test shows the two lists are one, only the sink form is used | `gcp:example-prod/sinks/_default/exclusions/drop-gcs-reads` |

**Impact sentences** (decided 2026-12-08). Each is the definition's `Impact`; `<…>` is
filled by the excerpt builder.

| Rule | Impact |
|---|---|
| `gcp.public_admin_binding` | "Anyone with a Google account, inside or outside your company, can change this <project / folder / organization> now: its settings, who has access, and its data. They need no invitation and no further step." |
| `gcp.public_binding` | "Anyone, or anyone with any Google account, has the access listed below across this whole <project / folder / organization>, including resources added later, without being invited." |
| `gcp.sa_owner` | "Anything that runs as this service account, and anyone holding one of its keys, can change every setting and every permission in the project, give themselves or others more access, and delete its data." |
| `gcp.sa_editor` | "Anything that runs as this service account, and anyone holding one of its keys, can create, change and delete almost every resource in the project and read most of its data. A flaw in one application running as it becomes control of the project." |
| `gcp.personal_account_member` | "This access does not follow your company's sign-in rules. You cannot require 2-step verification for it, see how it signs in, or remove it by suspending the person's work account when they leave." |
| `gcp.project_without_organization` | "The project is owned by individual Google accounts, not by your company. If one of them leaves, loses the account or is phished, the company cannot step in, and no company-wide setting (2-step verification, blocking public sharing, blocking service account keys) applies to the project." |
| `gcp.sa_key_user_managed` | "Whoever has a copy of this key file can act as the service account from anywhere, with no password and no second step, until the key is deleted. Key files end up on laptops, in CI settings and in chat, and nothing in Google Cloud tells you where the copies are." |
| `gcp.firewall_admin_port_open` | "Anyone on the internet can try to connect to <service> on the instances listed. Automated login attempts start within minutes of an address appearing; then one weak or leaked password, or one unpatched service, is enough." |
| `gcp.firewall_db_port_open` | "Anyone on the internet can try to connect to <database> on the instances listed. If the database listens there, its own sign-in is the only thing in the way." |
| `gcp.sql_public_authorized_networks` | "Anyone on the internet can try to sign in to this database directly. Its database passwords are the only protection; a guessed, reused or leaked one gives the data." |
| `gcp.sql_ssl_not_required` | "Connections that do not go through the Cloud SQL Auth Proxy may send the database password and the data unencrypted, readable by anyone on the network path." |
| `gcp.sql_backups_disabled` | "If this database's data is deleted, corrupted, or encrypted by an attacker, Google Cloud has no automated copy to restore it from." |
| `gcp.backup_bucket_unprotected` | "Anyone who obtains a credential allowed to delete objects in this bucket, such as the application's service account, can delete your backups for good. An attacker who wants a ransom does exactly that first." |
| `gcp.audit_exempted_member` | "What <member> does with data in <service> is not written to the audit logs, so after an incident you cannot tell what it read or changed." |
| `gcp.audit_logs_excluded` | "Audit log entries this exclusion matches are discarded before they are stored, so after an incident you cannot tell who read or changed the data they would have recorded." |
| `gcp.data_access_logs_off` | "Nothing records who reads the files in your buckets, so after a leak you cannot tell what was taken or by whom. For Cloud SQL these logs cover requests made through Google Cloud; queries inside the database are logged only by the database's own audit settings." |

**`data.matters_most` on a cloud asset** (decided 2026-12-08). It moves findings by area:
identity, secrets, data and cloud; logging is never moved. Each definition states the
raise. An entry naming an organization root moves the findings on every project read under
it; one naming a project root moves that project's only. A `data.backups[].resource` is not
a `data.matters_most` declaration and raises nothing.

### Public resources

**`gcp.bucket_public`: "A storage bucket can be read by anyone"**. Public access prevention is the bucket setting (`inherited` or `enforced`) and the organization constraint of the same name [15].

| | |
|---|---|
| Area, base | cloud; high. Anchor: "a bucket readable by anyone, not declared public" |
| Raises | `data.matters_most` on the project's cloud root (capped at high). No collector raise; no `contradiction` source exists for a resource |
| Exposure | yes: `intent.exposed_on_purpose[].resource` naming the bucket lowers it to `info` ([engagement.md](engagement.md), "Severity in context") |
| Subject | `gcp:<project>/buckets/<name>` |
| Reads | `gcp.buckets` (the bucket's IAM settings, `acl`, `defaultObjectAcl`), `gcp.bucket_iam`, the policies of the levels above the bucket (`gcp.project_iam`, and under an organization root `gcp.folder_iam` and `gcp.organization_iam`), the project's `parent` (`gcp.root_project`), and on a project with an organization parent `gcp.org_policy_pap` |
| Fires | a binding in the bucket's IAM policy grants any role to `allUsers` or `allAuthenticatedUsers`, or the bucket ACL or default object ACL has an entity for either, or a level above (project, folder, organization) grants either a storage role of the bucket-role table (the excerpt names the level), **and** public access prevention is not in force. Not in force: the bucket says `inherited` and the project has no organization, or the effective policy is read and not enforced. The excerpt names the role and what it allows ("read objects", "list object names", "write and delete objects"); a role not recognized fires with "what this role allows was not recognized". `allAuthenticatedUsers` is worded "anyone with any Google account, not only your users" |
| Disproved | no public member in the bucket's IAM, bucket ACL or default object ACL, on reads that were complete and recognized (bucket ACLs show in bucket IAM as the legacy bucket roles [13], and the ACL fields are read too), **and** every level above the bucket in scope (its project, and under an organization root each folder and the organization) read whole, with no member scheck does not recognise, granting no public member a role that may reach objects; **or** public access prevention is `enforced`, on the bucket or by the effective policy: with a public binding the readout says "the public binding has no effect; remove it", and with a read missing it rests on prevention alone |
| Abstains | the bucket says `inherited`, it has an organization parent, and the effective policy was not read or not recognized (`unavailable:public_access_prevention`, with the remediation line naming the role that grants the read: "Credentials"); the IAM read failed; the ACL fields were not returned (it then fires on IAM evidence only and is never disproved); a conditional binding not interpreted; a level above not read whole (its read's reason; `unavailable:inherited_policy_not_read` above a project root), or granting a public member a role not recognized as reaching objects or not; a bucket missing from an incomplete bucket list |
| Standing gaps | `unavailable:object_acls` on a bucket without uniform bucket-level access [14]: objects may be public through object ACLs, which are not read; with uniform access on, the ACL list is empty and recognized as such |
| Declarations read | `intent.exposed_on_purpose[].resource` (`ReadsDeclarations`) |
| Decoys | a website bucket declared public (D-GCP-01): `info`. A bucket under a secure-by-default organization with public access prevention enforced never fires |
| Impact | "Anyone who knows or guesses the bucket name can read what it holds, without signing in. Bucket names are often guessable, and scanners try them." |
| Remediation | "If the bucket is not meant to be public, remove `allUsers` and `allAuthenticatedUsers` from its permissions and turn on public access prevention. If it is meant to be public (a website, public downloads), declare it under `intent.exposed_on_purpose` and keep nothing else in it." |
| Not observed | what the bucket holds (a public website bucket that also holds `backups/`, lab X-07, needs an object listing, which is not read) |

*Effective policy.* `getEffectivePolicy` returns the merged, evaluated policy [16]. Only
a rule with `enforce: true` and no `condition` is recognized as enforced; a rule with a
`condition` may not apply to the project, and is not read (only its presence is kept). What
an effective policy with no `rules` means (not enforced, or the default) is *unconfirmed: to verify in the live test*;
until then it is not recognized and the rule abstains. A project with no organization
parent has no organization policy to read, and an `inherited` bucket there is not
protected.

**`gcp.public_admin_binding`: "Anyone with a Google account can take control of a cloud project, folder or organization"**

| | |
|---|---|
| Area, base | cloud; **critical**: anyone on the internet can use it now, with no further step, and gets the tenant (a separate id from `gcp.public_binding` because the fix differs: whoever could change the project may already have, so the project must be checked for changes made through the grant) |
| Raises | none (already critical; `data.matters_most` is recorded as not applied) |
| Exposure | no |
| Subject | the level |
| Reads | `gcp.project_iam`, and under an organization root `gcp.folder_iam` and `gcp.organization_iam` |
| Fires | `allUsers` or `allAuthenticatedUsers` holds a role in `PrivilegedRolesVersion`'s `control` list on a policy read, unconditional or with an expiry condition not yet passed at the policy read's collection time |
| Disproved | over a policy read whole and recognized: no public member holds a `control` role |
| Abstains | the policy read failed; a conditional binding not interpreted |
| Remediation | "Remove `allUsers` and `allAuthenticatedUsers` from this <project / folder / organization> now. Then check its Admin Activity audit log for changes made by accounts outside your company since the grant was added, especially new members, new service account keys and changed firewall rules, and treat anything you cannot explain as an intrusion." |

**`gcp.public_binding`: "A cloud project, folder or organization gives access to anyone"**

| | |
|---|---|
| Area, base | cloud; high |
| Raises | `data.matters_most` (capped) |
| Exposure | no: a grant to anyone on a project, folder or organization also covers what is added there later, which no declaration can vouch for; accept it by subject when it is meant to be public |
| Subject | the level |
| Reads | `gcp.project_iam`, and under an organization root `gcp.folder_iam` and `gcp.organization_iam` |
| Fires | a public member holds any role not in the `control` list: a custom role, a role scheck does not recognize ("what this role allows was not recognized"; it never fires the critical id, since scheck cannot show it gives control), and the invoker roles. No role is exempt at project, folder or organization level. For `roles/run.invoker` or `roles/cloudfunctions.invoker` the excerpt says: "every Cloud Run service (or Cloud Function) in <project>, including ones added later, can be called by anyone. To make one service public, grant this on that service, not on the project." |
| Disproved | on a policy read whole and recognized, no public member. Above a project root's project, nothing was read (`unavailable:inherited_policy_not_read`) |
| Abstains | the policy read failed; a conditional binding not interpreted |
| Remediation | "Remove `allUsers` and `allAuthenticatedUsers` from this <project / folder / organization>. To publish something, grant access on that one resource (a bucket, a service) instead. Accept this finding by name only if everything in it, now and later, is meant to be public." |

The policies of every other resource type are not read ("Boundary"); the coverage row
says which levels were.

### Service accounts with primitive roles

**`gcp.sa_owner`: "A service account holds Owner"**

| | |
|---|---|
| Area, base | cloud; high (anchor: "the GCP Owner role on a service account") |
| Raises | `data.matters_most` (capped) |
| Exposure | no |
| Subject | `<level>/members/serviceAccount:<email>` |
| Reads | `gcp.project_iam` and, under an organization root, `gcp.folder_iam`, `gcp.organization_iam` |
| Ceiling, declarations | none; no declaration is read |
| Decoys | Google-managed service agents holding the roles they get by default (D-GCP-07) |
| Fires | a `serviceAccount:` member not in `ServiceAgentsVersion` holds `roles/owner` on a project, folder or organization that was read |
| Disproved | over a policy read whole and recognized, none |
| Abstains | a conditional binding not interpreted; on an incomplete population it fires and never disproves |
| Remediation | "Give this service account only the roles its job needs, and remove Owner. Owner lets anything that runs as it, or anyone holding one of its keys, change every setting and every permission in the project." |

**`gcp.sa_editor`: "A service account holds Editor"** (the default compute service account
is the usual case)

| | |
|---|---|
| Area, base | cloud; medium |
| Raises | `attribute:runs_workload` +1: an instance in the instance list runs as this account with the `cloud-platform` scope (F-GCP-13 folded in as an attribute, not a separate finding); `data.matters_most` +1. Both stop at high |
| Subject | as `gcp.sa_owner` |
| Reads | the policies of `gcp.sa_owner`, and `gcp.instances` for the attribute |
| Exposure, ceiling, declarations | no; none; none |
| Fires | the account holds `roles/editor`, as above |
| Disproved | as `gcp.sa_owner` |
| Abstains | as `gcp.sa_owner`; the attribute is not applied when the instance list is incomplete |
| Decoys | `<n>@cloudservices.gserviceaccount.com` holding Editor; a VM using the default account with the default narrow scopes does not raise |
| Trap | "Editor on the default compute account" fires in almost every project created before 2024 (automatic grants). It is real, and medium until a workload with broad scopes uses the account |
| Remediation | "Remove Editor from this account. Give the workloads that use it their own service account with only the roles they need. Google grants Editor to the default compute account automatically in older projects; new organizations turn that off." |

### People with primitive roles

The cloud asset uses the identity rules that already exist, not new `gcp.*` ids
(decided 2026-12-08): the readout's person items tie them across tenants, the G4 leaver
link needs identity-area findings, and `data.matters_most` already moves the identity
area. Their definitions are provider-neutral
([workspace-collector.md](workspace-collector.md#rules)).

| Id | Base | Fires on GCP |
|---|---|---|
| `identity.unexpected_admin` | medium | an attributed `user:` member holds Owner or Editor and is not in `access.admins[<cloud root>]` |
| `identity.unattributed_admin` | high | an Owner or Editor holder matches no `people` handle, and people context exists for the cloud root |
| `identity.external_admin` | medium | a declared contractor holds Owner or Editor |

`data.matters_most` moves them on the cloud asset, as it moves the identity area.

Details: a declared admin who holds Owner is a readout note, not a finding
([engagement.md](engagement.md), "Severity in context"). A `group:` member abstains with
`unavailable:group_members`, and the readout lists the group. `domain:example.com` holding
Owner or Editor is `identity.unattributed_admin` with `attribute:whole_domain` (already
high; the excerpt says "every account in example.com"). With no `access.admins[<cloud
root>]` the rules abstain, and the readout prints "These accounts hold Owner or Editor in
<project>: …". `access.admins` and `people` are already declarations the identity area
reads (`ReadsDeclarations`). Under an organization root the organization root's
`access.admins` entry applies to every project read under it; a project that is also a root
of its own uses its own entry when it has one, else the organization's (decided 2026-12-08).
The build does not do the last part: a project root with no entry has none, because its
binding does not say which organization holds it ("As built in step 5"; open decision 26). The Cloud configuration row's plan
names "administrator roles held by people" as judged under Identity and access
("Reporting and coverage").

**`gcp.personal_account_member`: "A personal Google account has access to a company cloud project"**

| | |
|---|---|
| Area, base | identity; medium |
| Raises | `attribute:primitive_role` +1 when the role is Owner or Editor (high, capped); `data.matters_most` +1 |
| Subject | the bare lowercased address; levels and roles are in the excerpt |
| Reads | the policies of `gcp.sa_owner`, and the project's `parent` (`gcp.root_project`) |
| Exposure, ceiling | no; none |
| Declarations read | `people` (`ReadsDeclarations`, identity area) |
| Fires | a `user:` member in `ConsumerDomainsVersion` (`gmail.com`, `googlemail.com`) holds any role, **and** the project has an organization parent. With none, there are no company accounts to stand out from and `gcp.project_without_organization` carries them |
| Disproved | over policies read whole, none |
| Abstains | an incomplete population (fire only) |
| Remediation | "Move this person to their company account and remove the personal one. The company cannot enforce 2-step verification on a personal account, cannot suspend it when the person leaves, and cannot recover it." |

**`gcp.project_without_organization`: "The cloud project belongs to no organization"**

| | |
|---|---|
| Area, base | identity; medium |
| Raises | `attribute:personal_owner` +1 when an Owner is a consumer account (high); `data.matters_most` +1 |
| Subject | `gcp:<project>` |
| Reads | `gcp.root_project`, and `gcp.project_iam` for the Owners |
| Exposure, ceiling, declarations | no; none; none (identity area) |
| Fires | `gcp.root_project` returned no `parent` |
| Disproved | `parent` is `organizations/…` or `folders/…` |
| Abstains | the read failed |
| Remediation | "Move the project into your company's Google Cloud organization (create one from your Workspace if you have none). Until then the people who own it, not the company, control it, and offboarding depends on their goodwill." The excerpt lists the Owners |

### Service account keys

**`gcp.sa_key_user_managed`: "A service account has a long-lived key"**

| | |
|---|---|
| Area, base | cloud; medium: a key never expires, works from anywhere and has no second factor, but it must leak first |
| Raises | `attribute:privileged_account` +1 when the account holds a role in `PrivilegedRolesVersion` on a policy read (`PrivilegedRolesVersion`, `control` list); `data.matters_most` +1. High at most |
| Exposure | no |
| Ceiling, declarations | none; none |
| Reads | `gcp.service_accounts`, `gcp.service_account_keys`, and the policies of `gcp.sa_owner` for the raise |
| Subject | the service account (`gcp:<project>/serviceAccounts/<email>`), not the key: an acceptance says "this account may use keys", which is how clients accept an on-premises agent, and a per-key subject would lapse on every rotation |
| Fires | the account is not disabled and has at least one key with `keyType: USER_MANAGED` (`keyOrigin` either value), not `disabled`, whose `validBeforeTime` has not passed at the key list read's collection time. The excerpt lists each key with its age: "created 2024-03-02, 1,011 days before the key read of 2026-12-08" |
| Age | shown, and used to order instances. It is not a raise and not a condition: a three-day-old key in a CI secret is as usable as a three-year-old one |
| Disproved | over a key list read for this account: no key, or every key disabled or expired |
| Abstains | the key list failed or was cut; a key's times are malformed (`validAfterTime` later than the read's collection time plus 5 minutes); no collection time recorded (`unavailable:collection_time`) |
| Decoys | D-GCP-02, a narrow and declared key: medium at most, and accepted by subject |
| Trap | keys for monitoring and logging agents outside Google Cloud: real, medium, accepted by subject |
| Remediation | "Delete keys nobody uses. For workloads on Google Cloud, use the attached service account. For GitHub Actions, use workload identity federation. Where a key is unavoidable, keep it in one secret store and rotate it at least every 90 days. Google Cloud can show when each key was last used." |
| Not observed | when the key was last used (a Policy Analyzer read, not declared) |

**The scanning credential's own key** (decided 2026-12-08). The credential's `private_key_id`,
which is not a secret, reaches the collector. When a key's id matches it, the excerpt adds
"this is the key scheck authenticated with" and the remediation adds "delete it when the
assessment ends; prefer impersonation over a key".

### Network

Two ids, since the fixes differ: Identity-Aware Proxy for administration, a private
address for databases. Both read `PortsVersion` ("Shared rules").

**`gcp.firewall_admin_port_open`: "A firewall rule lets the whole internet reach an administration port"**
and **`gcp.firewall_db_port_open`: "A firewall rule lets the whole internet reach a database port"**

| | |
|---|---|
| Area, base | cloud; medium for both |
| Raises | `unauthenticated_default` +1 for the Docker API without TLS and etcd, as R6 does; `data.matters_most` +1. **Ceiling high** on both, worded as R1's: "whether anything listens there and its own sign-in were not read" |
| Exposure | no: declaring SSH internet-facing does not make Identity-Aware Proxy the wrong fix; accept by subject |
| Subject | `gcp:<project>/firewalls/<rule>` |
| Reads | `gcp.firewalls`, `gcp.instances`, `gcp.forwarding_rules` |
| Fires | all hold. (1) The rule is `INGRESS`, not disabled and has `allowed[]`. (2) A source range is `0.0.0.0/0` or `::/0`, or has a prefix of `/8` or shorter (the excerpt names the range). (3) A port in the table is covered: protocol `all`, tcp with no port list, or a range that contains it. (4) At least one instance in the rule's network matches its target (no target means every instance; otherwise by `targetTags` or `targetServiceAccounts`) **and has an external address of the source range's IP version**: an IPv4 range reaches only an external IPv4 address (an `accessConfigs[]` entry of type `ONE_TO_ONE_NAT`, or with an IPv4 `natIP`), an IPv6 range only an external IPv6 address (an `ipv6AccessConfigs[]` entry of type `DIRECT_IPV6`, or with an `externalIpv6`). An absent list is none; a list or entry of another shape, or an entry with neither type nor address, is unknown and the rule abstains (`unavailable:gcp_evidence`), never "no external address". An instance matches only when its `status` is `PROVISIONING`, `STAGING`, `RUNNING` or `REPAIRING`; `STOPPING`, `STOPPED`, `TERMINATED`, `SUSPENDING` and `SUSPENDED` do not match, and an absent or unrecognized `status` makes the rule abstain (`unavailable:instance_status`). (5) No `denied[]` rule with a lower priority number, matching sources of the same IP version and ports, covers the same targets: a deny on `0.0.0.0/0` blocks only the IPv4 path. A deny whose source is only tags or service accounts does not block the internet and does not override; nor does a deny that carries `destinationRanges`, since which instance holds which address is not read in G1 (a finding that fires names such a deny of higher precedence under "Not checked"). An allow that carries `destinationRanges` abstains (`unavailable:destination_ranges`) for each running instance it would otherwise reach; its dormant, stopped-only and no-external-address disprovals stand. An ingress rule with none of `sourceRanges`, `sourceTags` and `sourceServiceAccounts` abstains until the live test pins what the API returns for it |
| Disproved | over complete firewall and instance lists: no rule meets (1) to (3); or every matched instance lacks an external address of the versions the rule opens to and the project has no `EXTERNAL` or `EXTERNAL_MANAGED` forwarding rule that can carry the rule's port (`IPProtocol`, `portRange`, `ports`, `allPorts`); or no instance matches (a dormant rule, listed in the readout); or a deny overrides as in (5). When the only instances the rule would reach with an external address are stopped or suspended, it is disproved and the readout says "`<rule>` would let the internet reach <port> on <instance> (stopped) once it starts; remove or narrow it before then." The excerpt says which condition |
| Abstains | matched instances have no external address but an external forwarding rule that can carry the port exists (`unavailable:external_load_balancer`; G2 maps load balancers); the allow carries `destinationRanges` (`unavailable:destination_ranges`); whether a matched instance has an external address of a version the rule opens was not recognized; instances use a Shared VPC host's network whose rules were not read (`unavailable:shared_vpc_host`, below); a deny's targets cannot be resolved; any list is incomplete. Every root carries the `hierarchical_firewall` gap |
| Decoys | `35.235.240.0/20` (Identity-Aware Proxy) and Google's health-check ranges `130.211.0.0/22` and `35.191.0.0/16` are not the internet. Ports 80 and 443 are in neither table. `default-allow-internal` (`10.128.0.0/9`) does not fire |
| Trap | `default-allow-ssh` and `default-allow-rdp` exist in every project with the default network. They are a finding only when an instance with an external address sits behind them, which is condition (4) |
| Remediation (administration) | "Allow SSH and RDP only from Identity-Aware Proxy (35.235.240.0/20) and connect with `gcloud compute ssh --tunnel-through-iap`, or only from your office or VPN addresses. Delete `default-allow-ssh` and `default-allow-rdp` if you do not use them." |
| Remediation (database) | "Remove internet access to this port. Give the database a private address, and connect from outside through a bastion or IAP tunnel, or for Cloud SQL through the Cloud SQL Auth Proxy." |

**Shared VPC.** A firewall rule lives in the project that owns its network, so it never
names another project. An instance whose `networkInterfaces[].network` names a network in
another project (a Shared VPC service project) is not matched against this project's rules.
Under an organization root where that host project is read, the host project's rules are
joined with the instances of every read project attached to its networks, and the subject
is the host project's rule; this join stays inside the collector, over projects it read.
Where the host project is not read, those instances carry `unavailable:shared_vpc_host`:
"<n> instances use a network of <host project>, whose firewall rules were not read."

**Firewall policies.** G1 reads VPC firewall rules only. Hierarchical firewall policies
(organization and folder) and a project's global and regional network firewall policies,
which Google evaluates before or after the VPC rules, are not read in G1: every root
carries the standing `hierarchical_firewall` gap, worded to name all three.

### Cloud SQL

**`gcp.sql_public_authorized_networks`: "A Cloud SQL database accepts connections from a wide range of the internet"**

| | |
|---|---|
| Area, base | cloud; high. It is one stuffed or leaked database password from the data, and unlike `db.listens_unfiltered`, internet reach is observed here, not declared |
| Raises | `data.matters_most` (capped). **Ceiling high**: "the database's own sign-in was not read" |
| Exposure | no |
| Reads | `gcp.sql_instances` |
| Declarations | none |
| Subject | `gcp:<project>/sql/<instance>` |
| Fires | `ipv4Enabled: true` and an `authorizedNetworks[].value` of `0.0.0.0/0` or a prefix of `/8` or shorter. The excerpt adds whether SSL is required |
| Disproved | `ipv4Enabled: false`; or a recognized `authorizedNetworks` that is empty or holds only narrower ranges. The readout lists the named ranges: "these addresses can connect directly" |
| Abstains | `ipConfiguration` absent; an unrecognized value |
| Decoy | D-GCP-04: a public address with no authorized networks is reached only through the Auth Proxy or connectors and is disproved, never "public = reachable" |
| Remediation | "Remove the wide authorized network. Connect through the Cloud SQL Auth Proxy or connectors, which check Google Cloud permissions before any database password, or give the instance a private address only." |

**`gcp.sql_ssl_not_required`: "A Cloud SQL database accepts unencrypted connections"**

| | |
|---|---|
| Area, base | cloud; low |
| Reads, subject | `gcp.sql_instances`; `gcp:<project>/sql/<instance>` |
| Exposure, ceiling, declarations | no; none; none |
| Raises | `attribute:public_ip_direct` +1 when `ipv4Enabled` and any authorized network exists (medium); `data.matters_most` +1 (medium, or high with the attribute) |
| Fires | `sslMode: ALLOW_UNENCRYPTED_AND_ENCRYPTED`, or `sslMode` absent and `requireSsl: false` (legacy; the documents say `sslMode` has priority [10]) |
| Disproved | `ENCRYPTED_ONLY` or `TRUSTED_CLIENT_CERTIFICATE_REQUIRED` |
| Abstains | both fields absent |
| Remediation | "Set the instance to require encrypted connections (`ENCRYPTED_ONLY`). Connections through the Auth Proxy are already encrypted; this protects direct ones." |

**`gcp.sql_backups_disabled`: "Automated backups are off for a Cloud SQL database"**

| | |
|---|---|
| Area, base | **data**, so that `data.matters_most` raises it; medium |
| Raises | `data.matters_most` +1 (high) |
| Subject | `gcp:<project>/sql/<instance>` |
| Reads | `gcp.sql_instances` |
| Exposure, ceiling | no; none |
| Fires | `settings.backupConfiguration.enabled: false` on a primary instance |
| Disproved | `true`; or `instanceType` is a read replica (not applicable) |
| Abstains | `backupConfiguration` absent; `instanceType` unknown |
| Declarations | `data.backups` entries are shown in the excerpt ("you declared backups at …, not verified"); they never disprove |
| Remediation | "Turn on automated backups and point-in-time recovery. Turn on deletion protection: deleting an instance also deletes its automated backups unless you choose to keep them. If you also export dumps, keep them in another project, so that one compromised Owner cannot delete both." |

### Declared backups

**`gcp.backup_bucket_unprotected`: "The bucket you said holds backups can be emptied for good"**

| | |
|---|---|
| Area, base | data; medium |
| Raises | `attribute:workload_can_delete` +1 when a service account not in `ServiceAgentsVersion` holds `storage.objects.delete` on the bucket through a role in `PrivilegedRolesVersion`'s `object_delete` list, on the bucket's policy or a project policy read; `data.matters_most` +1. High at most |
| Subject | `gcp:<project>/buckets/<name>` |
| Reads | `gcp.buckets`, `gcp.bucket_iam`, and the project policy of `gcp.sa_owner` for the raise |
| Exposure, ceiling | no; none |
| Fires | a bucket named by `data.backups[].resource` has `versioning` off **and** no `retentionPolicy`. The excerpt states the soft-delete duration: "deleted objects can be recovered for 7 days, if someone notices" |
| Disproved | a retention policy is present (the excerpt says whether it is locked); or versioning is on. A versioning-only disproval says "anyone who can delete objects can still delete old versions; a locked retention policy is what holds" |
| Abstains | per-object retention enabled on the bucket (`objectRetention`, not read by a declared op: the field is unconfirmed, and the rule abstains on it only if the live test finds it); the bucket read failed; the bucket is not in a complete bucket list of its project |
| Not applicable | no `data.backups[].resource` names a bucket under a cloud root |
| Declarations read | `data.backups` (`ReadsDeclarations`) |
| Trap | buckets nobody declared as backups never fire (decided 2026-12-08: versioning and retention are judged on declared backup buckets only). The readout prints one line, "N buckets have neither versioning nor a retention policy; none was declared as holding backups", and no finding: applying the rule to every bucket would fire on nearly all |
| Remediation | "Add a retention policy to the backup bucket (lock it once you are sure of the period), or at least turn on versioning. Make sure the application's service account can write new backups but cannot delete them." |

### Audit logs

The first rules of the Logging row. Admin Activity logs go to `_Required` and cannot be
excluded: no wording says "admin activity is not logged" [19].

**`gcp.audit_exempted_member`: "Someone's activity is exempted from audit logs"**

| | |
|---|---|
| Area, base | logging; medium (the lab expected high; the anchor wins, [lab.md](lab.md)) |
| Subject | `<level>/auditConfigs/<service>/<member>` |
| Reads | the policies of `gcp.sa_owner` (`auditConfigs`) |
| Exposure, ceiling, declarations | no; none; none |
| Fires | `auditConfigs[].auditLogConfigs[].exemptedMembers` is non-empty in any policy read. It fires on presence, partial evidence included |
| Disproved | the full chain of policies was read (organization, folders and project under an organization root; or a project with no parent) and none has exemptions |
| Abstains | `auditConfigs` not read; a project root with a parent can still fire but is not disproved |
| Trap | service accounts exempted to cut log cost are common: accept them by subject. A human exempted is the case that matters |
| Remediation | "Remove the exemption unless it is a service account you exempted to reduce log volume; then accept it by name." |

**`gcp.audit_logs_excluded`: "Audit logs are dropped before they are stored"**

| | |
|---|---|
| Area, base | logging; medium |
| Subject | the sink or exclusion ("Subjects") |
| Reads | `gcp.logging_sinks` (the `_Default` sink and its `exclusions[]`) and `gcp.logging_exclusions` (the project's exclusions list, which the provider describes as the `_Default` sink's [18]; *to verify in the live test:* whether the two overlap) |
| Exposure, ceiling, declarations | no; none; none |
| Remediation | "Remove the exclusion, or narrow its filter so that it no longer matches audit logs, for example by adding `AND NOT LOG_ID(\"cloudaudit.googleapis.com/data_access\")`. If it was added to cut cost, send those logs to a cheaper log bucket or to Cloud Storage with a sink instead of discarding them. If the `_Default` sink is disabled, enable it." |
| Fires | the `_Default` sink is `disabled: true`; or its own `filter` is edited to exclude Data Access logs (compared with Google's documented default filter; anything else not recognized abstains); or an enabled exclusion, on the sink or at project level, whose filter is recognized as matching Data Access audit logs: a top-level atom `LOG_ID("cloudaudit.googleapis.com/data_access")`, `logName:"cloudaudit.googleapis.com…"`, or `protoPayload.@type="type.googleapis.com/google.cloud.audit.AuditLog"`, alone or ANDed with recognized atoms |
| Disproved | no enabled exclusion; or every one is recognized as restricted to non-audit logs (a `LOG_ID` or `logName` equality to a non-audit log, or a `resource.type` in a versioned list verified as never carrying audit logs); and an enabled sink other than `_Default` whose filter is empty or recognized as including Data Access audit logs keeps them (the excerpt names it) |
| Abstains | any other filter: `unavailable:filter_not_recognized`, "scheck could not tell whether this exclusion drops audit logs". `resource.type="gcs_bucket"` drops Cloud Storage Data Access logs without naming them, which is why an unrecognized filter is never a pass; another enabled sink exists whose filter is not recognized |

**`gcp.data_access_logs_off`: "Reads of your stored data are not logged"**

| | |
|---|---|
| Area, base | logging; low |
| Subject | `gcp:<project>` |
| Reads | `gcp.buckets`, `gcp.sql_instances`, and the policies of `gcp.sa_owner` (`auditConfigs`) |
| Exposure, ceiling, declarations | no; none; none |
| Fires | the project holds at least one bucket or Cloud SQL instance, and the complete chain of policies enables `DATA_READ` for neither `allServices` nor the service concerned |
| Disproved | enabled at any level read |
| Abstains | a project root with an organization or folder parent and nothing enabled on the project itself (`unavailable:inherited_policy_not_read`); firing there would be a guess |
| Remediation | "Turn on Data Access audit logs (data read) for Cloud Storage and Cloud SQL in the projects that hold customer data, so that after a leak you can tell what was read. It costs log volume; limit it to those services." |

### Declarations the rules read

`finding.ReadsDeclarations` is true for `gcp.bucket_public` (`intent.exposed_on_purpose`),
`gcp.backup_bucket_unprotected` and `gcp.sql_backups_disabled` (`data.backups`), and for
the identity ids as it already is (`access.admins`, `people`), so `scheck diff` reads them
like a `declared:` rule across an edit of the file. Whether any other GCP id needs it is
settled by the invariants test when each rule is built.

## Reporting and coverage

The collector words each cloud asset's coverage as one plan per area
(`finding.CoveragePlan`), as Workspace's does; the report marks the plan and composes the
row's reason ([report.md](report.md#coverage)). Which areas a plan feeds is read from the
asset's coverage plan, not from the collector's name. Each rule id is in exactly one
sub-item.

**Cloud configuration**, one plan per cloud asset:

| Sub-item | Rules | Standing limits |
|---|---|---|
| Storage buckets, and access granted to anyone on the project, folder or organization | `gcp.bucket_public`, `gcp.public_admin_binding`, `gcp.public_binding` | `object_acls`; `inherited_policy_not_read`; the levels whose policies were read |
| Administrator roles held by people | judged under Identity and access (`identity.unexpected_admin`, `identity.unattributed_admin`, `identity.external_admin`) | `group_members`, `inherited_policy_not_read` |
| Administrator roles held by service accounts, including the default ones | `gcp.sa_owner`, `gcp.sa_editor` | the same |
| Long-lived service account keys and their age | `gcp.sa_key_user_managed` | "when each key was last used was not read" |
| Databases with a public address or authorized networks open to anyone | `gcp.sql_public_authorized_networks`, `gcp.sql_ssl_not_required` | "who can sign in to each database was not read" |
| Network firewall rules open to the whole internet | `gcp.firewall_admin_port_open`, `gcp.firewall_db_port_open` | `hierarchical_firewall`, `shared_vpc_host`, `external_load_balancer` |

Identity and access carries `gcp.personal_account_member` and
`gcp.project_without_organization`, with the identity ids on the cloud asset.

**Not judged in this version** (the row's fixed list, as text; ids are assigned in
`internal/engagement/report/fixed.go` when each item is written). *Not built:* the eight items
below beyond the organization policies are not on the report's fixed list yet, because that list
prints in every report and adding them changes every other golden ("As built in step 5"; carried
in [ROADMAP.md](../ROADMAP.md), G1):

- organization-wide guardrails (organization policies), apart from the one read that only
  disproves a public bucket;
- who can act as a service account (Service Account User, Token Creator) and so holds its
  roles;
- trust from GitHub workflows to the project (workload identity);
- secrets and SSH keys in VM metadata;
- who can invoke Cloud Run services and Cloud Functions;
- access granted to anyone on resources other than buckets, projects, folders and
  organizations (BigQuery datasets, disk images and snapshots, secrets and the rest);
- Kubernetes (GKE) cluster settings;
- API keys and their restrictions;
- who can manage billing.

**Data stores and backups.** The sub-item "Backups of cloud databases and declared backup
buckets" holds `gcp.sql_backups_disabled` and `gcp.backup_bucket_unprotected`. Always under
"Not checked": "the data inside databases and buckets (scheck reads settings, never
contents)" and "whether a backup restores". "Declared, not verified" has three outcomes for a
`data.backups[].resource`: verified to exist (the bucket is in a complete bucket list of its
project), outside scope, or not found (not in a complete list).

**Logging and incident readiness.** The sub-item "Cloud audit log configuration" holds the
three `gcp.audit_*` rules. Not judged: "whether anyone is alerted on what the logs show"
and "how long logs are kept".

**Lines that always print.** The report has no "Not checked" list fed by a plan, so the first
two lines are carried in the cloud row's reason ("As built in step 5"); the third is the
groups' inherited gap:

- "Virtual machines' contents were not read unless the VM is also a host you listed."
- "Projects outside your roots were not read."
- for a project root with a parent: "Roles and audit settings granted on the folder or
  organization above <project> were not read; someone may hold Owner there."

**Context note C4 `context_backups`** ([engagement.md](engagement.md), "Context notes") is
a note, not a finding: "`data.backups[i]` names bucket X in <project>, and the bucket list
for <project> has no such bucket." (only on a complete list); and "`data.backups[i]` names
bucket X in <project>, which also holds a Cloud SQL instance. Your backups are in the same
project as the database they back up; one compromised Owner can delete both." (only when a
Cloud SQL list read names an instance). Built in step 5 (`notes.go`, from `gcp.BackupPlaces`).

**Organization root against project root:**

| | Project root | Organization root |
|---|---|---|
| Population | one project | the projects of the hierarchy walk |
| Inherited bindings and audit configuration | `inherited_policy_not_read` when there is a parent | read through the organization's and the folders' `getIamPolicy` |
| Hierarchical and network firewall policies (organization, folder, and a project's global or regional network firewall policies) | gap | gap (not read in G1) |
| Effective public access prevention | per project, with the optional role | the same |
| Cap | none | none below 100 projects, tiers above ("Roots and binding") |

An organization root also prints the count of projects read, excluded and not read, and
the selection line when a cap cut the list.

**Errors and coverage.** Each failure family in "Errors" is a reason on the sub-items it
stops, never an empty result: a service not enabled, a permission missing, a scope or
quota failure is worded with what the operator can do and what scheck does not do
("enabling it is a change you make; scheck does not").

## Client-facing wording

- `allAuthenticatedUsers` is "anyone with any Google account", never "authenticated users".
- Never "the database is reachable" without the excerpt's facts.
- A disproved firewall rule says which condition disproved it: "no instance behind it has
  an external address".
- A no-findings line never calls an unread level fine: "above the project" is named as
  not read.
- A key's age is a date and a count in dated words, against the key read's time ("Time" in
  [engagement.md](engagement.md#severity-in-context)).
- A binding that has no effect (public access prevention enforced) says so and says to
  remove it.
- The credential note says what scheck sent and what it did not test; it never says
  "read-only" ("The credential check").

## Verification

Fake provider servers (`httptest`) test every rule's three outcomes (fires, disproved,
abstains); each absent-versus-false field of the recognized-absence table; pages,
empty pages with cursors and the page cap (a population cut never disproves);
aggregated lists with warnings and `unreachables`; each error of "Errors", including
`SERVICE_DISABLED` by consumer, an unrecognized 403 and a Compute 403 rate limit; and the
condition reader (expiry only). Gate tests prove that a project outside the
organization's set, a bucket or service account not in its list, and a caller-supplied
body or project are refused and never sent; that an excluded project is never
contacted (the fake counts requests per project); that the registry rejects a `POST` op
outside the two classes; that no write method exists on the declared list; that the
quota-project header is never set to a project outside the roots, and under an organization
root is set on no read before the walk returned the declared project; and that the 401 path
clears binding.

Seeded secrets are asserted absent from the report, the audit log and the persisted run,
and their markers present where the field is kept (a canary in an exclusion filter or a
condition expression). A canary in a field the projection drops (an instance's startup
script) is asserted absent with no marker: it never reached redaction. The `"gcp"`
provider's host list is pinned, and `scripts/depcheck.sh` holds the collector to the
rules of collectors (no network or process package of its own).

`make live` gains a collector test that reads a test project (and, if the maintainer has
one, an organization): `test/live/gcp_test.go`, written in step 5 and run only by the
maintainer; the implementer never runs `make live`. It asserts the pins listed under "As built in
step 5" and logs the rest of the list below.

*To verify in the live test* (each is unconfirmed; none is stated above as fact):

- whether `cloud-platform.read-only` is accepted by each API;
- which APIs need `x-goog-user-project` for a user credential, and which consumer
  `SERVICE_DISABLED` names for each credential kind;
- that Security Reviewer plus Browser grant every declared read, and whether
  `resourcemanager.organizations.get` is in Browser;
- which role grants `orgpolicy.policies.get` (`roles/orgpolicy.policyViewer` is the
  candidate), and what an effective policy with no `rules` means;
- whether `projection=full` on the bucket list needs `storage.buckets.get`, and whether
  the bucket carries `objectRetention`;
- the aggregated Compute lists' map keys, the warning code of an empty scope, the shape of
  `unreachables` for forwarding rules, and the permission each requires;
- the page-size maximum of the project, folder and sink lists;
- the most permissions one `testIamPermissions` accepts, and whether its answer accounts
  for deny policies and conditions;
- which fields are omitted when false (`ipv4Enabled`, `disabled`, `backupConfiguration`,
  `sslMode`), for the recognized-absence table;
- that `projects/{p}/exclusions` adds nothing to the `_Default` sink's exclusions;
- whether a 403 with no `ErrorInfo` occurs, and whether rate-limit headers exist.

No SEED or RANK work runs in an implementation session or its subagents. G1 has no seal
before its first commit (decided 2026-12-08), so no blind development measurement of it
exists; the lab's GCP catalog ([lab.md](lab.md), "GCP project") is public, and recall on
it is measured when the GCP part is sealed, after G1 and not as a gate before v1.0.0
([ROADMAP.md](../ROADMAP.md), "G7"). A test never claims release acceptance.

## Open decisions

Decided on 2026-12-08 and written into the sections above: the credential file and quota
project, the credential check, reason codes, limits, resume, the two public-binding ids,
the role table, running-only firewall matches, subjects and impact sentences, the
`data.matters_most` moves, the kept fields and the intake rules; in step 3, where the
shared port tables live (decision 7). What is still open:

| # | Decision | Options | Who |
|---|---|---|---|
| 16 | Whether G2 adopts Cloud Asset Inventory for addresses, load balancers and Cloud Run | G2's own decision | maintainer, at G2 |
| 20 | The ids of new fixed not-judged items and of the new reason codes (Q3's "do not know" answer was decided 2026-12-08: it records nothing, "As built in step 5") | `fixed.go`; the report's reason table | maintainer |
| 22 | The organization root's bind read: whether `resourcemanager.organizations.get` is the read and whether Browser holds it | to verify in the live test | maintainer |
| 25 | The request budget that bounds a run, and the names `unavailable:token_scope` and `unavailable:forbidden_unrecognized` | decided by the implementing session in step 1, to confirm: 4,000 requests per cloud root ("Limits"), and both names as drafted ("Errors") | maintainer, to confirm |
| 26 | A project root with no `access.admins` entry: the 2026-12-08 decision says the organization root's entry applies; the build gives it none, since the project's binding does not name its organization | build as is (the root's identity judgments abstain `unavailable:admins_not_declared` until the project root has its own entry), or have Recon read the project's `parent` and apply the entry of an organization root that is declared and holds it | maintainer |

Items marked *unconfirmed* or "to verify in the live test" in the text, and the list under
"Verification", are open the same way until `make live` is run by the maintainer.

## Provider references

Checked on 2026-12-08. Google moved its documents from `cloud.google.com` to
`docs.cloud.google.com`; the addresses below use the new host. "Discovery document"
means the service's `$discovery` REST description, which is where a field, a method's
scopes and a paging parameter are stated.

1. [Resource Manager `projects.get`](https://docs.cloud.google.com/resource-manager/reference/rest/v3/projects/get)
2. [`projects.list`](https://docs.cloud.google.com/resource-manager/reference/rest/v3/projects/list)
3. [`projects.getIamPolicy`](https://docs.cloud.google.com/resource-manager/reference/rest/v3/projects/getIamPolicy)
4. [`organizations.getIamPolicy`](https://docs.cloud.google.com/resource-manager/reference/rest/v3/organizations/getIamPolicy)
5. [`folders.list`](https://docs.cloud.google.com/resource-manager/reference/rest/v3/folders/list)
6. [`projects.testIamPermissions`](https://docs.cloud.google.com/resource-manager/reference/rest/v3/projects/testIamPermissions)
7. Discovery document of Resource Manager v3 (`https://cloudresourcemanager.googleapis.com/$discovery/rest?version=v3`): project, folder and organization fields, `getIamPolicy` on folders, the policy and audit configuration schema, and the policy version rule ("Requests for policies with any conditional role bindings must specify version 3")
8. Discovery document of IAM v1 (`https://iam.googleapis.com/$discovery/rest?version=v1`): service accounts, keys, their fields and paging; `privateKeyData` only in create responses
9. Discovery document of Compute v1 (`https://www.googleapis.com/discovery/v1/apis/compute/v1/rest`): firewalls, aggregated instances and forwarding rules, their fields, paging and scopes
10. Discovery document of Cloud SQL Admin v1 (`https://sqladmin.googleapis.com/$discovery/rest?version=v1`): instance fields, `sslMode` over `requireSsl`, scopes
11. [Cloud Storage `buckets.list`](https://docs.cloud.google.com/storage/docs/json_api/v1/buckets/list) and the Storage discovery document (`https://storage.googleapis.com/$discovery/rest?version=v1`)
12. [Cloud Storage `buckets.getIamPolicy`](https://docs.cloud.google.com/storage/docs/json_api/v1/buckets/getIamPolicy)
13. [Cloud Storage access control with IAM](https://docs.cloud.google.com/storage/docs/access-control/iam): bucket ACLs in sync with legacy roles; object ACLs outside the IAM hierarchy
14. [Uniform bucket-level access](https://docs.cloud.google.com/storage/docs/uniform-bucket-level-access)
15. [Public access prevention](https://docs.cloud.google.com/storage/docs/public-access-prevention)
16. [Organization Policy `getEffectivePolicy`](https://docs.cloud.google.com/resource-manager/docs/reference/orgpolicy/rest/v2/projects.policies/getEffectivePolicy)
17. Discovery document of Organization Policy v2 (`https://orgpolicy.googleapis.com/$discovery/rest?version=v2`)
18. Discovery document of Cloud Logging v2 (`https://logging.googleapis.com/$discovery/rest?version=v2`): sinks, exclusions
19. [Routing and storage overview](https://docs.cloud.google.com/logging/docs/routing/overview): `_Required` and `_Default`
20. [OAuth 2.0 scopes for Google APIs](https://developers.google.com/identity/protocols/oauth2/scopes)
21. [Set the quota project](https://docs.cloud.google.com/docs/quotas/set-quota-project), [quota project](https://docs.cloud.google.com/docs/quotas/quota-project) and [troubleshoot ADC](https://docs.cloud.google.com/docs/authentication/troubleshoot-adc)
22. [`error_reason.proto`](https://github.com/googleapis/googleapis/blob/master/google/api/error_reason.proto) (Google-owned): `SERVICE_DISABLED`, `IAM_PERMISSION_DENIED`, `ACCESS_TOKEN_SCOPE_INSUFFICIENT`, `USER_PROJECT_DENIED`, `RATE_LIMIT_EXCEEDED`
23. [AIP-193, errors](https://google.aip.dev/193)
24. [Cloud Storage status and error codes](https://docs.cloud.google.com/storage/docs/json_api/v1/status-codes)
25. [Compute API quota](https://docs.cloud.google.com/compute/api-quota): rate limit as 403 `rateLimitExceeded`
26. [IAM roles: Security Reviewer](https://docs.cloud.google.com/iam/docs/roles-permissions/iam)
27. [Browser role](https://docs.cloud.google.com/iam/docs/roles-permissions/browser)
28. [Resource Manager roles](https://docs.cloud.google.com/iam/docs/roles-permissions/resourcemanager): which roles hold `resourcemanager.projects.get`
29. [Testing permissions](https://docs.cloud.google.com/iam/docs/testing-permissions): no role is required
30. [OAuth 2.0 for service accounts](https://developers.google.com/identity/protocols/oauth2/service-account)
31. [Service Health troubleshooting](https://docs.cloud.google.com/service-health/docs/troubleshooting): `SERVICE_DISABLED` metadata
32. [Cloud Asset Inventory asset types](https://docs.cloud.google.com/asset-inventory/docs/asset-types): IAM policy data "can be delayed by approximately 36 hours"
33. [Cloud Asset Inventory access control](https://docs.cloud.google.com/asset-inventory/docs/access-control)
