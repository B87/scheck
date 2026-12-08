package gcp

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/b87/scheck/internal/finding"
)

// Coverage is the root's coverage plan, one per area its rules feed: every
// rule id in exactly one group (coverage_plan_test.go), worded here and
// marked by the engagement report (docs/spec/gcp-collector.md, "Reporting
// and coverage").
func (e Evidence) Coverage() []finding.CoveragePlan {
	empty := finding.CoverageReason{Reason: reasonEvidence, Detail: "No outcome was recorded for this root"}
	if e.Check == nil {
		empty.Detail = "Check did not read this root's IAM policies, buckets, firewall rules, databases or log settings"
	}
	read := e.levelsRead()
	var inherited *finding.CoverageReason
	if b := e.Binding; b.Organization == "" && (b.Parent == "organization" || b.Parent == "folder") {
		inherited = &finding.CoverageReason{Reason: reasonInherited,
			Detail: "Roles and audit settings granted on the folder or organization above " + b.Project + " were not read; someone may hold Owner there"}
	}
	var selection *finding.Selection
	if c := e.Check; c != nil && c.Selection.Read < c.Selection.InScope {
		s := c.Selection
		selection = &s
	}
	group := func(name string, rules []string, limit string, gap *finding.CoverageReason) finding.CoverageGroup {
		return finding.CoverageGroup{Name: name, Rules: rules, Always: true, Empty: empty, Limit: limit, Gap: gap, Selection: selection}
	}
	keys := group("Long-lived service account keys and their age", []string{IDSAKeyUserManaged},
		"Checked: each listed service account's user-managed keys. Not checked: when each key was last used, and HMAC keys for Cloud Storage", nil)
	// A project read whole with no service account has nothing to judge;
	// one whose list failed carries an abstention (keyJudgments).
	keys.Always = e.Check == nil
	// Each family's "Checked:" names only the projects whose own list was
	// answered: Compute off in a project never counts it for Cloud SQL.
	fwRead, fwWhere := e.projectsRead(func(p ProjectRead) bool { return p.Firewalls.Read() })
	sqlRead, sqlWhere := e.projectsRead(func(p ProjectRead) bool { return p.SQL.Read() })
	// A project read whole with no Cloud SQL instance has nothing to judge;
	// one whose list failed carries an abstention (sqlJudgments). The group
	// then says why it is not applicable.
	var noSQL string
	if sqlRead > 0 {
		noSQL = "Google listed no Cloud SQL instance in " + sqlWhere + "."
	}
	sqlChecked := func(what, after string) string {
		if sqlRead == 0 {
			return "Checked: nothing, since no Cloud SQL instance list was answered"
		}
		return "Checked: " + what + " in " + sqlWhere + after
	}
	databases := group("Databases with a public address or authorized networks open to anyone", []string{IDSQLPublicAuthorizedNetworks, IDSQLSSLNotRequired},
		sqlChecked("each Cloud SQL instance's public address, authorized networks and encryption setting", "")+". Not checked: who can sign in to each database", nil)
	databases.Always, databases.Absent = e.Check == nil, noSQL
	fwChecked := "Checked: nothing, since no firewall rule list was answered"
	if fwRead > 0 {
		fwChecked = "Checked: the VPC firewall rules in " + fwWhere + " for the administration and database ports in scheck's list, against the instances behind them, their external addresses and the external forwarding rules"
	}
	firewalls := group("Network firewall rules open to the whole internet", []string{IDFirewallAdminPortOpen, IDFirewallDBPortOpen},
		fwChecked+". Not checked: whether anything listens on those ports, and load balancers beyond their forwarding rules",
		&finding.CoverageReason{Reason: reasonHierarchical, Detail: "A deny or allow in an organization or folder firewall policy, or in a project's global or regional network firewall policy, can change what a VPC firewall rule lets through, and those policies are not read in this version"})
	bucketRead, bucketWhere := e.projectsRead(func(p ProjectRead) bool { return p.Buckets.Read() })
	backupsChecked := sqlChecked("whether automated backups are on for each primary Cloud SQL instance", ", with point-in-time recovery and deletion protection in the excerpt")
	if bucketRead > 0 {
		backupsChecked += ". Also checked: versioning and retention on each bucket data.backups[].resource names in " + bucketWhere
	} else {
		backupsChecked += ". Declared backup buckets: nothing checked, since no bucket list was answered"
	}
	backups := group("Backups of cloud databases and declared backup buckets", []string{IDSQLBackupsDisabled, IDBackupBucketUnprotected},
		backupsChecked+". Not checked: the data inside databases and buckets (scheck reads settings, never contents), whether a backup restores, and buckets nobody declared as holding backups", nil)
	backups.Always, backups.Absent = e.Check == nil, noSQL
	bucketsChecked := "no bucket list was answered"
	if bucketRead > 0 {
		bucketsChecked = "the IAM policy, ACLs and public access prevention of each bucket in " + bucketWhere
	}
	// A bucket without uniform bucket-level access may hold objects made
	// public by their own ACLs, which are not read (a standing gap); a
	// project root's inherited gap names more, so it is the one kept.
	public := inherited
	if public == nil && e.Check != nil && slices.ContainsFunc(e.Check.Projects, func(p ProjectRead) bool {
		return slices.ContainsFunc(p.Buckets.Items, func(b Bucket) bool { return b.Uniform == nil || !*b.Uniform })
	}) {
		public = &finding.CoverageReason{Reason: reasonObjectACLs, Detail: "Single objects in buckets without uniform bucket-level access may be public through object ACLs, which are not read"}
	}
	logRead, logWhere := e.projectsRead(func(p ProjectRead) bool { return p.Sinks.Read() || p.Exclusions.Read() })
	logChecked := "Checked: members exempted from audit logs in the IAM policies of " + read + ", and Data Access logs for projects holding buckets or Cloud SQL instances"
	if logRead > 0 {
		logChecked += "; the _Default sink and the log exclusions in " + logWhere
	}
	audit := group("Cloud audit log configuration", []string{IDAuditExemptedMember, IDAuditLogsExcluded, IDDataAccessLogsOff},
		logChecked+". Not checked: whether anyone is alerted on what the logs show, and how long logs are kept", inherited)
	incomplete := finding.CoverageReason{Reason: "unavailable:gcp_inventory", Detail: "Not every project of the root was read"}
	cloud := finding.CoveragePlan{
		Area:  finding.AreaCloud,
		Label: "GCP",
		Groups: []finding.CoverageGroup{
			group("Storage buckets, and access granted to anyone on the project, folder or organization", []string{IDBucketPublic, IDPublicAdminBinding, IDPublicBinding},
				"Checked: the IAM policies of "+read+"; and "+bucketsChecked+". Not checked: objects' own ACLs, disk snapshots and images, and the policies of other single resources (datasets, secrets, Cloud Run services and the rest)", public),
			group("Administrator roles held by service accounts, including the default ones", []string{IDSAOwner, IDSAEditor},
				"Checked: Owner and Editor granted to service accounts on "+read+"; Google's own service agents are set aside. Not checked: who can act as a service account (Service Account User, Token Creator), and which VMs run as one", inherited),
			keys,
			databases,
			firewalls,
		},
		Incomplete: incomplete,
		// The buckets group judges cloud.public_storage's buckets; its disk
		// snapshots and images are not read, and stay named as unread
		// (docs/spec/gcp-collector.md, "As built in step 4").
		Unread: []finding.CoverageUnread{
			{Name: "Disk snapshots and images", Detail: "Who can read disk snapshots and images is not read in this version", Unassessed: "disk snapshots and images anyone can read"},
		},
		Builds: []string{"cloud.admin_people", "cloud.admin_service_accounts", "cloud.keys", "cloud.databases", "cloud.firewall", "cloud.public_storage"},
		// The lines that always print (docs/spec/gcp-collector.md,
		// "Reporting and coverage"); a project root's folder and
		// organization above are its groups' inherited gap.
		RowAlso: "virtual machines' contents were not read unless the VM is also a host you listed; projects outside your roots were not read",
	}
	data := finding.CoveragePlan{
		Area:       finding.AreaData,
		Label:      "GCP",
		Groups:     []finding.CoverageGroup{backups},
		Incomplete: incomplete,
	}
	identity := finding.CoveragePlan{
		Area:  finding.AreaIdentity,
		Label: "GCP",
		Groups: []finding.CoverageGroup{
			group("GCP administrator roles held by people (Owner and Editor)", []string{finding.IDIdentityUnexpectedAdmin, finding.IDIdentityUnattributedAdmin, finding.IDIdentityExternalAdmin},
				"Checked: Owner and Editor held by people, groups and domains on "+read+", attributed by the Workspace and Google addresses under people, against who access.admins says should hold them. Not checked: the members of groups", inherited),
			group("GCP personal Google accounts and projects outside an organization", []string{IDPersonalAccountMember, IDProjectWithoutOrganization},
				"Checked: personal Google accounts ("+strings.Join(consumerDomains, ", ")+") holding any role on "+read+", and whether the project has an organization", inherited),
		},
		Incomplete: incomplete,
	}
	logging := finding.CoveragePlan{
		Area:       finding.AreaLogging,
		Label:      "GCP",
		Groups:     []finding.CoverageGroup{audit},
		Incomplete: incomplete,
		Builds:     []string{"logging.cloud_audit"},
	}
	return []finding.CoveragePlan{cloud, identity, data, logging}
}

// projectsRead counts the projects whose list of one family was answered,
// and words them to follow "in": "the project p" or "3 projects".
func (e Evidence) projectsRead(answered func(ProjectRead) bool) (int, string) {
	c := e.Check
	if c == nil {
		return 0, ""
	}
	n := 0
	for _, p := range c.Projects {
		if answered(p) {
			n++
		}
	}
	switch {
	case n == 0:
		return 0, ""
	case e.Binding.Organization == "":
		return n, "the project " + e.Binding.Project
	}
	return n, plural(n, "project")
}

// levelsRead words which levels' policies Check read: only those whose
// read was answered, a refused one never counted.
func (e Evidence) levelsRead() string {
	const none = "no project, folder or organization (no policy read was answered)"
	b, c := e.Binding, e.Check
	if c == nil {
		return none
	}
	if b.Organization == "" {
		if len(c.Projects) == 0 || !c.Projects[0].Policy.Read.answered() {
			return none
		}
		return "the project " + b.Project + " (not the folder or organization above it)"
	}
	var parts []string
	if c.Organization != nil && c.Organization.Read.answered() {
		parts = append(parts, "the organization")
	}
	folders, projects := 0, 0
	for _, f := range c.Folders {
		if f.Read.answered() {
			folders++
		}
	}
	for _, p := range c.Projects {
		if p.Policy.Read.answered() {
			projects++
		}
	}
	if folders > 0 {
		parts = append(parts, plural(folders, "folder"))
	}
	if projects > 0 {
		parts = append(parts, plural(projects, "project"))
	}
	switch len(parts) {
	case 0:
		return none
	case 1:
		return parts[0]
	}
	return strings.Join(parts[:len(parts)-1], ", ") + " and " + parts[len(parts)-1]
}

// PopulationIncomplete says the root's population was not read whole: the
// organization's walk, or Check's selection, stopped short.
func (e Evidence) PopulationIncomplete() bool {
	if !e.Projects.Complete {
		return true
	}
	c := e.Check
	return c != nil && (c.Cut != "" || c.Selection.Read < c.Selection.InScope)
}

// OutcomeStatus is the asset's collection result.
type OutcomeStatus string

const (
	OutcomeComplete   OutcomeStatus = "complete"
	OutcomeIncomplete OutcomeStatus = "incomplete"
)

// Outcome is the asset's collection result as the engagement records it,
// worded by the collector.
type Outcome struct {
	Status OutcomeStatus
	// Reason is the coverage reason when the root was not read whole.
	Reason, Detail string
}

// Outcome says what the reads amount to. A permission a single read lacked
// is a coverage gap, never the asset's outcome; a cut that ended every
// later read (the request budget, a rate limit, the quota project, an
// expired token) leaves the asset incomplete.
func (e Evidence) Outcome() Outcome {
	b := e.Binding
	if !b.Bound() {
		return Outcome{Status: OutcomeIncomplete, Reason: firstNonEmpty(b.Read.Reason, "failed"), Detail: "The GCP root was not bound; nothing was read."}
	}
	if b.Organization == "" && b.State != "ACTIVE" {
		return Outcome{Status: OutcomeIncomplete, Reason: "unavailable:project_inactive", Detail: "The project is not active, so it was not read."}
	}
	if !e.Projects.Complete {
		return Outcome{Status: OutcomeIncomplete, Reason: firstNonEmpty(e.Cut, "failed"), Detail: "GCP inventory is incomplete; notes show what was read."}
	}
	c := e.Check
	if c == nil {
		return Outcome{Status: OutcomeComplete, Detail: "GCP inventory read; Check reads the IAM policies, service accounts and keys, buckets, firewall rules, instances, Cloud SQL instances and log settings."}
	}
	switch c.Cut {
	case "":
		return Outcome{Status: OutcomeComplete, Detail: "GCP inventory, IAM policies, service accounts and keys, buckets, firewall rules, instances, Cloud SQL instances and log settings read; notes and coverage show any unresolved evidence."}
	case "unavailable:bootstrap_required":
		return Outcome{Status: OutcomeIncomplete, Reason: "limit_reached", Detail: "The Google Cloud access token expired before every GCP read was made; resume to read the rest."}
	case "limit_reached":
		return Outcome{Status: OutcomeIncomplete, Reason: "limit_reached", Detail: fmt.Sprintf("GCP reads stopped at a limit: %d of %d projects read.", c.Selection.Read, c.Selection.InScope)}
	}
	return Outcome{Status: OutcomeIncomplete, Reason: c.Cut, Detail: "GCP reads stopped before every project was read; notes show what was read."}
}

// NotJudged are Plan's not-judged lines for a root (docs/spec/engagement.md,
// "The not-judged list"): what will not decide for lack of a declaration.
func NotJudged(e Evidence, asset string, c Context) []string {
	var out []string
	switch {
	case !c.adminsDeclared():
		out = append(out, fmt.Sprintf("`identity.unexpected_admin` on `%s` will not be judged: `access.admins` has no entry for it, so scheck cannot tell an expected Owner or Editor from an unexpected one.", asset))
	case !c.AdminsDeclared:
		// Only projects that are roots of their own have an entry: roles on
		// the organization, its folders and every other project are not
		// judged.
		projects := slices.Sorted(maps.Keys(c.ProjectAdmins))
		out = append(out, fmt.Sprintf("`identity.unexpected_admin` on `%s` will be judged only for roles on %s: `access.admins` has no entry for the root itself, so Owner or Editor held anywhere else in it is not judged expected or unexpected.", asset, strings.Join(projects, ", ")))
	}
	named := false
	for _, p := range c.People {
		named = named || len(p.Addresses) > 0
	}
	if !named {
		out = append(out, fmt.Sprintf("`identity.unattributed_admin` on `%s` will not be judged: no `people` entry gives a Workspace or Google address, so scheck cannot say whose the accounts holding Owner or Editor are.", asset))
	}
	if b := e.Binding; b.Organization == "" && (b.Parent == "organization" || b.Parent == "folder") {
		out = append(out, fmt.Sprintf("Roles granted above `%s` will not be read: its folder's and organization's policies are read only under an organization root, so Owner or Editor granted there is not judged.", asset))
	}
	return out
}
