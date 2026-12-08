package gcp

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/b87/scheck/internal/finding"
)

// The IAM rules over the policies Check read (docs/spec/gcp-collector.md,
// "Public resources", "Service accounts with primitive roles", "People
// with primitive roles"). Each verdict is fired, disproved or abstained on
// one subject; a policy that is not whole may fire on what is legible and
// never disproves.

const (
	IDPublicAdminBinding         = "gcp.public_admin_binding"
	IDPublicBinding              = "gcp.public_binding"
	IDSAOwner                    = "gcp.sa_owner"
	IDSAEditor                   = "gcp.sa_editor"
	IDPersonalAccountMember      = "gcp.personal_account_member"
	IDProjectWithoutOrganization = "gcp.project_without_organization"

	fired     = "fired"
	disproved = "disproved"
	abstained = "abstained"

	// The reasons the rules abstain with ("Shared rules"; docs/spec/report.md,
	// "Coverage").
	reasonEvidence         = "unavailable:gcp_evidence"
	reasonInventory        = "unavailable:gcp_inventory"
	reasonCondition        = "unavailable:iam_condition"
	reasonGroup            = "unavailable:group_members"
	reasonInherited        = "unavailable:inherited_policy_not_read"
	reasonAdminsUndeclared = "unavailable:admins_not_declared"
	reasonPeopleUndeclared = "unavailable:people_not_declared"

	roleOwner  = "roles/owner"
	roleEditor = "roles/editor"

	// notWorkload is gcp.sa_editor's raise not applied because an instance
	// list was not read whole: an instance running as the account may not
	// have been seen.
	notWorkload = "Not every instance list of the root was read whole, so whether a VM runs as this account with the cloud-platform scope was not settled, and the raise for a running workload was not applied."
)

func init() {
	def := func(id, title string, area finding.Area, sev finding.Severity, subject finding.SubjectKind, judges, impact, fix string, raises ...finding.AttributeRaise) finding.Def {
		category := "accounts"
		if area == finding.AreaCloud {
			category = "privesc"
		}
		return finding.Def{ID: id, Title: title, Category: category, Area: area, Exposure: finding.NotExposure, Subject: subject, Judges: judges,
			BaseSeverity: sev, Impact: impact, Remediation: finding.Remediation{Summary: fix}, Attributes: raises}
	}
	for _, d := range []finding.Def{
		def(IDPublicAdminBinding, "Anyone with a Google account can take control of a cloud project, folder or organization", finding.AreaCloud, finding.SevCritical, "cloud_level", "control roles granted to anyone",
			"Anyone with a Google account, inside or outside your company, can change this project, folder or organization now: its settings, who has access, and its data. They need no invitation and no further step.",
			"Remove `allUsers` and `allAuthenticatedUsers` from this project, folder or organization now. Then check its Admin Activity audit log for changes made by accounts outside your company since the grant was added, especially new members, new service account keys and changed firewall rules, and treat anything you cannot explain as an intrusion."),
		def(IDPublicBinding, "A cloud project, folder or organization gives access to anyone", finding.AreaCloud, finding.SevHigh, "cloud_level", "access granted to anyone",
			"Anyone, or anyone with any Google account, has the access listed below across this whole project, folder or organization, including resources added later, without being invited.",
			"Remove `allUsers` and `allAuthenticatedUsers` from this project, folder or organization. To publish something, grant access on that one resource (a bucket, a service) instead. Accept this finding by name only if everything in it, now and later, is meant to be public."),
		def(IDSAOwner, "A service account holds Owner", finding.AreaCloud, finding.SevHigh, "cloud_member", "Owner held by service accounts",
			"Anything that runs as this service account, and anyone holding one of its keys, can change every setting and every permission in the project, give themselves or others more access, and delete its data.",
			"Give this service account only the roles its job needs, and remove Owner. Owner lets anything that runs as it, or anyone holding one of its keys, change every setting and every permission in the project."),
		def(IDSAEditor, "A service account holds Editor", finding.AreaCloud, finding.SevMedium, "cloud_member", "Editor held by service accounts",
			"Anything that runs as this service account, and anyone holding one of its keys, can create, change and delete almost every resource in the project and read most of its data. A flaw in one application running as it becomes control of the project.",
			"Remove Editor from this account. Give the workloads that use it their own service account with only the roles they need. Google grants Editor to the default compute account automatically in older projects; new organizations turn that off.",
			// From the instance lists (G1 step 3): a running VM runs as the
			// account with the cloud-platform scope.
			finding.AttributeRaise{Name: "runs_workload", Delta: +1, Why: "A VM runs as this account with the cloud-platform scope, so this ranks one step higher."}),
		def(IDPersonalAccountMember, "A personal Google account has access to a company cloud project", finding.AreaIdentity, finding.SevMedium, "account", "personal Google accounts with access",
			"This access does not follow your company's sign-in rules. You cannot require 2-step verification for it, see how it signs in, or remove it by suspending the person's work account when they leave.",
			"Move this person to their company account and remove the personal one. The company cannot enforce 2-step verification on a personal account, cannot suspend it when the person leaves, and cannot recover it.",
			finding.AttributeRaise{Name: "primitive_role", Delta: +1, Why: "This personal account holds Owner or Editor, so this ranks one step higher."}),
		def(IDProjectWithoutOrganization, "The cloud project belongs to no organization", finding.AreaIdentity, finding.SevMedium, "cloud_level", "a project outside any organization",
			"The project is owned by individual Google accounts, not by your company. If one of them leaves, loses the account or is phished, the company cannot step in, and no company-wide setting (2-step verification, blocking public sharing, blocking service account keys) applies to the project.",
			"Move the project into your company's Google Cloud organization (create one from your Workspace if you have none). Until then the people who own it, not the company, control it, and offboarding depends on their goodwill.",
			finding.AttributeRaise{Name: "personal_owner", Delta: +1, Why: "An Owner of the project is a personal Google account, so this ranks one step higher."}),
	} {
		finding.Register(d)
	}
	// The people rules read the engagement file's people without a
	// declared: read (docs/spec/gcp-collector.md, "Declarations the rules
	// read"); the identity ids already do.
}

// RuleIDs are every rule the collector judges.
func RuleIDs() []string {
	return []string{IDPublicAdminBinding, IDPublicBinding, IDSAOwner, IDSAEditor,
		finding.IDIdentityUnexpectedAdmin, finding.IDIdentityUnattributedAdmin, finding.IDIdentityExternalAdmin,
		IDPersonalAccountMember, IDProjectWithoutOrganization, IDSAKeyUserManaged,
		IDFirewallAdminPortOpen, IDFirewallDBPortOpen, IDSQLPublicAuthorizedNetworks, IDSQLSSLNotRequired, IDSQLBackupsDisabled,
		IDBucketPublic, IDBackupBucketUnprotected, IDAuditExemptedMember, IDAuditLogsExcluded, IDDataAccessLogsOff}
}

// Person is a declared person as the IAM rules read them: a handle, the
// addresses that attribute a user: member to them (people[].workspace and
// people[].google together, docs/spec/engagement.md, "Cloud resources"),
// and their kind.
type Person struct {
	Handle    string
	Addresses []string
	Kind      string
}

// Context is what the engagement file tells the collector about a root.
type Context struct {
	Zone   *time.Location
	People []Person
	// ExpectedAdmins are the handles access.admins lists for the root;
	// AdminsDeclared says it has an entry.
	ExpectedAdmins []string
	AdminsDeclared bool
	// ProjectAdmins are the access.admins entries of projects under an
	// organization root that are roots of their own, by project id: a
	// project's own entry wins over its organization's for the roles
	// granted on that project (docs/spec/gcp-collector.md, "People with
	// primitive roles").
	ProjectAdmins map[string][]string
	// Declared are the projects under an organization root the file
	// declares as assets, by project id: the asset a judgment about that
	// project belongs to.
	Declared map[string]string
	// MattersMost are the projects under the root data.matters_most names.
	MattersMost []string
	// Backups are where data.backups says the backups are, as written:
	// shown in gcp.sql_backups_disabled's excerpt, never a disproval.
	Backups []string
	// BackupResources are the buckets and Cloud SQL instances
	// data.backups[].resource names, in any project:
	// gcp.backup_bucket_unprotected judges the buckets under the root, and
	// Plan reads their projects first after data.matters_most.
	BackupResources []BackupResource
}

// adminsDeclared says access.admins names anyone for this root: its own
// entry, or a project's under it.
func (c Context) adminsDeclared() bool { return c.AdminsDeclared || len(c.ProjectAdmins) > 0 }

// expectedAt says whether access.admins declares who should hold Owner or
// Editor on level, and whether handle is among them: a project's own
// entry, else the root's.
func (c Context) expectedAt(level, handle string) (declared, expected bool) {
	if project, ok := strings.CutPrefix(level, "gcp:"); ok && !strings.Contains(project, "/") {
		if list, own := c.ProjectAdmins[project]; own {
			return true, slices.Contains(list, handle)
		}
	}
	if !c.AdminsDeclared {
		return false, false
	}
	return true, slices.Contains(c.ExpectedAdmins, handle)
}

// adminsKey names the access.admins entry that decides level, as the file
// writes the root: gcp:<project> or gcp:organizations/<n>.
func (c Context) adminsKey(level, root string) string {
	if project, ok := strings.CutPrefix(level, "gcp:"); ok && !strings.Contains(project, "/") {
		if _, own := c.ProjectAdmins[project]; own {
			return level
		}
	}
	return strings.TrimPrefix(root, "cloud:")
}

func (c Context) zone() *time.Location {
	if c.Zone != nil {
		return c.Zone
	}
	return time.UTC
}

// owner is the asset a judgment about project belongs to: its own declared
// asset under an organization root, else the root.
func (c Context) owner(project, root string) string {
	if a := c.Declared[project]; a != "" {
		return a
	}
	return root
}

func (c Context) person(address string) *Person {
	for i := range c.People {
		for _, a := range c.People[i].Addresses {
			if strings.EqualFold(a, address) {
				return &c.People[i]
			}
		}
	}
	return nil
}

// level is one policy read, with the project it is (none for a folder or
// the organization).
type level struct {
	policy  PolicyRead
	project string
}

// levels are every policy Check read for a root, in order: the
// organization, its folders, then the projects.
type levels struct {
	all []level
	// gaps are what keeps an absence over every level from being an
	// observation: a level whose policy was not read whole, a level Check
	// never reached, the walk or the selection stopped short, or a project
	// an exclude entry dropped (docs/spec/gcp-collector.md, "Shared rules":
	// an exclusion drop leaves the population incomplete). With none, the
	// people rules may disprove over the root; with any, they fire on what
	// was read and abstain for the rest, whoever fired.
	gaps []gap
	// unread are the gaps that are not one level's: parts of the root
	// never read (a folder, a project cut, excluded or not walked).
	unread []gap
}

// gap is one part of a root the people rules could not rule a holder out
// of, worded for the abstention's "Not checked" line.
type gap struct{ reason, text string }

func levelsOf(e Evidence) levels {
	var lv levels
	c := e.Check
	if c == nil {
		return lv
	}
	var unread []gap
	add := func(reason, text string) { unread = append(unread, gap{reason, text}) }
	if e.Binding.Organization != "" {
		if c.Organization != nil {
			lv.all = append(lv.all, level{policy: *c.Organization})
		} else {
			add(cutReason(c.Cut), "The organization's policy was not read.")
		}
		for _, f := range c.Folders {
			lv.all = append(lv.all, level{policy: f})
		}
		if n := activeFolders(e) - len(c.Folders); n > 0 {
			add(cutReason(c.Cut), fmt.Sprintf("The policies of %s were not read.", plural(n, "folder")))
		}
		if !e.Projects.Complete {
			add(reasonInventory, "The organization's hierarchy was not read whole, so some folders and projects were not read.")
		}
		if e.Excluded > 0 {
			add(reasonInventory, fmt.Sprintf("%s excluded by your exclude entries %s not read.", plural(e.Excluded, "project"), map[bool]string{true: "was", false: "were"}[e.Excluded == 1]))
		}
	} else if b := e.Binding; b.Parent != "none" {
		// A project root under a folder or organization inherits roles and
		// audit configuration granted above it, which are read only under an
		// organization root (docs/spec/gcp-collector.md, "Roots and
		// binding"). Nothing over the whole root is disproved: an Owner
		// granted there would be unseen, and scheck diff would call an
		// earlier finding fixed.
		add(reasonInherited, "The policies and audit configuration of the folder or organization above "+b.Project+", which it inherits, were not read.")
	}
	for _, p := range c.Projects {
		lv.all = append(lv.all, level{policy: p.Policy, project: p.ID})
	}
	if c.Cut != "" || c.Selection.Read < c.Selection.InScope {
		add(cutReason(c.Cut), fmt.Sprintf("Check read %d of %d selected projects whole.", c.Selection.Read, c.Selection.InScope))
	}
	// A failed read's own reason comes first: it says what to grant.
	for _, l := range lv.all {
		p := l.policy
		switch {
		case !p.Read.answered():
			lv.gaps = append(lv.gaps, gap{readReason(p.Read), "The policy of " + p.Level + " was not read."})
		case !p.Whole:
			lv.gaps = append(lv.gaps, gap{reasonEvidence, "Part of the policy of " + p.Level + " was not recognized or was redacted."})
		}
	}
	lv.gaps = append(lv.gaps, unread...)
	lv.unread = unread
	return lv
}

// unseen is the first part of the root where handle could hold Owner or
// Editor unseen at a level whose deciding access.admins entry does not list
// them: a level whose policy was not read whole, or a part never read that
// the root's entry, or a project's own one not read whole, decides. A
// disproval of identity.unexpected_admin would claim that level too.
func (lv levels) unseen(c Context, handle string) (gap, bool) {
	whole := map[string]bool{}
	for _, l := range lv.all {
		p := l.policy
		if p.Read.answered() && p.Whole {
			whole[p.Level] = true
			continue
		}
		if _, expected := c.expectedAt(p.Level, handle); expected {
			continue
		}
		if !p.Read.answered() {
			return gap{readReason(p.Read), "The policy of " + p.Level + " was not read."}, true
		}
		return gap{reasonEvidence, "Part of the policy of " + p.Level + " was not recognized or was redacted."}, true
	}
	if len(lv.unread) == 0 {
		return gap{}, false
	}
	listed := c.AdminsDeclared && slices.Contains(c.ExpectedAdmins, handle)
	for project, list := range c.ProjectAdmins {
		if !whole["gcp:"+project] && !slices.Contains(list, handle) {
			listed = false
		}
	}
	if listed {
		return gap{}, false
	}
	return lv.unread[0], true
}

// peopleGaps are the gaps the people rules read: the root's, and each level
// where a member of a kind scheck does not recognise holds any role. Such a
// member may be a person (a federated principal:// or principalSet://
// identity is not recognized in G1), so no person rule disproves there; its
// value is never echoed (docs/spec/gcp-collector.md, "As built in step 2").
func (lv levels) peopleGaps() []gap {
	out := slices.Clone(lv.gaps)
	for _, l := range lv.all {
		p := l.policy
		for _, b := range p.Bindings {
			if act, _ := active(b, p.Read.CollectedAt); act == expired {
				continue
			}
			if slices.ContainsFunc(b.Members, unrecognized) {
				out = append(out, gap{reasonEvidence, "A member of a kind scheck does not recognise holds a role on " + p.Level + "."})
				break
			}
		}
	}
	return out
}

// gapJudgment is a people rule's one judgment over the whole root when gaps
// stop its disproval: abstained, with the first failed read's reason (else
// the first other one, else unavailable:gcp_evidence), naming every gap in
// one sentence, as the coverage line shows only the first.
func gapJudgment(id, asset string, lv levels, gaps []gap) finding.Judgment {
	j := finding.Judgment{ID: id, Asset: asset, Verdict: abstained, Reason: reasonEvidence, Reads: policyReads(lv)}
	var texts []string
	for _, g := range gaps {
		if j.Reason == reasonEvidence && g.reason != reasonEvidence {
			j.Reason = g.reason
		}
		texts = append(texts, g.text)
	}
	if len(texts) > 0 {
		j.NotChecked = []string{strings.Join(texts, " ")}
	}
	return j
}

func activeFolders(e Evidence) int {
	n := 0
	for _, f := range e.Folders.Items {
		if f.State == "ACTIVE" {
			n++
		}
	}
	return n
}

// grant is one member's role on a level, active or not at the read.
type grant struct {
	level, role string
	act         activity
	until       time.Time
	read        string
}

func (g grant) text() string {
	s := g.role + " on " + g.level
	switch g.act {
	case activeNow:
		if !g.until.IsZero() {
			s += " (until " + g.until.UTC().Format(time.RFC3339) + ")"
		}
	case uninterpreted:
		s += " (with a condition scheck does not interpret)"
	case unknownTime:
		s += " (until " + g.until.UTC().Format(time.RFC3339) + "; the read's time was not recorded)"
	}
	return s
}

// grants are every member's grants over the levels, keyed by member key,
// expired bindings dropped.
func (lv levels) grants() (map[string][]grant, map[string]member) {
	out := map[string][]grant{}
	who := map[string]member{}
	for _, l := range lv.all {
		at := l.policy.Read.CollectedAt
		for _, b := range l.policy.Bindings {
			act, until := active(b, at)
			if act == expired {
				continue
			}
			for _, s := range b.Members {
				m := readMember(s)
				k := m.key()
				who[k] = m
				out[k] = append(out[k], grant{level: l.policy.Level, role: b.Role, act: act, until: until, read: l.policy.Read.RequestID})
			}
		}
	}
	return out, who
}

// privileged is the first control role a service account holds on a level
// read, worded for the key rule's raise; "" when none.
func (lv levels) privileged(email string) string {
	gs, _ := lv.grants()
	for _, g := range gs[memberServiceAccount+":"+email] {
		if g.act == activeNow && control(g.role) {
			return email + " holds " + g.text()
		}
	}
	return ""
}

func requestIDs(rs []Read) []string {
	out := []string{}
	for _, r := range rs {
		if r.RequestID != "" && !slices.Contains(out, r.RequestID) {
			out = append(out, r.RequestID)
		}
	}
	return out
}

func readReason(r Read) string {
	if r.Reason != "" && r.Reason != "refused" {
		return r.Reason
	}
	if strings.HasPrefix(r.Decision, "unavailable:") || strings.HasPrefix(r.Decision, "refused:") {
		return r.Decision
	}
	return reasonEvidence
}

// cutReason is a subject's reason when Check stopped before reading it.
func cutReason(cut string) string {
	switch cut {
	case "":
		return reasonEvidence
	case "limit_reached":
		return "sampled"
	}
	return cut
}

func levelSubject(level string) finding.Subject {
	return finding.Subject{Kind: "cloud_level", Key: level, Label: level}
}

// Judge decides the IAM rules over what Recon and Check read of a root
// (docs/spec/gcp-collector.md, "Rules"). Called in Analyze; nothing is
// judged in Recon or Check.
func Judge(e Evidence, asset string, c Context) []finding.Judgment {
	out := []finding.Judgment{}
	if !e.Binding.Bound() {
		return out
	}
	lv := levelsOf(e)
	out = append(out, projectOrganization(e, asset, lv)...)
	if e.Check == nil {
		return out
	}
	wl := workloadsOf(e)
	for _, l := range lv.all {
		owner := asset
		if l.project != "" {
			owner = c.owner(l.project, asset)
		}
		out = append(out, publicJudgments(l, owner)...)
		out = append(out, serviceAccountRoles(l, owner, wl)...)
	}
	out = append(out, identityJudgments(e, asset, c, lv)...)
	out = append(out, personalJudgments(e, asset, c, lv)...)
	out = append(out, keyJudgments(e, asset, c, lv)...)
	fw, _ := firewallJudgments(e, asset, c)
	out = append(out, fw...)
	out = append(out, sqlJudgments(e, asset, c)...)
	out = append(out, bucketJudgments(e, asset, c, lv)...)
	out = append(out, backupJudgments(e, asset, c)...)
	out = append(out, auditJudgments(e, asset, c, lv)...)
	return out
}

// publicJudgments are the two public-binding rules on one level.
func publicJudgments(l level, owner string) []finding.Judgment {
	p := l.policy
	at := p.Read.CollectedAt
	var adminHeld, otherHeld, adminOpen, otherOpen []string
	for _, b := range p.Bindings {
		act, until := active(b, at)
		if act == expired {
			continue
		}
		for _, s := range b.Members {
			m := readMember(s)
			if m.kind != memberPublic {
				continue
			}
			g := grant{level: p.Level, role: b.Role, act: act, until: until}
			text := publicWords(m.written) + " holds " + roleText(b.Role)
			if g.until != (time.Time{}) && act == activeNow {
				text += " until " + until.UTC().Format(time.RFC3339) + ", after the policy read"
			}
			if b.Role == "roles/run.invoker" || b.Role == "roles/cloudfunctions.invoker" {
				service := "Cloud Run service"
				if b.Role == "roles/cloudfunctions.invoker" {
					service = "Cloud Function"
				}
				text += ": every " + service + " in " + p.Level + ", including ones added later, can be called by anyone. To make one service public, grant this on that service, not on the project"
			}
			switch {
			case act == activeNow && control(b.Role):
				adminHeld = append(adminHeld, text)
			case act == activeNow:
				otherHeld = append(otherHeld, text)
			case control(b.Role):
				adminOpen = append(adminOpen, text+" (with a condition scheck does not interpret)")
			default:
				otherOpen = append(otherOpen, text+" (with a condition scheck does not interpret)")
			}
		}
	}
	decide := func(id string, held, open []string, none string) finding.Judgment {
		j := finding.Judgment{ID: id, Asset: owner, Subject: levelSubject(p.Level), Verdict: abstained, Reads: requestIDs([]Read{p.Read})}
		switch {
		case len(held) > 0:
			j.Verdict, j.Excerpt = fired, "On "+p.Level+": "+strings.Join(held, "; ")+"."
		case !p.Read.answered():
			j.Reason = readReason(p.Read)
		case len(open) > 0:
			j.Reason, j.Excerpt = reasonCondition, "On "+p.Level+": "+strings.Join(open, "; ")+"."
		case !p.Whole:
			j.Reason = reasonEvidence
			j.NotChecked = []string{"Part of the policy of " + p.Level + " was not recognized or was redacted."}
		default:
			j.Verdict, j.Excerpt = disproved, none
		}
		return j
	}
	return []finding.Judgment{
		decide(IDPublicAdminBinding, adminHeld, adminOpen, "No role that gives control is granted to allUsers or allAuthenticatedUsers on "+p.Level+"."),
		decide(IDPublicBinding, otherHeld, otherOpen, "No role other than those is granted to allUsers or allAuthenticatedUsers on "+p.Level+"."),
	}
}

// serviceAccountRoles are gcp.sa_owner and gcp.sa_editor on one level: one
// judgment per account holding the role, or one disproval for the level.
func serviceAccountRoles(l level, owner string, wl workloads) []finding.Judgment {
	p := l.policy
	at := p.Read.CollectedAt
	var out []finding.Judgment
	for _, rule := range []struct{ id, role, name string }{{IDSAOwner, roleOwner, "Owner"}, {IDSAEditor, roleEditor, "Editor"}} {
		held := map[string][]grant{}
		var order []string
		for _, b := range p.Bindings {
			if b.Role != rule.role {
				continue
			}
			act, until := active(b, at)
			if act == expired {
				continue
			}
			for _, s := range b.Members {
				m := readMember(s)
				if m.kind != memberServiceAccount || serviceAgent(m.address) {
					continue
				}
				if held[m.address] == nil {
					order = append(order, m.address)
				}
				held[m.address] = append(held[m.address], grant{level: p.Level, role: rule.role, act: act, until: until})
			}
		}
		for _, address := range order {
			gs := held[address]
			key := p.Level + "/members/" + memberServiceAccount + ":" + address
			j := finding.Judgment{ID: rule.id, Asset: owner, Subject: finding.Subject{Kind: "cloud_member", Key: key, Label: address + " on " + p.Level},
				Verdict: fired, Reads: requestIDs([]Read{p.Read}), Excerpt: "The service account " + address + " holds " + grantsText(gs) + "."}
			if ok, why := settled(gs); !ok {
				j.Verdict, j.Reason = abstained, why
			} else if rule.id == IDSAEditor {
				// The raise for a running workload, from the instance
				// lists; never applied from one not read whole unless a VM
				// that runs as the account was seen.
				switch run := wl.runs[address]; {
				case run != "":
					j.Attributes = []finding.Attribute{{Name: "runs_workload", Ref: finding.Ref{Observation: wl.reads[address], Excerpt: run}}}
				case !wl.whole:
					j.NotChecked = []string{notWorkload}
				}
			}
			if strings.HasSuffix(address, "-compute@developer.gserviceaccount.com") {
				j.Excerpt += " This is the default compute service account."
			}
			out = append(out, j)
		}
		if len(held) > 0 {
			continue
		}
		j := finding.Judgment{ID: rule.id, Asset: owner, Subject: levelSubject(p.Level), Verdict: abstained, Reads: requestIDs([]Read{p.Read})}
		switch {
		case !p.Read.answered():
			j.Reason = readReason(p.Read)
		case !p.Whole:
			j.Reason = reasonEvidence
		default:
			j.Verdict, j.Excerpt = disproved, "No service account of yours holds "+rule.name+" on "+p.Level+"; Google's own service agents are set aside."
		}
		out = append(out, j)
	}
	return out
}

// holders are the members holding Owner or Editor on any level read,
// with their grants; deleted members and service accounts are not here.
func holders(lv levels) (map[string][]grant, map[string]member) {
	all, who := lv.grants()
	out := map[string][]grant{}
	for k, gs := range all {
		m := who[k]
		if m.kind != memberUser && m.kind != memberGroup && m.kind != memberDomain {
			continue
		}
		for _, g := range gs {
			if g.role == roleOwner || g.role == roleEditor {
				out[k] = append(out[k], g)
			}
		}
	}
	for k, gs := range out {
		if len(gs) == 0 {
			delete(out, k)
		}
	}
	return out, who
}

func grantsText(gs []grant) string {
	var parts []string
	for _, g := range gs {
		parts = append(parts, g.text())
	}
	return strings.Join(parts, "; ")
}

func grantReads(gs []grant) []string {
	out := []string{}
	for _, g := range gs {
		if g.read != "" && !slices.Contains(out, g.read) {
			out = append(out, g.read)
		}
	}
	return out
}

// settled says one of a member's grants holds at its read: one is enough
// to fire, whatever conditions the others carry. Otherwise the reason is
// the first grant's that could not be judged.
func settled(gs []grant) (bool, string) {
	why := ""
	for _, g := range gs {
		switch g.act {
		case activeNow:
			return true, ""
		case uninterpreted:
			why = cmp.Or(why, reasonCondition)
		case unknownTime:
			why = cmp.Or(why, finding.ReasonNoCollectionTime)
		}
	}
	return false, cmp.Or(why, reasonEvidence)
}

// identityJudgments are the identity ids on the cloud asset, one per
// Owner or Editor holder over every level read; the excerpt lists each
// level and role (docs/spec/gcp-collector.md, "People with primitive
// roles").
func identityJudgments(e Evidence, asset string, c Context, lv levels) []finding.Judgment {
	held, who := holders(lv)
	var out []finding.Judgment
	// unexpected says a holder got its own identity.unexpected_admin; a
	// domain gets none, so the root's abstention must still be given.
	unexpected := false
	peopleContext := slices.ContainsFunc(c.People, func(p Person) bool { return len(p.Addresses) > 0 })
	for _, k := range slices.Sorted(maps.Keys(held)) {
		gs, m := held[k], who[k]
		ok, why := settled(gs)
		reads := grantReads(gs)
		subject := finding.Subject{Kind: "account", Key: m.address, Label: m.address}
		mk := func(id string) finding.Judgment {
			return finding.Judgment{ID: id, Asset: asset, Subject: subject, Verdict: abstained, Reads: reads, Excerpt: m.address + " holds " + grantsText(gs) + "."}
		}
		switch m.kind {
		case memberGroup:
			subject = finding.Subject{Kind: "group", Key: "group:" + m.address, Label: "group " + m.address}
			unexpected = true
			for _, id := range []string{finding.IDIdentityUnexpectedAdmin, finding.IDIdentityUnattributedAdmin, finding.IDIdentityExternalAdmin} {
				j := mk(id)
				j.Reason = reasonGroup
				j.NotChecked = []string{"The members of the group " + m.address + " are not read in this version."}
				out = append(out, j)
			}
			continue
		case memberDomain:
			subject = finding.Subject{Kind: "account", Key: "domain:" + m.address, Label: "every account in " + m.address}
			j := mk(finding.IDIdentityUnattributedAdmin)
			j.Excerpt = "Every account in " + m.address + " holds " + grantsText(gs) + "."
			if ok {
				j.Verdict = fired
				j.Attributes = []finding.Attribute{{Name: "whole_domain"}}
			} else {
				j.Reason = why
			}
			out = append(out, j)
			continue
		}
		p := c.person(m.address)
		if p != nil {
			subject.Person = p.Handle
		}
		// unexpected_admin: against the access.admins entry that decides
		// each grant's level (a project's own, else the root's).
		unexpected = true
		out = append(out, unexpectedJudgment(mk(finding.IDIdentityUnexpectedAdmin), gs, p, ok, why, c, asset, lv))
		// unattributed_admin: no people handle names the account.
		j := mk(finding.IDIdentityUnattributedAdmin)
		j.Sources = []string{"people"}
		switch {
		case p != nil:
			j.Verdict = disproved
			j.Excerpt += " Declared as " + p.Handle + "."
		case !ok:
			j.Reason = why
		case !peopleContext:
			j.Reason = reasonPeopleUndeclared
		default:
			j.Verdict = fired
		}
		out = append(out, j)
		// external_admin: a declared contractor.
		j = mk(finding.IDIdentityExternalAdmin)
		j.Sources = []string{"people"}
		switch {
		case p == nil:
			j.Reason = reasonPeopleUndeclared
		case p.Kind == "":
			j.Reason = reasonPeopleUndeclared
			j.NotChecked = []string{"people." + p.Handle + " declares no kind."}
		case !ok && p.Kind == "contractor":
			j.Reason = why
		case p.Kind == "contractor":
			j.Verdict = fired
		default:
			j.Verdict = disproved
		}
		out = append(out, j)
	}
	if e.Check == nil {
		return out
	}
	// Over the whole root: a gap (a level not read whole, a project not
	// read, a member scheck does not recognise holding Owner or Editor)
	// abstains whoever fired; nobody holding, with no gap, disproves.
	// identity.unexpected_admin never disproves here when access.admins
	// names nobody for the root: its reason is admins_not_declared, before
	// any gap's, as Plan said.
	gaps := lv.peopleGaps()
	var domains []string
	for _, k := range slices.Sorted(maps.Keys(held)) {
		if who[k].kind == memberDomain {
			domains = append(domains, who[k].address)
		}
	}
	// A whole domain holding a role has no identity.unexpected_admin of its
	// own (a group has its own abstention), so with access.admins declared
	// the root's abstention is given whoever else holds one: a user's
	// disproval beside it must not leave the rule complete.
	domainUnjudged := len(domains) > 0 && c.adminsDeclared()
	for _, id := range []string{finding.IDIdentityUnexpectedAdmin, finding.IDIdentityUnattributedAdmin, finding.IDIdentityExternalAdmin} {
		if len(held) > 0 && len(gaps) == 0 && (id != finding.IDIdentityUnexpectedAdmin || unexpected && !domainUnjudged) {
			continue
		}
		j := gapJudgment(id, asset, lv, gaps)
		switch {
		case id == finding.IDIdentityUnexpectedAdmin && !c.adminsDeclared():
			// The missing declaration alone keeps it undecided; the gaps
			// are the other ids' to name.
			j.Reason, j.NotChecked = reasonAdminsUndeclared, []string{"access.admins has no entry for " + strings.TrimPrefix(asset, "cloud:") + ", so who is expected to hold Owner or Editor there was not declared."}
		case id == finding.IDIdentityUnattributedAdmin && !peopleContext:
			// Plan said it will not be judged without a people address;
			// the report keeps to that even when nobody holds a role.
			j.Reason, j.NotChecked = reasonPeopleUndeclared, []string{"No people entry gives a Workspace or Google address, so whose an Owner or Editor account is cannot be said."}
		case id == finding.IDIdentityUnexpectedAdmin && len(gaps) == 0 && len(domains) > 0:
			// A whole domain holds the role: whether each account in it is
			// expected cannot be said (identity.unattributed_admin fires on
			// the domain).
			j.Reason = reasonPeopleUndeclared
			j.NotChecked = []string{"Every account in " + strings.Join(domains, ", ") + " holds Owner or Editor; which of them are expected was not judged."}
		case len(gaps) == 0:
			j.Verdict, j.Reason, j.Excerpt = disproved, "", "No person, group or domain holds Owner or Editor on a level read."
		}
		out = append(out, j)
	}
	return out
}

// unexpectedJudgment is identity.unexpected_admin for one attributed
// holder: it fires on a grant that holds at a level whose access.admins
// entry does not list the person; it is disproved only when every grant is
// at a level whose entry lists them; a level with no entry, or a grant
// whose condition scheck cannot settle at a level that does not list them,
// leaves it undecided, and so does a level whose deciding entry does not
// list them and whose policy was not read whole, or a part of the root
// never read that such an entry decides: a grant there was not seen.
func unexpectedJudgment(j finding.Judgment, gs []grant, p *Person, ok bool, why string, c Context, root string, lv levels) finding.Judgment {
	j.Sources = []string{"access.admins"}
	if p == nil {
		if !c.adminsDeclared() {
			j.Reason = reasonAdminsUndeclared
		} else {
			j.Reason = reasonPeopleUndeclared
		}
		return j
	}
	var unlisted, undeclared []string
	var unsettled []grant
	for _, g := range gs {
		declared, expected := c.expectedAt(g.level, p.Handle)
		switch {
		case expected:
		case g.act != activeNow:
			// Held or not, it is at a level that does not list them: it
			// keeps the rule from disproving.
			unsettled = append(unsettled, g)
		case !declared:
			undeclared = append(undeclared, g.level)
		default:
			if key := c.adminsKey(g.level, root); !slices.Contains(unlisted, key) {
				unlisted = append(unlisted, key)
			}
		}
	}
	switch {
	case len(unlisted) > 0:
		j.Verdict = fired
		j.Excerpt += " access.admins for " + strings.Join(unlisted, " and ") + " does not list " + p.Handle + "."
	case len(undeclared) > 0:
		j.Reason = reasonAdminsUndeclared
		j.NotChecked = []string{"access.admins has no entry deciding " + strings.Join(undeclared, ", ") + "."}
	case !ok:
		j.Reason = why
	case len(unsettled) > 0:
		_, j.Reason = settled(unsettled)
	default:
		if g, hidden := lv.unseen(c, p.Handle); hidden {
			j.Reason = g.reason
			j.NotChecked = []string{g.text + " access.admins does not list " + p.Handle + " there, so a role they hold there was not seen."}
			return j
		}
		j.Verdict = disproved
		j.Excerpt += " access.admins lists " + p.Handle + " for every level where the role is held."
	}
	return j
}

func policyReads(lv levels) []string {
	var rs []Read
	for _, l := range lv.all {
		rs = append(rs, l.policy.Read)
	}
	return requestIDs(rs)
}

// hasOrganization says the root's projects sit under an organization: an
// organization root, or a project root whose parent is one or a folder.
func hasOrganization(e Evidence) (yes, known bool) {
	b := e.Binding
	if b.Organization != "" {
		return true, true
	}
	switch b.Parent {
	case "organization", "folder":
		return true, true
	case "none":
		return false, true
	}
	return false, false
}

// personalJudgments are gcp.personal_account_member: one per personal
// Google account holding any role on a level read.
func personalJudgments(e Evidence, asset string, c Context, lv levels) []finding.Judgment {
	all, who := lv.grants()
	org, known := hasOrganization(e)
	var out []finding.Judgment
	for _, k := range slices.Sorted(maps.Keys(all)) {
		m := who[k]
		if m.kind != memberUser || !consumer(m.address) {
			continue
		}
		gs := all[k]
		j := finding.Judgment{ID: IDPersonalAccountMember, Asset: asset, Subject: finding.Subject{Kind: "account", Key: m.address, Label: m.address},
			Verdict: abstained, Reads: grantReads(gs), Excerpt: m.address + " is a personal Google account and holds " + grantsText(gs) + "."}
		if p := c.person(m.address); p != nil {
			j.Subject.Person = p.Handle
		}
		ok, why := settled(gs)
		switch {
		case !known:
			j.Reason = reasonEvidence
		case !org:
			j.Verdict = disproved
			j.Excerpt += " The project belongs to no organization, so there are no company accounts for it to stand out from; " + IDProjectWithoutOrganization + " carries it."
		case !ok:
			j.Reason = why
		default:
			j.Verdict = fired
			if slices.ContainsFunc(gs, func(g grant) bool { return g.act == activeNow && (g.role == roleOwner || g.role == roleEditor) }) {
				j.Attributes = []finding.Attribute{{Name: "primitive_role"}}
			}
		}
		out = append(out, j)
	}
	if e.Check == nil {
		return out
	}
	// Over the whole root, as the identity ids: any gap abstains whoever
	// fired; none, with nobody found, disproves.
	if gaps := lv.peopleGaps(); len(gaps) > 0 {
		out = append(out, gapJudgment(IDPersonalAccountMember, asset, lv, gaps))
	} else if len(out) == 0 {
		j := gapJudgment(IDPersonalAccountMember, asset, lv, nil)
		j.Verdict, j.Reason, j.Excerpt = disproved, "", "No personal Google account ("+strings.Join(consumerDomains, ", ")+") holds a role on a level read."
		out = append(out, j)
	}
	return out
}

// projectOrganization is gcp.project_without_organization on a project
// root: from the project's own parent, read by the root bind.
func projectOrganization(e Evidence, asset string, lv levels) []finding.Judgment {
	b := e.Binding
	if b.Organization != "" {
		// Every project an organization's walk returns is in it.
		return nil
	}
	level := "gcp:" + b.Project
	j := finding.Judgment{ID: IDProjectWithoutOrganization, Asset: asset, Subject: levelSubject(level), Verdict: abstained, Reason: reasonEvidence,
		Reads: requestIDs([]Read{b.Read})}
	switch b.Parent {
	case "organization", "folder":
		j.Verdict, j.Reason, j.Excerpt = disproved, "", level+"'s parent is "+map[string]string{"organization": "an organization", "folder": "a folder"}[b.Parent]+"."
	case "none":
		j.Verdict, j.Reason = fired, ""
		j.Excerpt = level + " has no parent: it belongs to no organization."
		gs, who := lv.grants()
		var owners []string
		personal := false
		for _, k := range slices.Sorted(maps.Keys(gs)) {
			for _, g := range gs[k] {
				if g.role == roleOwner && g.act == activeNow {
					owners = append(owners, who[k].key())
					if who[k].kind == memberUser && consumer(who[k].address) {
						personal = true
					}
					break
				}
			}
		}
		if len(owners) > 0 {
			// The Owners are context for the bind's answer, which decides.
			j.Excerpt += " Its Owners: " + strings.Join(owners, ", ") + "."
		} else if e.Check != nil {
			j.Excerpt += " No Owner was read on its policy."
		}
		if personal {
			j.Attributes = []finding.Attribute{{Name: "personal_owner"}}
		}
	}
	return []finding.Judgment{j}
}

// Notes are the readout's IAM lines (docs/spec/gcp-collector.md,
// "Attribution", "People with primitive roles"): the deleted accounts
// still bound, the groups holding Owner or Editor, the service agents set
// aside, and, with no expected administrators declared, who holds Owner
// or Editor.
func Notes(e Evidence, asset string, c Context) []Note {
	lv := levelsOf(e)
	var out []Note
	note := func(text string) { out = append(out, Note{Kind: "gcp_inventory", Source: asset, Detail: text}) }
	all, who := lv.grants()
	agents := map[string]bool{}
	for _, k := range slices.Sorted(maps.Keys(all)) {
		m := who[k]
		switch {
		case m.kind == memberDeleted:
			for _, g := range all[k] {
				note(fmt.Sprintf("%s on %s is still granted to a deleted account (%s); remove the binding. If the account is restored within 30 days, it gets the role back.", g.role, g.level, m.address))
			}
		case m.kind == memberServiceAccount && serviceAgent(m.address):
			agents[m.address] = true
		}
	}
	if len(agents) > 0 {
		note(fmt.Sprintf("Google's own service agents set aside (%s, %s): %s.", plural(len(agents), "agent"), ServiceAgentsVersion, strings.Join(slices.Sorted(maps.Keys(agents)), ", ")))
	}
	held, _ := holders(lv)
	var groups, people []string
	for _, k := range slices.Sorted(maps.Keys(held)) {
		switch who[k].kind {
		case memberGroup:
			groups = append(groups, who[k].address+" ("+grantsText(held[k])+")")
		default:
			name := who[k].address
			if who[k].kind == memberDomain {
				name = "every account in " + name
			}
			people = append(people, name+" ("+grantsText(held[k])+")")
		}
	}
	if len(groups) > 0 {
		note("These groups hold Owner or Editor; their members are not read in this version: " + strings.Join(groups, "; ") + ".")
	}
	root := strings.TrimPrefix(asset, "cloud:")
	if !c.adminsDeclared() && len(people) > 0 {
		note("These accounts hold Owner or Editor in " + root + ": " + strings.Join(people, "; ") + ". access.admins has no entry for " + root + ", so none was judged expected or unexpected; list who should hold them there.")
	}
	// A declared administrator who holds neither role on any level read is
	// a readout line, not a finding (docs/spec/engagement.md, "Admins"),
	// and only when every level was read whole and no group or whole domain
	// holds either role: its members are not read, so the person may hold
	// one through it.
	through := slices.ContainsFunc(slices.Collect(maps.Keys(held)), func(k string) bool { return who[k].kind == memberGroup || who[k].kind == memberDomain })
	if e.Check != nil && len(lv.peopleGaps()) == 0 && !through {
		for _, handle := range c.ExpectedAdmins {
			observed := false
			for k := range held {
				if p := c.person(who[k].address); p != nil && p.Handle == handle && who[k].kind == memberUser {
					observed = true
				}
			}
			if !observed {
				note("Declared expected administrator " + handle + " (access.admins for " + root + ") was not observed holding Owner or Editor on a level read; this is not a finding.")
			}
		}
	}
	// The firewall rules' readout: a dormant rule, and one that reaches
	// only stopped instances (docs/spec/gcp-collector.md, "Network").
	_, fwNotes := firewallJudgments(e, asset, c)
	for _, n := range fwNotes {
		note(n)
	}
	// The storage readout: buckets nobody declared as holding backups are
	// counted, never judged (docs/spec/gcp-collector.md, "Declared
	// backups"): an absent setting reads as off by the recognized-absence
	// table, and a setting not recognized is not counted.
	if n, atLeast := undeclaredUnprotected(e, c); n > 0 {
		count := plural(n, "bucket")
		if atLeast {
			count = "At least " + count
		}
		verb := map[bool]string{true: "has", false: "have"}[n == 1 && !atLeast]
		note(fmt.Sprintf("%s %s neither versioning nor a retention policy; none of them was declared as holding backups, so none was judged.", count, verb))
	}
	return out
}
