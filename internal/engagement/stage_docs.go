package engagement

import (
	"strings"
	"time"

	"github.com/b87/scheck/internal/collector/gcp"
	githubc "github.com/b87/scheck/internal/collector/github"
	"github.com/b87/scheck/internal/collector/web"
	"github.com/b87/scheck/internal/collector/workspace"
	"github.com/b87/scheck/internal/report"
)

// Header opens every stage document.
type Header struct {
	Stage      string    `json:"stage"`
	Engagement string    `json:"engagement"`
	Started    time.Time `json:"started"`
	Source     Source    `json:"source"`
}

// ScopeDoc is scope.json: the assets the run starts from, the first-party
// evidence each web asset has, what discovery found under each domain root
// and what is excluded (docs/spec/scope.md, "What is in scope",
// "Discovery"). It is for the operator to read, and it says which names
// Recon reads; the gate decides from the engagement file, never from this
// document.
type ScopeDoc struct {
	Header
	// CollectedAt is when the session that ran Scope started: a resume
	// keeps the document only while it is fresh (docs/spec/runs.md, "Stop
	// and resume").
	CollectedAt time.Time    `json:"collected_at"`
	Discovery   string       `json:"discovery"`
	Roots       []Ref        `json:"roots"`
	Exclude     []Ref        `json:"exclude"`
	Assets      []ScopeAsset `json:"assets"`
	// Resolver is the DNS resolver discovery asked; nil without a domain
	// root.
	Resolver *Resolver     `json:"resolver,omitempty"`
	Domains  []ScopeDomain `json:"domains,omitempty"`
	// PointsAt lists the services outside every root that names under a
	// root point at.
	PointsAt []PointsAt `json:"points_at,omitempty"`
}

// ScopeAsset is one asset in scope and the collector that will read it.
type ScopeAsset struct {
	Name string `json:"name"`
	ID   string `json:"id"`
	Kind Kind   `json:"kind"`
	Root string `json:"root"`
	// Collector names the built collector, or is empty when none reads the kind yet.
	Collector string `json:"collector,omitempty"`
	// FirstParty is the evidence that a domain, url or host asset's server
	// is the operator's, empty when there is none (docs/spec/scope.md,
	// "First-party evidence"); it is not asked of other kinds.
	FirstParty *Evidence `json:"first_party,omitempty"`
}

// Evidence is one kind of first-party evidence: a url, host or network
// root (the file's own) or the operator's confirmation, printed as such.
type Evidence struct {
	// Kind is url_root, host_root, network_root or operator; expired,
	// future or moved for a confirmation past its year, dated after the
	// run, or whose name no longer points at its target, none of which is
	// evidence.
	Kind string `json:"kind"`
	// Root is the root that is the evidence, for a root.
	Root        string `json:"root,omitempty"`
	ConfirmedBy string `json:"confirmed_by,omitempty"`
	Date        string `json:"date,omitempty"`
	Target      string `json:"target,omitempty"`
}

// counts reports whether the evidence is first-party evidence.
func (e *Evidence) counts() bool {
	return e != nil && e.Kind != "expired" && e.Kind != "future" && e.Kind != "moved" && e.Kind != "suspended"
}

// String is the evidence as the Scope stage prints it.
func (e *Evidence) String() string {
	switch {
	case e == nil:
		return "none"
	case e.Kind == "operator":
		return "operator confirmed (" + e.ConfirmedBy + ", " + e.Date + ")"
	case e.Kind == "expired":
		return "none: the confirmation of " + e.Date + " expired"
	case e.Kind == "future":
		return "none: the confirmation is dated " + e.Date + ", after this run"
	case e.Kind == "suspended":
		return "none: the provider returned an unconfigured-service fingerprint"
	case e.Kind == "moved":
		return "none: confirmed for " + e.Target + ", which the name no longer points at"
	case e.Kind == "network_root":
		return "inside " + e.Root
	}
	return strings.ReplaceAll(e.Kind, "_", " ")
}

// ReconDoc is recon.json, the asset map.
type ReconDoc struct {
	Header
	Attribution              []Attribution             `json:"attribution,omitempty"`
	PeopleCandidates         []PeopleCandidate         `json:"people_candidates,omitempty"`
	PeopleInvitationComments []PeopleInvitationComment `json:"people_invitation_comments,omitempty"`
	PeopleCandidatesPartial  bool                      `json:"people_candidates_partial,omitempty"`
	PeopleSource             string                    `json:"people_source,omitempty"`
	PeopleTenantOrder        []string                  `json:"people_tenant_order,omitempty"`
	Assets                   []ReconAsset              `json:"assets"`
	Resolver                 *Resolver                 `json:"resolver,omitempty"`
}

// How far reaching a host got, in recon.json and the report.
const (
	ContactConnected = "connected"
	ContactUnreached = "unreached"
)

// contact is a ReconAsset's Contact from a transport's progress.
func contact(dialled, connected bool) string {
	switch {
	case connected:
		return ContactConnected
	case dialled:
		return ContactUnreached
	}
	return ""
}

// ReconAsset is what Recon read from one asset.
type ReconAsset struct {
	Name   string `json:"name"`
	ID     string `json:"id"`
	Kind   Kind   `json:"kind"`
	Root   string `json:"root"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`
	// Echo is a canary mismatch's echo, redacted and cut, apart from the
	// detail so text output never prints it.
	Echo string `json:"echo,omitempty"`
	// Refusal names a refused asset's kind: host_key_unknown,
	// host_key_changed, access or canary.
	Refusal string `json:"refusal,omitempty"`
	// Contact is how far reaching a host over SSH got: connected,
	// unreached (a connection was attempted, directly or through its jump
	// host, and none opened), or empty when none was attempted;
	// JumpContact the same for its jump host. ResolvedHere are the names
	// this machine resolved to reach it, its own or its jump host's;
	// ResolvedByJump the name its jump host resolved.
	Contact        string   `json:"contact,omitempty"`
	JumpContact    string   `json:"jump_contact,omitempty"`
	ResolvedHere   []string `json:"resolved_here,omitempty"`
	ResolvedByJump string   `json:"resolved_by_jump,omitempty"`
	// Host, Facts and Observations are the host collector's
	// (docs/spec/host-collector.md §6.4), post-redaction.
	Host         *report.Host                  `json:"host,omitempty"`
	Facts        map[string]report.Fact        `json:"facts,omitempty"`
	Observations map[string]report.Observation `json:"observations,omitempty"`
	// Workspace, GitHub and Web are what each network collector read,
	// redacted by the gate (docs/spec/web-collector.md, "Reads"). They carry
	// no verdict: Analyze judges them (docs/spec/runs.md, "Verdicts are not
	// evidence").
	Workspace *workspace.Evidence `json:"workspace,omitempty"`
	GitHub    *githubc.Evidence   `json:"github,omitempty"`
	Web       *web.Evidence       `json:"web,omitempty"`
	// GCP is a cloud root's inventory (docs/spec/gcp-collector.md).
	GCP *gcp.Evidence `json:"gcp,omitempty"`
}

// PlanDoc is plan.json: each host's checks, the order each GitHub root's
// repositories are read in, and the rules that will not be judged for
// lack of a declaration (docs/spec/engagement.md, "Plan selection and
// follow-ups").
type PlanDoc struct {
	Header
	Method    string   `json:"method"`
	Checklist []string `json:"checklist"`
	// Hosts lists each collected host's planned checks and the checks its
	// disable_checks removed, so the plan reconciles with audit.jsonl.
	Hosts []PlanHost `json:"hosts"`
	// GitHub is each GitHub root's selection: its repositories in tier
	// order, read by Check under the budget.
	GitHub []githubc.Selection `json:"github"`
	// Workspace is each Workspace tenant's account order, which Check reads
	// OAuth grants in.
	Workspace []workspace.UserSelection `json:"workspace"`
	// GCP is each cloud root's project order, which Check reads the IAM
	// policies, service accounts and keys in.
	GCP []gcp.ProjectSelection `json:"gcp,omitempty"`
	// NotJudged is the closed list of sentences naming a rule that will not
	// decide, or a raise or order that cannot apply, for lack of a
	// declaration.
	NotJudged []string `json:"not_judged"`
	// Probes previews every probe request Check would send, by site;
	// ProbesUnevidenced names the sites in a probing mode with no
	// first-party evidence, which are not probed.
	Probes            []ProbePlan `json:"probes,omitempty"`
	ProbesUnevidenced []string    `json:"probes_unevidenced,omitempty"`
}

// PlanHost is one host asset's baseline plan.
type PlanHost struct {
	Name     string   `json:"name"`
	ID       string   `json:"id"`
	Planned  []string `json:"planned"`
	Disabled []string `json:"disabled"`
}

// CheckDoc is check.json: what Check read of each GitHub root's selection
// and of each Workspace tenant's accounts, and the pairs the follow-up
// table opened.
type CheckDoc struct {
	Header
	// FollowUps are the pairs the follow-up table opened or cut.
	FollowUps []FollowUp   `json:"follow_ups"`
	Assets    []CheckAsset `json:"assets"`
	// The people stanza again, after Check read repository collaborators:
	// Recon's lists only the accounts its inventory showed.
	Attribution              []Attribution             `json:"attribution,omitempty"`
	PeopleCandidates         []PeopleCandidate         `json:"people_candidates,omitempty"`
	PeopleInvitationComments []PeopleInvitationComment `json:"people_invitation_comments,omitempty"`
	PeopleCandidatesPartial  bool                      `json:"people_candidates_partial,omitempty"`
	PeopleSource             string                    `json:"people_source,omitempty"`
	PeopleTenantOrder        []string                  `json:"people_tenant_order,omitempty"`
}

// CheckAsset is what Check read under one root.
type CheckAsset struct {
	Name      string                `json:"name"`
	ID        string                `json:"id"`
	GitHub    *githubc.Repositories `json:"github,omitempty"`
	Workspace *WorkspaceCheck       `json:"workspace,omitempty"`
	// GCP is what Check read of a cloud root: the policies of its levels and
	// each selected project's service accounts and keys.
	GCP *gcp.Checked `json:"gcp,omitempty"`
	// Probes are what Check read of the probes of the sites under a domain
	// or url root.
	Probes *web.ProbeEvidence `json:"probes,omitempty"`
}

// WorkspaceCheck is what Check read of a Workspace tenant: each account's
// OAuth grants and each readable mailbox's forwarding.
type WorkspaceCheck struct {
	OAuth workspace.OAuthEvidence `json:"oauth"`
	Mail  workspace.MailEvidence  `json:"mail"`
}
