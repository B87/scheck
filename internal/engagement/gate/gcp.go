package gate

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/b87/scheck/internal/policy"
)

// The GCP binding (docs/spec/gcp-collector.md, "Credentials", "Roots and
// binding"): the shared Google credential file exchanged for a
// cloud-platform token, never acting as anyone (no sub), and a session per
// cloud root that holds what the root bind and the hierarchy walk
// established. Which projects and folders an organization holds is decided
// here alone: Under places any gcp: project under any organization root, so
// the session's sets are what refuse a foreign one.

const (
	gcpTokenID   = "gcp.credential_exchange" //nolint:gosec // an op id, not a credential
	gcpScope     = googleScopePrefix + "cloud-platform"
	gcpPrefix    = "cloud:gcp:"
	gcpOrgPrefix = "organizations/"

	// gcpProjectURL and gcpOrganizationURL are the two reads that bind a
	// root: the project, or the organization, read itself.
	gcpProjectURL      = "https://cloudresourcemanager.googleapis.com/v3/projects/{project}"
	gcpOrganizationURL = "https://cloudresourcemanager.googleapis.com/v3/organizations/{organization}"

	// The IAM policy reads, the one reviewed read-only POST class
	// (GetIAMPolicy), at each level of the hierarchy
	// (docs/spec/gcp-collector.md, "Boundary").
	gcpProjectIAMURL      = "https://cloudresourcemanager.googleapis.com/v3/projects/{project}:getIamPolicy"
	gcpFolderIAMURL       = "https://cloudresourcemanager.googleapis.com/v3/folders/{folder}:getIamPolicy"
	gcpOrganizationIAMURL = "https://cloudresourcemanager.googleapis.com/v3/organizations/{organization}:getIamPolicy"
	// gcpCredentialTestURL is the credential check, the second reviewed
	// read-only POST class (TestIAMPermissions), on a project only.
	gcpCredentialTestURL = "https://cloudresourcemanager.googleapis.com/v3/projects/{project}:testIamPermissions" //nolint:gosec // a URL template, not a credential
	// gcpAccountsURL lists a project's service accounts, which admit the
	// key list's email; gcpKeysURL lists one account's user-managed keys.
	gcpAccountsURL = "https://iam.googleapis.com/v1/projects/{project}/serviceAccounts?pageSize=100&pageToken={page_token}"
	gcpKeysURL     = "https://iam.googleapis.com/v1/projects/{project}/serviceAccounts/{service_account}/keys?keyTypes=USER_MANAGED"

	// The network and database reads of step 3, each a project's list:
	// its firewall rules, its instances and forwarding rules across zones
	// and regions (aggregated, partial success asked for, so a zone that
	// does not answer marks the list incomplete rather than failing it),
	// and its Cloud SQL instances (docs/spec/gcp-collector.md, "Reads and
	// projections"). An instance page is 100 items, not Compute's 500, so a
	// page of full instance objects stays under the 1 MiB read cap.
	gcpFirewallsURL       = "https://compute.googleapis.com/compute/v1/projects/{project}/global/firewalls?maxResults=500&pageToken={page_token}"
	gcpInstancesURL       = "https://compute.googleapis.com/compute/v1/projects/{project}/aggregated/instances?maxResults=100&returnPartialSuccess=true&pageToken={page_token}"
	gcpForwardingRulesURL = "https://compute.googleapis.com/compute/v1/projects/{project}/aggregated/forwardingRules?maxResults=500&returnPartialSuccess=true&pageToken={page_token}"
	gcpSQLInstancesURL    = "https://sqladmin.googleapis.com/v1/projects/{project}/instances?pageToken={page_token}"

	// The storage and logging reads of step 4 (docs/spec/gcp-collector.md,
	// "Reads and projections"): a project's buckets, whose kept names admit
	// that project's bucket policy reads; one bucket's IAM policy, a GET
	// (no new POST class); the project's log sinks and exclusions; and the
	// effective organization policy of public access prevention, read with
	// an optional role. A bucket page is 100 items, not 200: a page of full
	// bucket objects, ACLs included, stays under the 1 MiB read cap.
	gcpBucketsURL      = "https://storage.googleapis.com/storage/v1/b?project={project}&projection=full&maxResults=100&pageToken={page_token}"
	gcpBucketIAMURL    = "https://storage.googleapis.com/storage/v1/b/{bucket}/iam?optionsRequestedPolicyVersion=3"
	gcpSinksURL        = "https://logging.googleapis.com/v2/projects/{project}/sinks?pageToken={page_token}"
	gcpExclusionsURL   = "https://logging.googleapis.com/v2/projects/{project}/exclusions?pageToken={page_token}"
	gcpOrgPolicyPAPURL = "https://orgpolicy.googleapis.com/v2/projects/{project}/policies/storage.publicAccessPrevention:getEffectivePolicy"

	gcpWalkProjects = "projects"
	gcpWalkFolders  = "folders"
)

var (
	gcpProjectRE   = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	gcpNumberRE    = regexp.MustCompile(`^[0-9]{1,20}$`)
	gcpParentRE    = regexp.MustCompile(`^(organizations|folders)/[0-9]{1,20}$`)
	gcpNameRE      = regexp.MustCompile(`^projects/[0-9]{1,20}$`)
	gcpFolderRE    = regexp.MustCompile(`^folders/[0-9]{1,20}$`)
	gcpConsumerRE  = regexp.MustCompile(`^projects/[0-9]{1,20}$`)
	gcpPermissionR = regexp.MustCompile(`^[a-z][a-zA-Z0-9]*(\.[a-zA-Z][a-zA-Z0-9]*){2}$`)
	gcpStateRE     = regexp.MustCompile(`^[A-Z_]{1,40}$`)
	// gcpServiceAccountRE is a service account's email as Google writes
	// it: a user-managed account's, the default compute account's and the
	// App Engine default's alike.
	gcpServiceAccountRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}@[a-z0-9][a-z0-9.-]{0,120}\.gserviceaccount\.com$`)
	// gcpBucketRE is a Cloud Storage bucket name as Google allows it:
	// lowercase letters, digits, dashes, underscores and dots, starting and
	// ending with a letter or digit.
	gcpBucketRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$`)
	// gcpLegacyReasonRE is an older-shape reason (Cloud Storage, Compute).
	gcpLegacyReasonRE = regexp.MustCompile(`^[a-zA-Z]{1,40}$`)
)

// gcpState is the gate's GCP memory: the credential file, read once, and a
// session per cloud root. stop is a failure every later GCP read of the
// session repeats: the quota or consumer project refused the reads.
type gcpState struct {
	// gcpQuota is each cloud root's declared quota project (Config).
	gcpQuota    map[string]string
	gcpKey      *googleKey
	gcpEnv      string
	gcpKeyError string
	gcpLoaded   bool
	gcp         map[string]*gcpSession
	gcpStop     *halt
}

// gcpProject is a project the hierarchy walk returned and kept.
type gcpProject struct{ number, state string }

// gcpSession is one cloud root's binding. Nothing here is persisted.
type gcpSession struct {
	// org says the root is an organization; root is its number, or the
	// project id of a project root.
	org  bool
	root string
	// credential and expires are the session's token; expired is set when
	// it expired, and cleared by the next bind.
	credential  *Credential
	expires     time.Time
	scopesKnown bool
	expired     bool
	// bound says the root bind read named the declared root; number and
	// state are the project root's.
	bound         bool
	number, state string
	// projects and folders are what the organization's walk returned and
	// kept, after the exclusion drop; lists is each walk list's state, by
	// walk kind and parent.
	projects map[string]gcpProject
	folders  map[string]bool
	lists    map[string]listState
	// accounts are the service accounts each project's current list read
	// returned, by project: only these are admitted to the key list.
	accounts map[string]map[string]bool
	// buckets are the buckets each project's current list read returned,
	// by project: only these are admitted to the bucket policy read.
	buckets map[string]map[string]bool
}

type listState int

const (
	listReading listState = iota + 1
	listDone
	listCut
)

// unbind forgets the binding and everything the walk admitted.
func (s *gcpSession) unbind() {
	s.bound, s.number, s.state = false, "", ""
	s.projects, s.folders, s.lists, s.accounts, s.buckets = nil, nil, nil, nil, nil
}

// dropAuth forgets authentication and binding together.
func (s *gcpSession) dropAuth() {
	if s == nil {
		return
	}
	s.unbind()
	s.credential = nil
}

// walkComplete says every parent the walk admitted had both its lists read
// to the last page: only then is the project set the organization's.
func (s *gcpSession) walkComplete() bool {
	if !s.org || !s.bound {
		return false
	}
	parents := []string{gcpOrgPrefix + s.root}
	for f := range s.folders {
		parents = append(parents, "folders/"+f)
	}
	for _, p := range parents {
		for _, kind := range []string{gcpWalkProjects, gcpWalkFolders} {
			if s.lists[kind+"|"+p] != listDone {
				return false
			}
		}
	}
	return true
}

func gcpTokenOp() Op {
	return Op{ID: gcpTokenID, Provider: "google", Method: POST, Class: CredentialExchange, URL: workspaceTokenURL, Level: Observe, Accept: []string{"application/json"}, MaxBytes: googleTokenLimit}
}

// gcpAsset reads a cloud root's id: a project root's project id, or an
// organization root's number; ok is false for anything else.
func gcpAsset(asset string) (project, org string, ok bool) {
	rest, is := strings.CutPrefix(asset, gcpPrefix)
	if !is {
		return "", "", false
	}
	if n, isOrg := strings.CutPrefix(rest, gcpOrgPrefix); isOrg {
		return "", n, gcpNumberRE.MatchString(n)
	}
	return rest, "", gcpProjectRE.MatchString(rest)
}

// gcpResource is a parameter the gate admits from its session rather than
// from the subject: a hierarchy parent, which only a walk list takes; a
// folder, from the walk; a service account or a bucket, from its project's
// list.
func (c *compiled) gcpResource(name string) bool {
	if c.Auth != GCPADC {
		return false
	}
	t := c.types[name].Type
	return name == "parent" && t == GCPParent || name == "folder" && t == GCPFolder || name == "service_account" && t == GCPServiceAccount ||
		name == "bucket" && t == GCPBucket
}

// checkGCPOp holds a GCP op to the shape the binding admits: a GET of a
// declared Google Cloud host, or a POST of one of the two reviewed classes,
// with typed project, organization, parent, folder and service-account
// parameters, a project or organization subject, the cursor as its only
// other parameter, and a list the gate knows: a walk of the hierarchy or a
// project's service accounts or keys (docs/spec/gcp-collector.md,
// "Boundary", "Reads and projections"). Anything reaching provider gcp
// goes through it.
func (c *compiled) checkGCPOp() error {
	gcpParam := slices.ContainsFunc(c.Params, func(p Param) bool {
		return p.Type == GCPProject || p.Type == GCPOrganization || p.Type == GCPParent || p.Type == GCPFolder || p.Type == GCPServiceAccount || p.Type == GCPBucket
	})
	if c.Auth != GCPADC {
		switch {
		case strings.HasPrefix(c.ID, "gcp.") && c.ID != gcpTokenID:
			return errors.New("GCP reads require the GCP credential binding")
		case c.Provider == "gcp":
			return errors.New("only a GCP read reaches provider gcp")
		case gcpParam:
			return errors.New("GCP parameters require the GCP credential binding")
		}
		return nil
	}
	method := c.Method == GET && c.Post == "" || c.Method == POST && (c.Post == GetIAMPolicy || c.Post == TestIAMPermissions)
	if c.Provider != "gcp" || !method || c.Class != Read || c.Level != Observe || c.Surface != WorkspaceBaseline ||
		c.UserIdentity != nil || c.WorkflowYAML || c.GitHubMetadata || c.PreserveMalformed || c.Signature != nil ||
		len(c.Accept) != 1 || c.Accept[0] != "application/json" || c.MaxBytes <= 0 || c.MaxBytes > 1<<20 {
		return errors.New("invalid compiled GCP read")
	}
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" || strings.Contains(c.URL, "%") {
		return errors.New("GCP reads require a compiled Google Cloud endpoint")
	}
	for name, p := range c.types {
		var want string
		switch p.Type {
		case GCPProject:
			want = "project"
		case GCPOrganization:
			want = "organization"
		case GCPParent:
			want = "parent"
		case GCPFolder:
			want = "folder"
		case GCPServiceAccount:
			want = "service_account"
		case GCPBucket:
			want = "bucket"
		case Cursor:
			want = "page_token"
		default:
			return errors.New("a GCP read takes only project, organization, parent, folder, service_account, bucket and page_token parameters")
		}
		if name != want || p.Optional != (p.Type == Cursor) {
			return errors.New("a GCP read's parameters are project, organization, parent, folder, service_account, bucket and an optional page_token")
		}
	}
	switch c.Subject {
	case gcpPrefix + "{project}":
		if c.types["project"].Type != GCPProject || c.types["organization"].Type != 0 || c.types["parent"].Type != 0 || c.types["folder"].Type != 0 {
			return errors.New("a GCP project read names its project and nothing else")
		}
	case gcpPrefix + gcpOrgPrefix + "{organization}":
		if c.types["organization"].Type != GCPOrganization || c.types["project"].Type != 0 || c.types["service_account"].Type != 0 || c.types["bucket"].Type != 0 {
			return errors.New("a GCP organization read names its organization")
		}
	default:
		return errors.New("a GCP read's subject is its project or its organization")
	}
	// A folder is read only by its policy read, and a service account only
	// by its key list: each admitted from the session, never the subject.
	if _, folder := c.types["folder"]; folder != (c.URL == gcpFolderIAMURL) {
		return errors.New("only the folder policy read names a folder")
	}
	if _, account := c.types["service_account"]; account != (c.URL == gcpKeysURL) {
		return errors.New("only the key list names a service account")
	}
	// A bucket is read only by its policy read, admitted from its project's
	// current bucket list (docs/spec/gcp-collector.md, "Admission of
	// parameters").
	if _, bucket := c.types["bucket"]; bucket != (c.URL == gcpBucketIAMURL) {
		return errors.New("only the bucket policy read names a bucket")
	}
	if c.Post != "" {
		// The class's URLs are checked in checkDeclaration; a policy read
		// is one object, kept to its fields.
		if c.List != nil || len(u.Query()) != 0 || len(c.Keep) == 0 {
			return errors.New("a getIamPolicy or testIamPermissions read is one object with kept fields and no query")
		}
		// The credential check keeps the permissions held and nothing
		// else (docs/spec/gcp-collector.md, "Reads and projections").
		if c.Post == TestIAMPermissions && (len(c.Keep) != 1 || c.Keep[0] != "permissions" || c.Subject != gcpPrefix+"{project}") {
			return errors.New("the credential check keeps only permissions, of a project")
		}
		return nil
	}
	for key, values := range u.Query() {
		if len(values) != 1 {
			return errors.New("duplicate GCP query selector")
		}
		switch {
		case key == "parent" && values[0] == "{parent}":
		case key == "pageToken" && values[0] == "{page_token}":
		case key == "pageSize" && values[0] == "100" && c.URL == gcpAccountsURL:
		case key == "keyTypes" && values[0] == "USER_MANAGED" && c.URL == gcpKeysURL:
		case key == "maxResults" && (values[0] == "500" && (c.URL == gcpFirewallsURL || c.URL == gcpForwardingRulesURL) || values[0] == "100" && c.URL == gcpInstancesURL):
		case key == "returnPartialSuccess" && values[0] == "true" && (c.URL == gcpInstancesURL || c.URL == gcpForwardingRulesURL):
		case c.URL == gcpBucketsURL && (key == "project" && values[0] == "{project}" || key == "projection" && values[0] == "full" || key == "maxResults" && values[0] == "100"):
		case c.URL == gcpBucketIAMURL && key == "optionsRequestedPolicyVersion" && values[0] == "3":
		default:
			return errors.New("unsupported GCP query selector")
		}
	}
	switch c.URL {
	case gcpProjectURL:
		c.gcpBind = "project"
		for _, f := range []string{"name", "projectId", "parent", "state"} {
			if !slices.Contains(c.Keep, f) {
				return errors.New("the project read keeps its name, projectId, parent and state")
			}
		}
	case gcpOrganizationURL:
		c.gcpBind = "organization"
		for _, f := range []string{"name", "state"} {
			if !slices.Contains(c.Keep, f) {
				return errors.New("the organization read keeps its name and state")
			}
		}
	}
	if c.gcpBind != "" && c.List != nil {
		return errors.New("a root bind reads one object")
	}
	_, parent := c.types["parent"]
	_, cursor := c.types["page_token"]
	// A project's lists of a kind, each with the array its page holds.
	items, projectList := map[string]string{gcpFirewallsURL: "items", gcpInstancesURL: "items", gcpForwardingRulesURL: "items", gcpSQLInstancesURL: "items",
		gcpBucketsURL: "items", gcpSinksURL: "sinks", gcpExclusionsURL: "exclusions"}[c.URL]
	if c.List == nil {
		if parent || cursor || c.URL == gcpAccountsURL || c.URL == gcpKeysURL || projectList {
			return errors.New("only a GCP list takes a parent or a cursor, and the service account and key reads are lists")
		}
		// A bucket's policy is one object, kept to its bindings.
		if c.URL == gcpBucketIAMURL && (len(c.Keep) == 0 || slices.ContainsFunc(c.Keep, func(f string) bool { return !strings.HasPrefix(f, "bindings.") })) {
			return errors.New("the bucket policy read keeps its bindings only")
		}
		return nil
	}
	l := c.List
	if strings.Contains(l.Items, ".") || l.Items == "$" || l.Envelope != "" {
		return errors.New("a GCP list reads a top-level item array")
	}
	// Only the aggregated Compute lists are scoped, each with its own
	// array; they and the Cloud SQL list carry the provider's warnings,
	// which mark the population incomplete (docs/spec/gcp-collector.md,
	// "Pages").
	scoped := map[string]string{gcpInstancesURL: "instances", gcpForwardingRulesURL: "forwardingRules"}[c.URL]
	warnings := map[string]string{gcpInstancesURL: "unreachables", gcpForwardingRulesURL: "unreachables", gcpSQLInstancesURL: "warnings"}[c.URL]
	if l.Scoped != scoped || l.Warnings != warnings {
		return errors.New("only the aggregated Compute lists read scopes, and they and the Cloud SQL list read the provider's warnings, as declared")
	}
	if projectList {
		if parent || l.Kind != KindOther || l.Items != items || !slices.Contains(c.Keep, "name") || c.Subject != gcpPrefix+"{project}" {
			return errors.New("a project's Compute, Cloud SQL, Cloud Storage or Logging list reads its items of a project, each kept with its name, and takes no parent")
		}
		c.gcpBuckets = c.URL == gcpBucketsURL
		if l.Next == nil || l.Next.Param != "page_token" || l.Next.Field != "nextPageToken" || l.MaxPages < 1 || l.MaxPages > 10 {
			return errors.New("a GCP list pages by pageToken, at most 10 pages")
		}
		return nil
	}
	if l.UserRef != "" || l.SelfRef != "" || l.Tree != nil || l.Assignment != nil || l.Children != "" || l.Names != "" {
		return errors.New("a GCP list declares no other structure")
	}
	switch c.URL {
	case gcpKeysURL:
		// One account's keys, in one response: Google pages it not.
		if l.Kind != KindOther || l.Items != "keys" || l.Next != nil || !slices.Contains(c.Keep, "name") {
			return errors.New("the key list is one page of keys, each kept with its name")
		}
		return nil
	case gcpAccountsURL:
		c.gcpAccounts = true
		if l.Kind != KindOther || l.Items != "accounts" || !slices.Contains(c.Keep, "email") {
			return errors.New("the service account list reads accounts, each kept with its email")
		}
	}
	if l.Next == nil || l.Next.Param != "page_token" || l.Next.Field != "nextPageToken" || l.MaxPages < 1 || l.MaxPages > 10 {
		return errors.New("a GCP list pages by pageToken, at most 10 pages")
	}
	if c.gcpAccounts {
		if parent {
			return errors.New("the service account list takes no parent")
		}
		return nil
	}
	if !parent {
		return errors.New("a GCP list other than a project's service accounts or keys is a hierarchy walk, which takes a parent")
	}
	switch l.Kind {
	case KindProject:
		c.gcpWalk = gcpWalkProjects
		for _, f := range []string{"name", "projectId", "parent", "state"} {
			if !slices.Contains(c.Keep, f) {
				return errors.New("the project walk keeps name, projectId, parent and state")
			}
		}
		if l.ExcludeKey != "projectId" {
			return errors.New("the project walk excludes by projectId")
		}
	case KindOther:
		c.gcpWalk = gcpWalkFolders
		for _, f := range []string{"name", "parent", "state"} {
			if !slices.Contains(c.Keep, f) {
				return errors.New("the folder walk keeps name, parent and state")
			}
		}
	default:
		return errors.New("a GCP walk lists projects or folders")
	}
	return nil
}

// checkGCPWalk refuses two ops that walk the same kind: the gate keeps one
// list state per kind and parent.
func (r *Registry) checkGCPWalk() error {
	seen := map[string]string{}
	for _, id := range slices.Sorted(maps.Keys(r.ops)) {
		c := r.ops[id]
		if c.gcpWalk == "" {
			continue
		}
		if prior, dup := seen[c.gcpWalk]; dup {
			return errors.New("op " + id + ": " + prior + " already walks GCP " + c.gcpWalk)
		}
		seen[c.gcpWalk] = id
	}
	return nil
}

// gcpParams fills the parameters only the gate supplies: the organization
// from the asset, and a project root's project. A collector naming either
// is refused, a correct value included (docs/spec/gcp-collector.md,
// "Admission of parameters").
func (g *Gate) gcpParams(r Request, op *compiled) (map[string]string, *halt) {
	project, org, ok := gcpAsset(r.Asset)
	// Only a declared cloud root is bound: Under places any gcp project
	// under an organization root, so an undeclared project, or one declared
	// under an organization, is never an asset of its own here.
	if !ok || g.scope.Subject(r.Asset, r.Asset).Root != r.Asset {
		return nil, sticky(refused("out_of_scope", "a GCP read's asset is a declared cloud root"))
	}
	params := maps.Clone(r.Params)
	if params == nil {
		params = map[string]string{}
	}
	if _, supplied := params["organization"]; supplied {
		return nil, refused("tenant_binding", "the organization is filled only by the gate")
	}
	if op.types["organization"].Type == GCPOrganization {
		if org == "" {
			return nil, sticky(refused("tenant_binding", "a project root has no organization to read"))
		}
		params["organization"] = org
	}
	if op.types["project"].Type == GCPProject && project != "" {
		if _, supplied := params["project"]; supplied {
			return nil, refused("tenant_binding", "a project root's project is filled only by the gate")
		}
		params["project"] = project
	}
	return params, nil
}

// loadGCPKey reads the credential file once. SCHECK_WORKSPACE_SUBJECT is
// never read: the assertion acts as nobody (docs/spec/gcp-collector.md,
// "Credentials").
func (g *Gate) loadGCPKey() {
	if g.gcpLoaded {
		return
	}
	g.gcpLoaded = true
	raw, env, reason := g.readGoogleKey()
	if reason != "" {
		g.gcpKeyError = reason
		return
	}
	k, err := parseGoogleKey(raw)
	if err != nil {
		g.gcpKeyError = err.Error()
		return
	}
	g.gcpKey, g.gcpEnv = k, env
}

func gcpExpiredHalt() *halt {
	return &halt{decision: "unavailable:bootstrap_required", detail: "the Google Cloud access token expired. Resume the run to authenticate and bind the cloud root again", sticky: true}
}

// attachGCP is step 10 for a GCP read: the session's binding admits the
// request's project and parent before any token is asked for, then the
// session's token is attached. A root bind starts the session again.
func (g *Gate) attachGCP(ctx context.Context, p *pending) *halt {
	_, org, _ := gcpAsset(p.r.Asset) // bindParams refused any other asset
	g.loadGCPKey()
	if g.gcpKey == nil {
		return sticky(refused("no_credentials", g.gcpKeyError))
	}
	if g.gcpStop != nil {
		h := *g.gcpStop
		return &h
	}
	if g.gcp == nil {
		g.gcp = map[string]*gcpSession{}
	}
	s := g.gcp[p.r.Asset]
	if s == nil {
		s = &gcpSession{org: org != ""}
		s.root, _, _ = gcpAsset(p.r.Asset)
		if s.org {
			s.root = org
		}
		g.gcp[p.r.Asset] = s
	}
	bind := s.org && p.op.gcpBind == "organization" || !s.org && p.op.gcpBind == "project"
	if bind {
		g.clearWorkspacePages(p.r.Asset)
		s.unbind()
		s.expired = false
	} else {
		if s.expired {
			return gcpExpiredHalt()
		}
		if !s.bound {
			return sticky(refused("tenant_binding", "the declared cloud root has not been bound"))
		}
		if h := s.admit(p); h != nil {
			return h
		}
	}
	if s.credential == nil || !g.now().Before(s.expires) {
		s.credential = nil
		if !bind {
			s.unbind()
			s.expired = true
			return gcpExpiredHalt()
		}
		if h := g.gcpExchange(ctx, p, s); h != nil {
			return h
		}
	}
	if p.op.gcpWalk != "" && p.r.NextOf == "" {
		if s.lists == nil {
			s.lists = map[string]listState{}
		}
		s.lists[p.op.gcpWalk+"|"+p.b.params["parent"]] = listReading
	}
	if p.op.gcpBuckets && p.r.NextOf == "" {
		// A new read of the list: only what it returns is current.
		if s.buckets == nil {
			s.buckets = map[string]map[string]bool{}
		}
		s.buckets[p.b.params["project"]] = map[string]bool{}
	}
	if p.op.gcpAccounts && p.r.NextOf == "" {
		// A new read of the list: only what it returns is current.
		if s.accounts == nil {
			s.accounts = map[string]map[string]bool{}
		}
		s.accounts[p.b.params["project"]] = map[string]bool{}
	}
	p.cred = s.credential
	// The x-goog-user-project header is sent only for the root's declared
	// quota_project, and only once this session admits that project: a
	// project root's own project, or a project the organization's walk
	// returned and kept (so not excluded) and that is active. The
	// credential file's quota_project_id is never used
	// (docs/spec/gcp-collector.md, "Credentials").
	if q := s.quotaProject(g.gcpQuota[p.r.Asset]); q != "" {
		c := *s.credential
		c.quota = q
		p.cred = &c
		p.e.QuotaProject = q
	}
	return nil
}

// quotaProject is the declared quota project when the session admits it,
// else "": under an organization root, not before the walk returned it.
func (s *gcpSession) quotaProject(declared string) string {
	switch {
	case declared == "" || !gcpProjectRE.MatchString(declared):
		return ""
	case !s.org:
		if declared != s.root {
			return ""
		}
		return declared
	}
	if pr, ok := s.projects[declared]; ok && pr.state == "ACTIVE" {
		return declared
	}
	return ""
}

// admit decides the request's project and parent against the binding: a
// project root reads only itself; under an organization, a project or a
// folder only from the walk's kept items, and a project only once the walk
// was read whole (docs/spec/gcp-collector.md, "Roots and binding").
func (s *gcpSession) admit(p *pending) *halt {
	if parent := p.b.params["parent"]; parent != "" {
		if !s.org {
			return sticky(refused("tenant_binding", "a project root has no hierarchy to walk"))
		}
		folder, isFolder := strings.CutPrefix(parent, "folders/")
		switch {
		case parent == gcpOrgPrefix+s.root:
		case isFolder && s.folders[folder]:
		default:
			return refused("tenant_binding", "the parent was not returned by this organization's walk")
		}
	}
	if folder, named := p.b.params["folder"]; named && (!s.org || !s.folders[folder]) {
		return refused("tenant_binding", "the folder was not returned by this organization's walk")
	}
	project, named := p.b.params["project"]
	if !named {
		return nil
	}
	// A key list names an account its project's current list returned,
	// never one a collector or another project supplied
	// (docs/spec/gcp-collector.md, "Admission of parameters").
	if account, named := p.b.params["service_account"]; named && !s.accounts[project][account] {
		return refused("tenant_binding", "the service account was not returned by this project's current service account list")
	}
	if bucket, named := p.b.params["bucket"]; named && !s.buckets[project][bucket] {
		return refused("tenant_binding", "the bucket was not returned by this project's current bucket list")
	}
	if !s.org {
		if project != s.root {
			return refused("tenant_binding", "a project root reads only its own project")
		}
		if s.state != "ACTIVE" {
			return sticky(&halt{decision: "unavailable:project_inactive", detail: "the project is not active, so it is not read"})
		}
		return nil
	}
	if !s.walkComplete() {
		return sticky(&halt{decision: "unavailable:" + codeExclusionUnkn, detail: "the organization's projects have not been read whole, so an excluded project cannot be told apart; the request was not sent"})
	}
	pr, ok := s.projects[project]
	if !ok {
		return refused("tenant_binding", "the project was not returned by this organization's walk")
	}
	if pr.state != "ACTIVE" {
		return &halt{decision: "unavailable:project_inactive", detail: "the project is not active, so it is not read"}
	}
	return nil
}

// gcpExchange asks the token endpoint for the cloud-platform scope, acting
// as nobody, and keeps the token in the session.
func (g *Gate) gcpExchange(ctx context.Context, p *pending, s *gcpSession) *halt {
	form, secrets, err := g.gcpKey.tokenForm(g.now(), gcpScope, gcpScope, "")
	if err != nil {
		return &halt{decision: "unavailable:credential_exchange", detail: err.Error()}
	}
	exchange := &googleExchange{gcp: true, form: form, credential: &Credential{Env: g.gcpEnv, secrets: secrets}}
	result := g.Send(ctx, Request{Op: gcpTokenID, Asset: p.r.Asset, Stage: p.r.Stage, exchange: exchange})
	if !result.OK() {
		return &halt{decision: result.Decision, detail: result.Detail, until: result.Until, reason: result.Reason, sticky: true}
	}
	if exchange.token == "" || !g.now().Before(exchange.expires) {
		return &halt{decision: "unavailable:credential_exchange", detail: "the credential response did not establish a usable token", sticky: true}
	}
	s.credential = &Credential{Env: g.gcpEnv, header: "Authorization", value: "Bearer " + exchange.token, secret: exchange.token, secrets: exchange.credential.secrets, Scopes: exchange.scopes}
	s.expires, s.scopesKnown = exchange.expires, exchange.scopesKnown
	return nil
}

// gcpExchangeFailure words a refused GCP token exchange from Google's
// fixed OAuth codes only.
func gcpExchangeFailure(raw []byte) string {
	switch googleErrorCode(raw) {
	case "invalid_client":
		return "Google did not accept the OAuth client credentials. Check the selected credential setup, then retry"
	case "invalid_grant":
		return "Google rejected the refresh token or the service account's assertion. Check that the credential is current, then retry"
	case "invalid_scope", "unauthorized_client", "access_denied":
		return "Google did not authorize this credential for the cloud-platform scope. Sign in again with application default credentials, or use a service account"
	}
	return "Google authentication failed. Check the selected credential setup, then retry"
}

// gcpRead keeps a GCP read of one object. A root bind is consumed here: the
// response must name the declared root, and the caller gets a summary the
// gate writes, never the provider's body. Under an organization, the
// project read must name the project requested.
func (g *Gate) gcpRead(r Request, a admitted, doc any) ([]byte, string, []policy.Hit) {
	op := a.b.op
	s := g.gcp[r.Asset]
	projected := projectFields(doc, op.keep, true)
	if s == nil || op.gcpBind == "" {
		return marshal(projected), "", nil
	}
	name, state := scalarAt(doc, "name"), scalarAt(doc, "state")
	if !gcpStateRE.MatchString(state) {
		return nil, codeTenantBinding, nil
	}
	if s.org && op.gcpBind == "project" {
		// A per-project read under an organization: the project asked for.
		if scalarAt(doc, "projectId") != a.b.params["project"] || !gcpNameRE.MatchString(name) {
			return nil, codeTenantBinding, nil
		}
		return marshal(projected), "", nil
	}
	summary := map[string]any{"state": state, "credential": g.gcpKey.kind, "scopes": s.credential.Scopes, "scopes_known": s.scopesKnown}
	if g.gcpKey.kind == "service_account" {
		summary["principal"] = g.gcpKey.issuer
	}
	if s.org {
		if name != gcpOrgPrefix+s.root {
			return nil, codeTenantBinding, nil
		}
		summary["organization"] = s.root
	} else {
		number, isName := strings.CutPrefix(name, "projects/")
		parent := scalarAt(doc, "parent")
		if scalarAt(doc, "projectId") != s.root || !isName || !gcpNumberRE.MatchString(number) || parent != "" && !gcpParentRE.MatchString(parent) {
			return nil, codeTenantBinding, nil
		}
		if raw, has := fieldAt(doc, "parent"); has && raw != nil && parent == "" {
			return nil, codeTenantBinding, nil
		}
		s.number, s.state = number, state
		// Only the parent's kind is kept (docs/spec/gcp-collector.md,
		// "Roots and binding").
		kind, _, _ := strings.Cut(parent, "s/")
		summary["project"], summary["number"], summary["parent"] = s.root, number, cmp.Or(kind, "none")
	}
	// The summary carries values from the credential file (a service
	// account's email, the token's scopes): redacted like any body, and a
	// principal a rule matched is dropped, the hit kept.
	body, hits, err := g.redactFor(a).RedactJSON(marshal(summary))
	if err != nil {
		return nil, codeMalformed, nil
	}
	if len(hits) > 0 {
		delete(summary, "principal")
		summary["scopes_known"] = false
		body, _, _ = g.redactFor(a).RedactJSON(marshal(summary))
	}
	s.bound = true
	return body, "", hits
}

// gcpWalked records what one walk page kept: each project with its number
// and state, each active folder, and whether the list ended whole; or, for
// a project's service account list, each account's email. Items
// that do not name themselves and their parent as asked make the page
// unrecognized, and the list is not done.
func (g *Gate) gcpWalked(r Request, a admitted, kept []any, pop *Population) bool {
	op := a.b.op
	s := g.gcp[r.Asset]
	if s != nil && op.gcpBuckets {
		set := s.buckets[a.b.params["project"]]
		for _, it := range kept {
			// A redacted or unfamiliar name admits nothing.
			if name := scalarAt(it, "name"); gcpBucketRE.MatchString(name) && set != nil {
				set[name] = true
			}
		}
		return true
	}
	if s != nil && op.gcpAccounts {
		set := s.accounts[a.b.params["project"]]
		for _, it := range kept {
			// A redacted or unfamiliar email admits nothing.
			if email := scalarAt(it, "email"); gcpServiceAccountRE.MatchString(email) && set != nil {
				set[email] = true
			}
		}
		return true
	}
	if s == nil || op.gcpWalk == "" {
		return true
	}
	parent := a.b.params["parent"]
	key := op.gcpWalk + "|" + parent
	if s.lists == nil {
		s.lists = map[string]listState{}
	}
	for _, it := range kept {
		name, state := scalarAt(it, "name"), scalarAt(it, "state")
		if scalarAt(it, "parent") != parent || !gcpStateRE.MatchString(state) {
			s.lists[key] = listCut
			return false
		}
		if op.gcpWalk == gcpWalkFolders {
			id, ok := strings.CutPrefix(name, "folders/")
			if !gcpFolderRE.MatchString(name) {
				s.lists[key] = listCut
				return false
			}
			if ok && state == "ACTIVE" {
				if s.folders == nil {
					s.folders = map[string]bool{}
				}
				s.folders[id] = true
			}
			continue
		}
		project := scalarAt(it, "projectId")
		number, _ := strings.CutPrefix(name, "projects/")
		if !gcpProjectRE.MatchString(project) || !gcpNameRE.MatchString(name) {
			s.lists[key] = listCut
			return false
		}
		if s.projects == nil {
			s.projects = map[string]gcpProject{}
		}
		s.projects[project] = gcpProject{number: number, state: state}
	}
	switch {
	case pop.More:
		s.lists[key] = listReading
	case slices.ContainsFunc(pop.Incomplete, func(x string) bool { return x != "dropped" }):
		s.lists[key] = listCut
	default:
		s.lists[key] = listDone
	}
	return true
}

// googleError is what a Google API error body names, each value checked
// against its form; anything else of the body is never kept.
type googleError struct{ reason, consumer, service, permission string }

// readGoogleError reads the reason of a redacted Google error body: the
// AIP-193 ErrorInfo first, else the older error.errors[].reason
// (docs/spec/gcp-collector.md, "Errors").
func readGoogleError(redacted []byte) googleError {
	var body struct {
		Error struct {
			Errors  []struct{ Reason string } `json:"errors"`
			Details []struct {
				Type     string            `json:"@type"`
				Reason   string            `json:"reason"`
				Metadata map[string]string `json:"metadata"`
			} `json:"details"`
		} `json:"error"`
	}
	var out googleError
	if json.Unmarshal(redacted, &body) != nil {
		return out
	}
	for _, d := range body.Error.Details {
		if d.Type != "type.googleapis.com/google.rpc.ErrorInfo" || !gcpStateRE.MatchString(d.Reason) {
			continue
		}
		out.reason = d.Reason
		if c := d.Metadata["consumer"]; gcpConsumerRE.MatchString(c) {
			out.consumer = c
		}
		if svc := d.Metadata["service"]; slices.Contains(providers["gcp"].hosts, svc) {
			out.service = svc
		}
		if perm := d.Metadata["permission"]; gcpPermissionR.MatchString(perm) {
			out.permission = perm
		}
		return out
	}
	for _, e := range body.Error.Errors {
		if gcpLegacyReasonRE.MatchString(e.Reason) {
			out.reason = e.Reason
			return out
		}
	}
	return out
}

// gcpPermission is the permission an op's read needs, when Google's error
// does not name it (docs/spec/gcp-collector.md, "Reads and projections");
// the op's own id for a read the table does not hold, so a reason always
// names what was refused.
func gcpPermission(op string) string {
	if p, ok := map[string]string{
		"gcp.root_project":         "resourcemanager.projects.get",
		"gcp.root_organization":    "resourcemanager.organizations.get",
		"gcp.projects":             "resourcemanager.projects.list",
		"gcp.folders":              "resourcemanager.folders.list",
		"gcp.project_iam":          "resourcemanager.projects.getIamPolicy",
		"gcp.folder_iam":           "resourcemanager.folders.getIamPolicy",
		"gcp.organization_iam":     "resourcemanager.organizations.getIamPolicy",
		"gcp.service_accounts":     "iam.serviceAccounts.list",
		"gcp.service_account_keys": "iam.serviceAccountKeys.list",
		"gcp.firewalls":            "compute.firewalls.list",
		"gcp.instances":            "compute.instances.list",
		"gcp.forwarding_rules":     "compute.forwardingRules.list",
		"gcp.sql_instances":        "cloudsql.instances.list",
		"gcp.buckets":              "storage.buckets.list",
		"gcp.bucket_iam":           "storage.buckets.getIamPolicy",
		"gcp.logging_sinks":        "logging.sinks.list",
		"gcp.logging_exclusions":   "logging.exclusions.list",
		"gcp.org_policy_pap":       "orgpolicy.policies.get",
		// testIamPermissions needs no permission of its own; Google refuses
		// it on a project the credential cannot see at all, which Browser
		// grants (unconfirmed live: docs/spec/gcp-collector.md,
		// "Verification").
		"gcp.credential_test": "resourcemanager.projects.get",
	}[op]; ok {
		return p
	}
	return op
}

// gcpRole is the recommended role that grants a permission
// (docs/spec/gcp-collector.md, "Credentials").
func gcpRole(permission string) string {
	switch {
	case permission == "resourcemanager.projects.get", permission == "resourcemanager.folders.get", permission == "resourcemanager.organizations.get":
		return "Browser (roles/browser)"
	case strings.HasPrefix(permission, "orgpolicy."):
		return "Organization Policy Viewer (roles/orgpolicy.policyViewer)"
	}
	return "Security Reviewer (roles/iam.securityReviewer)"
}

// classifyGCP turns a GCP error into an outcome by the provider's reason,
// never its message; a 403 nobody recognizes is never "nothing there"
// (docs/spec/gcp-collector.md, "Errors").
func (g *Gate) classifyGCP(res *Result, a admitted, r Request, status int, after time.Duration, e googleError) *retry {
	service := "a Google Cloud API"
	if e.service != "" {
		service = e.service
	}
	switch e.reason {
	case "RATE_LIMIT_EXCEEDED", "rateLimitExceeded", "userRateLimitExceeded":
		status = 429
	}
	switch {
	case status == 429:
		res.Reason = "limit_reached"
		return &retry{provider: "gcp", after: after, rateLimit: true, detail: "Google Cloud's rate limit"}
	case e.reason == "SERVICE_DISABLED" || e.reason == "accessNotConfigured":
		if number := g.gcpNumberOf(r, a); number != "" && e.consumer == "projects/"+number {
			res.end("unavailable:api_disabled", "Google has not enabled "+service+" in "+a.b.params["project"]+". If you do not use it in this project, this is expected. Enabling it is a change you make; scheck does not.")
			return nil
		}
		consumer := "the project Google charges these reads to"
		if e.consumer != "" {
			consumer = e.consumer
		}
		g.gcpQuotaStop(res, "Google refused these reads because "+service+" is not enabled in "+consumer+", where they are charged. Use a service account credential, or enable it there; scheck never enables an API.")
	case e.reason == "USER_PROJECT_DENIED":
		g.gcpQuotaStop(res, "Google refused to charge these reads to a quota project. Use a service account credential, or name an in-scope quota project (quota_project); scheck never charges a project outside your roots.")
	case e.reason == "IAM_PERMISSION_DENIED" || e.reason == "forbidden" || e.reason == "insufficientPermissions":
		permission := cmp.Or(e.permission, gcpPermission(a.b.op.ID))
		res.Reason, res.Detail = "insufficient_permission:"+permission, "grant the credential "+gcpRole(permission)+" on the cloud root"
	case e.reason == "ACCESS_TOKEN_SCOPE_INSUFFICIENT":
		res.end("unavailable:token_scope", "the credential's token does not cover "+service)
	case status == 403:
		res.end("unavailable:forbidden_unrecognized", "Google refused the read for a reason scheck does not recognize; nothing is concluded from it")
	case status == 404 && r.Exists:
		// Google answers 404 for a resource the credential may not see,
		// as for one that does not exist: never "nothing there".
		permission := gcpPermission(a.b.op.ID)
		res.Reason, res.Detail = "insufficient_permission:"+permission, "Google did not show the resource: check the declared id, and grant the credential "+gcpRole(permission)+" on the cloud root"
	case status >= 500:
		res.end("unavailable:server_error", res.Detail)
	case status != 404:
		// A 400, 409 or another status scheck does not expect from a
		// read: never evidence.
		res.end("unavailable:http_status", "Google answered a read with a status scheck does not expect")
	}
	return nil
}

// gcpQuotaStop ends this read and every later GCP read of the session: the
// project the reads are charged to refused them, which no other project's
// read would change.
func (g *Gate) gcpQuotaStop(res *Result, detail string) {
	g.gcpStop = &halt{decision: "unavailable:quota_project", detail: detail, sticky: true}
	res.end("unavailable:quota_project", detail)
	res.Repeats = true
}

// gcpNumberOf is the number of the project a request reads, from the
// session; "" when it reads none or the number is not known.
func (g *Gate) gcpNumberOf(r Request, a admitted) string {
	s := g.gcp[r.Asset]
	project := a.b.params["project"]
	if s == nil || project == "" {
		return ""
	}
	if !s.org {
		return s.number
	}
	return s.projects[project].number
}
