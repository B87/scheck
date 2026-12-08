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
	// gcpLegacyReasonRE is an older-shape reason (Cloud Storage, Compute).
	gcpLegacyReasonRE = regexp.MustCompile(`^[a-zA-Z]{1,40}$`)
)

// gcpState is the gate's GCP memory: the credential file, read once, and a
// session per cloud root. stop is a failure every later GCP read of the
// session repeats: the quota or consumer project refused the reads.
type gcpState struct {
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
	s.projects, s.folders, s.lists = nil, nil, nil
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
// from the subject: a hierarchy parent, which only a walk list takes.
func (c *compiled) gcpResource(name string) bool {
	return c.Auth == GCPADC && name == "parent" && c.types[name].Type == GCPParent
}

// checkGCPOp holds a GCP op to the shape the binding admits: a GET of a
// declared Google Cloud host, with typed project, organization and parent
// parameters, a project or organization subject, the cursor as its only
// other parameter, and a list kind the walk reads (docs/spec/gcp-collector.md,
// "Boundary", "Reads and projections"). Anything reaching provider gcp goes
// through it.
func (c *compiled) checkGCPOp() error {
	gcpParam := slices.ContainsFunc(c.Params, func(p Param) bool {
		return p.Type == GCPProject || p.Type == GCPOrganization || p.Type == GCPParent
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
	if c.Provider != "gcp" || c.Method != GET || c.Class != Read || c.Level != Observe || c.Surface != WorkspaceBaseline ||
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
		case Cursor:
			want = "page_token"
		default:
			return errors.New("a GCP read takes only project, organization, parent and page_token parameters")
		}
		if name != want || p.Optional != (p.Type == Cursor) {
			return errors.New("a GCP read's parameters are project, organization, parent and an optional page_token")
		}
	}
	switch c.Subject {
	case gcpPrefix + "{project}":
		if c.types["project"].Type != GCPProject || c.types["organization"].Type != 0 || c.types["parent"].Type != 0 {
			return errors.New("a GCP project read names its project and nothing else")
		}
	case gcpPrefix + gcpOrgPrefix + "{organization}":
		if c.types["organization"].Type != GCPOrganization || c.types["project"].Type != 0 {
			return errors.New("a GCP organization read names its organization")
		}
	default:
		return errors.New("a GCP read's subject is its project or its organization")
	}
	for key, values := range u.Query() {
		if len(values) != 1 {
			return errors.New("duplicate GCP query selector")
		}
		switch {
		case key == "parent" && values[0] == "{parent}":
		case key == "pageToken" && values[0] == "{page_token}":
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
	if c.List == nil {
		if parent || cursor {
			return errors.New("only a GCP list takes a parent or a cursor")
		}
		return nil
	}
	l := c.List
	if strings.Contains(l.Items, ".") || l.Items == "$" || l.Next == nil || l.Next.Param != "page_token" || l.Next.Field != "nextPageToken" || l.MaxPages < 1 || l.MaxPages > 10 || l.Envelope != "" {
		return errors.New("a GCP list pages by pageToken, at most 10 pages, from a top-level item array")
	}
	if !parent {
		// Lists of a project's resources arrive with later steps; until
		// then every GCP list is a walk of the hierarchy.
		return errors.New("a GCP list in this build is a hierarchy walk, which takes a parent")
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
	if l.UserRef != "" || l.SelfRef != "" || l.Tree != nil || l.Assignment != nil || l.Children != "" || l.Names != "" {
		return errors.New("a GCP walk declares no other structure")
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
	// No x-goog-user-project header is sent: it is sent only for
	// assets.<cloud root>.quota_project, which arrives in step 5; the
	// credential file's quota_project_id is never used
	// (docs/spec/gcp-collector.md, "Credentials").
	p.cred = s.credential
	return nil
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
	project, named := p.b.params["project"]
	if !named {
		return nil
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
// and state, each active folder, and whether the list ended whole. Items
// that do not name themselves and their parent as asked make the page
// unrecognized, and the list is not done.
func (g *Gate) gcpWalked(r Request, a admitted, kept []any, pop *Population) bool {
	op := a.b.op
	s := g.gcp[r.Asset]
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
		"gcp.root_project":      "resourcemanager.projects.get",
		"gcp.root_organization": "resourcemanager.organizations.get",
		"gcp.projects":          "resourcemanager.projects.list",
		"gcp.folders":           "resourcemanager.folders.list",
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
