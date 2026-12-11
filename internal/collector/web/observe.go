package web

import (
	"cmp"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/b87/scheck/internal/engagement/gate"
)

// What the collector observed of a web asset's reads, in fields an agent or
// a later run reads without interpreting prose (docs/spec/report.md,
// "Web observations"; docs/web-agent-support-plan.md, W1). It is a
// projection of evidence already held: it reads no body, header value or
// excerpt into the output, sends nothing, and claims nothing the reads did
// not show. Every field is allowlisted here.

// ObservationsVersion versions the not-assessed list and the observation
// vocabularies below: a change to either is a change to it.
const ObservationsVersion = "2026-12-11.1"

// NotAssessed are what no static read of an entry point assesses, on every
// web asset whatever was read.
var NotAssessed = []string{
	"javascript_not_executed",
	"external_scripts_not_read",
	"authenticated_flow_not_tested",
	"authorization_not_assessed",
}

// The observation vocabularies: reachability, decided from the gate's
// decision first; the authentication challenge seen in a response; and the
// one authorization value.
const (
	ReachResponded       = "responded"
	ReachBlocked         = "blocked"
	ReachCertUnverified  = "certificate_unverified"
	ReachFailed          = "failed"
	ReachNotSent         = "not_sent"
	ChallengeHTTP401     = "http_401"
	ChallengeLogin       = "login_redirect"
	ChallengeNotObserved = "not_observed"
	ChallengeUnknown     = "unknown"
	ChallengeNotApplic   = "not_applicable"
	// AuthorizationNotAssessed is the only value: no read here assesses
	// who may see what.
	AuthorizationNotAssessed = "not_assessed"
)

// Observations are one web asset's observed reads.
type Observations struct {
	Sites       []ObservedSite
	NotAssessed []string
}

// ObservedSite is one read name. Declared and FirstParty say whether it is
// the company's own on the operator's word or on evidence; a name with
// neither was read but is not established as a target.
type ObservedSite struct {
	Name         string
	Declared     bool
	FirstParty   bool
	Observations []Observation
}

// Observation is one request's result. Request joins it to the asset's
// trace, which holds the gate's decision.
type Observation struct {
	Request    string
	URL        string
	RedirectOf string
	// CollectedAt is when the site answered, which a reused success keeps
	// from an earlier session; zero when nothing answered.
	CollectedAt time.Time
	// Reason is the gate's coverage reason for the read, "" for a read
	// that was sent and answered.
	Reason                  string
	Status                  int
	Reachability            string
	BlockedVendor           string
	AuthenticationChallenge string
	AuthorizationAssessment string
	Truncated               bool
	// Redactions count what policy hid in the response, by kind (the
	// value's class, else its rule): never the value.
	Redactions []RedactionCount
}

// RedactionCount is how many values of one kind policy hid.
type RedactionCount struct {
	Kind  string
	Count int
}

// Observe projects one web asset's evidence. It reads only what it is
// handed.
func Observe(ev Evidence) Observations {
	out := Observations{Sites: []ObservedSite{}, NotAssessed: slices.Clone(NotAssessed)}
	for _, s := range ev.Sites {
		os := ObservedSite{Name: s.Name, Declared: s.Declared, Observations: []Observation{}}
		for _, p := range allPages(s) {
			os.FirstParty = os.FirstParty || p.FirstParty
			os.Observations = append(os.Observations, observe(p))
		}
		slices.SortFunc(os.Observations, func(a, b Observation) int {
			return cmp.Or(cmp.Compare(a.URL, b.URL), cmp.Compare(a.Request, b.Request))
		})
		out.Sites = append(out.Sites, os)
	}
	slices.SortFunc(out.Sites, func(a, b ObservedSite) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

func observe(p Page) Observation {
	o := Observation{Request: p.RequestID, URL: p.URL, RedirectOf: p.RedirectOf, Status: p.Status,
		Reason: cmp.Or(p.Reason, gate.ReasonOf(p.Decision)), Truncated: p.Truncated, Reachability: reachability(p),
		AuthenticationChallenge: ChallengeNotApplic, AuthorizationAssessment: AuthorizationNotAssessed, Redactions: []RedactionCount{}}
	// A time says something answered: a failure or a refusal that kept no
	// answer has none, whatever the gate stamped on it.
	if answered(o.Reachability) && !p.CollectedAt.IsZero() {
		o.CollectedAt = p.CollectedAt.UTC()
	}
	if o.Reachability == ReachBlocked {
		o.BlockedVendor = blocked(p)
	}
	if o.Reachability == ReachResponded {
		o.AuthenticationChallenge = challenge(p)
	}
	counts := map[string]int{}
	for _, h := range p.Redactions {
		counts[h.Kind()]++
	}
	for _, k := range slices.Sorted(maps.Keys(counts)) {
		o.Redactions = append(o.Redactions, RedactionCount{Kind: k, Count: counts[k]})
	}
	return o
}

func answered(reach string) bool {
	return reach == ReachResponded || reach == ReachBlocked || reach == ReachCertUnverified
}

// reachability says whether, and how, the site answered. An HTTP answer is
// read as one whatever the gate decided after it: a 503 whose Retry-After
// ran past the deadline ends refused:deadline but the site answered. Then
// a firewall vendor's challenge page, or an https answer whose certificate
// did not verify, is not the application responding. Without an HTTP
// answer, a read the gate never sent (no send line: a refusal, or a halt
// such as a redirect hop off the entry points) is not_sent, whatever its
// decision's prefix; of the reads it sent, a certificate the gate saw and
// refused (unavailable:tls_invalid) is certificate_unverified and any other
// failed.
func reachability(p Page) string {
	succeeded := p.Decision == gate.DecisionSent || p.Decision == gate.DecisionReused
	switch {
	case p.Status != 0 || succeeded:
		if blocked(p) != "" {
			return ReachBlocked
		}
		if strings.HasPrefix(p.URL, "https:") && (p.TLS == nil || !p.TLS.Verified) {
			return ReachCertUnverified
		}
		if p.Status == 0 {
			return ReachFailed
		}
		return ReachResponded
	case !p.Sent:
		// The gate stopped it before sending, whatever the decision's
		// prefix: unavailable:redirect_not_entry_point is a halt, not a
		// site that failed to answer.
		return ReachNotSent
	case p.Decision == "unavailable:tls_invalid" && p.TLS != nil:
		return ReachCertUnverified
	}
	return ReachFailed
}

// challenge reads only what the restricted-reachability rule already
// recognizes: a 401, or a redirect to a recognized sign-in destination
// (LoginRedirectVersion). A page served without one is not_observed, never
// "no authentication"; anything else is unknown.
func challenge(p Page) string {
	switch {
	case p.Status == 401:
		return ChallengeHTTP401
	case p.Status >= 300 && p.Status < 400 && loginRedirect(p):
		return ChallengeLogin
	case p.Status >= 200 && p.Status < 300:
		return ChallengeNotObserved
	}
	return ChallengeUnknown
}
