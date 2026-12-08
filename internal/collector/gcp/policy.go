package gcp

import (
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/b87/scheck/internal/engagement/gate"
)

// PolicyRead is one level's IAM policy as Check read it: typed, so a rule
// reads bindings, members and conditions and never the provider's shape
// (docs/spec/gcp-collector.md, "Reads and projections").
type PolicyRead struct {
	// Level is the level read: gcp:<project>, gcp:folders/<n> or
	// gcp:organizations/<n>.
	Level        string        `json:"level"`
	Read         Read          `json:"read"`
	Bindings     []IAMBinding  `json:"bindings,omitempty"`
	AuditConfigs []AuditConfig `json:"audit_configs,omitempty"`
	// Whole says the read answered 200, untruncated and unredacted, and
	// every binding was recognized and every member legible: only then may
	// a rule disprove on it. A policy that is not whole may still fire on
	// what was legible. A member of a kind scheck does not recognise (a
	// federated principal:// or principalSet://) leaves it whole: the
	// public and service account rules judge exact member forms an allow
	// policy writes one way (unconfirmed, to verify in the live test), and
	// the people rules look for such a member themselves
	// (levels.peopleGaps).
	Whole bool `json:"whole"`
}

// IAMBinding is one role binding.
type IAMBinding struct {
	Role    string   `json:"role"`
	Members []string `json:"members"`
	// Condition is the condition's expression, nil when the binding is
	// unconditional.
	Condition *string `json:"condition,omitempty"`
}

// AuditConfig is one service's audit configuration, read for the audit
// rules of a later step.
type AuditConfig struct {
	Service string           `json:"service"`
	Logs    []AuditLogConfig `json:"logs,omitempty"`
}

// AuditLogConfig is one log type and its exempted members.
type AuditLogConfig struct {
	LogType  string   `json:"log_type"`
	Exempted []string `json:"exempted,omitempty"`
}

// Usable says a read answered 200 whole: sent or reused, not truncated,
// nothing redacted, no reason.
func (r Read) Usable() bool {
	return (r.Decision == "sent" || r.Decision == "reused") && r.Status == 200 && r.Reason == "" && !r.Truncated && len(r.Redactions) == 0
}

// answered says a read returned a 200 body at all, whole or not.
func (r Read) answered() bool {
	return (r.Decision == "sent" || r.Decision == "reused") && r.Status == 200 && r.Reason == ""
}

// readPolicy types a policy read. An absent bindings or auditConfigs array
// is empty, as Google leaves an empty list out of every list it answers
// (docs/spec/gcp-collector.md, "Reads and projections"); a value of
// another shape leaves the policy not whole.
func readPolicy(level string, read Read, res gate.Result) PolicyRead {
	p := PolicyRead{Level: level, Read: read}
	if !read.answered() || res.Response == nil {
		return p
	}
	var doc map[string]any
	if json.Unmarshal(res.Response.Body, &doc) != nil {
		return p
	}
	whole := read.Usable()
	bindings, ok := array(doc, "bindings")
	whole = whole && ok
	for _, raw := range bindings {
		b, ok := raw.(map[string]any)
		if !ok {
			whole = false
			continue
		}
		role, ok := b["role"].(string)
		if !ok || role == "" || strings.Contains(role, "[REDACTED:") {
			whole = false
			continue
		}
		members, ok := array(b, "members")
		whole = whole && ok
		ib := IAMBinding{Role: role, Members: []string{}}
		for _, m := range members {
			s, ok := m.(string)
			if !ok || s == "" {
				whole = false
				continue
			}
			ib.Members = append(ib.Members, s)
		}
		if c, present := b["condition"]; present {
			expr := ""
			if obj, ok := c.(map[string]any); ok {
				expr, _ = obj["expression"].(string)
			}
			// A condition whose expression is missing, redacted or of
			// another shape is kept as written, and never interpreted.
			ib.Condition = &expr
		}
		p.Bindings = append(p.Bindings, ib)
	}
	configs, ok := array(doc, "auditConfigs")
	whole = whole && ok
	for _, raw := range configs {
		c, ok := raw.(map[string]any)
		if !ok {
			whole = false
			continue
		}
		service, _ := c["service"].(string)
		ac := AuditConfig{Service: service}
		logs, ok := array(c, "auditLogConfigs")
		whole = whole && ok && service != ""
		for _, l := range logs {
			lc, ok := l.(map[string]any)
			if !ok {
				whole = false
				continue
			}
			t, _ := lc["logType"].(string)
			alc := AuditLogConfig{LogType: t}
			exempted, ok := array(lc, "exemptedMembers")
			whole = whole && ok
			for _, m := range exempted {
				if s, ok := m.(string); ok {
					alc.Exempted = append(alc.Exempted, s)
				}
			}
			ac.Logs = append(ac.Logs, alc)
		}
		p.AuditConfigs = append(p.AuditConfigs, ac)
	}
	p.Whole = whole
	return p
}

// array is an object's array field: absent is empty; ok is false for null
// or another shape.
func array(obj map[string]any, key string) ([]any, bool) {
	v, present := obj[key]
	if !present {
		return nil, true
	}
	a, ok := v.([]any)
	return a, ok
}

// Member kinds as Google writes their prefix.
const (
	memberUser           = "user"
	memberGroup          = "group"
	memberDomain         = "domain"
	memberServiceAccount = "serviceAccount"
	memberDeleted        = "deleted"
	memberPublic         = "public"
	memberOther          = "other"
)

// member is one binding member, read: its kind and lowercased address.
// allUsers and allAuthenticatedUsers are public.
type member struct {
	kind, address, written string
}

// key is the member as a subject writes it: the type prefix as Google
// writes it, the address lowercased.
func (m member) key() string {
	switch m.kind {
	case memberPublic, memberOther, memberDeleted:
		return m.written
	}
	return m.kind + ":" + m.address
}

func readMember(s string) member {
	if s == "allUsers" || s == "allAuthenticatedUsers" {
		return member{kind: memberPublic, address: s, written: s}
	}
	if strings.Contains(s, "[REDACTED:") {
		return member{kind: memberOther, written: s}
	}
	kind, rest, ok := strings.Cut(s, ":")
	if !ok {
		return member{kind: memberOther, written: s}
	}
	switch kind {
	case memberUser, memberGroup, memberDomain, memberServiceAccount:
		if rest == "" {
			return member{kind: memberOther, written: s}
		}
		return member{kind: kind, address: strings.ToLower(rest), written: s}
	case memberDeleted:
		// deleted:user:<address>?uid=<n>: a binding to an account that no
		// longer exists (docs/spec/gcp-collector.md, "Attribution").
		return member{kind: memberDeleted, address: strings.ToLower(rest), written: s}
	}
	return member{kind: memberOther, written: s}
}

// unrecognized says a member is of a kind scheck does not recognise: a
// federated principal:// or principalSet:// identity, or any other prefix.
// A redaction marker is not one: a redacted member leaves the policy not
// whole already.
func unrecognized(s string) bool {
	return readMember(s).kind == memberOther && !strings.Contains(s, "[REDACTED:")
}

// publicWords is a public member as the excerpt names it.
func publicWords(m string) string {
	if m == "allAuthenticatedUsers" {
		return "allAuthenticatedUsers (anyone with any Google account, not only your users)"
	}
	return "allUsers (anyone on the internet, without signing in)"
}

// Activity is whether a binding holds at the policy read's collection time.
type activity int

const (
	activeNow activity = iota
	expired
	uninterpreted
	unknownTime
)

// expiryRE is the one condition scheck interprets: a pure expiry,
// request.time < timestamp("<RFC 3339>") (docs/spec/gcp-collector.md,
// "Shared rules").
var expiryRE = regexp.MustCompile(`^\s*request\.time\s*<\s*timestamp\(\s*"([^"]+)"\s*\)\s*$`)

// active judges a binding's condition at the collection time of the policy
// read that carried it (docs/spec/engagement.md, "Time"); until is the
// expiry when there is one.
func active(b IAMBinding, at time.Time) (activity, time.Time) {
	if b.Condition == nil {
		return activeNow, time.Time{}
	}
	m := expiryRE.FindStringSubmatch(*b.Condition)
	if m == nil {
		return uninterpreted, time.Time{}
	}
	until, err := time.Parse(time.RFC3339, m[1])
	if err != nil {
		return uninterpreted, time.Time{}
	}
	if at.IsZero() {
		return unknownTime, until
	}
	if at.Before(until) {
		return activeNow, until
	}
	return expired, until
}
