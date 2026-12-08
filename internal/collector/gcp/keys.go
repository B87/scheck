package gcp

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/b87/scheck/internal/engagement/gate"
	"github.com/b87/scheck/internal/finding"
)

// IDSAKeyUserManaged is the long-lived key rule (docs/spec/gcp-collector.md,
// "Service account keys").
const IDSAKeyUserManaged = "gcp.sa_key_user_managed"

func init() {
	finding.Register(finding.Def{ID: IDSAKeyUserManaged, Title: "A service account has a long-lived key", Category: "accounts",
		Area: finding.AreaCloud, Exposure: finding.NotExposure, Subject: "service_account", Judges: "long-lived service account keys",
		BaseSeverity: finding.SevMedium,
		Attributes: []finding.AttributeRaise{{Name: "privileged_account", Delta: +1,
			Why: "This account holds a role that gives control of the project or its credentials, so this ranks one step higher."}},
		Impact:      "Whoever has a copy of this key file can act as the service account from anywhere, with no password and no second step, until the key is deleted. Key files end up on laptops, in CI settings and in chat, and nothing in Google Cloud tells you where the copies are.",
		Remediation: finding.Remediation{Summary: "Delete keys nobody uses. For workloads on Google Cloud, use the attached service account. For GitHub Actions, use workload identity federation. Where a key is unavoidable, keep it in one secret store and rotate it at least every 90 days. Google Cloud can show when each key was last used."}})
}

// KeyList is one account's user-managed keys, as read.
type KeyList struct {
	Email string `json:"email"`
	Read  Read   `json:"read"`
	Keys  []Key  `json:"keys,omitempty"`
	// Whole says every key was recognized on a read that answered whole.
	Whole bool `json:"whole"`
}

// Key is one key. Disabled is false when Google left it out (absentMeans,
// "Recognized absence"), nil when it was there but not a boolean, which is
// not recognized.
type Key struct {
	ID          string `json:"id"`
	Type        string `json:"key_type"`
	Origin      string `json:"key_origin,omitempty"`
	ValidAfter  string `json:"valid_after,omitempty"`
	ValidBefore string `json:"valid_before,omitempty"`
	Disabled    *bool  `json:"disabled,omitempty"`
}

func readKeys(email string, read Read, res gate.Result) KeyList {
	kl := KeyList{Email: email, Read: read}
	if !read.answered() || res.Response == nil {
		return kl
	}
	var items []map[string]any
	if json.Unmarshal(res.Response.Body, &items) != nil {
		return kl
	}
	whole := read.Usable() && res.Response.Population != nil && len(res.Response.Population.Incomplete) == 0 && len(res.Response.Population.Dropped) == 0
	for _, it := range items {
		name, _ := it["name"].(string)
		_, id, ok := strings.Cut(name, "/keys/")
		if !ok || id == "" || strings.Contains(name, "[REDACTED:") {
			whole = false
			continue
		}
		k := Key{ID: id}
		k.Type, _ = it["keyType"].(string)
		k.Origin, _ = it["keyOrigin"].(string)
		k.ValidAfter, _ = it["validAfterTime"].(string)
		k.ValidBefore, _ = it["validBeforeTime"].(string)
		if d, ok := it["disabled"].(bool); ok {
			k.Disabled = &d
		} else if _, present := it["disabled"]; present {
			whole = false
		} else if absentMeans["key.disabled"] {
			f := false
			k.Disabled = &f
		}
		kl.Keys = append(kl.Keys, k)
	}
	kl.Whole = whole
	return kl
}

// keyClockSkew is how far a key's creation may lie after the read that
// returned it before its times are read as malformed.
const keyClockSkew = 5 * time.Minute

// keyJudgments are gcp.sa_key_user_managed's verdicts: one per listed
// account of each project read, its subject the account, never the key
// (docs/spec/gcp-collector.md, "Service account keys").
func keyJudgments(e Evidence, asset string, c Context, lv levels) []finding.Judgment {
	var out []finding.Judgment
	if e.Check == nil {
		return out
	}
	for _, p := range e.Check.Projects {
		if !p.Accounts.Complete {
			// A list that failed or was cut: the accounts it did not show
			// are unknown, never "no key".
			reason := reasonEvidence
			if n := len(p.Accounts.Reads); n > 0 && !p.Accounts.Reads[n-1].answered() {
				reason = readReason(p.Accounts.Reads[n-1])
			} else if n == 0 {
				reason = cutReason(e.Check.Cut)
			}
			out = append(out, finding.Judgment{ID: IDSAKeyUserManaged, Asset: c.owner(p.ID, asset),
				Subject: finding.Subject{Kind: "service_account", Key: "gcp:" + p.ID + "/serviceAccounts", Label: "service accounts of " + p.ID},
				Verdict: abstained, Reason: reason, Reads: requestIDs(p.Accounts.Reads), NotChecked: []string{"The service account list of " + p.ID + " was not read whole."}})
		}
		for _, a := range p.Accounts.Items {
			subject := finding.Subject{Kind: "service_account", Key: "gcp:" + p.ID + "/serviceAccounts/" + a.Email, Label: a.Email + " in " + p.ID}
			j := finding.Judgment{ID: IDSAKeyUserManaged, Asset: c.owner(p.ID, asset), Subject: subject, Verdict: abstained, Reason: reasonEvidence}
			i := slices.IndexFunc(p.Keys, func(k KeyList) bool { return k.Email == a.Email })
			switch {
			case a.Disabled != nil && *a.Disabled:
				j.Verdict, j.Reason, j.Excerpt = disproved, "", a.Email+" is disabled, so its keys cannot be used."
				j.Reads = requestIDs(p.Accounts.Reads)
			case i < 0:
				j.Reads = requestIDs(p.Accounts.Reads)
				j.Reason = cutReason(e.Check.Cut)
				j.NotChecked = []string{"This account's keys were not read."}
			default:
				decideKeys(&j, p.Keys[i], a, c)
				if j.Verdict == fired && lv.privileged(a.Email) != "" {
					j.Attributes = []finding.Attribute{{Name: "privileged_account", Ref: finding.Ref{Excerpt: lv.privileged(a.Email)}}}
				}
			}
			out = append(out, j)
		}
	}
	return out
}

// decideKeys decides one account over its key read, judged at that read's
// collection time (docs/spec/engagement.md, "Time").
func decideKeys(j *finding.Judgment, kl KeyList, a ServiceAccount, c Context) {
	j.Reads = append(j.Reads, kl.Read.RequestID)
	if !kl.Read.answered() {
		j.Reason = readReason(kl.Read)
		return
	}
	at := kl.Read.CollectedAt
	if at.IsZero() {
		j.Reason = finding.ReasonNoCollectionTime
		return
	}
	read := finding.ReadDate(at, c.zone())
	type usable struct {
		key     Key
		created time.Time
	}
	var live []usable
	malformed := !kl.Whole
	for _, k := range kl.Keys {
		before, errB := parseKeyTime(k.ValidBefore)
		after, errA := parseKeyTime(k.ValidAfter)
		switch {
		case k.Type != "USER_MANAGED" || errA != nil || errB != nil || after.IsZero() || after.After(at.Add(keyClockSkew)):
			// An unfamiliar type or malformed times: never "no key".
			malformed = true
		case k.Disabled != nil && *k.Disabled:
		case !before.IsZero() && !at.Before(before):
			// Expired at the key read.
		case k.Disabled == nil:
			// disabled was there but not a boolean: not recognized.
			malformed = true
		default:
			live = append(live, usable{key: k, created: after})
		}
	}
	accountUnknown := a.Disabled == nil
	if len(live) > 0 && !accountUnknown {
		slices.SortFunc(live, func(x, y usable) int { return x.created.Compare(y.created) })
		var parts []string
		for _, u := range live {
			days := int(at.Sub(u.created).Hours() / 24)
			parts = append(parts, fmt.Sprintf("key %s, created %s, %s days before the key read of %s", u.key.ID, finding.ReadDate(u.created, c.zone()), groupThousands(days), read))
		}
		j.Verdict, j.Reason = fired, ""
		j.Excerpt = a.Email + " has " + plural(len(live), "usable user-managed key") + ": " + strings.Join(parts, "; ") + "."
		return
	}
	switch {
	case accountUnknown && len(live) > 0:
		// The account's disabled was there but not a boolean.
		j.Reason = reasonEvidence
		j.NotChecked = []string{"Whether the account is disabled was not recognized."}
	case malformed:
		j.Reason = reasonEvidence
		j.NotChecked = []string{"A key's type, times or disabled flag were not recognized."}
	default:
		j.Verdict, j.Reason = disproved, ""
		j.Excerpt = a.Email + ": no usable user-managed key in the key read of " + read + "."
	}
}

// parseKeyTime reads a key's RFC 3339 time; empty is zero (no expiry, or
// no creation time given, which a caller treats as malformed).
func parseKeyTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	return time.Parse(time.RFC3339, s)
}

func groupThousands(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
