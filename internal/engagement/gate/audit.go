package gate

import (
	"time"
)

// Entry is one gate line in the run's audit log (docs/spec/scope.md,
// "Audit"). A request has a send line written before it is dialled and a
// result line after, keyed by request_id; a refusal has one line; every DNS
// query has its own. Every value is redacted or typed before it is set.
type Entry struct {
	Counts    map[string]int    `json:"counts,omitempty"`
	Vantage   string            `json:"vantage"`
	Time      time.Time         `json:"time"`
	Event     string            `json:"event"` // send | result | refused | reused | dns | dns_answer
	RequestID string            `json:"request_id"`
	Stage     string            `json:"stage,omitempty"`
	Asset     string            `json:"asset,omitempty"`
	Op        string            `json:"op"`
	Params    map[string]string `json:"params,omitempty"`
	Method    string            `json:"method,omitempty"`
	URL       string            `json:"url,omitempty"`
	DestIP    string            `json:"dest_ip,omitempty"`
	Port      int               `json:"port,omitempty"`
	TLS       string            `json:"tls,omitempty"`
	Level     string            `json:"level,omitempty"`
	Principal string            `json:"principal,omitempty"`
	// Window is the index of the authorization window a probe was
	// admitted in.
	Window *int `json:"window,omitempty"`
	// MailboxAuthorization is the approval a mailbox sign-in was admitted
	// under, or the reason it was refused. It names who approved and the
	// expiry, never a staff address
	// (docs/spec/workspace-collector.md, "Mailbox authorization").
	MailboxAuthorization *MailboxAuth `json:"mailbox_authorization,omitempty"`
	// QuotaProject is the project a GCP read was charged to, from the
	// engagement file's quota_project: a scope decision the audit records
	// (docs/spec/gcp-collector.md, "Credentials").
	QuotaProject string   `json:"quota_project,omitempty"`
	Source       string   `json:"source,omitempty"`
	Decision     string   `json:"decision"`
	Detail       string   `json:"detail,omitempty"`
	Status       int      `json:"status,omitempty"`
	Attempt      int      `json:"attempt,omitempty"`
	RetryOf      string   `json:"retry_of,omitempty"`
	RedirectOf   string   `json:"redirect_of,omitempty"`
	NextOf       string   `json:"next_of,omitempty"`
	Page         int      `json:"page,omitempty"`
	BytesIn      int64    `json:"bytes_in,omitempty"`
	Stored       int      `json:"bytes_stored,omitempty"`
	OutputHash   string   `json:"output_sha256,omitempty"`
	Redactions   int      `json:"redactions,omitempty"`
	Truncated    bool     `json:"truncated,omitempty"`
	Dropped      []Drop   `json:"dropped,omitempty"`
	Headers      int      `json:"headers_dropped,omitempty"`
	Answers      []string `json:"answers,omitempty"`
	DurationMS   int64    `json:"duration_ms,omitempty"`
}

// record writes an entry; a send line that cannot be written stops the
// send (send.go), and any other failure is the run's to report. Every
// string a target or the engagement could have put in it is redacted here,
// once, as the runner redacts params and argv before its audit line: a
// discovered name can match redact_extra.
func (g *Gate) record(e Entry) error {
	e.Vantage = g.vantage
	if e.Time.IsZero() {
		e.Time = g.now().UTC()
	}
	red := func(v string) string { out, _ := g.redactor.RedactString(v); return out }
	if e.Params != nil {
		params := make(map[string]string, len(e.Params))
		for k, v := range e.Params {
			params[k] = red(v)
		}
		e.Params = params
	}
	// DestIP too: the resolver's address, or one dialled, which the gate
	// refuses when redact_extra matches it.
	e.URL, e.Detail, e.DestIP = red(e.URL), red(e.Detail), red(e.DestIP)
	if e.MailboxAuthorization != nil {
		a := *e.MailboxAuthorization
		a.Asset, a.By, a.Date, a.Expires = red(a.Asset), red(a.By), red(a.Date), red(a.Expires)
		e.MailboxAuthorization = &a
	}
	// Answers are not: each is built from parts already redacted one by
	// one (auditAnswer), and a second pass would redact their markers again.
	if e.Event == "result" || e.Event == "dns_answer" || e.Event == "mirror" {
		g.observe(e.RequestID, e.Time, g.vantage)
	}
	err := g.audit.Record(e)
	if err == nil {
		g.mu.Lock()
		g.entries = append(g.entries, e)
		g.mu.Unlock()
	}
	return err
}
