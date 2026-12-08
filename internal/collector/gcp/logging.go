package gcp

import (
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/b87/scheck/internal/finding"
)

// The audit log rules (docs/spec/gcp-collector.md, "Audit logs"): the
// exemptions in the policies read, the log sinks and exclusions that drop
// Data Access logs, and the Data Access logs a project with data has off.
// Admin Activity logs go to _Required and cannot be excluded: no wording
// here says they are not logged.

const (
	IDAuditExemptedMember = "gcp.audit_exempted_member"
	IDAuditLogsExcluded   = "gcp.audit_logs_excluded"
	IDDataAccessLogsOff   = "gcp.data_access_logs_off"

	// reasonFilter is a sink or exclusion filter scheck cannot read as
	// keeping or dropping Data Access audit logs.
	reasonFilter = "unavailable:filter_not_recognized"

	dataAccessLog = "cloudaudit.googleapis.com/data_access"
)

func init() {
	def := func(id, title string, sev finding.Severity, subject finding.SubjectKind, judges, impact, fix string) finding.Def {
		return finding.Def{ID: id, Title: title, Category: "logging", Area: finding.AreaLogging, Exposure: finding.NotExposure, Subject: subject,
			Judges: judges, BaseSeverity: sev, Impact: impact, Remediation: finding.Remediation{Summary: fix}}
	}
	for _, d := range []finding.Def{
		def(IDAuditExemptedMember, "Someone's activity is exempted from audit logs", finding.SevMedium, "audit_exemption", "members exempted from audit logs",
			"What this member does with data in the service named is not written to the audit logs, so after an incident you cannot tell what it read or changed.",
			"Remove the exemption unless it is a service account you exempted to reduce log volume; then accept it by name."),
		def(IDAuditLogsExcluded, "Audit logs are dropped before they are stored", finding.SevMedium, "log_route", "audit logs dropped before they are stored",
			"Audit log entries this exclusion matches are discarded before they are stored, so after an incident you cannot tell who read or changed the data they would have recorded.",
			"Remove the exclusion, or narrow its filter so that it no longer matches audit logs, for example by adding `AND NOT LOG_ID(\"cloudaudit.googleapis.com/data_access\")`. "+
				"If it was added to cut cost, send those logs to a cheaper log bucket or to Cloud Storage with a sink instead of discarding them. If the `_Default` sink is disabled, enable it."),
		def(IDDataAccessLogsOff, "Reads of your stored data are not logged", finding.SevLow, "cloud_level", "Data Access audit logs for buckets and databases",
			"Nothing records who reads the files in your buckets, so after a leak you cannot tell what was taken or by whom. For Cloud SQL these logs cover requests made through Google Cloud; queries inside the database are logged only by the database's own audit settings.",
			"Turn on Data Access audit logs (data read) for Cloud Storage and Cloud SQL in the projects that hold customer data, so that after a leak you can tell what was read. It costs log volume; limit it to those services."),
	} {
		finding.Register(d)
	}
}

// LogFiltersVersion versions what the filter reader recognizes: the
// _Default sink's documented filter, the atoms it reads and the resource
// types it treats as never carrying audit logs (none yet: each needs
// verifying against Google's documents first). .2: a logName equality is
// read only when it names a log of the project judged.
const LogFiltersVersion = "gcp-log-filters:2026-12-08.2"

// defaultSinkExcludes are the log ids Google's documented _Default sink
// filter excludes, each as NOT LOG_ID("<id>") ANDed together: what the
// _Required sink holds (docs/spec/gcp-collector.md, reference 19).
var defaultSinkExcludes = []string{
	"cloudaudit.googleapis.com/activity", "externalaudit.googleapis.com/activity",
	"cloudaudit.googleapis.com/system_event", "externalaudit.googleapis.com/system_event",
	"cloudaudit.googleapis.com/access_transparency", "externalaudit.googleapis.com/access_transparency",
}

// neverAuditTypes are resource types verified never to carry audit logs.
// Empty: none is verified, so a resource.type exclusion is not recognized
// as sparing audit logs.
var neverAuditTypes = []string{}

// dataServices are the audit configuration services for the data the
// project holds: Cloud Storage for buckets, Cloud SQL for databases
// (unconfirmed: to verify in the live test).
const (
	serviceStorage = "storage.googleapis.com"
	serviceSQL     = "cloudsql.googleapis.com"
)

// Sink is one log sink, as read.
type Sink struct {
	Name     string `json:"name"`
	Disabled *bool  `json:"disabled,omitempty"`
	// Filter is the sink's filter as kept (redacted where a rule matched);
	// HasFilter says it was present.
	Filter     string      `json:"filter,omitempty"`
	HasFilter  bool        `json:"has_filter"`
	Exclusions []Exclusion `json:"exclusions,omitempty"`
	// Unrecognized says a field was of a shape scheck does not read.
	Unrecognized bool `json:"unrecognized,omitempty"`
}

// Exclusion is one log exclusion, on a sink or at project level.
type Exclusion struct {
	Name         string `json:"name"`
	Filter       string `json:"filter,omitempty"`
	Disabled     *bool  `json:"disabled,omitempty"`
	Unrecognized bool   `json:"unrecognized,omitempty"`
}

func decodeExclusion(it map[string]any) (Exclusion, bool) {
	n, ok := name(it)
	if !ok {
		return Exclusion{}, false
	}
	x := Exclusion{Name: n}
	f, isString := it["filter"].(string)
	x.Filter = f
	x.Unrecognized = !isString || f == ""
	if _, present := it["disabled"]; present {
		x.Disabled = boolean(it, "disabled")
		x.Unrecognized = x.Unrecognized || x.Disabled == nil
	} else if absentMeans["exclusion.disabled"] {
		v := false
		x.Disabled = &v
	}
	return x, true
}

func decodeSink(it map[string]any) (Sink, bool) {
	n, ok := name(it)
	if !ok {
		return Sink{}, false
	}
	s := Sink{Name: n}
	if v, present := it["filter"]; present {
		f, isString := v.(string)
		s.Filter, s.HasFilter = f, true
		s.Unrecognized = !isString
	}
	if _, present := it["disabled"]; present {
		s.Disabled = boolean(it, "disabled")
		s.Unrecognized = s.Unrecognized || s.Disabled == nil
	} else if absentMeans["sink.disabled"] {
		v := false
		s.Disabled = &v
	}
	xs, ok := array(it, "exclusions")
	s.Unrecognized = s.Unrecognized || !ok
	for _, raw := range xs {
		obj, _ := raw.(map[string]any)
		x, ok := decodeExclusion(obj)
		if !ok {
			s.Unrecognized = true
			continue
		}
		s.Exclusions = append(s.Exclusions, x)
	}
	return s, true
}

// match is what a filter matches of the Data Access audit logs.
type match int

const (
	matchUnknown match = iota
	// matchNone: the filter is restricted to logs that are not audit logs.
	matchNone
	// matchData: the filter matches Data Access audit logs, all or some.
	matchData
)

// atomRE are the atoms the reader recognizes; anything else (an OR, a
// parenthesis, a NOT in an exclusion, implicit AND, another function) is
// not recognized (docs/spec/gcp-collector.md, "Audit logs").
var (
	logIDRE    = regexp.MustCompile(`^LOG_ID\("([^"]+)"\)$`)
	notLogIDRE = regexp.MustCompile(`^NOT LOG_ID\("([^"]+)"\)$`)
	logNameRE  = regexp.MustCompile(`^logName\s*(=|:)\s*"([^"]+)"$`)
	auditType  = regexp.MustCompile(`^protoPayload\.@type\s*=\s*"type\.googleapis\.com/google\.cloud\.audit\.AuditLog"$`)
	resTypeRE  = regexp.MustCompile(`^resource\.type\s*=\s*"([^"]+)"$`)
	neutralRE  = regexp.MustCompile(`^(severity|resource\.labels\.[a-z_]+|protoPayload\.(serviceName|methodName))\s*(=|:|<=|>=|<|>)\s*("[^"]*"|[A-Za-z0-9_]+)$`)
)

// atoms splits a filter on its top-level AND; ok is false when it holds
// anything but atoms joined by AND.
func atoms(filter string) ([]string, bool) {
	f := strings.Join(strings.Fields(filter), " ")
	if f == "" {
		return nil, true
	}
	var out []string
	depth, quoted, start := 0, false, 0
	for i := 0; i < len(f); i++ {
		switch c := f[i]; {
		case c == '"' && (i == 0 || f[i-1] != '\\'):
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')':
			depth--
		case depth == 0 && strings.HasPrefix(f[i:], " AND "):
			out = append(out, f[start:i])
			start = i + len(" AND ")
			i += len(" AND ") - 1
		}
	}
	if quoted || depth != 0 {
		return nil, false
	}
	out = append(out, f[start:])
	for _, a := range out {
		if a == "" || strings.Contains(a, " OR ") || strings.Contains(a, "[REDACTED:") {
			return nil, false
		}
	}
	return out, true
}

// logOf is a logName value's log id, decoded, when the value names a log
// of this project (projects/<project>/logs/<id>); "" for another
// project's log or another form, which the reader does not recognize.
func logOf(project, value string) string {
	id, ok := strings.CutPrefix(value, "projects/"+project+"/logs/")
	if !ok || project == "" {
		return ""
	}
	d, err := url.PathUnescape(id)
	if err != nil {
		return ""
	}
	return d
}

func auditLog(id string) bool {
	return strings.HasPrefix(id, "cloudaudit.googleapis.com/") || strings.HasPrefix(id, "externalaudit.googleapis.com/")
}

// exclusionMatch reads an exclusion's (or a kept sink's) filter in a
// project: what it matches of that project's Data Access audit logs.
func exclusionMatch(project, filter string) match {
	as, ok := atoms(filter)
	if !ok {
		return matchUnknown
	}
	if len(as) == 0 {
		// An empty filter matches every log.
		return matchData
	}
	restricts, selects := false, false
	for _, a := range as {
		switch {
		case logIDRE.MatchString(a):
			id := logIDRE.FindStringSubmatch(a)[1]
			switch {
			case id == dataAccessLog:
				selects = true
			case auditLog(id):
				return matchUnknown
			default:
				restricts = true
			}
		case logNameRE.MatchString(a):
			m := logNameRE.FindStringSubmatch(a)
			if m[1] == "=" {
				switch id := logOf(project, m[2]); {
				case id == dataAccessLog:
					selects = true
				case id == "" || auditLog(id):
					return matchUnknown
				default:
					restricts = true
				}
				continue
			}
			switch m[2] {
			case "cloudaudit.googleapis.com", "cloudaudit.googleapis.com%2Fdata_access", "cloudaudit.googleapis.com/data_access":
				selects = true
			default:
				return matchUnknown
			}
		case auditType.MatchString(a):
			selects = true
		case resTypeRE.MatchString(a):
			if slices.Contains(neverAuditTypes, resTypeRE.FindStringSubmatch(a)[1]) {
				restricts = true
			}
		case neutralRE.MatchString(a):
		default:
			return matchUnknown
		}
	}
	switch {
	case restricts:
		return matchNone
	case selects:
		return matchData
	}
	return matchUnknown
}

// defaultFilter reads the _Default sink's own filter: whether it is
// Google's documented one, one that also excludes Data Access logs (drops),
// or not recognized.
// keepsAllData says a sink's filter selects every Data Access audit log:
// empty, or only terms that name the Data Access log. A narrower filter may
// keep some and not the ones an exclusion drops, so it never disproves.
func keepsAllData(project, filter string) bool {
	as, ok := atoms(filter)
	if !ok {
		return false
	}
	for _, a := range as {
		if m := logIDRE.FindStringSubmatch(a); m != nil && m[1] == dataAccessLog {
			continue
		}
		if m := logNameRE.FindStringSubmatch(a); m != nil && m[1] == "=" && logOf(project, m[2]) == dataAccessLog {
			continue
		}
		return false
	}
	return true
}

func defaultFilter(filter string) (drops, known bool) {
	as, ok := atoms(filter)
	if !ok {
		return false, false
	}
	if len(as) == 0 {
		return false, true
	}
	var ids []string
	for _, a := range as {
		m := notLogIDRE.FindStringSubmatch(a)
		if m == nil {
			return false, false
		}
		ids = append(ids, m[1])
	}
	if slices.Contains(ids, dataAccessLog) {
		return true, true
	}
	slices.Sort(ids)
	want := slices.Sorted(slices.Values(defaultSinkExcludes))
	return false, slices.Equal(slices.Compact(ids), want)
}

func logSubject(project, rest string) finding.Subject {
	return finding.Subject{Kind: "log_route", Key: "gcp:" + project + "/" + rest, Label: rest + " in " + project}
}

// auditJudgments are the three audit log rules over what Check read.
func auditJudgments(e Evidence, asset string, c Context, lv levels) []finding.Judgment {
	out := exemptions(e, asset, c, lv)
	if e.Check == nil {
		return out
	}
	for _, p := range e.Check.Projects {
		out = append(out, exclusions(e, p, c.owner(p.ID, asset))...)
		out = append(out, dataAccess(e, p, c.owner(p.ID, asset), lv)...)
	}
	return out
}

// exemptions are gcp.audit_exempted_member: one per member, service and
// level, firing on presence, partial evidence included; and one judgment
// over the root when no exemption was found or something stopped one being
// seen.
func exemptions(e Evidence, asset string, c Context, lv levels) []finding.Judgment {
	var out []finding.Judgment
	if e.Check == nil {
		return out
	}
	for _, l := range lv.all {
		p := l.policy
		owner := asset
		if l.project != "" {
			owner = c.owner(l.project, asset)
		}
		types := map[string][]string{}
		for _, ac := range p.AuditConfigs {
			for _, lc := range ac.Logs {
				for _, s := range lc.Exempted {
					m := readMember(s)
					if strings.Contains(s, "[REDACTED:") || ac.Service == "" || strings.Contains(ac.Service, "[REDACTED:") {
						continue
					}
					k := ac.Service + "/" + m.key()
					types[k] = append(types[k], cmpOr(lc.LogType, "an unnamed log type"))
				}
			}
		}
		for _, k := range slices.Sorted(maps.Keys(types)) {
			service, who, _ := strings.Cut(k, "/")
			out = append(out, finding.Judgment{ID: IDAuditExemptedMember, Asset: owner, Verdict: fired, Reads: requestIDs([]Read{p.Read}),
				Subject: finding.Subject{Kind: "audit_exemption", Key: p.Level + "/auditConfigs/" + k, Label: who + " for " + service + " on " + p.Level},
				Excerpt: fmt.Sprintf("%s is exempted from %s audit logs for %s on %s.", who, strings.Join(types[k], " and "), service, p.Level)})
		}
	}
	gaps := slices.Clone(lv.gaps)
	if b := e.Binding; b.Organization == "" && b.Parent != "none" {
		gaps = append(gaps, gap{reasonInherited, "The audit configuration of the folder or organization above " + b.Project + " was not read."})
	}
	switch {
	case len(gaps) > 0:
		out = append(out, gapJudgment(IDAuditExemptedMember, asset, lv, gaps))
	case len(out) == 0:
		j := gapJudgment(IDAuditExemptedMember, asset, lv, nil)
		j.Verdict, j.Reason, j.Excerpt = disproved, "", "No member is exempted from audit logs in the policies of "+e.levelsRead()+"."
		out = append(out, j)
	}
	return out
}

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// candidate is one place audit logs may be dropped: its judgment so far,
// and whether it drops Data Access logs if nothing else keeps them.
type candidate struct {
	j     finding.Judgment
	drops bool
}

// exclusions are gcp.audit_logs_excluded on one project: the _Default sink
// and each exclusion on it or at project level, each its own subject; a
// drop is disproved when another enabled sink keeps the logs, and abstains
// when one may (docs/spec/gcp-collector.md, "Audit logs").
func exclusions(e Evidence, p ProjectRead, owner string) []finding.Judgment {
	var out []finding.Judgment
	sinkReads, exclReads := requestIDs(p.Sinks.Reads), requestIDs(p.Exclusions.Reads)
	if !p.Sinks.Complete {
		text := "The log sinks of " + p.ID + " were not read whole."
		if !p.Sinks.Read() {
			text = "The log sinks of " + p.ID + " were not read."
		}
		out = append(out, finding.Judgment{ID: IDAuditLogsExcluded, Asset: owner, Subject: logSubject(p.ID, "sinks"), Verdict: abstained,
			Reason: p.Sinks.Reason(e.Check.Cut), Reads: sinkReads, NotChecked: []string{text}})
	}
	if !p.Exclusions.Complete {
		text := "The log exclusions of " + p.ID + " were not read whole."
		if !p.Exclusions.Read() {
			text = "The log exclusions of " + p.ID + " were not read."
		}
		out = append(out, finding.Judgment{ID: IDAuditLogsExcluded, Asset: owner, Subject: logSubject(p.ID, "exclusions"), Verdict: abstained,
			Reason: p.Exclusions.Reason(e.Check.Cut), Reads: exclReads, NotChecked: []string{text}})
	}
	var cands []candidate
	mk := func(subject finding.Subject, reads []string) finding.Judgment {
		return finding.Judgment{ID: IDAuditLogsExcluded, Asset: owner, Subject: subject, Verdict: abstained, Reason: reasonEvidence, Reads: reads}
	}
	onDefault := map[string]bool{}
	var keepers []Sink
	for _, s := range p.Sinks.Items {
		switch s.Name {
		case "_Required":
			// It holds Admin Activity, System Event and Access Transparency
			// logs only, never Data Access logs.
			continue
		case "_Default":
		default:
			keepers = append(keepers, s)
			continue
		}
		cands = append(cands, defaultSink(mk(logSubject(p.ID, "sinks/_default"), sinkReads), s, p.ID))
		for _, x := range s.Exclusions {
			onDefault[x.Name] = true
			cands = append(cands, exclusion(mk(logSubject(p.ID, "sinks/_default/exclusions/"+x.Name), sinkReads), x, p.ID, "on the _Default sink of "+p.ID))
		}
	}
	if p.Sinks.Complete && !slices.ContainsFunc(p.Sinks.Items, func(s Sink) bool { return s.Name == "_Default" }) {
		j := mk(logSubject(p.ID, "sinks/_default"), sinkReads)
		j.NotChecked = []string{"The sink list of " + p.ID + " has no _Default sink."}
		out = append(out, j)
	}
	for _, x := range p.Exclusions.Items {
		// The project's exclusions are described as the _Default sink's:
		// one seen on both is judged once, as the sink's.
		if onDefault[x.Name] {
			continue
		}
		cands = append(cands, exclusion(mk(logSubject(p.ID, "exclusions/"+x.Name), exclReads), x, p.ID, "at project level in "+p.ID))
	}
	// Another enabled sink that keeps Data Access logs disproves a drop; one
	// that may keep them leaves it undecided.
	keptBy, maybe := "", ""
	for _, s := range keepers {
		if s.Disabled != nil && *s.Disabled {
			continue
		}
		m := exclusionMatch(p.ID, s.Filter)
		if s.Unrecognized || strings.Contains(s.Filter, "[REDACTED:") {
			m = matchUnknown
		}
		excluded := slices.ContainsFunc(s.Exclusions, func(x Exclusion) bool {
			return (x.Disabled == nil || !*x.Disabled) && exclusionMatch(p.ID, x.Filter) != matchNone
		})
		switch {
		case m == matchNone:
		case s.HasFilter && keepsAllData(p.ID, s.Filter) && m == matchData && s.Disabled != nil && !excluded && keptBy == "":
			keptBy = s.Name
		default:
			if maybe == "" {
				maybe = s.Name
			}
		}
	}
	for _, cd := range cands {
		j := cd.j
		if cd.drops {
			switch {
			case keptBy != "":
				j.Verdict, j.Reason = disproved, ""
				j.Excerpt += " The enabled sink " + keptBy + " routes every Data Access audit log to its own destination, so they are not lost."
				j.NotChecked = append(j.NotChecked, "Where the sink "+keptBy+" sends them, and how long they are kept there, was not read.")
			case maybe != "":
				j.Verdict, j.Reason = abstained, reasonFilter
				j.NotChecked = append(j.NotChecked, "scheck could not tell whether the sink "+maybe+" keeps these logs elsewhere.")
			default:
				j.Verdict, j.Reason = fired, ""
				if !p.Sinks.Complete {
					j.NotChecked = append(j.NotChecked, "Not every sink of "+p.ID+" was read, so another sink that keeps these logs may not have been seen.")
				}
			}
		}
		out = append(out, j)
	}
	return out
}

func defaultSink(j finding.Judgment, s Sink, project string) candidate {
	drops, known := defaultFilter(s.Filter)
	redacted := strings.Contains(s.Filter, "[REDACTED:")
	switch {
	case s.Disabled != nil && *s.Disabled:
		j.Excerpt = "The _Default sink of " + project + " is disabled, so the logs it routes, Data Access audit logs among them, are not stored in the _Default log bucket."
		return candidate{j, true}
	case s.Unrecognized || redacted:
		j.NotChecked = []string{"The _Default sink of " + project + " was not returned in a form scheck reads."}
	case !s.HasFilter:
		// An absent filter is not in the recognized-absence table: on a sink
		// it means every log, a semantic default, so it stays unknown.
		j.NotChecked = []string{"The filter of the _Default sink of " + project + " was not returned."}
	case !known:
		j.Reason = reasonFilter
		j.NotChecked = []string{"scheck could not tell whether the filter of the _Default sink of " + project + " drops audit logs."}
	case drops:
		j.Excerpt = "The filter of the _Default sink of " + project + " excludes Data Access audit logs (NOT LOG_ID(\"" + dataAccessLog + "\"))."
		return candidate{j, true}
	case s.Disabled == nil:
		j.NotChecked = []string{"Whether the _Default sink of " + project + " is disabled was not recognized."}
	default:
		j.Verdict, j.Reason = disproved, ""
		j.Excerpt = "The _Default sink of " + project + " is enabled, and its filter is Google's default, which keeps Data Access audit logs."
	}
	return candidate{j, false}
}

func exclusion(j finding.Judgment, x Exclusion, project, where string) candidate {
	m := exclusionMatch(project, x.Filter)
	if x.Unrecognized {
		m = matchUnknown
	}
	switch {
	case x.Disabled != nil && *x.Disabled:
		j.Verdict, j.Reason = disproved, ""
		j.Excerpt = "The exclusion " + x.Name + " " + where + " is disabled."
	case m == matchNone:
		j.Verdict, j.Reason = disproved, ""
		j.Excerpt = "The exclusion " + x.Name + " " + where + " matches only logs that are not audit logs (" + x.Filter + ")."
	case m == matchUnknown:
		j.Reason = reasonFilter
		j.NotChecked = []string{"scheck could not tell whether the exclusion " + x.Name + " " + where + " drops audit logs."}
	case x.Disabled == nil:
		j.Excerpt = "The exclusion " + x.Name + " " + where + " matches Data Access audit logs (" + x.Filter + ")."
		j.NotChecked = []string{"Whether the exclusion is disabled was not recognized."}
	default:
		j.Excerpt = "The exclusion " + x.Name + " " + where + " is enabled and matches Data Access audit logs (" + x.Filter + ")."
		return candidate{j, true}
	}
	return candidate{j, false}
}

// chain are the policies above and at a project that the audit
// configuration is inherited through: the organization, the folders down to
// the project, then the project; complete says each was read whole and the
// chain is known to end at the root.
func (e Evidence) chain(p ProjectRead, lv levels) (out []PolicyRead, complete bool) {
	complete = p.Policy.Whole
	out = append(out, p.Policy)
	b := e.Binding
	if b.Organization == "" {
		return out, complete && b.Parent == "none"
	}
	parent := ""
	for _, pr := range e.Projects.Items {
		if pr.ID == p.ID {
			parent = pr.Parent
		}
	}
	find := func(level string) *PolicyRead {
		for _, l := range lv.all {
			if l.project == "" && l.policy.Level == level {
				return &l.policy
			}
		}
		return nil
	}
	for range 12 {
		switch {
		case parent == "organizations/"+b.Organization:
			pol := find("gcp:organizations/" + b.Organization)
			if pol == nil {
				return out, false
			}
			return append(out, *pol), complete && pol.Whole
		case strings.HasPrefix(parent, "folders/"):
			pol := find("gcp:" + parent)
			if pol == nil {
				return out, false
			}
			out = append(out, *pol)
			complete = complete && pol.Whole
			next := ""
			for _, f := range e.Folders.Items {
				if "folders/"+f.ID == parent {
					next = f.Parent
				}
			}
			parent = next
		default:
			return out, false
		}
	}
	return out, false
}

// dataReadOn says a policy enables DATA_READ for the service, directly or
// through allServices.
func dataReadOn(pol PolicyRead, service string) bool {
	if !pol.Read.answered() {
		return false
	}
	for _, ac := range pol.AuditConfigs {
		if ac.Service != service && ac.Service != "allServices" {
			continue
		}
		for _, lc := range ac.Logs {
			if lc.LogType == "DATA_READ" {
				return true
			}
		}
	}
	return false
}

// dataAccess is gcp.data_access_logs_off on one project holding a bucket
// or a Cloud SQL instance.
func dataAccess(e Evidence, p ProjectRead, owner string, lv levels) []finding.Judgment {
	j := finding.Judgment{ID: IDDataAccessLogsOff, Asset: owner, Subject: levelSubject("gcp:" + p.ID), Verdict: abstained, Reason: reasonEvidence,
		Reads: requestIDs(slices.Concat(p.Buckets.Reads, p.SQL.Reads))}
	type held struct {
		service, what string
		known         bool
	}
	var services []held
	if len(p.Buckets.Items) > 0 {
		services = append(services, held{serviceStorage, plural(len(p.Buckets.Items), "bucket"), true})
	} else if !p.Buckets.Complete {
		services = append(services, held{serviceStorage, "", false})
	}
	if len(p.SQL.Items) > 0 {
		services = append(services, held{serviceSQL, plural(len(p.SQL.Items), "Cloud SQL instance"), true})
	} else if !p.SQL.Complete {
		services = append(services, held{serviceSQL, "", false})
	}
	if len(services) == 0 {
		// Read whole, no bucket and no database: nothing to judge.
		return nil
	}
	chain, complete := e.chain(p, lv)
	var off, holds, unknown []string
	for _, s := range services {
		on := slices.ContainsFunc(chain, func(pol PolicyRead) bool { return dataReadOn(pol, s.service) })
		switch {
		case on:
		case !s.known:
			unknown = append(unknown, s.service)
		default:
			off = append(off, s.service)
			holds = append(holds, s.what)
		}
		if on {
			for _, pol := range chain {
				if dataReadOn(pol, s.service) {
					j.Reads = append(j.Reads, requestIDs([]Read{pol.Read})...)
					break
				}
			}
		}
	}
	levelsText := func() string {
		var ls []string
		for _, pol := range chain {
			ls = append(ls, pol.Level)
		}
		return strings.Join(ls, ", ")
	}
	switch {
	case len(off) == 0 && len(unknown) == 0:
		j.Verdict, j.Reason = disproved, ""
		j.Excerpt = "Data Access audit logs (data read) are enabled for the data services of " + p.ID + "."
	case len(off) == 0:
		j.Reason = p.Buckets.Reason(e.Check.Cut)
		if p.Buckets.Complete {
			j.Reason = p.SQL.Reason(e.Check.Cut)
		}
		j.NotChecked = []string{"Whether " + p.ID + " holds buckets or Cloud SQL instances was not read whole."}
	case e.Binding.Organization == "" && e.Binding.Parent != "none":
		j.Reason = reasonInherited
		j.NotChecked = []string{"Data Access logs are not enabled on " + p.ID + " itself, and the audit configuration of the folder or organization above it was not read."}
	case !complete:
		j.Reason = reasonEvidence
		for _, pol := range chain {
			if !pol.Read.answered() {
				j.Reason = readReason(pol.Read)
				break
			}
		}
		j.NotChecked = []string{"Not every policy from the organization down to " + p.ID + " was read whole, so Data Access logs may be enabled above it."}
	default:
		j.Verdict, j.Reason = fired, ""
		for _, pol := range chain {
			j.Reads = append(j.Reads, requestIDs([]Read{pol.Read})...)
		}
		j.Excerpt = p.ID + " holds " + strings.Join(holds, " and ") + ", and Data Access audit logs (data read) are enabled for neither allServices nor " +
			strings.Join(off, " nor ") + " on " + levelsText() + "."
		if len(unknown) > 0 {
			j.NotChecked = []string{"Whether " + p.ID + " also holds data in " + strings.Join(unknown, " and ") + " was not read whole."}
		}
	}
	return []finding.Judgment{j}
}
