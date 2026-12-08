package gcp

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/b87/scheck/internal/finding"
)

// The firewall rules over a project's firewall rules, instances and
// forwarding rules (docs/spec/gcp-collector.md, "Network"). A rule fires
// only when the internet can reach a table port on an instance that runs
// with an external address; it never disproves over a list it did not read
// whole.

const (
	IDFirewallAdminPortOpen = "gcp.firewall_admin_port_open"
	IDFirewallDBPortOpen    = "gcp.firewall_db_port_open"

	reasonInstanceStatus = "unavailable:instance_status"
	reasonSharedVPC      = "unavailable:shared_vpc_host"
	reasonExternalLB     = "unavailable:external_load_balancer"
	reasonHierarchical   = "unavailable:hierarchical_firewall"
	reasonDestination    = "unavailable:destination_ranges"

	// notCheckedListens is what every firewall judgment that fires leaves
	// unread.
	notCheckedListens = "Whether anything listens on the port, and its own sign-in, were not read; a deny in an organization, folder or network firewall policy (not read in this version) could still block it."
	// maxListed is how many instances an excerpt names before counting.
	maxListed = 10
)

func init() {
	const ceiling = "capped at high: whether anything listens there and its own sign-in were not read, so scheck cannot say anyone can use this now."
	finding.Register(finding.Def{ID: IDFirewallAdminPortOpen, Title: "A firewall rule lets the whole internet reach an administration port", Category: finding.CategoryNetwork,
		Area: finding.AreaCloud, Exposure: finding.NotExposure, Subject: "firewall", Judges: "firewall rules that open administration ports to the internet",
		BaseSeverity: finding.SevMedium, Ceiling: finding.SevHigh, CeilingWhy: ceiling,
		Attributes: []finding.AttributeRaise{{Name: "unauthenticated_default", Delta: +1, Why: "This kind of service has no sign-in by default, so it ranks one step higher."}},
		Impact:     "Anyone on the internet can try to connect to the administration service named below on the instances listed. Automated login attempts start within minutes of an address appearing; then one weak or leaked password, or one unpatched service, is enough.",
		Remediation: finding.Remediation{Summary: "Allow SSH and RDP only from Identity-Aware Proxy (35.235.240.0/20) and connect with `gcloud compute ssh --tunnel-through-iap`, or only from your office or VPN addresses. " +
			"Delete `default-allow-ssh` and `default-allow-rdp` if you do not use them."}})
	finding.Register(finding.Def{ID: IDFirewallDBPortOpen, Title: "A firewall rule lets the whole internet reach a database port", Category: finding.CategoryNetwork,
		Area: finding.AreaCloud, Exposure: finding.NotExposure, Subject: "firewall", Judges: "firewall rules that open database ports to the internet",
		BaseSeverity: finding.SevMedium, Ceiling: finding.SevHigh, CeilingWhy: ceiling,
		Attributes:  []finding.AttributeRaise{{Name: "unauthenticated_default", Delta: +1, Why: "This kind of service has no sign-in by default, so it ranks one step higher."}},
		Impact:      "Anyone on the internet can try to connect to the database named below on the instances listed. If the database listens there, its own sign-in is the only thing in the way.",
		Remediation: finding.Remediation{Summary: "Remove internet access to this port. Give the database a private address, and connect from outside through a bastion or IAP tunnel, or for Cloud SQL through the Cloud SQL Auth Proxy."}})
}

// tri is a three-way answer: yes, no, or not known from what was read.
type tri int

const (
	no tri = iota
	yes
	unknown
)

// protocolOf reads a firewall entry's protocol: tcp, udp, all, other (a
// protocol with no tcp or udp port), or "" when scheck does not recognize
// it, which never disproves.
func protocolOf(p string) string {
	switch p {
	case "tcp", "6":
		return "tcp"
	case "udp", "17":
		return "udp"
	case "all":
		return "all"
	case "icmp", "esp", "ah", "sctp", "ipip", "icmpv6", "58":
		return "other"
	}
	if n, err := strconv.Atoi(p); err == nil && n >= 0 && n <= 255 {
		return "other"
	}
	return ""
}

// covers says an allowed or denied entry covers proto/port: protocol all,
// the protocol with no port list, or a port or range that holds it.
func (r PortRule) covers(proto string, port int) tri {
	switch protocolOf(r.Protocol) {
	case "all":
		return yes
	case proto:
	case "":
		return unknown
	default:
		return no
	}
	if len(r.Ports) == 0 {
		return yes
	}
	out := no
	for _, e := range r.Ports {
		in, ok := portIn(e, port)
		switch {
		case !ok:
			out = unknown
		case in:
			return yes
		}
	}
	return out
}

func coversAny(rules []PortRule, proto string, port int) tri {
	out := no
	for _, r := range rules {
		switch r.covers(proto, port) {
		case yes:
			return yes
		case unknown:
			out = unknown
		}
	}
	return out
}

// exposure is one table port a rule opens to one wide source range.
type exposure struct {
	svc   portService
	port  int
	from  netip.Prefix
	proto string
}

func (x exposure) text() string {
	return x.proto + ":" + strconv.Itoa(x.port) + " (" + x.svc.name + ")"
}

// opens is what a firewall rule opens to the internet of one table: the
// exposures, and whether part of the rule was not recognized so that more
// may be open.
func (f Firewall) opens(table []portService) (out []exposure, wide []string, doubt bool) {
	doubt = f.SourcesUnrecognized || f.AllowedUnrecognized
	var ranges []netip.Prefix
	for _, s := range f.SourceRanges {
		p, ok := sourceRange(s)
		switch {
		case !ok:
			doubt = true
		case wideRange(p):
			ranges = append(ranges, p)
			wide = append(wide, s)
		}
	}
	for _, svc := range table {
		for _, port := range svc.ports {
			switch coversAny(f.Allowed, svc.proto, port) {
			case yes:
				for _, r := range ranges {
					out = append(out, exposure{svc: svc, port: port, from: r, proto: svc.proto})
				}
			case unknown:
				doubt = true
			}
		}
	}
	return out, wide, doubt
}

// candidate says whether a rule meets conditions (1) to (3) of the spec for
// a table: yes with its exposures, no, or unknown with why.
func (f Firewall) candidate(table []portService) (tri, []exposure, []string, string) {
	if f.Disabled != nil && *f.Disabled || f.Direction != "" && f.Direction != "INGRESS" {
		return no, nil, nil, ""
	}
	if len(f.Allowed) == 0 && !f.AllowedUnrecognized && (!f.Unrecognized || len(f.Denied) > 0) {
		return no, nil, nil, ""
	}
	xs, wide, doubt := f.opens(table)
	if !f.SourcesGiven {
		// From everywhere, would it open a table port at all?
		all, _, d := (Firewall{SourceRanges: []string{"0.0.0.0/0"}, Allowed: f.Allowed, AllowedUnrecognized: f.AllowedUnrecognized}).opens(table)
		if len(all) == 0 && !d && !f.Unrecognized {
			return no, nil, nil, ""
		}
		return unknown, nil, nil, f.Name + " names no source range, tag or service account; what Google applies to such a rule is not pinned yet (to verify in the live test)."
	}
	if len(xs) == 0 && !doubt {
		return no, nil, nil, ""
	}
	if len(xs) == 0 || f.Unrecognized || f.Disabled == nil || f.Direction == "" {
		why := "Part of " + f.Name + " (its direction, priority, network, disabled flag, sources or ports) was not recognized, so whether it opens a port to the internet was not settled."
		return unknown, nil, nil, why
	}
	return yes, xs, wide, ""
}

// targets says whether a rule applies to an instance: no targets means
// every instance of its network; otherwise by network tag or by the
// service account the instance runs as.
func (f Firewall) targets(in Instance) bool {
	if len(f.TargetTags) == 0 && len(f.TargetAccounts) == 0 {
		return true
	}
	for _, t := range in.Tags {
		if slices.Contains(f.TargetTags, t) {
			return true
		}
	}
	for _, a := range in.Accounts {
		if slices.ContainsFunc(f.TargetAccounts, func(x string) bool { return strings.EqualFold(x, a.Email) }) {
			return true
		}
	}
	return false
}

// onNetwork says the instance has an interface on the network.
func (in Instance) onNetwork(network string) bool {
	return slices.ContainsFunc(in.Interfaces, func(i Interface) bool { return i.Network == network })
}

// external says whether the instance has an external address of one IP
// version on the network: yes on any interface, unknown when one
// interface's configs were not recognized, otherwise no. An IPv4 source
// reaches only an external IPv4 address, an IPv6 one only an IPv6 address.
func (in Instance) external(network string, v6 bool) tri {
	out := no
	for _, i := range in.Interfaces {
		if i.Network != network {
			continue
		}
		e := i.External4
		if v6 {
			e = i.External6
		}
		switch {
		case e == nil:
			out = unknown
		case *e:
			return yes
		}
	}
	return out
}

// family is "IPv4 " or "IPv6 " when every exposure is of that version,
// else "", to qualify "an external address".
func family(xs []exposure) string {
	v4, v6 := false, false
	for _, x := range xs {
		v6 = v6 || x.from.Addr().Is6()
		v4 = v4 || !x.from.Addr().Is6()
	}
	switch {
	case v4 && !v6:
		return "IPv4 "
	case v6 && !v4:
		return "IPv6 "
	}
	return ""
}

// blocked says a deny rule of the same network, of higher precedence than
// allow, from a range of x's IP version holding x's source and covering its
// port, applies to the instance. A deny whose source is only tags or
// service accounts never blocks the internet, nor does one that names
// destination ranges (which instance holds which address is not read):
// those are returned by name. One at the same priority is unknown: the
// spec names only a lower priority number.
func blocked(fws []Firewall, allow Firewall, in Instance, x exposure) (tri, []string) {
	out := no
	var skipped []string
	for _, d := range fws {
		if d.Name == allow.Name || len(d.Denied) == 0 && !d.Unrecognized {
			continue
		}
		if d.Network != allow.Network {
			if d.Network == "" {
				out = unknown
			}
			continue
		}
		if d.Direction != "" && d.Direction != "INGRESS" || d.Disabled != nil && *d.Disabled {
			continue
		}
		src := no
		for _, s := range d.SourceRanges {
			p, ok := sourceRange(s)
			switch {
			case !ok:
				src = max(src, unknown)
			case p.Addr().Is4() == x.from.Addr().Is4() && p.Bits() <= x.from.Bits() && p.Contains(x.from.Addr()):
				src = yes
			}
		}
		if src == no {
			continue
		}
		cov := coversAny(d.Denied, x.proto, x.port)
		if cov == no || !d.targets(in) {
			continue
		}
		if len(d.DestinationRanges) > 0 {
			if d.Priority == nil || allow.Priority == nil || *d.Priority <= *allow.Priority {
				skipped = append(skipped, d.Name)
			}
			continue
		}
		if src == unknown || cov == unknown || d.Unrecognized || d.Direction == "" || d.Disabled == nil || d.Priority == nil || allow.Priority == nil || *d.Priority == *allow.Priority {
			out = unknown
			continue
		}
		if *d.Priority < *allow.Priority {
			return yes, skipped
		}
	}
	return out, skipped
}

// computeView is what the firewall rules read across a root: every
// instance listed, whether the instance population of the whole root was
// read, and each project's lists.
type computeView struct {
	projects map[string]*ProjectRead
	order    []string
	// rootWhole says every project of the root was read with whole lists,
	// so no unread project's instance can use a network (Shared VPC).
	rootWhole bool
	rootGap   string
	cut       string
}

func computeOf(e Evidence) computeView {
	v := computeView{projects: map[string]*ProjectRead{}, rootWhole: true}
	c := e.Check
	v.cut = c.Cut
	for i := range c.Projects {
		p := &c.Projects[i]
		v.projects[p.ID] = p
		v.order = append(v.order, p.ID)
		if !p.Instances.Complete {
			v.rootWhole = false
		}
	}
	if e.Binding.Organization != "" {
		switch {
		case !e.Projects.Complete:
			v.rootWhole, v.rootGap = false, "The organization's hierarchy was not read whole"
		case e.Excluded > 0:
			v.rootWhole, v.rootGap = false, plural(e.Excluded, "project")+" excluded by your exclude entries "+map[bool]string{true: "was", false: "were"}[e.Excluded == 1]+" not read"
		case c.Cut != "" || c.Selection.Read < c.Selection.InScope:
			v.rootWhole, v.rootGap = false, fmt.Sprintf("Check read %d of %d selected projects", c.Selection.Read, c.Selection.InScope)
		}
	}
	if !v.rootWhole && v.rootGap == "" {
		v.rootGap = "The instance list of another project of the root was not read whole"
	}
	return v
}

// instances are every instance listed on network.
func (v computeView) instances(network string) []Instance {
	var out []Instance
	for _, id := range v.order {
		for _, in := range v.projects[id].Instances.Items {
			if in.onNetwork(network) || in.Unrecognized {
				out = append(out, in)
			}
		}
	}
	return out
}

// firewallTables are the two rules, each with its table and words.
var firewallTables = []struct {
	id, kind string
	table    func() []portService
}{
	{IDFirewallAdminPortOpen, "an administration port", adminServices},
	{IDFirewallDBPortOpen, "a database port", databaseServices},
}

// firewallJudgments are the two firewall rules over every project read,
// with the readout lines their disprovals leave.
func firewallJudgments(e Evidence, asset string, c Context) ([]finding.Judgment, []string) {
	var out []finding.Judgment
	var notes []string
	if e.Check == nil {
		return out, notes
	}
	v := computeOf(e)
	for _, ft := range firewallTables {
		table := ft.table()
		for _, pid := range v.order {
			p := v.projects[pid]
			owner := c.owner(pid, asset)
			list := subjectList(pid, "firewalls", "firewall", "firewall rules of "+pid)
			if !p.Firewalls.Read() {
				out = append(out, finding.Judgment{ID: ft.id, Asset: owner, Subject: list, Verdict: abstained, Reason: p.Firewalls.Reason(v.cut),
					Reads: requestIDs(p.Firewalls.Reads), NotChecked: []string{"The firewall rules of " + pid + " were not read."}})
				continue
			}
			judged := 0
			for _, f := range p.Firewalls.Items {
				j, note, ok := judgeFirewall(ft.id, table, f, p, v, owner)
				if !ok {
					continue
				}
				judged++
				out = append(out, j)
				if note != "" && !slices.Contains(notes, note) {
					notes = append(notes, note)
				}
			}
			switch {
			case !p.Firewalls.Complete:
				out = append(out, finding.Judgment{ID: ft.id, Asset: owner, Subject: list, Verdict: abstained, Reason: p.Firewalls.Reason(v.cut),
					Reads: requestIDs(p.Firewalls.Reads), NotChecked: []string{"The firewall rule list of " + pid + " was not read whole, so a rule that opens " + ft.kind + " may not have been seen."}})
			case judged == 0:
				out = append(out, finding.Judgment{ID: ft.id, Asset: owner, Subject: list, Verdict: disproved, Reads: requestIDs(p.Firewalls.Reads),
					Excerpt: "No enabled ingress rule in " + pid + " opens " + ft.kind + " in scheck's port list to 0.0.0.0/0, ::/0 or another public range of /" + strconv.Itoa(breadthMax) + " or shorter."})
			}
		}
		out = append(out, sharedVPCGaps(ft.id, v, asset, c)...)
	}
	return out, notes
}

func subjectList(project, kind, subjectKind, label string) finding.Subject {
	return finding.Subject{Kind: subjectKind, Key: "gcp:" + project + "/" + kind, Label: label}
}

// judgeFirewall is one rule's verdict for one table; ok false when the rule
// definitely opens no table port to the internet.
func judgeFirewall(id string, table []portService, f Firewall, p *ProjectRead, v computeView, owner string) (finding.Judgment, string, bool) {
	subject := finding.Subject{Kind: "firewall", Key: "gcp:" + p.ID + "/firewalls/" + f.Name, Label: f.Name + " in " + p.ID}
	j := finding.Judgment{ID: id, Asset: owner, Subject: subject, Verdict: abstained, Reason: reasonEvidence, Reads: requestIDs(p.Firewalls.Reads)}
	state, xs, wide, why := f.candidate(table)
	switch state {
	case no:
		return j, "", false
	case unknown:
		j.NotChecked = []string{why}
		return j, "", true
	}
	if networkProject(f.Network) != p.ID {
		j.NotChecked = []string{f.Name + " names a network of another project, which a rule of " + p.ID + " cannot."}
		return j, "", true
	}
	ports := exposuresText(xs)
	rule := fmt.Sprintf("%s (network %s, priority %d) allows %s from %s to %s", f.Name, f.Network[strings.LastIndex(f.Network, "/")+1:], *f.Priority, ports, strings.Join(wide, ", "), targetText(f))
	if !p.Firewalls.Complete {
		j.Reason = p.Firewalls.Reason(v.cut)
		j.Excerpt = rule + "."
		j.NotChecked = []string{"The firewall rule list of " + p.ID + " was not read whole, so a rule that denies this traffic could not be ruled out."}
		return j, "", true
	}
	var reach, stopped, internal, blockedBy, skippedDenies []string
	reached := map[string]exposure{}
	var doubt, doubtWhy string
	setDoubt := func(reason, text string) {
		if doubt == "" {
			doubt, doubtWhy = reason, text
		}
	}
	internalProjects := map[string]bool{}
	for _, in := range v.instances(f.Network) {
		where := in.Name + " in " + in.Project
		if in.Unrecognized {
			setDoubt(reasonEvidence, "The network interfaces, tags or service account of "+where+" were not recognized, so whether "+f.Name+" applies to it was not settled.")
			continue
		}
		if !f.targets(in) {
			continue
		}
		running, isStopped := slices.Contains(runningStatus, in.Status), slices.Contains(stoppedStatus, in.Status)
		if !running && !isStopped {
			setDoubt(reasonInstanceStatus, "The state of "+where+" was not recognized, so whether it is running was not settled.")
			continue
		}
		// The exposures of an IP version the instance has an external
		// address of: an IPv4 source never reaches an IPv6 address, nor
		// the reverse.
		var mine []exposure
		unsureFamily := false
		for _, x := range xs {
			switch in.external(f.Network, x.from.Addr().Is6()) {
			case yes:
				mine = append(mine, x)
			case unknown:
				unsureFamily = true
			}
		}
		famWhy := "Whether " + where + " has an external " + family(xs) + "address was not recognized, so whether " + f.Name + " lets the internet reach it was not settled."
		switch {
		case isStopped && len(mine) > 0:
			stopped = append(stopped, where)
		case isStopped:
		case len(mine) == 0 && unsureFamily:
			setDoubt(reasonEvidence, famWhy)
		case len(mine) == 0:
			internal = append(internal, where)
			internalProjects[in.Project] = true
		case len(f.DestinationRanges) > 0:
			setDoubt(reasonDestination, f.Name+" applies only to traffic sent to "+strings.Join(f.DestinationRanges, ", ")+", and which addresses "+where+" holds is not read in this version, so whether the internet reaches it was not settled.")
		default:
			open, unsure := []exposure{}, false
			for _, x := range mine {
				state, skipped := blocked(p.Firewalls.Items, f, in, x)
				switch state {
				case no:
					open = append(open, x)
					for _, d := range skipped {
						if !slices.Contains(skippedDenies, d) {
							skippedDenies = append(skippedDenies, d)
						}
					}
				case unknown:
					unsure = true
				}
			}
			switch {
			case len(open) > 0:
				reach = append(reach, where)
				for _, x := range open {
					reached[x.text()+" "+x.from.String()] = x
				}
			case unsure:
				setDoubt(reasonEvidence, "A deny rule of "+p.ID+" may block "+f.Name+" for "+where+" (one at the same priority, or one not fully recognized), so whether the internet reaches it was not settled.")
			case unsureFamily:
				setDoubt(reasonEvidence, famWhy)
			default:
				blockedBy = append(blockedBy, where)
			}
		}
	}
	j.Reads = slices.Concat(j.Reads, requestIDs(v.networkReads(f.Network, p.ID)))
	if len(reach) > 0 {
		j.Verdict, j.Reason = fired, ""
		xsOpen := slices.Collect(maps.Values(reached))
		var open []string
		for _, x := range xsOpen {
			if t := x.text(); !slices.Contains(open, t) {
				open = append(open, t)
			}
		}
		slices.Sort(open)
		j.Excerpt = rule + ". It lets the internet reach " + strings.Join(open, ", ") + " on " + listed(reach) + ", each running with an external " + family(xsOpen) + "address."
		j.NotChecked = []string{notCheckedListens}
		if len(skippedDenies) > 0 {
			j.NotChecked = append(j.NotChecked, "The deny rule "+strings.Join(skippedDenies, ", ")+" applies only to some destination addresses, and which instance holds which address is not read in this version, so it was not counted as blocking this traffic.")
		}
		for _, k := range slices.Sorted(maps.Keys(reached)) {
			if x := reached[k]; x.svc.unauthenticated {
				j.Attributes = []finding.Attribute{{Name: "unauthenticated_default", Ref: finding.Ref{Excerpt: x.svc.name + " on " + x.proto + ":" + strconv.Itoa(x.port)}}}
				break
			}
		}
		return j, "", true
	}
	j.Excerpt = rule + "."
	switch {
	case doubt != "":
		j.Reason, j.NotChecked = doubt, []string{doubtWhy}
		return j, "", true
	case !p.Instances.Complete:
		j.Reason, j.NotChecked = p.Instances.Reason(v.cut), []string{"The instance list of " + p.ID + " was not read whole, so an instance behind " + f.Name + " may not have been seen."}
		return j, "", true
	case !v.rootWhole:
		j.Reason, j.NotChecked = reasonInventory, []string{v.rootGap + ", and an instance there could use this network (Shared VPC), so " + f.Name + " could show a problem but not rule one out."}
		return j, "", true
	}
	var because []string
	if len(internal) > 0 {
		for _, pid := range slices.Sorted(maps.Keys(internalProjects)) {
			fr := v.projects[pid].ForwardingRules
			if !fr.Complete {
				j.Reason = fr.Reason(v.cut)
				j.NotChecked = []string{"The forwarding rules of " + pid + " were not read whole, so whether a load balancer carries this traffic to " + listed(internal) + " was not settled."}
				return j, "", true
			}
			for _, r := range fr.Items {
				for _, x := range xs {
					if r.external() && r.carries(x.proto, x.port) {
						j.Reason = reasonExternalLB
						j.NotChecked = []string{"No instance behind " + f.Name + " has an external " + family(xs) + "address, but the external forwarding rule " + r.Name + " in " + pid + " may carry " + x.text() + " to it; load balancers are mapped in a later version."}
						return j, "", true
					}
				}
			}
			j.Reads = slices.Concat(j.Reads, requestIDs(fr.Reads))
		}
		because = append(because, "no instance behind it has an external "+family(xs)+"address ("+listed(internal)+"), and no external forwarding rule carries these ports")
	}
	note := ""
	if len(stopped) > 0 {
		because = append(because, "the only instances with an external "+family(xs)+"address it would reach are stopped ("+listed(stopped)+")")
		note = fmt.Sprintf("%s would let the internet reach %s on %s (stopped) once it starts; remove or narrow it before then.", f.Name, ports, listed(stopped))
		if len(f.DestinationRanges) > 0 {
			// Which address the instance holds is not read.
			note = fmt.Sprintf("%s may let the internet reach %s on %s (stopped) once it starts, if it holds an address in %s; remove or narrow it before then.", f.Name, ports, listed(stopped), strings.Join(f.DestinationRanges, ", "))
		}
	}
	if len(blockedBy) > 0 {
		because = append(because, "a deny rule of higher precedence blocks it for "+listed(blockedBy))
	}
	if len(because) == 0 {
		because = append(because, "no instance on its network is one of its targets: the rule is dormant")
		note = f.Name + " in " + p.ID + " opens " + ports + " to the internet, but no instance is behind it now; delete it, or narrow it before one is."
	}
	j.Verdict, j.Reason = disproved, ""
	j.Excerpt = rule + ", but " + strings.Join(because, "; ") + "."
	return j, note, true
}

func exposuresText(xs []exposure) string {
	var out []string
	for _, x := range xs {
		if t := x.text(); !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return strings.Join(out, ", ")
}

func targetText(f Firewall) string {
	var parts []string
	if len(f.TargetTags) > 0 {
		parts = append(parts, "instances tagged "+strings.Join(f.TargetTags, ", "))
	}
	if len(f.TargetAccounts) > 0 {
		parts = append(parts, "instances running as "+strings.Join(f.TargetAccounts, ", "))
	}
	if len(parts) == 0 {
		return "every instance on the network"
	}
	return strings.Join(parts, " and ")
}

// listed names instances, at most maxListed, then a count.
func listed(names []string) string {
	if len(names) <= maxListed {
		return strings.Join(names, ", ")
	}
	return strings.Join(names[:maxListed], ", ") + fmt.Sprintf(" and %d more", len(names)-maxListed)
}

// networkReads are the instance list reads a verdict on a rule of own
// rests on: own's, and those of every project with an instance on network,
// so that a judgment under a large organization does not cite every
// project's list.
func (v computeView) networkReads(network, own string) []Read {
	var out []Read
	for _, id := range v.order {
		p := v.projects[id]
		if id == own || slices.ContainsFunc(p.Instances.Items, func(in Instance) bool { return in.onNetwork(network) }) {
			out = append(out, p.Instances.Reads...)
		}
	}
	return out
}

// sharedVPCGaps are the instances on a network of a project whose firewall
// rules were not read (a Shared VPC host outside the root, or not reached):
// one abstention per host project and owner (docs/spec/gcp-collector.md,
// "Shared VPC").
func sharedVPCGaps(id string, v computeView, asset string, c Context) []finding.Judgment {
	type key struct{ host, owner string }
	counts := map[key]int{}
	reads := map[key][]Read{}
	for _, pid := range v.order {
		p := v.projects[pid]
		for _, in := range p.Instances.Items {
			hosts := map[string]bool{}
			for _, i := range in.Interfaces {
				if h := networkProject(i.Network); h != "" && h != pid && v.projects[h] == nil {
					hosts[h] = true
				}
			}
			for h := range hosts {
				k := key{h, c.owner(pid, asset)}
				counts[k]++
				reads[k] = append(reads[k], p.Instances.Reads...)
			}
		}
	}
	var out []finding.Judgment
	for _, k := range slices.SortedFunc(maps.Keys(counts), func(a, b key) int { return strings.Compare(a.host+a.owner, b.host+b.owner) }) {
		out = append(out, finding.Judgment{ID: id, Asset: k.owner, Subject: subjectList(k.host, "firewalls", "firewall", "firewall rules of "+k.host), Verdict: abstained, Reason: reasonSharedVPC,
			Reads: requestIDs(reads[k]), NotChecked: []string{fmt.Sprintf("%s a network of %s, whose firewall rules were not read.", map[bool]string{true: "1 instance uses", false: strconv.Itoa(counts[k]) + " instances use"}[counts[k] == 1], k.host)}})
	}
	return out
}

// workloads are the instances that run as a service account with the
// cloud-platform scope, for gcp.sa_editor's raise; whole says every
// instance of the root was listed.
type workloads struct {
	runs  map[string]string
	reads map[string]string
	whole bool
}

const cloudPlatformScope = "https://www.googleapis.com/auth/cloud-platform"

func workloadsOf(e Evidence) workloads {
	w := workloads{runs: map[string]string{}, reads: map[string]string{}}
	if e.Check == nil {
		return w
	}
	v := computeOf(e)
	w.whole = v.rootWhole
	for _, pid := range v.order {
		p := v.projects[pid]
		if !p.Instances.Complete {
			w.whole = false
		}
		for _, in := range p.Instances.Items {
			running := slices.Contains(runningStatus, in.Status)
			if in.Unrecognized || !running && !slices.Contains(stoppedStatus, in.Status) {
				// Its state or service accounts were not read: whether
				// it runs as an account is unknown, so the view is not
				// whole and a missing raise is said so.
				w.whole = false
			}
			if !running {
				continue
			}
			for _, a := range in.Accounts {
				if _, seen := w.runs[a.Email]; !seen && slices.Contains(a.Scopes, cloudPlatformScope) {
					w.runs[a.Email] = in.Name + " in " + pid + " (" + in.Status + ") runs as " + a.Email + " with the cloud-platform scope"
					if len(p.Instances.Reads) > 0 {
						w.reads[a.Email] = p.Instances.Reads[0].RequestID
					}
				}
			}
		}
	}
	return w
}
