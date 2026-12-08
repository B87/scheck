package gcp

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/b87/scheck/internal/engagement/gate"
)

// The typed evidence of step 3's reads (docs/spec/gcp-collector.md, "Reads
// and projections"): a project's firewall rules, instances, forwarding
// rules and Cloud SQL instances, each read from what the gate kept, so a
// rule reads fields and never the provider's shape.
//
// Absence (docs/spec/gcp-collector.md, "Recognized absence is a table"):
// an absent array is empty, as step 2 reads a policy's (Google leaves an
// empty list out), except where the table lists the field as still to pin
// (a Cloud SQL instance's authorizedNetworks). An absent boolean, enum or
// object is unknown unless the table pins it; none of step 3's is pinned,
// so each is nil here and a rule that needs it abstains.

// ListRead is one project's list of a kind, read to its last page.
type ListRead[T any] struct {
	Items []T `json:"items"`
	// Complete says every page was read, nothing was dropped, cut or left
	// out by the provider (an unreachable zone or region), and every item
	// named itself: only then may a rule disprove over the population.
	Complete bool   `json:"complete"`
	Reads    []Read `json:"reads"`
}

// Read says the list was answered at all: its first page came back 200.
func (l ListRead[T]) Read() bool {
	return len(l.Reads) > 0 && l.Reads[0].answered()
}

// Reason is why the list is not complete: the failed read's own reason,
// else Check's cut, else unavailable:gcp_evidence.
func (l ListRead[T]) Reason(cut string) string {
	for _, r := range l.Reads {
		if !r.answered() {
			return readReason(r)
		}
	}
	if len(l.Reads) == 0 {
		return cutReason(cut)
	}
	for _, r := range l.Reads {
		if r.Population != nil && len(r.Population.Incomplete) > 0 {
			if slices.Contains(r.Population.Incomplete, "page_limit") {
				return "limit_reached"
			}
		}
	}
	return reasonEvidence
}

// readList reads one project's list of a kind to its last page, typing
// each kept item with decode; an item decode cannot name leaves the list
// incomplete.
func readList[T any](op string, t Target, params map[string]string, send func(gate.Request) (gate.Result, bool), c *Checked, decode func(map[string]any) (T, bool)) ListRead[T] {
	out := ListRead[T]{Items: []T{}, Reads: []Read{}}
	req := gate.Request{Op: op, Asset: t.Asset, Stage: t.Stage, Params: params, Exists: true}
	whole := true
	for {
		res, ok := send(req)
		if !ok {
			return out
		}
		read := readOf(op, "", res)
		out.Reads = append(out.Reads, read)
		if !res.OK() || res.Response == nil || res.Response.Status != 200 || res.Response.Population == nil {
			if stop(read) {
				c.Cut = read.Reason
			}
			return out
		}
		pop := res.Response.Population
		if len(pop.Dropped) > 0 || len(pop.Incomplete) > 0 || res.Response.Truncated {
			whole = false
		}
		var items []map[string]any
		if json.Unmarshal(res.Response.Body, &items) != nil {
			return out
		}
		for _, it := range items {
			v, ok := decode(it)
			if !ok {
				whole = false
				continue
			}
			out.Items = append(out.Items, v)
		}
		if !pop.More {
			out.Complete = whole
			return out
		}
		req.NextOf = res.RequestID
	}
}

// name is an item's name, ok false when it is absent, empty or redacted: an
// item that does not name itself cannot be a subject.
func name(it map[string]any) (string, bool) {
	n, ok := it["name"].(string)
	if !ok || n == "" || strings.Contains(n, "[REDACTED:") || strings.ContainsAny(n, "/ ") {
		return "", false
	}
	return n, true
}

// strs reads an array of strings: absent is empty; null, another shape or
// a non-string member is not recognized.
func strs(it map[string]any, key string) ([]string, bool) {
	v, present := it[key]
	if !present {
		return nil, true
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, false
	}
	out := make([]string, 0, len(arr))
	for _, m := range arr {
		s, ok := m.(string)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// boolean is a present boolean; nil when absent or of another shape.
func boolean(it map[string]any, key string) *bool {
	b, ok := it[key].(bool)
	if !ok {
		return nil
	}
	return &b
}

// object is a present object; nil when absent or of another shape, and
// present says whether the key was there at all.
func object(it map[string]any, key string) (obj map[string]any, present bool) {
	v, present := it[key]
	obj, _ = v.(map[string]any)
	return obj, present
}

// networkPath reads a network's URL to projects/<p>/global/networks/<n>,
// the form a firewall rule and an instance's interface are joined on; ""
// when it is not one.
func networkPath(url string) string {
	i := strings.Index(url, "projects/")
	if i < 0 || strings.Contains(url, "[REDACTED:") {
		return ""
	}
	p := url[i:]
	parts := strings.Split(p, "/")
	if len(parts) != 5 || parts[0] != "projects" || parts[1] == "" || parts[2] != "global" || parts[3] != "networks" || parts[4] == "" {
		return ""
	}
	return p
}

// networkProject is the project that owns a network path.
func networkProject(path string) string {
	parts := strings.Split(path, "/")
	if len(parts) < 2 {
		return ""
	}
	return parts[1]
}

// Firewall is one VPC firewall rule, as read.
type Firewall struct {
	Name string `json:"name"`
	// Network is projects/<p>/global/networks/<n>; "" when not recognized.
	Network   string `json:"network"`
	Direction string `json:"direction,omitempty"`
	Priority  *int   `json:"priority,omitempty"`
	Disabled  *bool  `json:"disabled,omitempty"`
	// SourcesGiven says any of sourceRanges, sourceTags and
	// sourceServiceAccounts was present.
	SourcesGiven bool `json:"sources_given"`
	// SourcesUnrecognized says sourceRanges was of a shape scheck does not
	// read: what the rule lets in is unknown, never "no range".
	SourcesUnrecognized bool     `json:"sources_unrecognized,omitempty"`
	SourceRanges        []string `json:"source_ranges,omitempty"`
	// DestinationRanges limits the rule to traffic sent to these
	// addresses. Which instance holds which address is not read, so an
	// allow that carries it never decides and a deny that carries it never
	// blocks (docs/spec/gcp-collector.md, "Network").
	DestinationRanges []string   `json:"destination_ranges,omitempty"`
	SourceTags        []string   `json:"source_tags,omitempty"`
	SourceAccounts    []string   `json:"source_service_accounts,omitempty"`
	TargetTags        []string   `json:"target_tags,omitempty"`
	TargetAccounts    []string   `json:"target_service_accounts,omitempty"`
	Allowed           []PortRule `json:"allowed,omitempty"`
	Denied            []PortRule `json:"denied,omitempty"`
	// AllowedUnrecognized says allowed, or one of its entries, was of a
	// shape scheck does not read: what the rule opens is unknown, never
	// "nothing".
	AllowedUnrecognized bool `json:"allowed_unrecognized,omitempty"`
	// Unrecognized says a field was of a shape scheck does not read: the
	// rule never disproves from it.
	Unrecognized bool `json:"unrecognized,omitempty"`
}

// PortRule is one allowed or denied entry: a protocol and its ports.
type PortRule struct {
	Protocol string   `json:"protocol"`
	Ports    []string `json:"ports,omitempty"`
}

func decodeFirewall(it map[string]any) (Firewall, bool) {
	n, ok := name(it)
	if !ok {
		return Firewall{}, false
	}
	f := Firewall{Name: n}
	if s, ok := it["network"].(string); ok {
		f.Network = networkPath(s)
	}
	f.Direction, _ = it["direction"].(string)
	if p, ok := it["priority"].(float64); ok && p == float64(int(p)) && p >= 0 && p <= 65535 {
		v := int(p)
		f.Priority = &v
	}
	f.Disabled = boolean(it, "disabled")
	var good [6]bool
	f.SourceRanges, good[0] = strs(it, "sourceRanges")
	f.SourcesUnrecognized = !good[0]
	f.SourceTags, good[1] = strs(it, "sourceTags")
	f.SourceAccounts, good[2] = strs(it, "sourceServiceAccounts")
	f.TargetTags, good[3] = strs(it, "targetTags")
	f.TargetAccounts, good[4] = strs(it, "targetServiceAccounts")
	f.DestinationRanges, good[5] = strs(it, "destinationRanges")
	for _, k := range []string{"sourceRanges", "sourceTags", "sourceServiceAccounts"} {
		if _, present := it[k]; present {
			f.SourcesGiven = true
		}
	}
	for _, g := range good {
		f.Unrecognized = f.Unrecognized || !g
	}
	var okA, okD bool
	f.Allowed, okA = portRules(it, "allowed")
	f.Denied, okD = portRules(it, "denied")
	f.AllowedUnrecognized = !okA
	f.Unrecognized = f.Unrecognized || !okA || !okD || f.Network == "" || f.Priority == nil
	return f, true
}

func portRules(it map[string]any, key string) ([]PortRule, bool) {
	v, present := it[key]
	if !present {
		return nil, true
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, false
	}
	var out []PortRule
	whole := true
	for _, e := range arr {
		obj, ok := e.(map[string]any)
		if !ok {
			whole = false
			continue
		}
		proto, ok := obj["IPProtocol"].(string)
		ports, good := strs(obj, "ports")
		if !ok || !good {
			whole = false
		}
		out = append(out, PortRule{Protocol: strings.ToLower(proto), Ports: ports})
	}
	return out, whole
}

// Instance is one VM, as the aggregated instance list kept it.
type Instance struct {
	// Project is the project whose list returned it.
	Project    string      `json:"project"`
	Name       string      `json:"name"`
	Zone       string      `json:"zone,omitempty"`
	Status     string      `json:"status,omitempty"`
	Tags       []string    `json:"tags,omitempty"`
	Interfaces []Interface `json:"interfaces,omitempty"`
	Accounts   []VMAccount `json:"service_accounts,omitempty"`
	// Unrecognized says its tags, interfaces or service accounts were of a
	// shape scheck does not read: whether a rule targets it is unknown.
	Unrecognized bool `json:"unrecognized,omitempty"`
}

// Interface is one network interface: the network it is on and, for each
// IP version, whether it has an external address: an access config for
// IPv4, an IPv6 access config for IPv6. A stopped VM's ephemeral address is
// configured without the address, so a config's type alone counts. nil is
// a config scheck does not read: unknown, never "no external address"
// (docs/spec/gcp-collector.md, "Network").
type Interface struct {
	Network   string `json:"network"`
	External4 *bool  `json:"external_ipv4"`
	External6 *bool  `json:"external_ipv6"`
}

// VMAccount is the service account an instance runs as, with its scopes.
type VMAccount struct {
	Email  string   `json:"email"`
	Scopes []string `json:"scopes,omitempty"`
}

func decodeInstance(project string) func(map[string]any) (Instance, bool) {
	return func(it map[string]any) (Instance, bool) {
		n, ok := name(it)
		if !ok {
			return Instance{}, false
		}
		in := Instance{Project: project, Name: n}
		in.Status, _ = it["status"].(string)
		if z, ok := it["zone"].(string); ok {
			in.Zone = z[strings.LastIndex(z, "/")+1:]
		}
		tags, present := object(it, "tags")
		switch {
		case !present:
		case tags == nil:
			in.Unrecognized = true
		default:
			var good bool
			in.Tags, good = strs(tags, "items")
			in.Unrecognized = in.Unrecognized || !good
		}
		nics, ok := it["networkInterfaces"].([]any)
		if !ok || len(nics) == 0 {
			// Every instance has an interface: none read is not "none".
			in.Unrecognized = true
		}
		for _, raw := range nics {
			nic, ok := raw.(map[string]any)
			if !ok {
				in.Unrecognized = true
				continue
			}
			s, _ := nic["network"].(string)
			i := Interface{Network: networkPath(s),
				External4: externalOf(nic, "accessConfigs", "ONE_TO_ONE_NAT", "natIP", false),
				External6: externalOf(nic, "ipv6AccessConfigs", "DIRECT_IPV6", "externalIpv6", true)}
			if i.Network == "" {
				in.Unrecognized = true
			}
			in.Interfaces = append(in.Interfaces, i)
		}
		if v, present := it["serviceAccounts"]; present {
			arr, ok := v.([]any)
			if !ok {
				in.Unrecognized = true
			}
			for _, raw := range arr {
				obj, ok := raw.(map[string]any)
				email, _ := obj["email"].(string)
				scopes, good := strs(obj, "scopes")
				if !ok || email == "" || strings.Contains(email, "[REDACTED:") || !good {
					in.Unrecognized = true
					continue
				}
				in.Accounts = append(in.Accounts, VMAccount{Email: strings.ToLower(email), Scopes: scopes})
			}
		}
		return in, true
	}
}

// externalOf reads one IP version's access configs of an interface: an
// absent list is none, as Google leaves an empty list out; a config of
// the version's type, or holding an address of the version, is an
// external address; any other shape, or a config with neither, is
// unknown (nil), never "no external address".
func externalOf(nic map[string]any, key, kind, address string, v6 bool) *bool {
	no, yes := false, true
	v, present := nic[key]
	if !present {
		return &no
	}
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := &no
	for _, raw := range arr {
		obj, _ := raw.(map[string]any)
		t, _ := obj["type"].(string)
		a, _ := obj[address].(string)
		ip, err := netip.ParseAddr(a)
		if obj != nil && (t == kind || t == "" && err == nil && ip.Is4() != v6) {
			return &yes
		}
		out = nil
	}
	return out
}

// Instance status classes (docs/spec/gcp-collector.md, "Network"): a
// running one is reached, a stopped one is not, any other is unknown.
var (
	runningStatus = []string{"PROVISIONING", "STAGING", "RUNNING", "REPAIRING"}
	stoppedStatus = []string{"STOPPING", "STOPPED", "TERMINATED", "SUSPENDING", "SUSPENDED"}
)

// ForwardingRule is one forwarding rule of the aggregated list.
type ForwardingRule struct {
	Name     string   `json:"name"`
	Scheme   string   `json:"load_balancing_scheme,omitempty"`
	Protocol string   `json:"protocol,omitempty"`
	Range    string   `json:"port_range,omitempty"`
	Ports    []string `json:"ports,omitempty"`
	AllPorts *bool    `json:"all_ports,omitempty"`
	// Unrecognized says its ports were of a shape scheck does not read.
	Unrecognized bool `json:"unrecognized,omitempty"`
}

func decodeForwardingRule(it map[string]any) (ForwardingRule, bool) {
	n, ok := name(it)
	if !ok {
		return ForwardingRule{}, false
	}
	r := ForwardingRule{Name: n, AllPorts: boolean(it, "allPorts")}
	r.Scheme, _ = it["loadBalancingScheme"].(string)
	r.Protocol, _ = it["IPProtocol"].(string)
	r.Range, _ = it["portRange"].(string)
	var good bool
	r.Ports, good = strs(it, "ports")
	r.Unrecognized = !good
	return r, true
}

// external says the forwarding rule may take traffic from the internet:
// an EXTERNAL or EXTERNAL_MANAGED scheme, or one not given.
func (r ForwardingRule) external() bool {
	return r.Scheme == "" || r.Scheme == "EXTERNAL" || r.Scheme == "EXTERNAL_MANAGED"
}

// carries says the forwarding rule may carry proto/port to its backends;
// a rule that names no port, or names one scheck cannot read, may.
func (r ForwardingRule) carries(proto string, port int) bool {
	switch strings.ToUpper(r.Protocol) {
	case "", "L3_DEFAULT":
	case strings.ToUpper(proto):
	default:
		return false
	}
	if r.Unrecognized || r.AllPorts != nil && *r.AllPorts {
		return true
	}
	if r.Range == "" && len(r.Ports) == 0 {
		return true
	}
	for _, p := range append([]string{r.Range}, r.Ports...) {
		if p == "" {
			continue
		}
		if in, ok := portIn(p, port); !ok || in {
			return true
		}
	}
	return false
}

// portIn says a port entry ("22" or "1000-2000") holds port; ok is false
// when the entry is not one.
func portIn(entry string, port int) (in, ok bool) {
	lo, hi, isRange := strings.Cut(entry, "-")
	a, errA := strconv.Atoi(lo)
	b := a
	var errB error
	if isRange {
		b, errB = strconv.Atoi(hi)
	}
	if errA != nil || errB != nil || a < 0 || b > 65535 || a > b {
		return false, false
	}
	return a <= port && port <= b, true
}
