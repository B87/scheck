package gcp

import (
	"slices"
	"strings"
	"testing"

	"github.com/b87/scheck/internal/engagement/gate"
	"github.com/b87/scheck/internal/finding"
)

// The firewall and Cloud SQL rules over typed lists, each firing, disproved
// and abstaining (docs/spec/gcp-collector.md, "Network", "Cloud SQL",
// "Verification").

const (
	netDefault = "https://www.googleapis.com/compute/v1/projects/example-prod/global/networks/default"
	fwPrefix   = "gcp:example-prod/firewalls/"
)

func fw(name, extra string) string {
	return `{"name":"` + name + `","network":"` + netDefault + `","direction":"INGRESS","priority":1000,"disabled":false` + extra + `}`
}

const sshFromAnywhere = `,"sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]`

func vmOn(name, status, nic, extra string) string {
	return `{"name":"` + name + `","zone":"https://www.googleapis.com/compute/v1/projects/example-prod/zones/europe-west1-b","status":"` + status + `",` +
		`"networkInterfaces":[` + nic + `]` + extra + `}`
}

const (
	nicExternal = `{"network":"` + netDefault + `","accessConfigs":[{"natIP":"203.0.113.7","type":"ONE_TO_ONE_NAT"}]}`
	nicStopped  = `{"network":"` + netDefault + `","accessConfigs":[{"type":"ONE_TO_ONE_NAT"}]}`
	nicInternal = `{"network":"` + netDefault + `"}`
)

func network(firewalls, instances, forwarding []string) *world {
	return &world{lists: map[string]string{
		OpFirewalls + " example-prod":       "[" + strings.Join(firewalls, ",") + "]",
		OpInstances + " example-prod":       "[" + strings.Join(instances, ",") + "]",
		OpForwardingRules + " example-prod": "[" + strings.Join(forwarding, ",") + "]",
	}}
}

func judgeNetwork(t *testing.T, w *world) ([]finding.Judgment, []Note) {
	t.Helper()
	e := checked(t, projectRoot("none"), w, Context{})
	return Judge(e, "asset", Context{}), Notes(e, "asset", Context{})
}

func notesText(ns []Note) string {
	var out []string
	for _, n := range ns {
		out = append(out, n.Detail)
	}
	return strings.Join(out, "\n")
}

func TestFirewallAdminPort(t *testing.T) {
	ssh := fw("default-allow-ssh", sshFromAnywhere)
	for _, tc := range []struct {
		name               string
		w                  *world
		verdict, reason    string
		excerpt, note, not string
	}{
		{"a running VM with an external address", network([]string{ssh}, []string{vmOn("web", "RUNNING", nicExternal, "")}, nil),
			fired, "", "reach tcp:22 (SSH) on web in example-prod", "", ""},
		{"protocol by number", network([]string{fw("ssh-6", `,"sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"6","ports":["20-25"]}]`)}, []string{vmOn("web", "RUNNING", nicExternal, "")}, nil),
			fired, "", "tcp:22 (SSH)", "", ""},
		{"no instance behind it has an external address", network([]string{ssh}, []string{vmOn("app", "RUNNING", nicInternal, "")}, nil),
			disproved, "", "no instance behind it has an external IPv4 address (app in example-prod)", "", ""},
		{"an external load balancer may carry it", network([]string{ssh}, []string{vmOn("app", "RUNNING", nicInternal, "")},
			[]string{`{"name":"lb","loadBalancingScheme":"EXTERNAL","IPProtocol":"TCP","portRange":"20-30"}`}),
			abstained, reasonExternalLB, "", "", ""},
		{"an internal load balancer does not", network([]string{ssh}, []string{vmOn("app", "RUNNING", nicInternal, "")},
			[]string{`{"name":"ilb","loadBalancingScheme":"INTERNAL","IPProtocol":"TCP","ports":["22"]}`}),
			disproved, "", "no instance behind it has an external IPv4 address", "", ""},
		{"only a stopped VM", network([]string{ssh}, []string{vmOn("web", "TERMINATED", nicStopped, "")}, nil),
			disproved, "", "are stopped (web in example-prod)", "would let the internet reach tcp:22 (SSH) on web in example-prod (stopped) once it starts", ""},
		{"a dormant rule", network([]string{ssh}, nil, nil),
			disproved, "", "the rule is dormant", "no instance is behind it now", ""},
		{"an unrecognized state", network([]string{ssh}, []string{vmOn("web", "HIBERNATING", nicExternal, "")}, nil),
			abstained, reasonInstanceStatus, "", "", ""},
		{"no state", network([]string{ssh}, []string{`{"name":"web","networkInterfaces":[` + nicExternal + `]}`}, nil),
			abstained, reasonInstanceStatus, "", "", ""},
		{"a deny of higher precedence", network([]string{ssh, fw("deny-ssh", `,"priority":900,"sourceRanges":["0.0.0.0/0"],"denied":[{"IPProtocol":"tcp","ports":["22"]}]`)},
			[]string{vmOn("web", "RUNNING", nicExternal, "")}, nil),
			disproved, "", "a deny rule of higher precedence blocks it", "", ""},
		{"a deny at the same priority", network([]string{ssh, fw("deny-ssh", `,"sourceRanges":["0.0.0.0/0"],"denied":[{"IPProtocol":"all"}]`)},
			[]string{vmOn("web", "RUNNING", nicExternal, "")}, nil),
			abstained, reasonEvidence, "", "", ""},
		{"a deny by tag only does not block the internet", network([]string{ssh, fw("deny-ssh", `,"priority":10,"sourceTags":["x"],"denied":[{"IPProtocol":"tcp"}]`)},
			[]string{vmOn("web", "RUNNING", nicExternal, "")}, nil),
			fired, "", "web in example-prod", "", ""},
		{"a target tag the VM lacks", network([]string{fw("ssh-web", sshFromAnywhere+`,"targetTags":["web"]`)}, []string{vmOn("db", "RUNNING", nicExternal, "")}, nil),
			disproved, "", "dormant", "", ""},
		{"a target tag the VM has", network([]string{fw("ssh-web", sshFromAnywhere+`,"targetTags":["web"]`)}, []string{vmOn("web", "RUNNING", nicExternal, `,"tags":{"items":["web"]}`)}, nil),
			fired, "", "instances tagged web", "", ""},
		{"a target service account", network([]string{fw("ssh-sa", sshFromAnywhere+`,"targetServiceAccounts":["app@example-prod.iam.gserviceaccount.com"]`)},
			[]string{vmOn("web", "RUNNING", nicExternal, `,"serviceAccounts":[{"email":"app@example-prod.iam.gserviceaccount.com","scopes":[]}]`)}, nil),
			fired, "", "instances running as app@", "", ""},
		{"a rule with no source at all", network([]string{fw("odd", `,"allowed":[{"IPProtocol":"tcp","ports":["22"]}]`)}, []string{vmOn("web", "RUNNING", nicExternal, "")}, nil),
			abstained, reasonEvidence, "", "", "names no source range"},
		{"a protocol scheme does not know", network([]string{fw("gre", `,"sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"gre"}]`)}, []string{vmOn("web", "RUNNING", nicExternal, "")}, nil),
			abstained, reasonEvidence, "", "", "was not recognized"},
		{"an allow to some destinations only", network([]string{fw("ssh-dest", sshFromAnywhere+`,"destinationRanges":["203.0.113.7/32"]`)}, []string{vmOn("web", "RUNNING", nicExternal, "")}, nil),
			abstained, reasonDestination, "", "", "applies only to traffic sent to 203.0.113.7/32"},
		{"an allow to some destinations, only a stopped VM", network([]string{fw("ssh-dest", sshFromAnywhere+`,"destinationRanges":["203.0.113.7/32"]`)}, []string{vmOn("web", "TERMINATED", nicStopped, "")}, nil),
			disproved, "", "are stopped", "may let the internet reach tcp:22 (SSH) on web in example-prod (stopped) once it starts, if it holds an address in 203.0.113.7/32", ""},
		{"an allow to some destinations, with no instance behind it", network([]string{fw("ssh-dest", sshFromAnywhere+`,"destinationRanges":["203.0.113.7/32"],"targetTags":["x"]`)}, []string{vmOn("web", "RUNNING", nicExternal, "")}, nil),
			disproved, "", "dormant", "", ""},
		{"allowed of an unread shape, beside a deny", network([]string{fw("odd", `,"sourceRanges":["0.0.0.0/0"],"allowed":null,"denied":[{"IPProtocol":"udp"}]`)}, []string{vmOn("web", "RUNNING", nicExternal, "")}, nil),
			abstained, reasonEvidence, "", "", "was not recognized"},
		{"an allowed entry of an unread shape", network([]string{fw("odd", `,"sourceRanges":["0.0.0.0/0"],"allowed":[null]`)}, []string{vmOn("web", "RUNNING", nicExternal, "")}, nil),
			abstained, reasonEvidence, "", "", "was not recognized"},
		{"source ranges of an unread shape", network([]string{fw("odd", `,"sourceRanges":null,"allowed":[{"IPProtocol":"tcp","ports":["22"]}]`)}, []string{vmOn("web", "RUNNING", nicExternal, "")}, nil),
			abstained, reasonEvidence, "", "", "was not recognized"},
		{"a disabled flag not returned", network([]string{`{"name":"nodis","network":"` + netDefault + `","direction":"INGRESS","priority":1000` + sshFromAnywhere + `}`}, []string{vmOn("web", "RUNNING", nicExternal, "")}, nil),
			abstained, reasonEvidence, "", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			js, notes := judgeNetwork(t, tc.w)
			var key string
			for _, j := range js {
				if j.ID == IDFirewallAdminPortOpen && strings.HasPrefix(j.Subject.Key, fwPrefix) {
					key = j.Subject.Key
				}
			}
			if key == "" {
				t.Fatalf("no rule judged: %+v", verdicts(js, IDFirewallAdminPortOpen))
			}
			j := one(t, js, IDFirewallAdminPortOpen, key, tc.verdict, tc.reason)
			if !strings.Contains(j.Excerpt, tc.excerpt) || !strings.Contains(notesText(notes), tc.note) || !strings.Contains(strings.Join(j.NotChecked, " "), tc.not) {
				t.Fatalf("%+v\nnotes: %s", j, notesText(notes))
			}
			if tc.verdict == fired && (len(j.NotChecked) == 0 || j.NotChecked[0] != notCheckedListens) {
				t.Fatalf("%+v", j)
			}
			if _, ok := verdicts(js, IDFirewallAdminPortOpen)["gcp:example-prod/firewalls"]; ok {
				t.Fatal("a project-level verdict beside a judged rule over a whole list")
			}
		})
	}
}

// A deny that names destination ranges never blocks: which instance holds
// which address is not read, so the allow fires and says the deny was not
// counted (docs/spec/gcp-collector.md, "Network").
func TestFirewallDenyToSomeDestinationsDoesNotBlock(t *testing.T) {
	deny := fw("deny-ssh", `,"priority":100,"sourceRanges":["0.0.0.0/0"],"destinationRanges":["10.0.0.99/32"],"denied":[{"IPProtocol":"tcp","ports":["22"]}]`)
	js, _ := judgeNetwork(t, network([]string{fw("default-allow-ssh", sshFromAnywhere), deny}, []string{vmOn("web", "RUNNING", nicExternal, "")}, nil))
	j := one(t, js, IDFirewallAdminPortOpen, fwPrefix+"default-allow-ssh", fired, "")
	if !strings.Contains(j.Excerpt, "web in example-prod") || len(j.NotChecked) != 2 || !strings.Contains(j.NotChecked[1], "deny-ssh applies only to some destination addresses") {
		t.Fatalf("%+v", j)
	}
	// One of lower precedence is not named.
	deny = fw("deny-ssh", `,"priority":2000,"sourceRanges":["0.0.0.0/0"],"destinationRanges":["10.0.0.99/32"],"denied":[{"IPProtocol":"tcp","ports":["22"]}]`)
	js, _ = judgeNetwork(t, network([]string{fw("default-allow-ssh", sshFromAnywhere), deny}, []string{vmOn("web", "RUNNING", nicExternal, "")}, nil))
	if j := one(t, js, IDFirewallAdminPortOpen, fwPrefix+"default-allow-ssh", fired, ""); len(j.NotChecked) != 1 {
		t.Fatalf("%+v", j)
	}
}

// An IPv4 source reaches only an external IPv4 address and an IPv6 source
// only an IPv6 one, a deny on one version blocks only that path, and an
// interface whose IPv6 configs were not recognized is unknown, never "no
// external address" (docs/spec/gcp-collector.md, "Network").
func TestFirewallIPVersions(t *testing.T) {
	const (
		nicDual = `{"network":"` + netDefault + `","accessConfigs":[{"type":"ONE_TO_ONE_NAT","natIP":"203.0.113.7"}],"ipv6AccessConfigs":[{"type":"DIRECT_IPV6","externalIpv6":"2001:db8::7"}]}`
		nicV6   = `{"network":"` + netDefault + `","ipv6AccessConfigs":[{"externalIpv6":"2001:db8::7"}]}`
		nicOdd6 = `{"network":"` + netDefault + `","accessConfigs":[{"type":"ONE_TO_ONE_NAT","natIP":"203.0.113.7"}],"ipv6AccessConfigs":null}`
		nicBad4 = `{"network":"` + netDefault + `","accessConfigs":[{}]}`
	)
	from6 := fw("ssh6", `,"sourceRanges":["::/0"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]`)
	both := fw("ssh-both", `,"sourceRanges":["0.0.0.0/0","::/0"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]`)
	deny4 := fw("deny4", `,"priority":900,"sourceRanges":["0.0.0.0/0"],"denied":[{"IPProtocol":"tcp","ports":["22"]}]`)
	for _, tc := range []struct {
		name            string
		fws             []string
		nic             string
		key             string
		verdict, reason string
		text            string
	}{
		{"::/0 and an IPv4-only VM", []string{from6}, nicExternal, "ssh6", disproved, "", "no instance behind it has an external IPv6 address (web in example-prod)"},
		{"::/0 and an IPv6 VM", []string{from6}, nicV6, "ssh6", fired, "", "each running with an external IPv6 address"},
		{"both, the IPv4 path denied, an IPv4-only VM", []string{both, deny4}, nicExternal, "ssh-both", disproved, "", "a deny rule of higher precedence blocks it for web in example-prod"},
		{"both, the IPv4 path denied, a dual-stack VM", []string{both, deny4}, nicDual, "ssh-both", fired, "", "each running with an external IPv6 address"},
		{"both, a dual-stack VM", []string{both}, nicDual, "ssh-both", fired, "", "each running with an external address"},
		{"::/0 and IPv6 configs not recognized", []string{from6}, nicOdd6, "ssh6", abstained, reasonEvidence, "has an external IPv6 address was not recognized"},
		{"both, the IPv4 path denied, IPv6 configs not recognized", []string{both, deny4}, nicOdd6, "ssh-both", abstained, reasonEvidence, "has an external address was not recognized"},
		{"an IPv4 config with neither type nor address", []string{fw("ssh", sshFromAnywhere)}, nicBad4, "ssh", abstained, reasonEvidence, "has an external IPv4 address was not recognized"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			js, _ := judgeNetwork(t, network(tc.fws, []string{vmOn("web", "RUNNING", tc.nic, "")}, nil))
			j := one(t, js, IDFirewallAdminPortOpen, fwPrefix+tc.key, tc.verdict, tc.reason)
			if !strings.Contains(j.Excerpt+" "+strings.Join(j.NotChecked, " "), tc.text) {
				t.Fatalf("%+v", j)
			}
		})
	}
}

// What is not the internet, ports in neither table, and a project with no
// rule that opens a table port: one disproval for the project.
func TestFirewallNotTheInternet(t *testing.T) {
	for _, rule := range []string{
		fw("iap", `,"sourceRanges":["35.235.240.0/20"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]`),
		fw("health", `,"sourceRanges":["130.211.0.0/22","35.191.0.0/16"],"allowed":[{"IPProtocol":"tcp"}]`),
		fw("default-allow-internal", `,"sourceRanges":["10.128.0.0/9"],"allowed":[{"IPProtocol":"all"}]`),
		fw("private-8", `,"sourceRanges":["10.0.0.0/8"],"allowed":[{"IPProtocol":"tcp","ports":["22"]}]`),
		fw("web", `,"sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["80","443"]}]`),
		fw("egress", `,"direction":"EGRESS","destinationRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"all"}]`),
		fw("off", `,"disabled":true`+sshFromAnywhere),
	} {
		js, _ := judgeNetwork(t, network([]string{rule}, []string{vmOn("web", "RUNNING", nicExternal, "")}, nil))
		for _, id := range []string{IDFirewallAdminPortOpen, IDFirewallDBPortOpen} {
			if len(verdicts(js, id)) != 1 {
				t.Fatalf("%s: %+v", rule, verdicts(js, id))
			}
			one(t, js, id, "gcp:example-prod/firewalls", disproved, "")
		}
	}
}

// A rule open on every tcp port reaches every table, with the shared
// table's names; a service with no sign-in raises.
func TestFirewallDatabaseAndUnauthenticated(t *testing.T) {
	all := fw("allow-all", `,"sourceRanges":["0.0.0.0/0","::/0"],"allowed":[{"IPProtocol":"tcp"}]`)
	js, _ := judgeNetwork(t, network([]string{all}, []string{vmOn("web", "RUNNING", nicExternal, "")}, nil))
	j := one(t, js, IDFirewallDBPortOpen, fwPrefix+"allow-all", fired, "")
	if !strings.Contains(j.Excerpt, "tcp:5432 (PostgreSQL)") || !strings.Contains(j.Excerpt, "0.0.0.0/0, ::/0") {
		t.Fatal(j.Excerpt)
	}
	a := one(t, js, IDFirewallAdminPortOpen, fwPrefix+"allow-all", fired, "")
	if !a.Has("unauthenticated_default") || !strings.Contains(a.Excerpt, "Docker Engine API without TLS") || !strings.Contains(a.Excerpt, "tcp:22 (SSH)") {
		t.Fatalf("%+v", a)
	}
	if strings.Contains(a.Excerpt, "Jupyter") {
		t.Fatal("a service with no port reached a firewall excerpt")
	}
	// The kubelet's read-only port shares the flag with the host rules.
	ro := fw("kubelet-ro", `,"sourceRanges":["0.0.0.0/0"],"allowed":[{"IPProtocol":"tcp","ports":["10255"]}]`)
	js, _ = judgeNetwork(t, network([]string{ro}, []string{vmOn("node", "RUNNING", nicExternal, "")}, nil))
	if j := one(t, js, IDFirewallAdminPortOpen, fwPrefix+"kubelet-ro", fired, ""); !j.Has("unauthenticated_default") {
		t.Fatalf("%+v", j)
	}
	// SSH alone does not raise.
	js, _ = judgeNetwork(t, network([]string{fw("ssh", sshFromAnywhere)}, []string{vmOn("web", "RUNNING", nicExternal, "")}, nil))
	if j := one(t, js, IDFirewallAdminPortOpen, fwPrefix+"ssh", fired, ""); len(j.Attributes) != 0 {
		t.Fatalf("%+v", j)
	}
}

// Lists not read whole: a rule fires on a VM it saw and never disproves;
// a list that failed abstains with its own reason; compute off in the
// project is that family's alone.
func TestFirewallPartialAndFailedLists(t *testing.T) {
	ssh := fw("default-allow-ssh", sshFromAnywhere)
	cut := &gate.Population{Incomplete: []string{"scope_warning"}}
	// Instances cut: fires on what was seen, abstains where nothing reached.
	w := network([]string{ssh}, []string{vmOn("web", "RUNNING", nicExternal, "")}, nil)
	w.pops = map[string]*gate.Population{OpInstances + " example-prod": cut}
	js, _ := judgeNetwork(t, w)
	one(t, js, IDFirewallAdminPortOpen, fwPrefix+"default-allow-ssh", fired, "")
	w = network([]string{ssh}, nil, nil)
	w.pops = map[string]*gate.Population{OpInstances + " example-prod": cut}
	js, _ = judgeNetwork(t, w)
	one(t, js, IDFirewallAdminPortOpen, fwPrefix+"default-allow-ssh", abstained, reasonEvidence)
	// The firewall list cut: a deny may be unseen, so nothing fires, and the
	// project is not disproved.
	w = network([]string{ssh}, []string{vmOn("web", "RUNNING", nicExternal, "")}, nil)
	w.pops = map[string]*gate.Population{OpFirewalls + " example-prod": {Incomplete: []string{"page_limit"}}}
	js, _ = judgeNetwork(t, w)
	one(t, js, IDFirewallAdminPortOpen, fwPrefix+"default-allow-ssh", abstained, "limit_reached")
	one(t, js, IDFirewallAdminPortOpen, "gcp:example-prod/firewalls", abstained, "limit_reached")
	// Forwarding rules not read: an internal VM's rule is not disproved.
	w = network([]string{ssh}, []string{vmOn("app", "RUNNING", nicInternal, "")}, nil)
	w.status = map[string]int{OpForwardingRules + " example-prod": 403}
	js, _ = judgeNetwork(t, w)
	one(t, js, IDFirewallAdminPortOpen, fwPrefix+"default-allow-ssh", abstained, "insufficient_permission:resourcemanager.projects.getIamPolicy")
	// Compute off in the project: the firewall family abstains; IAM and
	// Cloud SQL still decide.
	w = &world{policies: map[string]string{"example-prod": "{}"}, status: map[string]int{OpFirewalls + " example-prod": 403, OpInstances + " example-prod": 403, OpForwardingRules + " example-prod": 403},
		reasons: map[string]string{OpFirewalls + " example-prod": "unavailable:api_disabled", OpInstances + " example-prod": "unavailable:api_disabled", OpForwardingRules + " example-prod": "unavailable:api_disabled"}}
	e := checked(t, projectRoot("none"), w, Context{})
	js = Judge(e, "asset", Context{})
	for _, id := range []string{IDFirewallAdminPortOpen, IDFirewallDBPortOpen} {
		one(t, js, id, "gcp:example-prod/firewalls", abstained, "unavailable:api_disabled")
	}
	one(t, js, IDPublicBinding, "gcp:example-prod", disproved, "")
	if e.Check.Cut != "" || e.Check.Selection.Read != 1 || e.Outcome().Status != OutcomeComplete || e.PopulationIncomplete() {
		t.Fatalf("a disabled API changed the root's population: %+v %+v", e.Check, e.Outcome())
	}
}

// A list in two pages: the VM that makes the rule fire, and the deny that
// blocks it, are on the second page, and each is read before judging.
func TestFirewallListsArePagedToTheEnd(t *testing.T) {
	ssh := fw("default-allow-ssh", sshFromAnywhere)
	w := network([]string{ssh}, []string{vmOn("app", "RUNNING", nicInternal, "")}, nil)
	w.lists[OpInstances+" example-prod page2"] = "[" + vmOn("web", "RUNNING", nicExternal, "") + "]"
	js, _ := judgeNetwork(t, w)
	if j := one(t, js, IDFirewallAdminPortOpen, fwPrefix+"default-allow-ssh", fired, ""); !strings.Contains(j.Excerpt, "web in example-prod") || len(j.Reads) != 3 {
		t.Fatalf("%+v", j)
	}
	w = network([]string{ssh}, []string{vmOn("web", "RUNNING", nicExternal, "")}, nil)
	w.lists[OpFirewalls+" example-prod page2"] = "[" + fw("deny-ssh", `,"priority":900,"sourceRanges":["0.0.0.0/0"],"denied":[{"IPProtocol":"tcp","ports":["22"]}]`) + "]"
	js, _ = judgeNetwork(t, w)
	one(t, js, IDFirewallAdminPortOpen, fwPrefix+"default-allow-ssh", disproved, "")
}

// Under a whole organization, a Shared VPC host project's rule is joined
// with the instances of the service projects on its network, cites only
// the lists it rests on, and a rule nothing uses there is dormant.
func TestFirewallSharedVPCHostRead(t *testing.T) {
	const hostNet = "https://www.googleapis.com/compute/v1/projects/host/global/networks/shared"
	e := orgRoot("host", "svc-a", "svc-b")
	ruleOn := func(name, extra string) string {
		return `{"name":"` + name + `","network":"` + hostNet + `","direction":"INGRESS","priority":1000,"disabled":false` + extra + `}`
	}
	w := &world{lists: map[string]string{
		OpFirewalls + " host":  "[" + ruleOn("allow-ssh", sshFromAnywhere) + "," + ruleOn("allow-db", `,"sourceRanges":["0.0.0.0/0"],"targetTags":["db"],"allowed":[{"IPProtocol":"tcp","ports":["5432"]}]`) + "]",
		OpInstances + " svc-a": `[{"name":"web","status":"RUNNING","networkInterfaces":[{"network":"` + hostNet + `","accessConfigs":[{"natIP":"203.0.113.5"}]}]}]`,
	}}
	got := CollectProjects(t.Context(), w, Target{Asset: "root", Stage: "check"}, e, Select(e, "root", Context{}))
	js := Judge(got, "root", Context{})
	j := one(t, js, IDFirewallAdminPortOpen, "gcp:host/firewalls/allow-ssh", fired, "")
	if !strings.Contains(j.Excerpt, "web in svc-a") {
		t.Fatal(j.Excerpt)
	}
	// The host's own list and svc-a's, never svc-b's.
	var svcB string
	for _, p := range got.Check.Projects {
		if p.ID == "svc-b" {
			svcB = p.Instances.Reads[0].RequestID
		}
	}
	if len(j.Reads) != 3 || slices.Contains(j.Reads, svcB) {
		t.Fatalf("reads %v (svc-b %s)", j.Reads, svcB)
	}
	one(t, js, IDFirewallDBPortOpen, "gcp:host/firewalls/allow-db", disproved, "")
	if _, ok := verdicts(js, IDFirewallAdminPortOpen)["gcp:host/firewalls"]; ok {
		t.Fatal("a shared VPC gap for a host project that was read")
	}
}

// An instance on a network of a project the root does not read: its
// firewall rules are unknown, said once per host project.
func TestFirewallSharedVPCHostNotRead(t *testing.T) {
	host := `{"network":"https://www.googleapis.com/compute/v1/projects/example-host/global/networks/shared","accessConfigs":[{"natIP":"203.0.113.9"}]}`
	w := network(nil, []string{vmOn("a", "RUNNING", host, ""), vmOn("b", "RUNNING", host, "")}, nil)
	js, _ := judgeNetwork(t, w)
	j := one(t, js, IDFirewallAdminPortOpen, "gcp:example-host/firewalls", abstained, reasonSharedVPC)
	if !strings.Contains(j.NotChecked[0], "2 instances use a network of example-host") {
		t.Fatal(j.NotChecked)
	}
	one(t, js, IDFirewallAdminPortOpen, "gcp:example-prod/firewalls", disproved, "")
}

// Under an organization, a project left unread (an exclusion) may hold
// instances on any network: a dormant rule is not disproved.
func TestFirewallOrganizationNotWhole(t *testing.T) {
	e := orgRoot("example-prod")
	e.Excluded = 1
	w := network([]string{fw("default-allow-ssh", sshFromAnywhere)}, nil, nil)
	got := CollectProjects(t.Context(), w, Target{Asset: "root", Stage: "check"}, e, Select(e, "root", Context{}))
	js := Judge(got, "root", Context{})
	j := one(t, js, IDFirewallAdminPortOpen, fwPrefix+"default-allow-ssh", abstained, reasonInventory)
	if !strings.Contains(j.NotChecked[0], "Shared VPC") {
		t.Fatal(j.NotChecked)
	}
}

func TestCoversAndRanges(t *testing.T) {
	for _, tc := range []struct {
		r     PortRule
		proto string
		port  int
		want  tri
	}{
		{PortRule{Protocol: "tcp"}, "tcp", 22, yes},
		{PortRule{Protocol: "tcp", Ports: []string{"1-1024"}}, "tcp", 22, yes},
		{PortRule{Protocol: "tcp", Ports: []string{"80"}}, "tcp", 22, no},
		{PortRule{Protocol: "udp"}, "tcp", 22, no},
		{PortRule{Protocol: "17"}, "udp", 161, yes},
		{PortRule{Protocol: "all"}, "udp", 161, yes},
		{PortRule{Protocol: "icmp"}, "tcp", 22, no},
		{PortRule{Protocol: "47"}, "tcp", 22, no},
		{PortRule{Protocol: "gre"}, "tcp", 22, unknown},
		{PortRule{Protocol: "tcp", Ports: []string{"x"}}, "tcp", 22, unknown},
	} {
		if got := tc.r.covers(tc.proto, tc.port); got != tc.want {
			t.Fatalf("%+v %s:%d = %d", tc.r, tc.proto, tc.port, got)
		}
	}
	for s, want := range map[string]bool{"0.0.0.0/0": true, "::/0": true, "1.0.0.0/8": true, "0.0.0.0/1": true, "1.0.0.0/9": false,
		"10.0.0.0/8": false, "fc00::/7": false, "203.0.113.7": false, "35.235.240.0/20": false} {
		p, ok := sourceRange(s)
		if !ok || wideRange(p) != want {
			t.Fatalf("%s: %v", s, !want)
		}
	}
	if !strings.HasPrefix(PortsVersion, "gcp-ports:") || !slices.ContainsFunc(adminServices(), func(s portService) bool { return s.name == "SSH" }) {
		t.Fatal(PortsVersion)
	}
}

func sqlWorld(items ...string) *world {
	return &world{lists: map[string]string{OpSQLInstances + " example-prod": "[" + strings.Join(items, ",") + "]"}}
}

func sqlOf(name, ip, backup string) string {
	out := `{"name":"` + name + `","instanceType":"CLOUD_SQL_INSTANCE","settings":{"deletionProtectionEnabled":true`
	if ip != "" {
		out += `,"ipConfiguration":` + ip
	}
	if backup != "" {
		out += `,"backupConfiguration":` + backup
	}
	return out + `}}`
}

func TestSQLRules(t *testing.T) {
	const key = "gcp:example-prod/sql/main"
	for _, tc := range []struct {
		name, item                 string
		public, ssl, backups       string
		publicWhy, sslWhy, backWhy string
		excerpt                    string
	}{
		{"open to everyone without encryption", sqlOf("main", `{"ipv4Enabled":true,"authorizedNetworks":[{"value":"0.0.0.0/0","name":"`+gcpDropped+`"}],"sslMode":"ALLOW_UNENCRYPTED_AND_ENCRYPTED"}`, `{"enabled":false,"pointInTimeRecoveryEnabled":false}`),
			fired, fired, fired, "", "", "", "it also accepts unencrypted connections"},
		{"private only", sqlOf("main", `{"ipv4Enabled":false,"privateNetwork":"projects/example-prod/global/networks/default","sslMode":"ENCRYPTED_ONLY"}`, `{"enabled":true}`),
			disproved, disproved, disproved, "", "", "", ""},
		{"public with no authorized network", sqlOf("main", `{"ipv4Enabled":true,"authorizedNetworks":[],"sslMode":"TRUSTED_CLIENT_CERTIFICATE_REQUIRED"}`, `{"enabled":true}`),
			disproved, disproved, disproved, "", "", "", "Cloud SQL Auth Proxy"},
		{"public with narrow networks", sqlOf("main", `{"ipv4Enabled":true,"authorizedNetworks":[{"value":"203.0.113.0/24"},{"value":"10.0.0.0/8"}],"requireSsl":false}`, `{"enabled":true}`),
			disproved, fired, disproved, "", "", "", "these addresses can connect directly: 203.0.113.0/24, 10.0.0.0/8"},
		{"public with networks not returned", sqlOf("main", `{"ipv4Enabled":true}`, `{}`),
			abstained, abstained, abstained, reasonEvidence, reasonEvidence, reasonEvidence, ""},
		{"no network settings, no backup settings", sqlOf("main", "", ""),
			abstained, abstained, abstained, reasonEvidence, reasonEvidence, reasonEvidence, ""},
		{"an unreadable network", sqlOf("main", `{"ipv4Enabled":true,"authorizedNetworks":[{"value":"anywhere"}],"requireSsl":true}`, `{"enabled":true}`),
			abstained, abstained, disproved, reasonEvidence, reasonEvidence, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			js := Judge(checked(t, projectRoot("none"), sqlWorld(tc.item), Context{}), "asset", Context{})
			p := one(t, js, IDSQLPublicAuthorizedNetworks, key, tc.public, tc.publicWhy)
			s := one(t, js, IDSQLSSLNotRequired, key, tc.ssl, tc.sslWhy)
			one(t, js, IDSQLBackupsDisabled, key, tc.backups, tc.backWhy)
			if !strings.Contains(p.Excerpt+s.Excerpt, tc.excerpt) {
				t.Fatalf("%s | %s", p.Excerpt, s.Excerpt)
			}
		})
	}
	js := Judge(checked(t, projectRoot("none"), sqlWorld(sqlOf("main", `{"ipv4Enabled":true,"authorizedNetworks":[{"value":"0.0.0.0/0"}],"sslMode":"ALLOW_UNENCRYPTED_AND_ENCRYPTED"}`, `{"enabled":false}`)), Context{}), "asset", Context{})
	if s := one(t, js, IDSQLSSLNotRequired, key, fired, ""); !s.Has("public_ip_direct") {
		t.Fatalf("%+v", s)
	}
	if b := one(t, js, IDSQLBackupsDisabled, key, fired, ""); !strings.Contains(b.Excerpt, "automated backups off") || strings.Contains(b.Excerpt, "declared") {
		t.Fatal(b.Excerpt)
	}
	// A declared backup is shown, never a disproval.
	c := Context{Backups: []string{"nightly pg_dump to gs://dumps"}}
	js = Judge(checked(t, projectRoot("none"), sqlWorld(sqlOf("main", "", `{"enabled":false}`)), c), "asset", c)
	if b := one(t, js, IDSQLBackupsDisabled, key, fired, ""); !strings.Contains(b.Excerpt, "You declared backups at nightly pg_dump to gs://dumps (not verified).") {
		t.Fatal(b.Excerpt)
	}
	// A read replica has its primary's backups; an unknown kind abstains.
	replica := strings.Replace(sqlOf("main", "", `{"enabled":false}`), "CLOUD_SQL_INSTANCE", "READ_REPLICA_INSTANCE", 1)
	one(t, Judge(checked(t, projectRoot("none"), sqlWorld(replica), Context{}), "asset", Context{}), IDSQLBackupsDisabled, key, disproved, "")
	odd := strings.Replace(sqlOf("main", "", `{"enabled":false}`), `"instanceType":"CLOUD_SQL_INSTANCE",`, "", 1)
	one(t, Judge(checked(t, projectRoot("none"), sqlWorld(odd), Context{}), "asset", Context{}), IDSQLBackupsDisabled, key, abstained, reasonEvidence)
}

// A Cloud SQL list the provider answered in part, or not at all: what was
// read is judged, and the list abstains on its own subject.
func TestSQLListNotWhole(t *testing.T) {
	w := sqlWorld(sqlOf("main", `{"ipv4Enabled":true,"authorizedNetworks":[{"value":"0.0.0.0/0"}]}`, `{"enabled":false}`))
	w.pops = map[string]*gate.Population{OpSQLInstances + " example-prod": {Incomplete: []string{"provider_warning"}}}
	js := Judge(checked(t, projectRoot("none"), w, Context{}), "asset", Context{})
	one(t, js, IDSQLPublicAuthorizedNetworks, "gcp:example-prod/sql/main", fired, "")
	for _, id := range []string{IDSQLPublicAuthorizedNetworks, IDSQLSSLNotRequired, IDSQLBackupsDisabled} {
		one(t, js, id, "gcp:example-prod/sql", abstained, reasonEvidence)
	}
	w = &world{status: map[string]int{OpSQLInstances + " example-prod": 403}, reasons: map[string]string{OpSQLInstances + " example-prod": "unavailable:api_disabled"}}
	js = Judge(checked(t, projectRoot("none"), w, Context{}), "asset", Context{})
	for _, id := range []string{IDSQLPublicAuthorizedNetworks, IDSQLSSLNotRequired, IDSQLBackupsDisabled} {
		one(t, js, id, "gcp:example-prod/sql", abstained, "unavailable:api_disabled")
	}
	// A project read whole with no instance: nothing to judge.
	js = Judge(checked(t, projectRoot("none"), sqlWorld(), Context{}), "asset", Context{})
	if len(verdicts(js, IDSQLBackupsDisabled)) != 0 {
		t.Fatal(verdicts(js, IDSQLBackupsDisabled))
	}
}

const gcpDropped = "dropped-name"
