package ports

import (
	"slices"
	"testing"
)

// Every key is unique across both tables, every row has a name and a
// protocol, and a copy handed out cannot change the table.
func TestTable(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range slices.Concat(Admin(), Databases()) {
		if s.Key == "" || s.Name == "" || (s.Proto != "tcp" && s.Proto != "udp") || seen[s.Key] {
			t.Fatalf("bad row %+v", s)
		}
		seen[s.Key] = true
		if got := Lookup(s.Key); got.Name != s.Name || !slices.Equal(got.Ports, s.Ports) {
			t.Fatalf("Lookup(%q) = %+v", s.Key, got)
		}
	}
	for _, s := range Databases() {
		if len(s.Ports) == 0 {
			t.Fatalf("%s: a database row names its ports", s.Key)
		}
	}
	a := Admin()
	a[0].Ports[0] = 1
	if Admin()[0].Ports[0] == 1 || Lookup("docker").Ports[0] == 1 {
		t.Fatal("a copy changed the table")
	}
	if Lookup("nope").Key != "" {
		t.Fatal("an unknown key found a row")
	}
}
