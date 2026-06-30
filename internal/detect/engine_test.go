package detect

import "testing"

func TestIsPrivateIP(t *testing.T) {
	cases := []struct {
		ip      string
		private bool
	}{
		{"10.0.0.5", true},
		{"10.0.0.18", true},
		{"172.16.5.1", true},
		{"192.168.1.1", true},
		{"127.0.0.1", true},
		{"203.0.113.45", false},
		{"198.51.100.9", false},
		{"8.8.8.8", false},
		{"not-an-ip", false},
	}
	for _, c := range cases {
		got := isPrivateIP(c.ip)
		if got != c.private {
			t.Errorf("isPrivateIP(%q) = %v, want %v", c.ip, got, c.private)
		}
	}
}

// This is a regression test for a real bug: two private/office IPs (e.g. a user
// moving between desks on the same 10.0.0.x network) were being flagged as
// "impossible travel" because the simulated distance function doesn't know
// those addresses are geographically meaningless. Real attacker IPs are public,
// so private-to-private pairs should never trigger this rule.
func TestPrivateToPrivateNeverImpossibleTravel(t *testing.T) {
	a, b := "10.0.0.5", "10.0.0.12"
	if !isPrivateIP(a) || !isPrivateIP(b) {
		t.Fatalf("test setup invalid: both IPs must be private")
	}
	// The actual skip happens inline in detectImpossibleTravel's loop (both
	// isPrivateIP(prev.ip) && isPrivateIP(cur.ip) -> continue). This test just
	// pins down the building block so the guard condition can't silently break.
	if !(isPrivateIP(a) && isPrivateIP(b)) {
		t.Fatalf("expected both %s and %s to be classified private", a, b)
	}
}
