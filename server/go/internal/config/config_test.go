package config

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
)

// SPEC.md §12.2.
func TestInviteCharacters(t *testing.T) {
	for _, tc := range []struct {
		code string
		ok   bool
	}{
		{"!", true},
		{"~espresso~", true},
		{strings.Repeat("a", 64), true},
		{"", false},
		{strings.Repeat("a", 65), false},
		{"flat white", false},
		{"tab\there", false},
		{"café", false},
	} {
		if got := ValidInvite(tc.code); got != tc.ok {
			t.Errorf("ValidInvite(%q) = %v, want %v", tc.code, got, tc.ok)
		}
	}
	raw := `{"host":"eee.coffee","data_dir":"/tmp/x","invites":[{"code":"a b","max_uses":1}]}`
	if _, err := Parse([]byte(raw), false); err == nil {
		t.Fatal("a configuration with a space in an invite code was accepted")
	}
}

// SPEC.md §4.1.1.
func TestHostsFollowTheLibrary(t *testing.T) {
	label := strings.Repeat("a", 63) + "."
	hosts := []string{"eee.coffee", "eee.coffee:8443", "EEE.coffee", "eee.coffee:443", ""}
	for n := 249; n <= 256; n++ {
		hosts = append(hosts, strings.Repeat(label, 3)+strings.Repeat("a", n-3*len(label)))
	}
	for _, h := range hosts {
		_, err := shyake.ParseHost(h)
		for _, c := range []Config{
			{Host: h},
			{Host: "eee.coffee", FederationAllowlist: []string{h}},
			{Host: "eee.coffee", DevAllowHosts: []string{h}},
		} {
			c.DataDir = "/tmp/x"
			raw, merr := json.Marshal(c)
			if merr != nil {
				t.Fatal(merr)
			}
			if _, got := Parse(raw, false); (got == nil) != (err == nil) {
				t.Errorf("%d bytes %.20q: %v, lib/go: %v", len(h), h, got, err)
			}
		}
	}
}
