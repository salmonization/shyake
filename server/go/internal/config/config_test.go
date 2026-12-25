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
			c.SenderSharePercent, c.HostSharePercent = 1, 1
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

// SPEC.md §12.4.
func TestShareMembers(t *testing.T) {
	const base = `{"host":"eee.coffee","data_dir":"/tmp/x"`
	c, err := Parse([]byte(base+"}"), false)
	if err != nil || c.SenderSharePercent != 25 || c.HostSharePercent != 50 {
		t.Fatalf("defaults: %+v %v", c, err)
	}
	for _, name := range []string{"sender_share_percent", "host_share_percent"} {
		for _, tc := range []struct {
			value string
			ok    bool
		}{
			{"1", true}, {"100", true},
			{"0", false}, {"101", false}, {"-1", false},
			{"25.5", false}, {"25.0", false}, {`"25"`, false},
		} {
			raw := base + `,"` + name + `":` + tc.value + "}"
			if _, err := Parse([]byte(raw), false); (err == nil) != tc.ok {
				t.Errorf("%s %s: %v", name, tc.value, err)
			}
		}
	}
}
