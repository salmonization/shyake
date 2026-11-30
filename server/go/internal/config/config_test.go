package config

import (
	"strings"
	"testing"
)

// SPEC.md §12.2: an invite code is 1 to 64 characters from 0x21 to 0x7E.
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
