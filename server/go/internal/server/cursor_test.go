package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
)

var cursorChars = regexp.MustCompile(`^[A-Za-z0-9._~-]{1,128}$`)

func (in *testInstance) list(t *testing.T, a *account, after string) (*answer, []string, string) {
	t.Helper()
	target := "mail?folder=inbox"
	if after != "" {
		target += "&after=" + url.QueryEscape(after)
	}
	ans := in.signed(t, http.MethodGet, target, a, shyake.KeyIdentity, "", nil)
	var body struct {
		Entries []struct {
			MailID string `json:"mail_id"`
		} `json:"entries"`
		Cursor string `json:"cursor"`
	}
	if ans.status != http.StatusOK {
		return ans, nil, ""
	}
	if err := json.Unmarshal(ans.body, &body); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, e := range body.Entries {
		ids = append(ids, e.MailID)
	}
	return ans, ids, body.Cursor
}

// SPEC.md §9.5.8: a cursor holds a random value of the store, and one with
// another value answers 400 bad_request.
func TestCursor(t *testing.T) {
	in := newInstance(t, nil)
	salmon := newAccount(t, in.host, "salmon")
	in.mustRegister(t, salmon)
	_, ids, end := in.list(t, salmon, "")
	if len(ids) != 0 || !cursorChars.MatchString(end) {
		t.Fatalf("empty list: %v %q", ids, end)
	}
	raw, id := seal(t, salmon, salmon, "one")
	if ans := in.submit(t, salmon, raw); ans.status != http.StatusCreated {
		t.Fatalf("submit: %d %s", ans.status, ans.body)
	}
	_, ids, c := in.list(t, salmon, end)
	if len(ids) != 1 || ids[0] != id.String() || !cursorChars.MatchString(c) {
		t.Fatalf("after the end cursor: %v %q", ids, c)
	}
	if _, ids, again := in.list(t, salmon, c); len(ids) != 0 || again != c {
		t.Fatalf("after the last entry: %v %q", ids, again)
	}
	for _, bad := range []string{"0", "1", c + "0x", "AAAAAAAAAAAAAAAAAAAAAA.1", c[1:]} {
		if ans, _, _ := in.list(t, salmon, bad); ans.status != http.StatusBadRequest ||
			ans.code() != "bad_request" {
			t.Errorf("cursor %q: %d %s", bad, ans.status, ans.body)
		}
	}
}
