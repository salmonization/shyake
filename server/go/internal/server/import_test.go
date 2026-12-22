package server

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/config"
	"github.com/salmonization/shyake/server/go/internal/store"
)

// SPEC.md §16.3: an instance that imports another's export answers the API
// from the same state, keeps destroyed addresses reserved, and refuses
// cursors from before the import (§9.5.8).
func TestImportServesTheSameState(t *testing.T) {
	old := newInstance(t, nil)
	salmon := newAccount(t, old.host, "salmon")
	flat := newAccount(t, old.host, "flat_white")
	espresso := newAccount(t, old.host, "espresso")
	for _, a := range []*account{salmon, flat, espresso} {
		old.mustRegister(t, a)
	}
	links := []shyake.Link{salmon.link(t, 8192), salmon.link(t, 1)}
	if ans := old.putLinks(t, salmon, linksBody(t, links...)); ans.status != http.StatusOK {
		t.Fatalf("links: %d %s", ans.status, ans.body)
	}
	kept, keptID := seal(t, salmon, flat, "kept")
	burned, burnedID := seal(t, salmon, flat, "burned")
	for _, raw := range [][]byte{kept, burned} {
		if ans := old.submit(t, salmon, raw); ans.status != http.StatusCreated {
			t.Fatalf("submit: %d %s", ans.status, ans.body)
		}
	}
	if ans := old.burn(t, flat, burnedID); ans.status != http.StatusOK {
		t.Fatalf("burn: %d %s", ans.status, ans.body)
	}
	const remote = "shyake-latte.workers.dev"
	put := old.signed(t, http.MethodPut, "blocks/"+remote, flat, shyake.KeyIdentity, "", nil)
	if put.status != http.StatusOK {
		t.Fatalf("block: %d %s", put.status, put.body)
	}
	gone := old.signed(
		t, http.MethodDelete, "accounts/"+espresso.addr.String(), espresso,
		shyake.KeyRecovery, "", nil,
	)
	if gone.status != http.StatusOK {
		t.Fatalf("destroy: %d %s", gone.status, gone.body)
	}
	_, ids, cursor := old.list(t, flat, "")
	if len(ids) != 1 || ids[0] != keptID.String() {
		t.Fatalf("inbox before export: %v", ids)
	}

	var exported bytes.Buffer
	if err := old.st.Export(&exported, 1764300000); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	st, err := store.Open(dir, old.host)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Import(bytes.NewReader(exported.Bytes())); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	moved := newInstance(t, func(c *config.Config) {
		c.Host, c.DataDir = old.host, dir
	})

	ans, _, _ := moved.list(t, flat, cursor)
	if ans.status != http.StatusBadRequest || ans.code() != "bad_request" {
		t.Fatalf("cursor from before the import: %d %s", ans.status, ans.body)
	}
	_, ids, fresh := moved.list(t, flat, "")
	if len(ids) != 1 || ids[0] != keptID.String() || fresh == cursor {
		t.Fatalf("inbox after import: %v %q", ids, fresh)
	}
	if ans, ids, _ := moved.list(t, flat, fresh); ans.status != http.StatusOK || len(ids) != 0 {
		t.Fatalf("cursor after import: %d %v", ans.status, ids)
	}
	got := moved.signed(
		t, http.MethodGet, "mail/"+keptID.String(), flat, shyake.KeyIdentity, "", nil,
	)
	if got.status != http.StatusOK {
		t.Fatalf("fetch after import: %d %s", got.status, got.body)
	}
	if ans := moved.submit(t, salmon, burned); ans.status != http.StatusGone {
		t.Fatalf("burned mail after import: %d %s", ans.status, ans.body)
	}
	if ans := moved.register(t, espresso, ""); ans.status != http.StatusConflict {
		t.Fatalf("destroyed address after import: %d %s", ans.status, ans.body)
	}
	sameLinks(t, moved.links(t, salmon), links...)
	blocks := moved.signed(t, http.MethodGet, "blocks", flat, shyake.KeyIdentity, "", nil)
	if !bytes.Contains(blocks.body, []byte(`"`+remote+`"`)) {
		t.Fatalf("blocks after import: %s", blocks.body)
	}
	var again bytes.Buffer
	if err := moved.st.Export(&again, 1764300000); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again.Bytes(), exported.Bytes()) {
		t.Fatal("the moved instance exports other bytes")
	}
}
