package server

import (
	"net/http"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/config"
)

// SPEC.md §10.2, §10.4, §12.4.
func TestSharesOfAnInbox(t *testing.T) {
	p, other := newPeer(t), newPeer(t)
	in := newInstance(t, func(c *config.Config) {
		c.DevAllowHosts = []string{p.host, other.host}
		c.MaxMailboxBytes = 100000
		c.SenderSharePercent, c.HostSharePercent = 20, 40
	})
	local := func() *account {
		a := newAccount(t, in.host, "")
		in.mustRegister(t, a)
		return a
	}
	remote := func(p *peer) *account {
		a := newAccount(t, p.host, "")
		p.addAccount(t, a)
		return a
	}
	flat := local()
	send := func(from *account, raw []byte) *answer {
		if from.addr.Host() == in.host {
			return in.submit(t, from, raw)
		}
		return in.relay(t, raw, mint(t, shyake.MailChallenge(shyake.MailIDOf(raw))))
	}
	stored := func(from *account) ([]byte, shyake.MailID) {
		t.Helper()
		raw, id := seal(t, from, flat, "share")
		if ans := send(from, raw); ans.status != http.StatusCreated {
			t.Fatalf("%d %s", ans.status, ans.body)
		}
		return raw, id
	}
	full := func(from *account) {
		t.Helper()
		raw, _ := seal(t, from, flat, "share")
		ans := send(from, raw)
		if ans.status != http.StatusInsufficientStorage || ans.code() != "mailbox_full" {
			t.Fatalf("%d %s", ans.status, ans.body)
		}
	}

	latte, mocha := remote(p), remote(p)
	raw, id := stored(latte)
	stored(latte)
	full(latte)
	if ans := send(latte, raw); ans.status != http.StatusCreated {
		t.Fatalf("relay again: %d %s", ans.status, ans.body)
	}
	stored(mocha)
	stored(mocha)
	full(remote(p))
	stored(remote(other))

	if ans := in.burn(t, flat, id); ans.status != http.StatusOK {
		t.Fatalf("burn: %d %s", ans.status, ans.body)
	}
	stored(latte)
	full(latte)

	salmon := local()
	stored(salmon)
	stored(salmon)
	full(salmon)
	stored(local())
	stored(local())
	stored(local())

	flat = local()
	for range 5 {
		stored(flat)
	}
}
