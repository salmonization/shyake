package server

import (
	"context"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/store"
)

func (n *notifier) waiting() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	count := 0
	for _, set := range n.m {
		count += len(set)
	}
	return count
}

// eventually polls cond for up to 5 seconds.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for range 500 {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("%s did not happen", what)
}

// SPEC.md §9.5.8: a GET mail without wait does not wait, so it leaves no
// waiter behind.
func TestNoWaiterWithoutWait(t *testing.T) {
	in := newInstance(t, nil)
	a := newAccount(t, in.host, "")
	in.mustRegister(t, a)
	for i := range 50 {
		target := "mail?folder=inbox"
		switch i % 3 {
		case 1:
			target = "mail?folder=sent&wait=0"
		case 2:
			target = "mail?folder=inbox&wait=0"
		}
		ans := in.signed(t, http.MethodGet, target, a, shyake.KeyIdentity, "", nil)
		if ans.status != http.StatusOK {
			t.Fatalf("%s: %d %s", target, ans.status, ans.body)
		}
	}
	if n := in.srv.waiters.waiting(); n != 0 {
		t.Fatalf("%d waiters after requests without wait", n)
	}
}

// SPEC.md §9.5.8: a long poll of the inbox waits for an inbox entry. Mail
// the account sends adds a sent entry, which does not wake it.
func TestSendingDoesNotWakeInbox(t *testing.T) {
	in := newInstance(t, nil)
	salmon := newAccount(t, in.host, "")
	latte := newAccount(t, in.host, "")
	in.mustRegister(t, salmon)
	in.mustRegister(t, latte)
	go in.signed(
		t, http.MethodGet, "mail?folder=inbox&wait=2", salmon, shyake.KeyIdentity, "", nil,
	)
	inbox := mailbox{salmon.addr.String(), store.FolderInbox}
	var changed chan struct{}
	eventually(t, "the inbox wait", func() bool {
		in.srv.waiters.mu.Lock()
		defer in.srv.waiters.mu.Unlock()
		for c := range in.srv.waiters.m[inbox] {
			changed = c
		}
		return changed != nil
	})
	raw, _ := seal(t, salmon, latte, "sent, not received")
	if ans := in.submit(t, salmon, raw); ans.status != http.StatusCreated {
		t.Fatalf("submit: %d %s", ans.status, ans.body)
	}
	select {
	case <-changed:
		t.Fatal("sending woke the sender's inbox wait")
	default:
	}
}

// SPEC.md §9.5.8: a wait that ends by its timer, by an answer, or by the
// client leaving removes its waiter.
func TestWaitLeavesNoWaiter(t *testing.T) {
	in := newInstance(t, nil)
	salmon := newAccount(t, in.host, "")
	latte := newAccount(t, in.host, "")
	in.mustRegister(t, salmon)
	in.mustRegister(t, latte)

	ans := in.signed(
		t, http.MethodGet, "mail?folder=inbox&wait=1", latte, shyake.KeyIdentity, "", nil,
	)
	if ans.status != http.StatusOK {
		t.Fatalf("wait to the end: %d %s", ans.status, ans.body)
	}
	if n := in.srv.waiters.waiting(); n != 0 {
		t.Fatalf("%d waiters after a wait ran out", n)
	}

	raw, _ := seal(t, salmon, latte, "already there")
	if ans := in.submit(t, salmon, raw); ans.status != http.StatusCreated {
		t.Fatalf("submit: %d %s", ans.status, ans.body)
	}
	ans = in.signed(
		t, http.MethodGet, "mail?folder=inbox&wait=20", latte, shyake.KeyIdentity, "", nil,
	)
	if ans.status != http.StatusOK {
		t.Fatalf("wait with entries: %d %s", ans.status, ans.body)
	}
	if n := in.srv.waiters.waiting(); n != 0 {
		t.Fatalf("%d waiters after a wait answered at once", n)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		target := "mail?folder=sent&wait=20"
		now := unixNow()
		sig, err := shyake.SignRequest(latte.identity, &shyake.Request{
			Method: http.MethodGet, Host: in.host, Path: target,
			Address: latte.addr, Key: shyake.KeyIdentity, Time: now,
		})
		if err != nil {
			t.Error(err)
			return
		}
		req, err := http.NewRequestWithContext(
			ctx, http.MethodGet, in.ts.URL+"/_shyake/v1/"+target, nil,
		)
		if err != nil {
			t.Error(err)
			return
		}
		req.Host = in.host
		req.Header.Set("Shyake-Address", latte.addr.String())
		req.Header.Set("Shyake-Key", "identity")
		req.Header.Set("Shyake-Time", strconv.FormatUint(now, 10))
		req.Header.Set("Shyake-Signature", shyake.EncodeBase64(sig[:]))
		if resp, err := in.ts.Client().Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}()
	eventually(t, "the sent wait", func() bool { return in.srv.waiters.waiting() == 1 })
	cancel()
	<-done
	eventually(t, "removing the waiter of a client that left", func() bool {
		return in.srv.waiters.waiting() == 0
	})
}
