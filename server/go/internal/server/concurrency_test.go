package server

import (
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/config"
)

const racers = 8

func parallel(n int, f func(i int)) {
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Go(func() {
			<-start
			f(i)
		})
	}
	close(start)
	wg.Wait()
}

func countStatus(answers []*answer, status int) int {
	n := 0
	for _, a := range answers {
		if a.status == status {
			n++
		}
	}
	return n
}

func TestConcurrentRegistrationOfOneAddress(t *testing.T) {
	in := newInstance(t, nil)
	accts := make([]*account, racers)
	for i := range accts {
		accts[i] = newAccount(t, in.host, "flat_white")
	}
	answers := make([]*answer, racers)
	parallel(racers, func(i int) { answers[i] = in.register(t, accts[i], "") })
	if got := countStatus(answers, http.StatusCreated); got != 1 {
		t.Fatalf("%d registrations answered 201, want 1", got)
	}
	if got := countStatus(answers, http.StatusConflict); got != racers-1 {
		t.Fatalf("%d registrations answered 409, want %d", got, racers-1)
	}
}

func TestConcurrentUseOfOneInvite(t *testing.T) {
	in := newInstance(t, func(c *config.Config) {
		c.Registration = shyake.RegistrationInvite
		c.Invites = []config.Invite{{Code: "espresso", MaxUses: 1}}
	})
	accts := make([]*account, racers)
	for i := range accts {
		accts[i] = newAccount(t, in.host, "")
	}
	answers := make([]*answer, racers)
	parallel(racers, func(i int) { answers[i] = in.register(t, accts[i], "espresso") })
	if got := countStatus(answers, http.StatusCreated); got != 1 {
		t.Fatalf("%d registrations used the one-time code, want 1", got)
	}
	for _, a := range answers {
		if a.status != http.StatusCreated && a.code() != "invite_invalid" {
			t.Fatalf("unexpected answer %d %s", a.status, a.body)
		}
	}
}

func TestConcurrentEndorsementsKeepGreatestNotBefore(t *testing.T) {
	in := newInstance(t, nil)
	a := newAccount(t, in.host, "")
	in.mustRegister(t, a)
	now := unixNow()
	bodies := make([][]byte, racers)
	var newest []byte
	for i := range bodies {
		k, err := shyake.NewKEMKey()
		if err != nil {
			t.Fatal(err)
		}
		e, err := shyake.SignEndorsement(
			a.identity, k.PublicKey(), now-uint64(racers)+uint64(i), now+3600,
		)
		if err != nil {
			t.Fatal(err)
		}
		bodies[i] = jsonBody(t, map[string]string{
			"endorsement": shyake.EncodeBase64(e.Marshal()),
		})
		newest = e.Marshal()
	}
	target := "accounts/" + a.addr.String() + "/endorsement"
	parallel(racers, func(i int) {
		j := racers - 1 - i
		ans := in.signed(t, http.MethodPut, target, a, shyake.KeyIdentity, "", bodies[j])
		if ans.status != http.StatusOK {
			t.Errorf("PUT endorsement: %d %s", ans.status, ans.body)
		}
	})
	ans := in.do(t, http.MethodGet, "accounts/"+a.addr.String(), nil, nil)
	id, err := shyake.ParseIdentity(ans.body, a.addr)
	if err != nil {
		t.Fatal(err)
	}
	if string(id.Endorsement.Marshal()) != string(newest) {
		t.Fatal("the stored endorsement is not the one with the greatest not_before")
	}
}

func TestConcurrentDeliveryAndBurn(t *testing.T) {
	in := newInstance(t, nil)
	salmon := newAccount(t, in.host, "")
	latte := newAccount(t, in.host, "")
	in.mustRegister(t, salmon)
	in.mustRegister(t, latte)
	for round := range 6 {
		raw, id := seal(t, salmon, latte, "race")
		pow := mint(t, shyake.MailChallenge(id))
		body := jsonBody(t, map[string]string{"envelope": shyake.EncodeBase64(raw)})
		var sub, brn *answer
		parallel(2, func(i int) {
			if i == 0 {
				sub = in.signed(
					t, http.MethodPost, "mail",
					salmon, shyake.KeyIdentity, pow, body,
				)
			} else {
				brn = in.burn(t, latte, id)
			}
		})
		got := in.signed(
			t, http.MethodGet, "mail/"+id.String(), latte, shyake.KeyIdentity, "", nil,
		)
		switch {
		case brn.status == http.StatusOK:
			if sub.status != http.StatusCreated || got.status != http.StatusNotFound {
				t.Fatalf(
					"round %d: burn succeeded, submit %d, fetch %d",
					round, sub.status, got.status,
				)
			}
			if again := in.submit(t, salmon, raw); again.code() != "burned" {
				t.Fatalf(
					"round %d: resubmission after burn answered %d %s",
					round, again.status, again.body,
				)
			}
		case brn.code() == "mail_not_found":
			if sub.status != http.StatusCreated || got.status != http.StatusOK {
				t.Fatalf(
					"round %d: burn missed, submit %d, fetch %d",
					round, sub.status, got.status,
				)
			}
		default:
			t.Fatalf("round %d: burn answered %d %s", round, brn.status, brn.body)
		}
	}
}

func TestConcurrentDeliveriesRespectQuota(t *testing.T) {
	in := newInstance(t, func(c *config.Config) {
		c.MaxMailboxBytes, c.SenderSharePercent = 3*9500, 100
	})
	latte := newAccount(t, in.host, "")
	in.mustRegister(t, latte)
	senders := make([]*account, racers)
	raws := make([][]byte, racers)
	for i := range senders {
		senders[i] = newAccount(t, in.host, "")
		in.mustRegister(t, senders[i])
		raws[i], _ = seal(t, senders[i], latte, "quota")
	}
	answers := make([]*answer, racers)
	parallel(racers, func(i int) { answers[i] = in.submit(t, senders[i], raws[i]) })
	stored := countStatus(answers, http.StatusCreated)
	if stored+countStatus(answers, http.StatusInsufficientStorage) != racers {
		t.Fatal("an answer was neither 201 nor 507")
	}
	if want := 3 * 9500 / len(raws[0]); stored != want {
		t.Fatalf("%d mails stored, want %d", stored, want)
	}
	ans := in.signed(
		t, http.MethodGet, "mail?folder=inbox&limit=500",
		latte, shyake.KeyIdentity, "", nil,
	)
	var list listAnswer
	if err := json.Unmarshal(ans.body, &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Entries) != stored {
		t.Fatalf("inbox has %d entries, %d were accepted", len(list.Entries), stored)
	}
}

// SPEC.md §12.4.
func TestConcurrentDeliveriesRespectShares(t *testing.T) {
	in := newInstance(t, func(c *config.Config) {
		c.MaxMailboxBytes, c.SenderSharePercent = 100000, 20
	})
	salmon, latte := newAccount(t, in.host, ""), newAccount(t, in.host, "")
	in.mustRegister(t, salmon)
	in.mustRegister(t, latte)
	raws := make([][]byte, racers)
	for i := range raws {
		raws[i], _ = seal(t, salmon, latte, "share")
	}
	answers := make([]*answer, racers)
	parallel(racers, func(i int) { answers[i] = in.submit(t, salmon, raws[i]) })
	stored := countStatus(answers, http.StatusCreated)
	if want := 20000 / len(raws[0]); stored != want {
		t.Fatalf("%d mails stored, want %d", stored, want)
	}
	if stored+countStatus(answers, http.StatusInsufficientStorage) != racers {
		t.Fatal("an answer was neither 201 nor 507")
	}
}

func TestLongPollReturnsWhenMailArrives(t *testing.T) {
	in := newInstance(t, nil)
	salmon := newAccount(t, in.host, "")
	latte := newAccount(t, in.host, "")
	in.mustRegister(t, salmon)
	in.mustRegister(t, latte)
	raw, id := seal(t, salmon, latte, "wake up")
	pow := mint(t, shyake.MailChallenge(id))
	body := jsonBody(t, map[string]string{"envelope": shyake.EncodeBase64(raw)})

	polled := make(chan *answer, 1)
	var returned time.Time
	go func() {
		a := in.signed(
			t, http.MethodGet, "mail?folder=inbox&wait=20",
			latte, shyake.KeyIdentity, "", nil,
		)
		returned = time.Now()
		polled <- a
	}()
	timer := time.NewTimer(300 * time.Millisecond)
	<-timer.C
	ans := in.signed(t, http.MethodPost, "mail", salmon, shyake.KeyIdentity, pow, body)
	if ans.status != http.StatusCreated {
		t.Fatalf("submit: %d %s", ans.status, ans.body)
	}
	delivered := time.Now()
	select {
	case a := <-polled:
		var list listAnswer
		if err := json.Unmarshal(a.body, &list); err != nil ||
			len(list.Entries) != 1 || list.Entries[0].MailID != id.String() {
			t.Fatalf("long poll answered %d %s", a.status, a.body)
		}
		if d := returned.Sub(delivered); d > 500*time.Millisecond {
			t.Fatalf("long poll returned %v after delivery", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("long poll did not return after delivery")
	}
}
