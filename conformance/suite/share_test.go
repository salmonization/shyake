package suite

import (
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
)

func TestShareBoundaryMath(t *testing.T) {
	host := LoopbackHost(20001)
	recip := mustNewAccountOfLen(t, host, shareBaseAddrLen)
	exactSender := mustNewAccountOfLen(t, host, shareBaseAddrLen)
	overSender := mustNewAccountOfLen(t, host, shareBaseAddrLen+1)
	hostSecond := mustNewAccountOfLen(t, host, shareHostSecondSenderLen())
	hostSecondOver := mustNewAccountOfLen(t, host, shareHostSecondSenderLen()+1)

	maxBytes := shareMaxMailboxBytes()
	addrLimit := shareAddressLimitBytes()
	hostLimit := shareHostLimitBytes()

	if addrRem := (maxBytes * shareSenderPercent) % 100; addrRem < 50 {
		t.Fatalf("address share remainder = %d, want >= 50", addrRem)
	}
	if (maxBytes*shareHostPercent)%100 < 50 {
		t.Fatalf("host share remainder = %d, want >= 50", (maxBytes*shareHostPercent)%100)
	}

	eSmall := envelopeWireSize(shareBaseAddrLen, shareBaseAddrLen, shareSmallPaddedLen)
	rawSmall, _ := craftExactEnvelope(t, exactSender, recip, shareSmallPaddedLen, eSmall)
	rawAddr, _ := craftExactEnvelope(t, exactSender, recip, shareAddrPaddedLen, addrLimit)
	rawAddrOver, _ := craftExactEnvelope(t, overSender, recip, shareAddrPaddedLen, addrLimit+1)

	eHostSecond := envelopeWireSize(
		shareHostSecondSenderLen(), shareBaseAddrLen, shareHostPaddedLen,
	)
	rawHost2, _ := craftExactEnvelope(t, hostSecond, recip, shareHostPaddedLen, eHostSecond)
	rawHostOver, _ := craftExactEnvelope(
		t, hostSecondOver, recip, shareHostPaddedLen, eHostSecond+1,
	)

	if len(rawSmall) >= addrLimit {
		t.Fatalf("small envelope %d >= addrLimit %d", len(rawSmall), addrLimit)
	}
	if 2*len(rawSmall) <= addrLimit {
		t.Fatalf("2*small %d <= addrLimit %d", 2*len(rawSmall), addrLimit)
	}
	if len(rawAddr) != addrLimit || len(rawAddrOver) != addrLimit+1 {
		t.Fatalf(
			"addr boundary sizes = (%d, %d), want (%d, %d)",
			len(rawAddr), len(rawAddrOver), addrLimit, addrLimit+1,
		)
	}
	if len(rawHost2) > addrLimit || len(rawHostOver) > addrLimit {
		t.Fatalf(
			"host second envelope (%d, %d) exceeds addrLimit %d",
			len(rawHost2), len(rawHostOver), addrLimit,
		)
	}
	if len(rawSmall)+len(rawHost2) != hostLimit {
		t.Fatalf("host exact sum = %d, want %d", len(rawSmall)+len(rawHost2), hostLimit)
	}
	if len(rawSmall)+len(rawHostOver) != hostLimit+1 {
		t.Fatalf("host over sum = %d, want %d", len(rawSmall)+len(rawHostOver), hostLimit+1)
	}
	if 3*len(rawSmall) <= hostLimit || 6*len(rawSmall) > maxBytes {
		t.Fatalf(
			"self-mail headroom invalid: 3*small=%d hostLimit=%d maxBytes=%d",
			3*len(rawSmall), hostLimit, maxBytes,
		)
	}
	for _, raw := range [][]byte{rawSmall, rawAddr, rawAddrOver, rawHost2, rawHostOver} {
		if _, err := shyake.ParseEnvelope(raw); err != nil {
			t.Fatalf("ParseEnvelope(len=%d): %v", len(raw), err)
		}
	}
}
