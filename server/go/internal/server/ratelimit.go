package server

import (
	"sync"
	"time"
)

// limiter is a token bucket per key: rate requests per minute, with bursts
// of up to one minute's worth (SPEC.md §13.4).
type limiter struct {
	mu      sync.Mutex
	rate    float64
	buckets map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newLimiter(perMinute int) *limiter {
	return &limiter{rate: float64(perMinute), buckets: map[string]*bucket{}}
}

// allow takes one token from each key's bucket, or from none when any of
// them is empty.
func (l *limiter) allow(keys []string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	bs := make([]*bucket, 0, len(keys))
	for _, k := range keys {
		b := l.buckets[k]
		if b == nil {
			b = &bucket{tokens: l.rate, last: now}
			l.buckets[k] = b
		}
		b.tokens = min(l.rate, b.tokens+now.Sub(b.last).Minutes()*l.rate)
		b.last = now
		if b.tokens < 1 {
			return false
		}
		bs = append(bs, b)
	}
	for _, b := range bs {
		b.tokens--
	}
	return true
}

// prune drops the buckets that are full again.
func (l *limiter) prune(now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, b := range l.buckets {
		if b.tokens+now.Sub(b.last).Minutes()*l.rate >= l.rate {
			delete(l.buckets, k)
		}
	}
}
