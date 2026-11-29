package ratelimit

import (
	"sync"
	"time"
)

type bucket struct {
	tokens   float64
	lastSeen time.Time
}

// Limiter implements a simple in-memory token-bucket rate limiter (SPEC.md §13.4).
type Limiter struct {
	mu       sync.Mutex
	disabled bool
	rate     float64
	burst    float64
	buckets  map[string]*bucket
	lastGC   time.Time
}

// New creates a Limiter allowing rate requests per second with the given burst size.
// When disabled is true, Allow always returns true.
func New(disabled bool, rate, burst float64) *Limiter {
	return &Limiter{
		disabled: disabled,
		rate:     rate,
		burst:    burst,
		buckets:  make(map[string]*bucket),
		lastGC:   time.Now(),
	}
}

// Allow reports whether a request for key is permitted and returns a Retry-After value in seconds
// when rejected.
func (l *Limiter) Allow(key string) (allowed bool, retryAfter int) {
	if l.disabled || key == "" {
		return true, 0
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if now.Sub(l.lastGC) > 5*time.Minute {
		for k, b := range l.buckets {
			if now.Sub(b.lastSeen) > 5*time.Minute {
				delete(l.buckets, k)
			}
		}
		l.lastGC = now
	}

	b, ok := l.buckets[key]
	if !ok {
		l.buckets[key] = &bucket{tokens: l.burst - 1, lastSeen: now}
		return true, 0
	}

	elapsed := now.Sub(b.lastSeen).Seconds()
	b.tokens += elapsed * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.lastSeen = now

	if b.tokens < 1 {
		wait := int((1-b.tokens)/l.rate) + 1
		if wait < 1 {
			wait = 1
		}
		return false, wait
	}
	b.tokens--
	return true, 0
}
