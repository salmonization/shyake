// SPEC.md §13.4: in-memory rate limits, never persisted to storage.

interface Bucket {
  tokens: number;
  lastRefillMs: number;
}

const MAX_BUCKETS = 4096;

/** Per-isolate in-memory token-bucket rate limiter (SPEC.md §13.4). */
export class InMemoryRateLimiter {
  private readonly buckets = new Map<string, Bucket>();

  /**
   * Consumes one token for key under the given capacity and refill rate.
   * Returns 0 when allowed or Retry-After seconds when rate-limited.
   */
  take(
    key: string,
    capacity: number,
    refillPerSec: number,
    nowMs: number,
  ): number {
    if (this.buckets.size >= MAX_BUCKETS && !this.buckets.has(key)) {
      this.evictOldest();
    }
    let b = this.buckets.get(key);
    if (!b) {
      b = {tokens: capacity, lastRefillMs: nowMs};
      this.buckets.set(key, b);
    } else {
      const elapsedSec = Math.max(0, (nowMs - b.lastRefillMs) / 1000);
      b.tokens = Math.min(capacity, b.tokens + elapsedSec * refillPerSec);
      b.lastRefillMs = nowMs;
    }

    if (b.tokens >= 1) {
      b.tokens -= 1;
      return 0;
    }
    const deficit = 1 - b.tokens;
    return Math.max(1, Math.ceil(deficit / refillPerSec));
  }

  private evictOldest(): void {
    const firstKey = this.buckets.keys().next().value;
    if (firstKey !== undefined) {
      this.buckets.delete(firstKey);
    }
  }
}

/** Shared isolate-level rate limiter (never written to storage, §13.4). */
export const globalRateLimiter = new InMemoryRateLimiter();
