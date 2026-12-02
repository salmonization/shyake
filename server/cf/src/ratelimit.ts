/**
 * Fixed one-minute windows of requests per key, in one isolate (SPEC.md
 * §13.4). Keys stay in memory only, for one minute at most, and the table
 * holds at most `capacity` keys: a new key past that evicts the oldest.
 */
export class RateLimiter {
  private window = -1;
  private readonly counts = new Map<string, number>();

  constructor(readonly capacity = 10_000) {}

  /** Counts a request, and answers 0, or the seconds until the next window. */
  wait(key: string, perMinute: number, nowMs = Date.now()): number {
    const w = Math.floor(nowMs / 60_000);
    if (w !== this.window) {
      this.window = w;
      this.counts.clear();
    }
    let n = this.counts.get(key);
    if (n === undefined && this.counts.size >= this.capacity) {
      this.counts.delete(this.counts.keys().next().value!);
    }
    n = (n ?? 0) + 1;
    this.counts.set(key, n);
    if (n <= perMinute) return 0;
    return Math.max(1, Math.ceil(((w + 1) * 60_000 - nowMs) / 1000));
  }

  get size(): number {
    return this.counts.size;
  }
}
