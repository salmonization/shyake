/** SPEC.md §13.4. */
export class RateLimiter {
  private window = -1;
  private readonly counts = new Map<string, number>();

  constructor(readonly capacity = 10_000) {}

  retryAfter(key: string, perMinute: number, nowMs = Date.now()): number {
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
