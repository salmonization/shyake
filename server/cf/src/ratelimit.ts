/**
 * A per-isolate limit of requests per client network address and minute
 * (SPEC.md §13.4). Addresses stay in memory only, for one minute.
 */
export class RateLimiter {
  private window = 0;
  private counts = new Map<string, number>();

  allow(client: string, perMinute: number, nowMs = Date.now()): boolean {
    const w = Math.floor(nowMs / 60_000);
    if (w !== this.window) {
      this.window = w;
      this.counts = new Map();
    }
    const n = (this.counts.get(client) ?? 0) + 1;
    this.counts.set(client, n);
    return n <= perMinute;
  }
}
