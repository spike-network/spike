export interface RequestTicket {
  signal: AbortSignal;
  current: () => boolean;
}

/** A connection owns its requests; optional channels reject older read results. */
export class RequestScope<T> {
  private identity: T | null = null;
  private controller = new AbortController();
  private sequences = new Map<string, number>();

  replace(identity: T | null) {
    this.controller.abort();
    this.controller = new AbortController();
    this.identity = identity;
    this.sequences.clear();
  }

  capture(identity: T, channel?: string): RequestTicket | null {
    if (this.identity !== identity) return null;
    const controller = this.controller;
    const sequence = channel ? (this.sequences.get(channel) ?? 0) + 1 : 0;
    if (channel) this.sequences.set(channel, sequence);
    return {
      signal: controller.signal,
      current: () =>
        !controller.signal.aborted && (!channel || this.sequences.get(channel) === sequence),
    };
  }
}
