import type { RequestTicket } from "./request-scope";

type Slice = "groups" | "overview";

/** One runtime read per connection, with one merged pending invalidation. */
export class RefreshQueue {
  private pending: {
    ticket: RequestTicket;
    next: Slice | null;
    promise: Promise<void>;
  } | null = null;

  request(
    ticket: RequestTicket,
    slice: Slice,
    run: (slice: Slice) => Promise<void>,
  ): Promise<void> {
    if (!ticket.current()) return Promise.resolve();
    const pending = this.pending;
    if (pending?.ticket.current() && pending.ticket.signal === ticket.signal) {
      pending.next = pending.next === "overview" ? "overview" : slice;
      return pending.promise;
    }
    const load = { ticket, next: null as Slice | null, promise: Promise.resolve() };
    this.pending = load;
    load.promise = (async () => {
      try {
        let next: Slice | null = slice;
        do {
          load.next = null;
          await run(next);
          next = load.next;
        } while (next !== null && ticket.current());
      } finally {
        if (this.pending === load) this.pending = null;
      }
    })();
    return load.promise;
  }
}
