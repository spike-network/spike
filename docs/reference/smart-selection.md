# Smart candidate selection and retries

Smart selection is evaluated for each new connection. A manual override stays strict:
it uses only the chosen member until the override is cleared.

Automatic selection forms three retry tiers:

1. Members whose score is within `50 × best-member priority` milliseconds of the
   best score. The best score is taken over every scored member.
2. Other members whose latest availability test did not fail, and members with
   no delay observation.
3. Members outside the first tier whose latest availability test failed.

Avoided members take no part in scoring and are appended after all three tiers.
When every member is avoided, the order is computed as if none were.

Each tier is shuffled independently. Read-only route previews use the current dial
cursor as a stable shuffle seed and do not consume it. A real selection advances
the cursor. Connection failures do not move a member to the third tier: they
raise its score and are recorded against the destination. Failed candidates
remain available after earlier candidates fail, and a successful observation can
recover them.

Each member keeps its own recent record for each destination and protocol. A
member with a failed record for the destination leaves the first tier for the
second. The member with the fastest successful record is moved to the front
of the order, from whichever tier it is in. While successful records exist for fewer than 70% of the
candidates, that move also requires the record's delay, multiplied by the
member's priority, to stay within `best score + (40 × n² + 50) × best-member
priority` milliseconds, where `n` is the number of successful records. The
backup interval below uses that record only when its member is dialled first.

A changed underlying transport still
invalidates its dependent observations: old measurements must not be presented
as facts about a new route. Such newly unknown members join the second tier.

Two candidate filters are not implemented. A member whose latest test received
a malformed HTTP response is not excluded; that test counts as an ordinary
failure. For UDP, members that cannot relay UDP are not removed before
ordering: when one is chosen, the configured unsupported-UDP behaviour applies.

TCP and explicit HTTP dialing start the next candidate immediately after a
connector failure. A stalled connector also starts backups on a timer. The base
interval is 1.5 times the selected destination's recent successful response delay,
used as observed, or else the candidate's first-response delay when it lies
between 1 and 9,999 milliseconds. Without either, it defaults to 500
milliseconds. The interval is not shortened to fit the overall dial
deadline, so a slow observation can leave no backup before that deadline.

Successive timer intervals are `base × 1, 2, 4, 8, 16, 32`, then repeat the last
interval while candidates remain. A fast failure does not disable future timer
attempts. The original overall deadline and configured probe admission limits
remain in force. A winner aborts abandoned connector tasks and returns its
stream without waiting for them to unwind. None of these automatic decisions cancel established flows.

These tiers and timer constants describe Spike's behaviour. They do not assert
identical random sequences, scoring-history storage, platform retransmission
measurements, or every internal heuristic of other implementations. Spike retains
bounded, route-scoped observations and its existing score calculation.
