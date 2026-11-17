# Smart candidate selection and retries

Smart selection is evaluated for each new connection. A manual override stays strict:
it uses only the chosen member until the override is cleared.

Automatic selection forms three retry tiers:

1. Members whose score is within `50 × best-member priority` milliseconds of the
   best score. The best score is taken over every scored member.
2. Other members whose latest availability test did not fail, and members with
   no delay observation.
3. Members outside the first tier whose latest availability test failed.

Each tier is shuffled independently. Read-only route previews use the current dial
cursor as a stable shuffle seed and do not consume it. A real selection advances
the cursor. Connection failures do not move a member to the third tier: they
raise its score and are recorded against the destination. Failed candidates
remain available after earlier candidates fail, and a successful observation can
recover them.

Recent destination feedback can promote a successful candidate or demote a
candidate that failed for that destination. A changed underlying transport still
invalidates its dependent observations: old measurements must not be presented
as facts about a new route. Such newly unknown members join the second tier.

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
