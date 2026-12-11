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

Each member keeps its own recent record for each destination and protocol.
A destination is the target host, except that Google search domains in any
country (`google.<tld>`, `google.com.<cc>`, `google.co.<cc>`), YouTube and the
other Google service domains Spike lists (such as `ytimg.com`,
`googlevideo.com` and `gstatic.com`), with their subdomains, are one
destination: Google judges a proxy address across all of them. A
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

## Slow transfers

Smart TCP streams, including explicit HTTP dials, also time how long each
downstream burst takes to deliver its first MiB. A burst starts with the first
data of a stream when that read waited more than 19 ms, and with any data
whose read waited more than 499 ms. Only time a read spends waiting for the
remote decides this: a reader that pauses because its own client is slow does
not start a burst, but once a burst has started, all time until its MiB
counts. After a burst starts or restarts, data whose read waited no more than
1 ms was already queued, so the burst restarts from it; this repeats until a
read has to wait. Data that starts or restarts a burst does not count toward
its MiB. Each burst is reported at most once.

For each group, destination and protocol, the first reported time becomes the
baseline, and a time no slower than the baseline replaces it. A baseline that
has not been replaced for 24 hours expires, and the next reported time takes
its place. A burst is slow when it took at least 2 seconds and at least four
times the baseline; without a baseline, no burst is slow. Three slow bursts
through the same member, each within 10 minutes of the previous one, demote
that member: like a connection failure, it gets a failed record for the
destination, which takes it out of the first tier for new connections there.
While the demotion lasts, a connection through the member that merely receives
its first data does not replace that record. A slow burst through another
member restarts the streak, and a burst that is not slow ends it; when that
burst comes through the demoted member while its demotion lasts, the member's
failed record for the destination is withdrawn, whatever its cause. If a
different member was demoted for the destination within the last 30 minutes,
the third slow burst instead marks the destination itself as slow: the earlier
member's failed record is withdrawn in the same way, no member is demoted, and
the slow time becomes the baseline. Each destination remembers only its latest
demotion: once another member is demoted there, the earlier one's record
outlives its demotion.

Baselines, streaks and demotions are kept in memory only. They start over after
a reload or restart, and they are cleared with the group's other observations
when the network or an underlying transport changes. A demotion lasts as long
as its failed record, which lasts as long as any other destination record: one
hour. A record that outlives its demotion, because another member was demoted,
a full table dropped the destination's transfer state, or Spike reloaded or
restarted, is like any other failed record: a burst through the member no
longer withdraws it, and the member's next successful connection to the
destination replaces it. Demotion does not change the member's health or score,
and it does not cancel established flows.
