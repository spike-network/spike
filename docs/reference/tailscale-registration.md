# Tailscale registration output

## Private publication inspection transport

The embedded-only `inspect_editor_tailscale_publications` command delegates to
the existing read-only restart inspector and returns an array of opaque journal
IDs, typed states and a `can_discard_unpublished` boolean. It accepts no state root, owner, file path or activation
parameters. Inspection errors return a fixed message rather than filesystem
details. It is not exposed through the public Control API.

The response does not contain source text, official identity state, authorization
URLs, publication receipts or permission to adopt a transaction. In particular,
`runtime_activated_unconfirmed` remains unconfirmed after a host restart; it is
not a `saved` result. Inspection does not restore, delete, publish or activate
anything. The native client decodes these observations and displays a read-only
startup warning. Uncertain-decision adoption and recovery remain unfinished.

`can_discard_unpublished` is a read-only filesystem eligibility observation,
not deletion authority. Core runs the same locked preflight as explicit cleanup,
without appending a decision or removing files, and shares the inspection read
budget. Only original sources with valid preparation that has not started
publication, unchanged guarded artifacts and no shared identity or staging
reference qualify.
This includes version-2 independent copies whose creation targets remain absent.
A valid interrupted discard also qualifies after recorded staging files or its
identity have already been removed. A sealed file checkpoint qualifies only while
its guarded candidates and backups remain staged, or a matching durable discard
decision permits their prior removal. A `publishing` record excludes
cleanup even when the configuration still has its original content. Cleanup rechecks
everything and additionally reserves authorization recovery admission; an open
authorization owner or a change after inspection can still reject the action.
The existing state remains unchanged, and no private paths or contents are added
to the response.

## Discarding unpublished preparation

The embedded-only `discard_unpublished_editor_tailscale_publication` command
accepts one opaque journal `id` and returns `{"discarded":true}` on cleanup or
`{"discarded":false}` if the journal is already absent. It accepts no filesystem
root, source path, owner override or force flag; failures use a fixed FFI message.
It is not a public Control API or CLI command. The native Profiles warning area
offers explicit cleanup only for records with Core's eligibility flag. A system
confirmation captures those IDs; older responses without the flag offer no action.
The client submits each confirmed ID, stops on failure and refreshes inspection
after either outcome. It does not infer cleanup authority from the state name or
remove files itself. Actual confirmation-window acceptance remains unverified.

Cleanup is limited to version-1 or version-2 preparation before the `publishing`
record. It requires an exclusively locked journal, original source
inodes and digests, the guarded pending identity, and no other journal referring
to that identity or the same staging path / inode. If a file checkpoint exists,
its replacement candidates and original-content backups must match their recorded
private staging files and directories. Copy creations must retain their sealed
directory and file guards, with targets and recorded absent dependencies still
absent. A live authorization owner or unfinished authorization resource
blocks the operation; its blocking worker retains the recovery admission until
completion even if the caller stops waiting. New authorization owners cannot be
created during recovery.

Before deletion, Core appends and syncs a `discard_unpublished` decision bound to
the prepared record digest and, when present, the sealed checkpoint digest. A
checkpointed decision without the matching digest is invalid; older uncheckpointed
decisions remain valid without that optional field. It then removes recorded copy,
replacement and backup staging files and syncs their directories, removes the
guarded pending identity and syncs its directory,
and retires and syncs the journal. Retrying a valid decision works after a subset
of staging files or the identity was removed and synchronizes the decision again first.
Read-only inspection continues to report original sources for that decision,
including when recorded staging or its pending identity was already removed. Changed artifacts,
sources, shared references, partial/invalid journal records, publication transitions,
published copy creations, registrations and committed decisions are preserved and refused.
This command does not restore configuration, activate an identity, recover an
unknown save outcome, clean orphan daemons, or authorize deletion of unrecorded
materials. Arbitrary crash and power-loss recovery remain unverified.

Filesystem regressions cover a two-file copied include graph, explicit cleanup,
a durable decision with one staging file already removed, missing staging without
a decision, identical-content foreign replacement, a published creation, changed
original sources and a creation shared by another journal. Unrecorded replacement
and restore staging remains untouched without a file checkpoint. Additional
filesystem regressions cover sealed ordinary-node and two-file-copy cleanup,
partial candidate / backup / identity removal, foreign or missing backups,
staging shared by another checkpoint, and an incorrect checkpoint decision
digest. These are filesystem tests, not a full
authorization, mid-cleanup process-exit, power-loss or native GUI acceptance.

When a file checkpoint exists, candidate-source classification requires the
recorded sealed inode as well as the candidate digest. Writing candidate text
into the original inode or substituting an unrelated file with identical text
is `source_changed`. The recorded candidate and restore inodes remain valid in
their respective phases. Without a checkpoint, matching candidate text remains
unconfirmed and grants no recovery authority.

A process-exit regression creates the journal and pending identity through the
production preparation path, checks that the live journal is `in_use`, then exits
the child with `_exit(73)` without running destructors. A new process observes
`original_sources` before configuration publication,
`candidate_sources_unconfirmed` after the candidate write, or
`save_commit_unconfirmed` after sealed file publication, registration selection
and the final non-current-profile save decision. The final decision admits the
prepared identity and rejects rollback before abrupt exit. Repeated inspection
preserves source, journal, pending and registered identity bytes and inodes;
only the committed case already has a registry. This verifies lock release,
durable-decision classification and read-only inspection after process exit, not
transaction adoption, automatic recovery, power-loss durability or successful
live authorization.

Runtime registration uses the official userspace daemon and `tailscale up
--reset --json`. The progress reader follows the
[v1.102.2 output contract](https://github.com/tailscale/tailscale/blob/v1.102.2/cmd/tailscale/cli/up.go):
consecutive JSON objects may span multiple lines and reads. The CLI also writes
netfilter and selected health diagnostics to stdout even with `--json`; these
known text forms are discarded. Unknown structured fields, backend states,
malformed or incomplete JSON, and unrecognized text fail registration.

The reader delivers validated progress before the CLI exits. Authorization
addresses must be absolute HTTPS URLs without user information or control
characters; they may use an identity provider different from the control
server. The reader does not log or retain raw CLI diagnostics, backend error
messages, or QR data. Each event or diagnostic line is limited to 64 KiB,
stdout to 1 MiB, and stderr to 64 KiB. Both pipes are drained concurrently.
The state accompanying an authorization address comes from the CLI's initial
status snapshot and can still say `Running`. It is preserved without discarding
the address; it must not be interpreted as proof that this login completed.
Excess output fails registration and retires the owned child through the
existing child lifecycle; authentication-file cleanup remains deferred until
child exit is confirmed.

The runtime currently discards progress because it has no interactive editor
recipient. Registration retains its existing CLI deadline and exit-status
checks, including support for an already configured CLI that returns without
emitting an event. Runtime startup additionally queries the same daemon and
requires its actual `BackendState` to be `Running` before publishing a policy
session or selecting an automatic exit node. `NoState` and `Starting` may
transition within the dial timeout; unauthenticated, stopped, unknown or
malformed states fail visibly. A successful CLI exit or initial progress
snapshot alone does not confirm authorization.

Structured status queries retain at most 1 MiB of stdout and 64 KiB of stderr,
drain both pipes concurrently, and do not echo malformed JSON or diagnostics
in errors. Cancellation uses the existing owned-child retirement mechanism.
Registration and automatic exit-node discovery are separate internal stages;
these checks do not probe peer connectivity. This reader is a prerequisite for native draft authorization, not an
implementation of its task lifecycle, identity publication, or login UI.
Existing authorized interactive state and auth-key registration remain the
supported runtime paths.

Daemon stdout and stderr diagnostics are discarded through fixed-buffer
readers rather than forwarded to tracing. Startup retains at most 64 KiB for
a line, ignores oversized or non-UTF-8 diagnostics, and consumes only the
typed SOCKS listener address. Oversized lines are skipped through their
delimiter so a suffix cannot masquerade as a new listener announcement.
Partial lines survive startup polling timeouts. After listener discovery,
stderr is drained without line allocation. Child exit, startup deadline,
registration outcome, and structured runtime status remain observable.
Control URL diagnostics and configuration Debug use the existing remote URL
redactor; invalid control/proxy URI errors do not echo the original input.
The actual control URL sent to the CLI is retained unchanged.

Daemon startup is now a separate owned stage. Its owner holds the userspace
child, deferred runtime-socket cleanup, and optional control/DERP policy bridge
before registration begins. Starting this stage does not execute the
registration CLI, enter the policy-session pool, or run a connectivity probe.
The existing runtime registers that daemon and transfers the same resources
into its policy session only after registration succeeds. The private
registration callback can deliver an authorization address while the owner
continues to hold the waiting daemon. Cancelling that CLI root does not stand
in for retiring the daemon; editor child/task tracking must still acknowledge
exit before private storage can be cleaned.

The startup stage uses the directories supplied by its caller and retains the
legacy identity digest. An isolated editor-storage lease therefore isolates
the identity without changing existing authorized runtime directories. This
startup stage alone does not create an editor authorization task or identity
publication receipt. The higher-level editing stages are described below.

The unit tests use in-memory fragmented output and isolated mock subprocesses;
they do not authorize a real account or establish reference interoperability.

## Private draft authorization session

An unactivated editor configuration can now transfer its graph and matching
storage owner into an `EditorTailscaleAuthorizationSession`. Construction starts
no processes. The explicit authorization operation requires interactive login,
uses an unused identity directory in the isolated editor tree, and follows the
draft's control routing, underlying transport and physical network bindings.
It does not enter the policy-session pool, run a probe, accept DNS or routes,
or select an exit node. Ordinary runtime registration preferences are unchanged.

The session has a five-minute absolute authorization deadline and observes
runtime shutdown, cancellation and changes to the bound source/network inputs.
Validated addresses are delivered only through a non-Debug, non-Serialize
private progress callback. A machine-approval state without an address stays
pending; the session does not invent an administrator URL. CLI success is
followed by an independent actual daemon-state query.

Authorized state is reported only after Running confirmation, daemon exit,
tracked worker retirement and source revalidation. The private identity remains
owned by the session for later publication. A retired draft must also have a
nonempty, current-user-private regular state file with one hard link, at most
16 MiB. Directory traversal and file opening reject symbolic links. Core records
directory/file identities and a bounded content fingerprint, while retaining
the editor-storage lease; no state bytes, paths or realm values are exported.
The private scope binds the canonical configuration owner, exact named section
and control realm. Host case and default ports are normalized; scheme, host,
port, literal path and query remain distinct. Existing runtime identity digests
and directories are unchanged.

Source, network and identity checks run again before reporting authorization and
continue while the unpublished identity is retained. Content edits, unsafe
permissions, hard links and same-content inode replacements invalidate it. These
checks detect changes at verification boundaries; they are not an atomic
filesystem transaction or a durable publication receipt. Failed or cancelled operations
retire workers and remove only their owned temporary tree. Interrupted root
futures retain cleanup ownership; explicit discard can be retried after an
external directory replacement is restored. Cleanup failure never authorizes
the identity. Discard after success removes the local draft identity without
making server-side device deletion promises.

The internal task manager admits at most two concurrent tasks and retains at
most 32 task records. Core issues at most 32 window owners; closing an owner
immediately withdraws its URL, cancels its tasks and rejects late starts.
Tasks require related writable local node and tunnel sources. Managed,
remote, module and installed/cache sources cannot authorize an identity.
Each configuration/tunnel pair has one writer, conservatively independent of
realm changes until a durable identity registry is available.

The original five-minute deadline includes preparation and the unpublished
authorized identity. Source/network revalidation continues while that identity
is retained. Cancellation, invalidation and expiry discard it; admission stays
held until cleanup is acknowledged. Aborted workers retain cleanup ownership
and support explicit retry. Runtime shutdown joins workers before removing the
shared temporary namespace. URLs remain separate from serializable summaries
and disappear before retirement or any terminal result.

After authorization, the worker releases the session mutex between periodic
source/network/identity checks instead of holding it throughout the remaining
deadline. Waiting to reacquire it for a check is itself cancellable and bounded
by the original deadline. Retirement is announced before reacquiring the mutex
for cleanup; neither storage nor admission is released while another borrower
holds the session. An interrupted worker still leaves explicit cleanup ownership.
This prepares access for a future publication transaction; it does not add a
publication API, transfer an identity or suspend the authorization lifetime.

The private FFI supports creating/closing window owners, starting a task,
querying it, cancelling it and retrying cleanup. Requests carry the complete
dependency drafts and selected physical node source; clients cannot choose a
storage directory, supply an authorization URL or extend the deadline. Start,
cancel and cleanup return safe id/status summaries. Only the owner-bound query
returns an optional authorization URL, and only while waiting for the user.
Machine approval may remain in that state without a URL. Closing an owner is
idempotent and permanently rejects late starts; existing records remain queryable
without URLs so cleanup can be observed or retried.

Runtime snapshot construction now has a read-only versioned identity binding
step for interactive-login policies. It uses the canonical root configuration,
exact section and normalized control realm, independent of the physical source
containing that section. A private `tailscale/registry-v1/<scope>.json` record
contains only version 1, a 64-character scope digest and a lowercase 32-character
identity ID. Unknown fields, unsupported versions and invalid IDs are rejected.
Records are limited to 1 KiB; official state remains in the separate private
`tailscale/registered-v1/<id>/tailscaled.state`, limited to 16 MiB at startup.
Lookup does not create directories or publish records. Absent records preserve
the existing legacy identity directory, connection-pool key and health key.
Auth-key policies continue to use their existing identity path.

Registered bindings retain directory handles and inode/content guards for the
registry record. Daemon startup rechecks the private current-user directories,
record and state file using no-follow opens; missing or unsafe registered state
does not fall back to legacy login. Official state may be updated by its daemon,
so the runtime guard does not pin its contents after authorization. Replacing a
registry record or directory invalidates an already compiled binding. Registered
scope and ID participate in both the session-pool key and health fingerprint;
multiple nodes using the same section share one compiled binding. These checks
are not an atomic filesystem transaction or protection against all concurrent
path changes during an external daemon's lifetime.

Starting a registered daemon also takes a nonblocking exclusive file lock in
its identity directory. The private, no-follow lock descriptor is retained in
acknowledged child-exit cleanup, including startup failure and dropped owners.
Independent compiled bindings cannot start simultaneous writers for the same
registered state; an incompatible live session reports identity-in-use instead.
The daemon also inherits the locked descriptor across exec. Only its forked
child clears close-on-exec; unrelated children cannot inherit the host lock.
Closing the host descriptor therefore does not admit a second writer while a
daemon retaining that descriptor is alive. This is not proof of orphan cleanup
after a host crash on macOS: the current parent-death syscall setup is Linux-only.
Durable publication and crash recovery must address that lifecycle before
claiming restart safety. A daemon that closes inherited descriptors would require
another ownership mechanism; official-daemon crash interoperability is pending.

Isolated editor snapshots skip the registered runtime binding step. Registered
configurations cannot start a draft authorization or use another runtime storage
root; protected draft identity seeding remains unimplemented. Tests cover scoped
lookup, corrupt/unsafe records, key changes, snapshot isolation and a mock daemon's
actual state argument. No production registry writer, saved authorization or
crash recovery has been added by this read-only integration.

## Unpublished identity staging

The private embedded `inspect_editor_tailscale_pending_count` request returns
only `{ "count": N }` for up to 32 private pending state files, including empty
or incomplete files. Inspection checks directory anchors and file metadata;
it never reads state contents, publishes identities, or removes files. The count
does not establish authorization success, journal ownership, or orphan status:
a live authorization or a saved transaction may still own these files. Consumers
must not use this observation as cleanup or publication authority.

The Core-only `stage_editor_tailscale_identity` operation accepts an existing
window owner and an authorized task ID. It returns only an opaque staging ID,
not a file path, official state, authorization URL or permission to publish a
profile. It is not exposed through public Control API, CLI or private FFI yet.
Closed owners, cross-owner tasks and non-authorized tasks cannot stage state.
Staging preserves the original five-minute task deadline and rechecks source,
runtime, network and identity bindings before and after the blocking operation.

The authorized session owns one independent, private file under
`state/tailscale/pending-v1/<random-id>.state`. A bounded verified read of the
retired official state precedes copying; no registry or registered identity is
created. The blocking worker retains the same session even if the request is
dropped. Standalone staging synchronizes file writes; preparing publication
additionally synchronizes the anchored directories and creates the metadata
journal described below. Actual publication and crash recovery remain pending.
A host crash before preparation can leave an unreferenced pending file; no
automatic activation or cleanup of such files is promised.

Repeated staging of a ready session returns the same ID. Cancellation, timeout
and source invalidation use existing acknowledged retirement. Cleanup checks
directory anchors, inode, ownership, private mode, hard-link count, length and
contents before removing only the owned pending file. Replacements or external
changes retain cleanup authority and admission until safely restored and retried.
Write failure retains a guard for the exact written prefix, allowing cleanup
without treating an externally modified artifact as the original.

Filesystem staging and owner rejection regressions pass in isolated fixtures.
The complete authorized-task staging/retirement regression requires loopback
TCP binding for its mock daemon policy bridge. A restricted sandbox denies that
binding with `EPERM`; on an unrestricted macOS host both staging regressions pass.

Typed failure categories, durable identity publication/recovery, and the native
login UI are still pending. There is no new public Control API or automatic
login when opening an editor. Tests use temporary profiles and mock binaries
only; this is not evidence of real account authorization or interoperability.

## Final save preview

The Core-only `prepare_editor_tailscale_save_preview` operation requires a live
window owner, an authorized task and an already-staged identity. It preserves
the original cancellation, runtime-stop and five-minute deadline boundaries.
Core generates and retains an immutable physical edit plan from the bound node,
named tunnel and optional Keystore draft, then reconstructs the complete final
candidate namespace. Omitting Keystore is supported internally; an explicitly
empty public Keystore draft remains invalid.

The actual selected final section must equal the authorized section. The final
configuration must still use interactive login without an auth key, and its
configuration root and control realm must match the guarded retired identity.
Changes such as a hostname edit can remain in the candidate. Planning does not
write configuration or state, publish a registry entry, reload a runtime or
activate a node. Shared-reference and read-only checks remain those of the
existing bound planners.

The preview exposes a borrowed plan and physical/namespace phase verification.
Such verification is not an identity publication receipt or authority to save:
the authorization worker still checks its original source binding. A typed
publication handoff, journal phase updates, joint rollback and recovery must precede
final-save FFI and native UI integration.

Three isolated filesystem/admission regressions cover optional Keystore plans,
final root/section/realm and login-mode substitution, identity modification,
physical publication/restoration guards and closed/unknown owners. Five existing
joint-save regressions also pass. These tests do not authorize an account or
exercise a fully authorized task's preview, cancellation or publication handoff;
the loopback-dependent complete task integration remains unverified.

## Prepared publication journal

`prepare_editor_tailscale_publication` is a Core-only operation bound to a live
window owner, an authorized task and its exact retained save preview. It returns
only an opaque prepared-journal ID. The original cancellation, runtime-stop and
five-minute deadline remain in force; the blocking writer retains the original
session even when its requesting future is dropped. Repeated preparation reuses
the same verified ready journal. Preparing another preview is forbidden while a
journal is retained.

Before acknowledgement, Core synchronizes the staged state and its anchored
directory hierarchy, then the journal file and its anchored directories. Private
`tailscale/transactions-v1/<random-id>.json` records version/phase, configuration
root and section, identity scope and staged-file fingerprint, physical source
identities and original/candidate hashes, plus plan and namespace/cache guards.
Official state, configuration text, keys and authorization/control URLs are not
written into the record. File creation uses exclusive no-follow opens, `0600`
files and `0700` directories. The owned journal retains an exact written-prefix
guard after write/sync failure; it cannot be replaced or overwritten on retry.

Retirement verifies the complete retained plan in Original phase before deleting
the journal, and confirms journal directory synchronization before removing the
staged identity. A changed source, replaced directory/file, changed contents,
public permissions or extra hard link blocks cleanup and retains both identity
ownership and task admission. An acknowledged unlink with a failed directory
sync remains retryable without deleting a later replacement.

This is preparation, not the publication handoff: the worker still verifies its
original source binding. A configuration change therefore requires recovery,
not automatic identity deletion. No registry entry or configuration is written,
and no runtime is reloaded. Actual file-identity receipts, guarded registry/state
publication and rollback, task/session handoff, automatic startup orchestration and
crash recovery are still pending. The metadata record alone is not permission
to replay edits or activate an identity. Private FFI and native UI remain unwired.

Six isolated journal/session/admission regressions and seven staging/save-preview
regressions pass. They cover metadata-only records, directory synchronization,
logical aliases sharing the physical candidate hash, unknown/closed owners,
wrong storage, changed sources/state, file/directory replacements, hard links,
permission changes, failed writes and guarded cleanup retry. Session retirement
is exercised with a controlled retired identity and real physical plan; this is
not startup recovery, real account authorization or power-loss testing. The
complete mock authorized-task preparation lifecycle is covered below.

## Read-only restart inspection

Core-only `inspect_editor_tailscale_publications` discovers up to 32 journal
entries and returns only their opaque IDs and safe states. It does not require
an old in-memory preview. Version 1 records are decoded with strict field,
filename/ID, digest, root, source-count and alias-consistency validation. The
stored configuration/cache roots must be absolute; preparation enforces the
same requirement. Malformed, truncated and unsupported records are reported
without returning their contents or paths.

The prepared writer retains an exclusive journal file lease from creation
through retirement, including before the first write. Failure to acquire the
lease retires only its own verified empty journal; preparation does not return
an unlocked writer. Inspection tries a nonblocking lease first; a held lease
reports `in_use`, including an owned empty file after write failure. A released
lease permits inspection, but does not by itself prove that a transaction is
orphaned. The reader verifies private artifacts, staged-state inode/length/hash,
logical source targets and physical inode/content observations, then repeats
source/state checks and verifies that the journal and anchored directories did
not change during the observation. Discovery and aggregate reads are bounded;
cancellation and exhausted read budgets fail explicitly.

`original_sources`, `candidate_sources_unconfirmed`, `mixed_sources` and
`source_changed` describe only the recorded physical sources. Identical original
bytes with a replacement inode are external changes unless that inode and digest
match the original-content restore file in the validated `files_sealed`
checkpoint. Such restored sources are classified as `original_sources`; this
does not grant rollback permission or undo a durable save/activation decision.
Candidate bytes alone do not prove a Core-owned write or authorization scope:
inspection does not check
the complete current namespace/cache guards or mint a publication/restore
receipt. Private-state changes and invalid journals have separate states.

Six isolated inspection regressions and six prepared-journal regressions pass,
including released/live leases, failed empty writes, source aliases, mixed
documents, replaced original inodes, invalid/unknown fields and phases, staged
identity changes, unsafe directories, entry limits and cancellation. The reader
preserves every configuration, journal and identity and never writes a registry,
replays an edit or activates a node. Automatic startup handling, safe adoption,
publication/rollback and full crash/authorization/UI acceptance remain pending.

The existing authorized-task staging regression was rerun successfully after
the execution environment changed: it covers owner-bound staging, cancellation,
external replacement retention and acknowledged cleanup retry. This supersedes
the earlier loopback-permission failure for that test only; it does not verify
final save preparation, publication or restart adoption for an authorized task.

## Authorized-task preparation lifecycle

An isolated task regression now runs explicit authorization, retirement, identity
staging, final save planning and prepared-journal creation together. It covers a
single physical configuration and a two-file node/tunnel plus independent
Keystore draft. Wrong owners and preview IDs are rejected; final auth-key,
control-realm or interactive-login substitutions are rejected without changing
the authorized task or disk. Preparing the same preview reuses the journal;
another save preview cannot replace it. Inspection sees the live file lease.

The regression covers owner closure, the original deadline and runtime stop
with acknowledged cleanup of both identity and journal. Candidate bytes written
without a publication handoff remain an external source change: the task retains
its journal, private identity and admission, including after a failed cleanup
retry. Restoring the original physical source allows acknowledged cleanup. Disk
sources and active runtime revision otherwise remain unchanged, and no registry
is created. Journal metadata does not contain the synthetic key material.

The fixture uses private temporary files, a loopback policy bridge and mock
daemon/CLI processes with explicit approval. It proves the preparation lifecycle,
not actual file publication, a publication/restore receipt, real account login,
registry activation, runtime reload or crash recovery. The original-source
watchdog is still active; final writing must first implement the guarded
publication handoff rather than bypassing or disabling that check.

## Process-local candidate-file receipts

Core-only `seal_editor_tailscale_candidate_files` binds native-publisher staging
files to a live authorized owner, the exact retained preview and its prepared
journal. The request is limited to 256 files, 4 KiB per path and 1 MiB serialized;
preview/publication IDs are fixed-length. Every changed physical document must
have exactly one candidate; aliases, unrelated sources and unchanged documents
cannot become additional write targets. Original physical sources and the full
cached namespace are verified before and after sealing. The blocking reader
retains the session through request cancellation and the original deadline.

Candidates must be separate regular files in the physical target directory,
owned by the current user, private and singly linked. The containing directory
must be owned by that user and not writable by group/other. Core pins both the
directory and candidate descriptors, records exact inode, length, modification
time, mode and content digest, and binds the complete immutable plan. It rejects
symlink/unsafe directory changes, reused original inodes, hard links, replacements
and changed contents. Candidate reads are bounded by the existing 64 MiB
changed-document plan limit;
these are boundary observations, not filesystem locks across a later operation.

The non-Debug/non-Serialize receipt provides `verify_staged` and
`verify_published` physical/namespace checks. Published identities are derived
only from the retained descriptors: copying identical bytes or rewriting an
original inode cannot satisfy them. Whole-batch publication and all logical
source targets must agree. Native publication may keep the private candidate
mode or restore the original file mode captured at sealing; any other final
mode is rejected, and original mode changes before publication invalidate the
staged check. This preserves the native publisher's permission-restoration
behavior without relaxing staging-file privacy.

Repeating the same sealing request reuses the receipt; the sealed inputs cannot
be replaced. Candidate changes retire an otherwise-authorized task. Original
source changes still retain identity/journal/admission until guarded cleanup is
acknowledged. Core never creates, renames or deletes these native-owned files;
the caller remains responsible for them. Receipt clones can outlive task
retirement for diagnosis, but do not carry authorization or activation rights.

Six isolated file regressions cover exact inodes versus identical bytes, partial
batches, source aliases/dependencies, malformed mappings, replaced directories
with preserved file inodes, symlinks, hard links, contents and permissions. The
complete mock task regression additionally verifies owner/preview/journal gates,
idempotence, rejected resealing, cancellation, expiry, stop, candidate damage and
native-file preservation. These are not real account or native GUI tests.

Retained descriptors and live receipts remain process-local. A separate guarded
checkpoint can now record their metadata in the durable journal, as described
below; persisted metadata does not carry those descriptors or live ownership.
There is still no complete identity publication/activation handoff or registry/state
writer, joint rollback, restart adoption or native publisher/FFI wiring. The
original-source watchdog remains active: actual source writes before that
handoff still require cleanup/recovery. Passing `verify_published` alone cannot
authorize identity publication, including after owner closure or a restart.

## Acknowledging an owned restore

Core-only `seal_editor_tailscale_restore_files` seals caller-created private
backup files containing each changed document's original text. It uses the
same live owner, exact preview/journal, input limits, original-source checks,
deadline and retained-descriptor protections as candidate sealing. It must run
before any original source changes; backups cannot be adopted after a write.
The immutable receipt role prevents candidate files from proving restoration
and original-content files from proving candidate publication.

`verify_restored` checks the complete restored batch using only the sealed
backup inodes, plus unchanged sources, aliases and the full candidate namespace
validator's restored phase. Copies with identical original bytes are rejected.
If ordinary Original verification fails during retirement, the session may
acknowledge cleanup only through its own matching journal's restore receipt.
Partial restoration, foreign files or changed dependencies preserve the journal,
identity and admission instead of deleting them. Core does not move or remove
the caller's backup files or restored configuration files.

This is process-local cleanup after a known native rollback, not an automatic
rollback executor, durable restore receipt, publication permission, restart
adoption or runtime activation. Native prestaging/FFI integration and identity /
runtime publication handoff remain unimplemented.

Two isolated restore-file regressions cover role separation, pre-write sealing,
foreign identical-byte copies, partial batches, dependencies and permissions.
A session cleanup regression checks retained identity/journal after foreign
restoration. The complete mock authorization-task regression additionally
checks owner/preview/journal gates, idempotence, foreign and partial dual-file
restoration, acknowledged cleanup and admission release. All eight prepared
publication regressions pass; these fixtures do not prove real native rollback,
power-loss recovery or account authorization.

The eight file regressions, eight prepared-publication regressions and eight
existing authorization-task regressions pass. Formatting, default-workspace
all-target/all-feature check and zero-warning Clippy, and explicit FFI Clippy
also pass. Debug test linking retains the existing compact-unwind size warning.

## Persisting sealed file metadata

Core-only `checkpoint_editor_tailscale_publication_files` requires a live
authorized owner and the exact retained preview, prepared journal, candidate
receipt and restore receipt IDs. Before any configuration writes, Core verifies
the original namespace and both sealed batches, synchronizes their retained
file descriptors and containing directories, then appends one `files_sealed`
JSON record to the existing prepared journal. The complete journal remains
limited to 1 MiB. The existing file lock and journal inode are retained.

The checkpoint records target/staging paths, directory identities and modes,
file identities, lengths, modification times, private/original modes and SHA-256
digests. It contains no configuration body, official identity state, credentials
or authorization URL. The record binds the original journal ID, preview and
immutable plan digest. Repeating the identical request is idempotent; another
file set or binding cannot replace it. A short append retains the exact expected
prefix and writer ownership, permitting guarded retry or retirement. Only full
write, file/directory sync and post-write physical verification acknowledge the
checkpoint; this is not a publication-phase transition.

Restart inspection accepts legacy prepared-only journals and the two-record
stream. It rejects incomplete/trailing records, unknown fields, changed bindings,
missing/duplicate targets, role/hash mismatches, reused original inodes, unsafe
modes and conflicting file paths/directory guards. This validates recorded
metadata only, not the current staged files, full current namespace, ownership
adoption or activation. Candidate bytes still report
`candidate_sources_unconfirmed`, including when a checkpoint exists. Native
publisher integration, registry/state writes, recovery execution and FFI/UI
integration remain incomplete.

Two new regressions cover metadata-only/idempotent writes, retained partial
append ownership, live journal locks and strict checkpoint schema rejection.
The complete mock authorization task now checkpoints before cancellation,
expiry, runtime stop, candidate damage and dual-file restoration, and rejects
foreign owners or any changed receipt binding. All 39 publication-related and
eight existing authorization-task regressions pass. These are filesystem/mock
tests, not native publisher, real account, power-loss or recovery-execution
acceptance.

## Handing off configuration file ownership

Core-only `begin_editor_tailscale_file_publication` requires the live authorized
owner, original deadline, exact preview/journal and both retained receipt IDs,
plus a fully synchronized file checkpoint. Core appends and synchronizes one
`publishing` intent record before moving the in-memory session to its guarded
publishing phase. The opaque token is bound to that session and journal;
repeating the same request reuses it. A short intent append retains its expected
prefix and can be retried or guardedly retired. Restart inspection validates the
third record, but a persisted token never grants live ownership or adoption.

Before this handoff, original-source verification stays unchanged. After it,
every changed target must still be the original inode/body or its exact pinned
candidate, with every remaining candidate and original-content backup intact.
Unchanged documents, source aliases, directories and recorded permissions remain
guarded. Only forward moves among already-owned inodes can retry raced boundary
observations; unknown identities or stable body/dependency failures retire the
task. Multi-file intermediate reference gaps are not activation candidates.

The source guard excludes only the planned changed documents when checking the
cached namespace's generation/environment/dependency binding. Resource bindings,
physical network, network epoch, original runtime snapshot/revision, private
identity, journal, cancellation and deadline continue to be checked. Once all
candidates are present, the entire published namespace and target section must
pass the existing declaration/reference validation. Runtime reload is not yet
handed off and will invalidate the original runtime binding.

Cancellation, expiry, stop, network changes or foreign replacement while files
are published retain journal/identity/admission until Original sources or the
complete owned restore are verified. Changing previews, resealing files or
checkpointing after handoff is rejected. Core still does not move native files,
publish registered identity state or activate a runtime. Registry/state writes,
joint rollback execution, reload handoff, crash adoption and native save/UI wiring
remain required to complete save.

Verification for this file-ownership handoff: 65 editor-task regressions and 20
publication regressions passed. The mock authorization/save lifecycle exercises
partial and complete two-file publication, concurrent forward moves,
cancellation, stop, expiry, foreign replacement, network changes and replacement
of the original runtime snapshot. Cleanup requires the complete sealed restore;
the tests do not publish a registry record or activate the candidate runtime.
Journal tests cover idempotent intent, partial-append retry and strict restart
schema rejection. These temporary-file/mock-daemon results are not native Mac
publication, power-loss recovery or real-account authorization evidence.

## Private provisional registry preparation

Core-only `publish_editor_tailscale_registration` requires the live authorized
owner/task, exact preview/journal and durable file-publication token. The whole
sealed candidate batch must already be published and valid. Core copies the
verified retired official state into a new private registered directory and
prepares a strict version-1 registry record at `registry-v1/.<scope>.pending`,
without replacing the public `<scope>.json` selection. A nonblocking registry writer lock
serializes cooperating publishers. Existing records retain their original inode,
bytes and private permissions for rollback.

Before confirming the preparation, Core appends and synchronizes a bounded
`identity_prepared` journal record containing only transaction/scope/identity IDs,
directory identity and file fingerprints. The record is bound to the authorized
staged-state digest, storage root and immutable plan. The candidate record is
created exclusively; an existing scope-specific pending entry blocks a later
publisher until recovery or retirement. Public selection is checked against its
original inode, content and permissions throughout preparation and rollback.
Foreign replacements are retained, not overwritten. This is not a
compare-and-swap against noncooperating writers.

The new directory keeps a pending-publication marker. Fresh ordinary registry
resolution rejects a scope with a pending entry, while already compiled old
identities retain their unchanged state access and daemon writer admission.
This step does not activate the identity, reload the runtime or
complete save. Cancellation retains admission until the complete owned source
restore is verified, then revokes candidate bindings and removes
only owned new artifacts. Foreign file/directory changes retain cleanup ownership;
partial cleanup is retryable. Dropping an owner does not implicitly delete files.

Restart inspection recognizes the fourth journal record and rechecks the storage
root, registered directory identity/mode, state, marker, candidate registry and
previous public selection against the sealed inode/length/digest guards. Only
private single-link artifacts are read; extra registered-directory entries are
rejected. New private pending and earlier version-1 public provisional layouts
are recognized only through the exact guards. Registry/state changes report
`registration_changed`, changed configuration reports `source_changed`, and mixed
sources remain `mixed_sources`; an intact provisional transaction remains
`registration_unconfirmed`. Registration, staged identity, source files and the
journal are rechecked rather than returning early at the fourth record. Reads
share the existing 256 MiB/cancellation budget and do not return paths or state.
Inspection does not adopt the
registry/state artifacts, remove the pending marker, clean orphan files or issue
activation authority. Committed publication, runtime/lease handoff, full crash
recovery and native login/save UI remain required. This operation is not yet
exposed through the private embedded transport.

Historical verification: 44 publication-filtered regressions passed, including the complete
mock authorization task's owner rejection, idempotent provisional publication,
watchdog retention and joint cleanup after owned source restoration. Artifact
tests cover absent/existing records, original private permissions, writer
exclusion, foreign changes and partial cleanup retry; journal tests reject six
malformed fourth-record variants. These fixtures use temporary files and mock
official processes, not real-account authorization, runtime activation or
power-loss recovery.

The expanded registration-intent regression covers absent/existing public
identities, changed state/marker content, same-content inode replacements,
registered-directory replacement, extra entries, foreign public selection and
changed configuration, plus both version-1 layouts. Inspection preserves each
foreign file. All 47 publication-filtered and 94 Tailscale-filtered tests pass.
These reconstruct the read-only inspector after releasing the mock journal owner;
they are not actual process-crash, native save or automatic recovery acceptance.

## Compiling a provisional identity without activating it

After provisional publication, the live transaction can retain a private
`PreparedIdentityBinding` for candidate policy compilation. It binds the owner,
section/realm scope, storage root, registry record, registered directory, official
state and pending marker to the existing sealed fingerprints. The receipt has no
Debug/serialized view and uses a weak transaction-lifetime fence; retaining it
does not keep the publication writer lock alive. Rollback, cleanup, owner drop,
foreign inode/body/permission changes and scope substitution invalidate it.

The candidate policy-table binder accepts this receipt only for its exact scope;
other Tailscale sections use ordinary registry resolution. It preserves the
candidate's configuration fields and registered history identity while leaving
the pending marker in place. The publication session retains and rechecks this
binding alongside its existing authorization/source guards. It does not load or
swap a complete runtime snapshot, issue activation authority or remove the
marker. Auth-key configurations and already-bound configurations cannot borrow
the receipt.

Candidate-only bindings reject runtime state access and writer admission even if
the pending marker is removed externally. Ordinary committed bindings retain
their existing runtime gates. Runtime state access and writer admission still require committed publication.
Writer admission checks that gate before creating its lock file, so rejected
candidate startup cannot leave a runtime file that obstructs transaction cleanup.
A new publisher also rejects a previous registry record whose identity retains a
pending marker or a scope-specific private pending entry; an orphan transaction must be recovered or explicitly retired
before a later save can replace it. Native/FFI save wiring and the formal
commit/reload handoff remain unfinished.

Verification: 45 publication-filtered tests passed, then all four registration
artifact tests were rerun after adding orphan-pending admission protection.
Candidate tests exercise policy compilation, blocked state/writer access,
owner/realm/section/root/auth-key substitution, repeated binding, lifetime expiry,
rollback and foreign changes. The complete mock authorization-task regression
continues to exercise provisional publication and background verification.
All 92 Tailscale-filtered regressions subsequently passed, including committed
identity daemon startup and writer inheritance/retirement behavior.

The private-preparation correction adds regressions for live old registered and
legacy identities, fresh reload rejection, candidate marker removal, rollback
lifetime revocation and foreign public selection. It replaces the earlier record
exchange during preparation, which invalidated an existing compiled identity.
Formal public selection publication and runtime commit handoff remain unimplemented.

Current verification: six registration artifact tests, all 47 publication-filtered
tests and all 94 Tailscale-filtered tests passed with the private pending selection.
These are mock and filesystem regressions, not real-account or crash recovery evidence.

## Validating the complete candidate before activation

Core-only `prepare_editor_tailscale_candidate_runtime` requires the live
authorized owner/task, exact preview/journal/publishing token, the entire sealed
published file batch and a provisionally registered identity. It constructs a
complete snapshot from the immutable final namespace, rather than a synthetic
single-node test draft. Runtime stores are private; source dependencies are
cache-only and bound to the original captured physical network. Construction
does not fetch resources, start listeners or publish active runtime state.

The session retains one candidate graph; repeated preparation returns the same
journal ID and revalidates the retained graph. Identity fingerprints, physical
sources, scripts, policy-path resources, rulesets, GeoIP and Map Local bindings
remain guarded. Connector admission is closed, and cancellation, runtime stop,
network/source invalidation and the original absolute deadline still govern the
operation. Retirement drains both editor DNS contexts before releasing storage;
registry cleanup continues to require the complete owned configuration restore.

Each task admits at most one construction worker. The worker, rather than the
request future, owns the session lock throughout construction and postchecks.
Dropping the request does not abandon that ownership. Cancellation, stop or the
original deadline end the caller's wait, but retirement must wait for the same
worker to release the session before draining or cleaning storage. A late result
cannot regain authorization; final source/lifetime checks still fail. Unexpected
worker interruption cancels the task and retains its cleanup owner. This is an
exit-acknowledgement boundary, not a deadline extension.

This is an isolated preflight, not a graph suitable for direct active-runtime
promotion. It does not remove the pending marker, commit the registry, transfer
runtime storage ownership or implement reload/restart recovery. The operation
has no FFI or native UI entry point yet.

The complete mock authorization/publication regression covers missing registry
publication, wrong owner/token, repeated preparation retaining the same snapshot,
final node/Keystore fields, isolated storage, blocked writer admission, unchanged
active revision, cancellation/network invalidation and guarded joint cleanup.
Paused-construction fixtures additionally cover duplicate worker admission,
dropped callers, owner closure, runtime stop and the original deadline expiring
while construction still owns the session. They check that private storage,
journal and admission remain held until construction exits, and that cleanup
still requires the complete sealed configuration restore.
These fixtures do not prove real-account login, live traffic or power-loss
recovery.

## Preparing save through the private embedded channel

The embedded `editor_tailscale_save` command transports twelve strictly tagged
operations: `stage_identity`, `prepare_preview`, `prepare_publication`,
`seal_candidates`, `seal_restores`, `checkpoint`, `begin_files`,
`prepare_registration`, `prepare_candidate_runtime`, `prepare_runtime_commit`,
`prepare_production_runtime` and `exchange_registration_selection`. Each delegates
to the same Core-owned task methods; the transport cannot supply a timeout,
storage root, activation flag or replacement receipt authority. Owner/task and
all applicable preview/journal/receipt IDs remain mandatory. This is not an HTTP
Control API command or a general-purpose registry publication endpoint.

The final five operations require the same preview, journal and publishing token;
production preparation and selection exchange additionally require the exact
durable commit intent. They expose the existing transaction stages, not new
activation authority. The prepared registration is still private, the production
graph remains inactive, and selection exchange leaves candidate identity/writer
admission closed. All responses from these stages contain only an opaque `id`.

Responses expose only `id`, except the private preview document response
(`id` plus the immutable Core-generated `plan`, limited to 60 MiB) and the
file-handoff response (`token`). The plan can contain configuration/Keystore
materials and must stay within the native editor's private document channel;
it must never become a task summary, log or CLI status. Requests have opaque
Debug formatting; nested decoding and execution errors use fixed messages,
without paths, submitted IDs or parser materials.

Two transport regressions cover all twelve request shapes, missing/unknown
fields, private Debug output, scrubbed nested decode errors, and rejection across
the C ABI with unchanged profile/revision and no identity staging. Successful authorized preparation across the C ABI
and native file sealing still require integration evidence; Core mock lifecycle
tests alone do not prove that native handoff. Final identity admission,
snapshot switching, joint rollback/reload and login/save UI remain unfinished.

The transport boxes its low-frequency preparation futures at the operation
boundaries. This keeps the optimized FFI static-library build within the default
compiler layout-query depth; debug check/test alone did not expose that limit.
The release `spike-ffi` static library builds without raising the crate recursion
limit. This allocation boundary does not change task ownership or data-plane
execution.

## Preparing the runtime commit intent

Core-only `prepare_editor_tailscale_runtime_commit` requires the live authorized
owner/task, exact preview/journal/publishing token and the retained complete
candidate snapshot. It rechecks candidate identity, physical sources, private
storage and resource bindings before appending a fifth
`runtime_commit_prepared` record. The record contains only an opaque intent ID,
namespace/profile/registration digests and original/next runtime revisions; it
does not persist configuration or official identity state.

The original revision must be nonzero and have a representable successor.
Repeated requests reuse the same intent; a different revision or candidate
digest cannot rebind it. Exact expected bytes and partial-write ownership are
retained before writing. File and directory synchronization plus post-write
artifact/source verification precede returning the intent. A request that stops
waiting does not transfer the blocking worker's session ownership, and the
original cancellation/deadline and runtime/source guards remain active.

Restart inspection accepts prior one-to-four-record journals and strict bound
five-record journals. It still verifies physical registered artifacts and
sources, returning `runtime_commit_unconfirmed` for intact prepared commits.
Malformed bindings, revision progression, unknown fields and extra records are
rejected. Matching metadata does not grant authority to activate or adopt.

This is durable preparation, not a production snapshot commit: it does not move
the public registry record, remove pending gates, start the daemon, activate the
private candidate graph or swap runtime state. Formal registry/runtime handoff,
post-swap cleanup, joint rollback/crash recovery and FFI/native save wiring remain
unfinished. Mock regressions cover admission before preflight, owner/token
rejection, idempotent intent, revision/digest substitution, partial append retry,
strict restart decoding and cancellation after preparation followed by owned
configuration restoration. Real-account, native-save and actual crash recovery
acceptance remain required.

## Preparing a deferred production graph

Core-only `prepare_editor_tailscale_production_runtime` requires that same live
owner/task and exact preview/journal/publishing token plus the synchronized
runtime commit intent. It constructs and retains a separate complete graph at
the successor revision, using the target profile's production stores and actual
runtime directories. Editing an inactive profile does not select it or replace
the active profile's stores. The isolated editor graph is never promoted.
For an inactive target, MTProto is validated from that profile alone, without
the running process's MTProto port override. A target without `[MTProto]` remains
valid even when the active process has a port override; a current-profile
candidate still inherits that override for reload validation.

Construction uses the sealed namespace and cache-only resource loaders. Source
content and the prepared identity are checked before and after construction.
Persisted selections and decision health are read into the candidate, and DNS
has its production persistence linkage, but scripts remain disabled, dependencies
use weak attachment, and no route warming, listener, hijack or daemon writer is
started. The graph remains private to the owning transaction; the returned
receipt contains only the existing intent ID, not network-queryable objects.

The owned construction worker retains the session lock even if its caller stops
waiting. Private and production builds share one in-flight admission guard;
retirement waits for construction and rechecks the original deadline, sources,
network and runtime. Repeated requests reuse the retained graph. Mock regression
checks cover wrong owner/intent, pre-intent rejection, dropped callers, unchanged
production state files, inactive-profile storage, unchanged active revision and
stores, and cancellation followed by guarded cleanup.

The retained production candidate carries a typed save plan. An inactive-profile
save retains the original runtime revision/profile and the distinct target path,
without an activation plan or permission to select that profile. A current-profile
save carries the same internal activation plan used by ordinary reload:
successor revision, profile paths, listener/MTProto
settings, private original/candidate startup fingerprints, and hot/restart-required
classification. Periodic authorization verification and selection exchange reject
a changed plan. Private authentication hashes are checked even if the displayed
before/after summaries both say configured. Plan construction does not enable
scripts, reconcile listeners or grant candidate identity/writer admission, and
the plan is not serialized into the private preparation response or journal.
Local tests cover matching classification, unchanged active state, stale revision
and startup rejection, redacted-summary collisions, save-only target/baseline
changes, and ordinary loopback reload
rollback followed by successful retry. This is not Linux privileged-network,
real-account, restart/adoption or GUI acceptance evidence.

This stage only prepares production dependencies. Inactive-profile finalization
is a separate operation described below; current-profile runtime swap, crash
adoption and final FFI/native-save integration remain unfinished. It adds no
real-account, GUI or actual crash-recovery acceptance evidence.

## Retaining prior compiled identity bindings

Production preparation also retains a process-local, non-serializable
`PreviousSelectionHandoff`. Ordinary registered bindings enter a weak catalogue
when attached to a configuration. Retired weak entries are pruned at attachment
and handoff capture; the catalogue does not retain runtime graphs or daemons.
Capture includes independently compiled older bindings, not just leaves in the
current snapshot. Only the exact storage inode, scope, prior record inode and
digest qualify, so an identical scope in another state root is excluded.

The live handoff permits an old binding to follow its original record through
the transaction's pending or retired slot only when the public record matches
the separately pinned replacement inode and digest. It does not accept arbitrary
replacement records, copies with identical content but different inodes, unsafe
files or another scope. Dropping the handoff or revoking the registration owner's
lifetime disables relocation; restoring the original public record restores
ordinary validation. Candidate identity admission remains closed.

A late attachment resolved before pending publication but attached after it
began is rejected. Attachment and catalogue capture use the same short catalogue
lock, closing the window where an old binding could otherwise be missed. A
second live handoff cannot overwrite an existing binding's authority. Production
candidate verification checks the retained handoff as well as candidate sources.

The filesystem fixture models both record relocation slots, two independent
older compiled bindings, another storage root, late attachment, replacement
inodes, handoff release and owner rollback. The reversible exchange stage below
now uses that handoff in an owning Core transaction; daemon admission and runtime
swap remain closed. The lifetime cannot survive host restart and is not
crash-adoption proof. Final publication, post-commit ownership and recovery remain
required.

## Exchanging the selected registry record

Core-only `exchange_editor_tailscale_registration_selection` requires a live
authorized owner/task, exact preview/journal/publishing token and synchronized
intent, plus both retained candidate graphs. It appends a sixth
`selection_exchange_prepared` record bound to the prior runtime-commit digest.
This metadata contains no configuration body or official identity state. The
journal and directories are synchronized and source/registration guards checked
before issuing an internal, non-serializable exchange permit. The permit pins
the journal's directory chain, inode and complete expected bytes; a retired
owner, changed journal or different registration cannot reuse it.

On macOS the anchored directory operation uses `renameatx_np`; on Linux it uses
`renameat2`. An existing public record is atomically exchanged with the candidate
pending record, preserving the previous inode, contents and permissions in that
pending slot. Without a previous record, no-replace rename creates the public
selection without overwriting a raced-in target. Unsupported platforms fail
explicitly rather than falling back to overwriting rename. The physical layout
is retained before any fallible post-operation verification or synchronization.
Repeated requests verify the same exchanged layout without exchanging it back.

Windows has no atomic exchange, so it is emulated with a hard-linked temporary
`.{scope}.exchange` entry: link the public record to the temporary name, replace
the public record with the pending one, then move the temporary entry to the
pending name without replacement. A failed middle step removes the temporary
entry; a failed last step tries to restore both names. While the temporary
entry exists, binding resolution, handoff and new publications refuse the
scope, and maintenance reports an unfinished publication. Journal recovery,
holding the registry writer lock, settles it without choosing a direction:
when both records exist the temporary entry must share an inode with one of
them and is removed, otherwise it fills the single missing name. Private
directories and records rely on the protected owner/SYSTEM DACL set at
directory creation; ownership, permission bits, device and inode checks are
derived from the owner SID, the DACL, the volume serial and the file index,
reparse points are treated as symbolic links, and the writer lock is a
non-blocking whole-file `LockFileEx`. The identity daemon is not handed the
writer lock; it runs inside the host's kill-on-close job instead.

The new identity's pending marker remains present, and its compiled binding is
still candidate-only: state access and daemon writer admission remain rejected.
Private verification follows the new public candidate and the exact previous
pending record when present. Ordinary fresh compilation remains blocked; prior
compiled registered identities use the retained handoff and legacy identities
keep their original storage. Active runtime revision, selected profile and
production stores are not switched.

Original deadline/cancellation, runtime/network revision and complete published
source checks run before and after the exchange, including after journal sync.
A request that stops waiting does not abandon the blocking worker's session
ownership. Retirement first requires complete owned configuration restoration,
then reverses the record exchange (or no-replace move), synchronizes directories
and revokes candidate/old-handoff authority. Foreign replacements are not deleted
or silently adopted; failed verification keeps cleanup ownership and artifacts
for explicit guarded retry. This is not a multi-file atomic commit.

Restart inspection accepts prior one-to-five-record journals and strictly bound
six-record journals, rechecking both original and exchanged registry layouts,
state, marker, sources and journal. It reports `selection_exchange_unconfirmed`,
never activates, repairs or adopts. Extra records, unknown fields, wrong intent
or runtime-commit digest are rejected. Local filesystem tests exercise exchange
with/without prior selection, partial append retry, expired guard rejection,
changed journal/replacement inode, closed candidate admission, exact rollback
and strict restart inspection. Complete mock tasks cover preparation order,
owner/intent rejection, idempotence and owner/network cancellation followed by
joint restored-source cleanup.

An ordinary profile switch that fails provisional identity admission must leave
the original authorization alive. During a legacy cache's first migration,
dependency read leases wait for the temporary writer rather than treating lock
contention as invalidation. The authorization's original deadline, cancellation
and source/network checks still govern that wait; changed dependencies remain
invalid. This does not permit ordinary compilation of an uncommitted identity.

Current-profile identity admission and snapshot swap, crash recovery/adoption
and native save UI integration remain unfinished. These
preparation and exchange stages are available through the private embedded
channel described above, not through public Control API or CLI. The
Linux primitive is implemented but this stage's filesystem execution evidence
is macOS-local; no real-account, daemon handoff or actual process-crash acceptance
is added.

## Current-profile Activation Decision

Core-only `decide_editor_tailscale_current_activation` records a decision under
the original live owner/task and exact preview/journal/token/intent. Reload and
device locks protect verification of the current-profile production plan, original
runtime and uniquely owned candidate. Inactive-profile plans are rejected without
preventing their ordinary SaveOnly commit.

The seventh record, `runtime_activation_decided`, binds the current profile,
original and target revisions, candidate profile digest and the fifth/sixth record
digests. Published configuration files and parent directories are synchronized
before its append. An uncertain append retains the transaction and fences rollback;
the journal cannot be discarded without a completed handoff. The internal journal
operation can retry its exact decision but cannot replace it or mix it with SaveOnly.

This decision does **not** remove the pending marker, admit the identity writer,
activate a snapshot, or report `saved`. The task retains its graph and artifacts
for activation/recovery, not ordinary cancellation cleanup. Restart inspection
validates the exact schema and reports `runtime_activation_unconfirmed`, without
repairing, adopting or enabling anything. Filesystem tests cover durability,
binding/tamper rejection, closed admission and mutual exclusion with SaveOnly;
owner rejection and an authorized inactive-plan rejection are separately covered.
The final Core-only operation below now covers the authorized current-profile
handoff. FFI/UI and crash recovery remain unfinished. These tests are not
real-account or operating-system crash acceptance.

## Committing the current profile

`commit_editor_tailscale_current_save` consumes the original owner/task and exact
preview/journal/token/intent under the reload/device locks. After the durable
decision, its owning blocking worker continues even if the caller cancels or
stops waiting. The committed permit admits the precompiled identity, retires the
previous selection and removes the pending marker before production activation.
The unique production graph enables scripts and prepares dynamic routes and DNS
hijack bindings, then transfers its snapshot to the ordinary reload activation
implementation. Its draft guard no longer owns or closes the transferred DNS.

Only after verifying the actual active snapshot and stores does the transaction
append an eighth `runtime_activated` record, binding the decision digest, exact
canonical profile, target revision and candidate profile digest. Errors after
the decision retain the transaction instead of restoring configuration over a
potentially active runtime. The task reports `saved` only after this receipt;
cleanup failure retains the existing `saved_cleanup_required` behavior.

The private embedded `editor_tailscale_save` channel exposes this final operation
as `commit_current_save`, with the same owner/task/preview/journal/token/intent
fields as the inactive commit. It delegates directly to the owned Core task; it
does not accept a timeout, state root, activation flag or alternate authority.
The fourteen-operation contract and actual C ABI rejection tests cover unknown
tasks, unknown and closed owners, missing fields, unknown fields and private error/Debug
output without writes or runtime revision changes. These transport tests do not
prove successful authorization; separate mock success coverage is described below.

Restart inspection recognizes the strictly validated eighth record as
`runtime_activated_unconfirmed`, not authority to adopt or repair a transaction.
The mock authorized-task regression covers normal completion, caller cancellation
and request drop, real loopback listener publication, production stores/scripts,
joint cleanup, and completion-record field/hash/duplicate-key rejection. It also
exercises macOS path aliases: decision and completion records use the same
canonical profile binding as preparation.

Post-decision filesystem/listener regressions now exercise four failures in the
complete authorized task: configuration changed before identity admission,
configuration changed after the runtime swap, journal changed before the
completion append, and a genuinely occupied candidate listener port. Before-swap
failures retain the exact original snapshot/stores; shared activation restores
the previous listener set after the port error. After-swap failures retain the
new snapshot and its listener/scripts without reporting `saved`. Same-profile
activation intentionally reuses the formal stores.

All four tasks retain admission and the journal, private identity artifacts and
original-file backups as `cleanup_required`. Cancellation, cleanup retry and
shutdown cannot turn an uncertain decision into rollback or falsely successful
cleanup. After releasing the original in-memory owner, read-only inspection
reports `source_changed`, `invalid_journal` or
`runtime_activation_unconfirmed`, without changing or adopting the retained
artifacts. These are controlled local failures, not abrupt-process-crash,
power-loss, partial-sync/append or privileged-network rollback acceptance.
Actual process-crash recovery, authorized FFI success and native current-profile
login integration remain unfinished; current-profile login stays hidden.

## Committing an inactive profile

`commit_editor_tailscale_inactive_save` consumes the original live
owner/task, final preview, journal, publishing token and intent. It requires an
exchanged registration and a verified `SaveOnly` production plan; current-profile
plans are rejected. The operation holds reload admission, verifies the original
runtime/network binding and complete published sources, and synchronizes sealed
configuration files and their parent directories before recording its decision.

The seventh journal record, `save_only_committed`, binds the sixth record's digest,
intent, active profile and original revision. It never claims that the virtual
candidate revision became active. A typed, live-journal permit then moves the
old pending record to its transaction's no-replace retired slot, synchronizes it,
and removes the new identity's pending marker. Before marker removal, the same
permit admits the retained precompiled identity after checking the exact journal,
storage/directory inodes and registry record fingerprint. Repeated preparation
shares that identity binding. It joins the live compiled-binding catalogue so a
later replacement can retain its pinned old selection. State access and writer
acquisition remain blocked before the durable decision and while the marker is
present; after finalization both precompiled and fresh ordinary bindings share
the official writer lock. Saving does not select the target, swap the active graph/stores,
start a daemon or enable candidate scripts/listeners.

Old compiled identities independently retain their exact committed relocation,
without retaining the transaction, the new snapshot or a bindings ownership
cycle. They verify the original retired inode/digest even after later public
selection changes. Retired records and old identity directories are retained;
automatic garbage collection is not implemented.

After successful finalization the task retires private artifacts and reports
`saved`, releasing admission. Cleanup failure reports `saved_cleanup_required`;
an explicit cleanup retry preserves the saved outcome and never rolls it back.
Cancellation after completion cannot change `saved` into `cancelled`. A request
that stops waiting may have an unknown result, but its blocking worker retains
session ownership. An uncertain decision append or failed finalization retains
the owner/artifacts and requires recovery, not original-source rollback.

Restart inspection accepts strictly bound seven-record journals and reports
`save_commit_unconfirmed`, without repairing or adopting them, only while changed
sources still match the published candidates. Restoring all changed sources to
their original bytes and inodes after a durable save-only or runtime-activation
decision reports `source_changed`, not an unconfirmed commit. A mixture of
original and candidate sources remains `mixed_sources`. Inspection never changes
these files or grants rollback authority. Admitted official
state may change contents; inspection still checks private storage, public and
retired record fingerprints, source guards and journal bytes. Unknown fields,
wrong active profile/revision or exchange digest remain invalid. Local mock and
filesystem regressions cover prepared/fresh admission, writer exclusion, subsequent
replacement and foreign retired-record rejection, unchanged active state, joint
cleanup, foreign replacements and old compiled-binding lifetime; they are not real
account, actual process-crash, Linux filesystem or GUI acceptance evidence.

The editable [recovery progress diagram](tailscale-restart-inspection.puml) is
PlantUML source only, not a rendered artifact or additional acceptance evidence.

The private embedded `editor_tailscale_save` channel exposes this operation as
`commit_inactive_save`, with the same exact owner/task and stage bindings. Strict
request and actual C ABI rejection tests cover missing authorization without
writes. A separate Unix regression now runs both inactive and current saves
through the actual C ABI in isolated child processes. Child-local
`SPIKE_TAILSCALED` / `SPIKE_TAILSCALE` overrides point to synthetic executables;
no global environment mutation, real account or external service is used.
The test reads the bound source view through the profile-editor C ABI, authorizes
the complete named-tunnel draft, stages and publishes actual private files, and
consumes every save-stage receipt through the runtime C ABI. Wrong owners and
the opposite final-save target are rejected without changing revision; the valid
request still succeeds. It waits for the original task to report `saved`, checks
that inactive saves preserve the active source/revision and current saves advance
revision once, closes the owner, stops the isolated runtime and removes its files.
This proves mock authorized C ABI success, not real-account interoperability,
traffic through the mock daemon, abrupt process-crash recovery or native GUI
acceptance.
Native preparation plumbing fences restoration and repeat submission before
dispatch. Lost replies remain uncertain until the original task reports `saved`;
`saved_cleanup_required` requires Core cleanup retry, not configuration rollback.
A valid late acknowledgement remains valid after caller cancellation. This
plumbing is connected to both inactive and current node-editor windows. The
native service captures a fixed save target from its original runtime/revision;
source, namespace and revision checks precede login and save preparation. Read-only
sources expose no authorization factory. Native panel regressions cover both
targets with mock transport and real temporary files, including lost replies
confirmed only by the original task. Actual embedded native tests cover target
selection and stale/read-only rejection, not real-account success or GUI acceptance.
Real-account authorized acceptance, full native GUI/keyboard acceptance,
remaining post-decision fault acceptance,
retry/adoption of uncertain decisions and old artifact collection remain required
work. Core-only current-profile activation is described above.

The source-only `plan_named_tunnel_copy_graph` helper prepares independent
WireGuard or Tailscale declarations while retaining conditional include graphs.
It preserves the original root, renames the copied sections in every generated
document and retargets nested/repeated references. In-memory expanded parsing
checks equivalent field values and condition scopes without evaluating conditions
or writing files. Callers still must bind the complete namespace, relocate
resources, validate candidates and publish through the existing transaction.
Runtime/native copying does not yet use this helper; inline copying continues to
reject conditional includes. No identity state is copied by this operation.

Runtime graph planning now shares the same source-reference resolver with
section unlinking. `plan_copied_named_tunnel_graph` resolves local parent-relative
paths and remote parent-relative URLs from supplied source snapshots, including
mixed local/remote nesting, without downloading or publishing. Missing targets
and cycles fail planning. This is not a bound save receipt: the node editor's
single-document copy seed still needs a multi-file preparation and publication
path before conditional graph copies can be saved from the native app.

`plan_copied_named_tunnel_graph_edit` composes a generated graph with duplicated
node and physical tunnel declaration edits. Its result separates existing-file
edits from new documents, retaining each new document's origin for later source
guards. WireGuard/Tailscale regressions expand the resulting in-memory graph,
verify that only the independent tunnel receives the changed value, and preserve
conditional declaration editing and node relocation across an unterminated final
line. A node reference that still selects the original section is rejected.
This composition does not bind file creation, publish identities or expose
a native/FFI save operation.

`prepare_cached_named_tunnel_copy_graph_sources` binds an immutable graph to the
complete cache-only namespace and its cache generation. It preserves all original
include documents, not only the tunnel's selected files, and allocates absent
`.dconf` destinations beside the editable root. Source verification rejects
changed local/remote originals, unrelated included sections, stale bindings,
managed in-place roots, occupied destinations and cache-generation replacement.
Filesystem and offline-cache regressions exercise these checks without network
listeners, writes by the planner or identity copying. This is an original-source
binding only; candidate validation is a separate operation described below.
Creation/publication receipts and native save integration remain separate work.

The bound graph's `plan_node_draft` joins an authoritative cached node source view
to the prepared original section and new section name. It checks the node/source
binding, original duplicated declaration, editable root/node ownership, complete
reference inventory and new-name availability before composing. Tunnel edits may
target only the generated root section or generated dependency copies; original
tunnel files are not field-edit targets. Source guards are rechecked afterward.
A separate-node-file regression expands the joint in-memory result and verifies
old/new MTU values and node references, stale binding/reference/source rejection,
and rejection of field edits directed at the original tunnel file. This remains
planning, not file creation or authorized save.

The bound graph's `validate_node_draft` expands existing and generated documents
in memory, applies the original module layers and copied WireGuard module layers,
and rejects new declaration errors before rechecking the source binding. Copied
modules are independent `.sgmodule` sources: resolved arguments are expanded,
while conditions and APPEND/INSERT operations remain declarations interpreted by
the existing module merger. The generated enable list is part of the root draft;
no files are created. Selected module include graphs are copied into independent
`.dconf` dependencies beside the new module, even when the original module is in
a different folder. Tailscale module
sections remain unsupported. Candidate validation is not a publication receipt,
identity authorization, runtime activation or native save integration.

`parse_planned_module_source_with_arguments` provides the parser prerequisite for
module include graph candidates. It expands arguments only in the module root,
loads supplied local include text through the existing planned-profile parser,
preserves nested condition scopes, and uses the ordinary module section whitelist
and editor provenance. Missing files and cycles still fail. A filesystem fixture
compares a two-level in-memory module with the ordinary on-disk parse. This API
does not itself copy a graph, bind sources, publish files or change the runtime
loader. The bound copy planner uses `plan_named_tunnel_module_copy_graph` with
resolved original references and generated destinations; candidate-only
`apply_planned_modules` expands the new includes through this parser before using
the existing merge operations. Runtime loading remains on its ordinary path.
Planned module parsing retains ordinary root provenance and path representation;
the nested fixture compares the entire AST in both default and editor modes so
unchanged errors are not reclassified solely due to the new parser context.

The module regression covers direct and nested declarations in a separate source
folder, root argument expansion, APPEND/INSERT, matching condition scopes and
effective values, untouched originals, and original nested dependency changes.
Generated module roots and dependencies are marked by the immutable Core source
preparation, not by a client flag or filename suffix. Their field edits retain
the ordinary raw-line, block and target preconditions, while physical module
fields are checked after applying the existing module merger to an empty base.
Unexpanded includes remain in the source and are checked in the full candidate.
`validate_node_draft` checks tunnel field drafts in a copied module context again
against the actual merged tunnel, including edits to base documents: a scalar
APPEND can pass physical planning but fail merged validation.
Ordinary WireGuard source edits still reject module tokens. Direct/nested module
regressions verify MTU and operation-valued DNS edits affect only the copy,
invalid merged scalar rejection, ordinary-source rejection, stale block guards
and value-redacted errors. Copy/validation does not grant file creation, identity
publication or native save permission.

`prepare_node_save` freezes the validated graph and final node edits in an
immutable `PreparedNamedTunnelCopySave`. Its physical phase check reuses the
existing source-edit and created-file guards. Published receipts must cover
every changed original and every generated file exactly once; restored receipts
cover changed originals only and require all generated files to be absent.
Unedited local/module/cached inputs, the root location and cache generation
remain bound. This permits verification after owned file replacements instead
of incorrectly applying an original-only binding to published files. It does
not write or restore files, validate an active runtime, publish an identity, or
provide a durable transaction journal. The physical-only `verify` retains its
strict original cache-generation check. Native save
integration is still pending.

The private editor FFI now retains copy sources and the final save preparation
under one host-released ID, using the existing bounded graph-handle pattern.
`prepare_cached_named_tunnel_copy_graph` returns virtual documents;
`prepare_cached_named_tunnel_copy_save` validates a bound draft and freezes that
ID into a save plan with replacement fingerprints and new-file contents.
A rejected draft leaves sources available for retry. Successful freezing does
not accept a second draft or resurrect a released ID. Phase verification uses
the retained Core object, not a caller-supplied plan, and release is idempotent.
The FFI regression performs two-file creation, replacement, restoration and
release without starting listeners or authorization.

`verify_loaded` also compares the actual expanded profile and include conditions
against the frozen candidate (published) or original (restored), and checks the
expanded rule resources. Preparation records the same digests and binds the
loaded rule files using the existing graph-copy helpers. An explicit
`cache_handoff` in the private FFI permits published/restored verification against
a successor only when bound cached contents remain byte-equivalent; it cannot
approve an original-phase handoff. Verification returns the current namespace
binding, checks the physical batch before and after parsing, and does not prove
that the active runtime adopted the candidate. Regressions cover remote cache
generation changes, changed successor content rejection, and actual direct and
nested WireGuard module publication/restoration. Native editor integration,
active-runtime acceptance and fresh identity publication are pending.

`prepare_copied_named_tunnel_proxy_graph` combines the existing new-node name
allocator with the bound graph preparation for an independent node copy. It
returns the allocated definition, complete cached node-source snapshot and
retained graph through the private FFI, so the native client does not allocate
names or infer the original tunnel reference. Case-insensitive reserved names,
conditional includes and direct/nested WireGuard module graphs use the existing
namespace and graph rules. Preparation and final-plan freezing do not write
files, activate a runtime or copy login state. The editor still needs virtual
source/module form projections and window lifecycle integration; this factory
alone does not complete native copy editing or fresh identity authorization.

Retained graph preparations also expose private `editor_sources`: the immutable
root and generated documents, their original locations, physical declaration
counts and Core-assigned module context. The projection parses only physical
text without expanding includes or evaluating conditions. Native forms can
edit virtual documents before they exist on disk; final preparation still uses
the retained graph and its module set, not a caller-provided context flag.

After a fully owned rollback, `rebind_after_rollback` verifies restored file
receipts, removal of every creation and the complete loaded original before
refreshing source admission. It preserves the virtual graph, selected name,
module context and field preconditions, while binding the current file
identities and permitted byte-equivalent cache generation. The private FFI
atomically returns the same ID from a frozen save to draft sources only if the
previous save is still retained; it does not resurrect a released ID. Old
bindings and the retired save state cannot be reused. This supports correcting
an editor draft after a validation failure, not restoring identities or proving
active-runtime recovery.

The private `prepare_named_tunnel_proxy_copy` request selects a typed `inline`
or `graph` draft from Core source structure, without interpreting error text.
Ordinary materializable declarations retain the inline path. Conditional tunnel
include scopes and WireGuard module includes use the retained graph path; the
namespace binding is checked again after preparation. Selection performs no
writes, activation or identity copying. Named tunnel graph copying also accepts
an inline base declaration, retaining its raw bytes and copying the independent
module include tree. Ordinary section unlinking still requires an include;
the copy path does not relax that admission. Inline/detached bases with
direct/nested modules have candidate, isolated field edit, physical publication,
restoration and draft-rebind regressions. Native menu selection, joint graph Keystore
and fresh authorization integration remain pending.

`plan_node_keystore_draft` composes a retained copy graph and bound Keystore
mutations in one in-memory candidate. It reuses the existing ordered mutation,
row-rebasing, rename and read-only rules, while retaining planned tunnel/module
documents separately from existing-file edits. The combined namespace checks
declarations and references, validates edited module fields, and reports shared
Keystore consumers except the exact selected node row. Conditions are preserved,
not evaluated. Planning rechecks complete original-source binding and destination
absence and performs no writes. Planning itself is not permission to publish.

`prepare_node_keystore_save` freezes that combined candidate using the existing
`PreparedNamedTunnelCopySave` guards. Shared consumers require explicit
acknowledgement before freezing. Original, published and restored checks cover
the complete batch, including Keystore replacements and generated tunnel/module
files. After complete restoration, rebinding refreshes both source bindings and
retains the same virtual paths for retry. The private FFI exposes a shared-consumer
preview without material; its existing save request accepts an optional Keystore
draft and acknowledgement, while old node-only requests remain valid. A rejected
confirmation retains editable sources; successful freezing retains the same ID
as an immutable save owner. These operations do not write files or grant identity
publication, runtime adoption or cache-generation handoff. Native end-to-end
acceptance, fresh authorization integration and real TLS/traffic acceptance
remain pending.

Private protocol-test requests can retain an existing editable copy graph using
`named_tunnel_copy_graph`, together with the bound node/tunnel draft and optional
Keystore edits. The handle cannot be combined with an inline copy origin or
borrowed for a new test after freezing/release. Core reconstructs the complete virtual namespace,
including copied modules and cached remote document metadata, without creating
copy destinations. The isolated draft configuration retains the graph and checks
original sources, cache generation and destination absence throughout normal
test verification. These checks complement the existing runtime, physical
network and resource guards; they do not authorize configuration/identity
publication, evaluate conditions or switch the active runtime. The authorization
transport does not accept the graph handle yet. Real tunnel probes and native
copy-menu/authorization acceptance remain separate work.

The internal authorization-source check now accepts retained copy graphs. It
still requires a writable, related physical Proxy source; the copied Tailscale
section must match the graph's allocated name, root and namespace binding.
Section and entry origins must belong to the graph's non-module editor sources,
and original sources, cache generation and destination absence are rechecked.
This permits owned virtual origins without treating arbitrary missing files as
writable. A filesystem regression covers the valid uncreated copy, rejection
without graph ownership, foreign section/node origins and occupied destinations.
This is not identity publication approval: authorization transport still needs
graph support, and the preparation-only creation journal below cannot publish.

The immutable named-tunnel graph save now retains the complete final candidate
namespace, including cached remote documents and resource metadata, instead of
discarding it after digest generation. Its read-only candidate Profile is the
one validated when freezing the existing/new-file plan. This supports later
authorized-scope comparison without rebuilding a candidate from mutable inputs;
it does not add identity publication or runtime activation permission.

The Core-only `prepare_editor_tailscale_copy_save_preview` uses the graph already
retained by the authorized task, not a caller-supplied replacement graph. It
requires staged identity state and freezes the final node plus optional Keystore
draft using the existing graph planner. The selected section and final candidate
must match the original login's identity scope and remain interactive without an
auth key. The task's live owner, permit, cancellation and original deadline govern
preparation; source/runtime checks surround the operation. The retained preview
exposes an opaque ID and immutable graph save plan, without Debug/Serialize views.
It does not enter the existing replacement-only identity publication path.
Graph selection/activation, FFI/native transport and end-to-end authorized
task acceptance remain separate work.

Copy previews can now seal the complete creation-file mapping into a process-local
physical receipt. It reuses the existing candidate descriptor/directory checks,
pins private staged bytes and inodes, rejects aliases of originals or other
candidates, and requires every frozen creation target to remain absent. Published
verification combines pinned creation identities with supplied replacement
identities and the frozen graph's complete namespace/phase validation. Restored
verification requires all creation targets absent and the original namespace
restored. These methods do not write/delete files, authorize identity publication,
create a durable journal or activate a runtime; physical diagnosis can outlive
the authorization owner. The creation receipt has no Debug/Serialize view.

Creation receipts can prepare synchronized checkpoint material. Candidate files
and their parent directory entries are synced and revalidated, with original
source checks before and after preparation. The retained creation guard records
only paths, inode/directory identity, private mode, length, modification time and
digest; it has no original-file identity or permission fields and no source text.
The opaque checkpoint can revalidate its original pinned candidates without
resyncing. The process-local checkpoint itself does not survive host restart or
authorize publication. Version-1 replacement journal and checkpoint formats
remain unchanged.

Core-only `prepare_editor_tailscale_copy_publication` binds this checkpoint to
the exact retained copy preview and original live authorized owner/task. It uses
the existing cancellation, deadline, session ownership and durable journal writer
to persist a version-2 prepared record. The record includes creation guards,
original physical sources and present dependencies, absent dependencies, and the
frozen candidate digest; it contains no configuration text or official state.
Repeated binding requires the same preview, plan and checkpoint. Missing staged
identity is rejected before journal creation.

Read-only restart inspection accepts version-2 prepared records, distinguishing
original, mixed and unconfirmed candidate files. It verifies pinned creation
inodes and contents, parent directories and absent dependencies; foreign files
with identical contents are not adopted. Version-2 runtime commit preparations are
and selection exchanges are supported. Inactive saves and current-profile
activation also support final decisions and identity admission.
Isolated filesystem and session regressions cover these checks,
but do not prove a complete authorized task. Automatic recovery,
full authorized runtime activation and FFI/native wiring
remain pending. The inspector never modifies configuration or journal files.

The copy preview's `seal_files` pins the complete creation, replacement and
original-content restore sets in one physical receipt. It reuses the existing
sealed-file checks through a borrowed copy replacement plan, retaining the
ordinary plan's serialization/digest behavior. Published verification requires
all pinned candidates and the complete frozen namespace, with restore files still
staged. Restored verification requires the pinned restore inodes, removal of all
creations and the original namespace. Equal original text written through a
foreign inode is not a restore receipt. These checks remain physical diagnosis,
not permission to write or activate.

Core-only `checkpoint_editor_tailscale_copy_publication_files` retains this
receipt in the original live authorized session and requires its exact preview,
plan, prepared journal and creation checkpoint. It synchronizes replacement and
restore files and parent directories, then appends a `files_sealed` record through
the existing partial-append ownership and retry path. Version-2 restart inspection
accepts prepared-only or prepared-plus-checkpoint records, without adopting files.
Tests cover complete physical
publication/restoration, missing or incorrect backups, foreign restore inodes,
checkpoint idempotence and unchanged read-only inspection. A full authorized
owner/task success path and FFI/native transport are still
unverified or unimplemented.

Core-only `begin_editor_tailscale_copy_file_publication` now requires the original
live authorized owner/task, exact preview, prepared journal and retained whole-file
receipt with a durable checkpoint. It synchronizes the existing `publishing`
record before switching the session's source guard to graph publication checks.
The opaque token is idempotent and remains bound to that journal. Cancellation,
the original deadline, runtime/network/resource and captured identity checks
remain active. The operation does not itself move configuration files.

During publication, existing files must be original or pinned replacements and
new files must be absent with their pinned staging file, or pinned creations.
Forward moves can retry raced observations; backward moves during verification,
foreign identities, changed dependencies or cache generations fail. A complete
batch must match the frozen loaded namespace. Restore backups remain staged.
After acknowledged worker retirement, cleanup accepts only the untouched original
namespace or the whole receipt's pinned restore files with every creation removed;
otherwise it retains the journal, identity and admission for a retry.

Version-2 restart inspection accepts up to eight bound records, including
`publishing`, `identity_prepared`, `runtime_commit_prepared` and
`selection_exchange_prepared`, followed by either inactive `save_only_committed`
or current `runtime_activation_decided` and `runtime_activated`. It remains
read-only and never grants activation.
Synthetic identity/session tests exercise the durable handoff, staged/partial/full
file phases, dependency and foreign-file rejection, failed restoration retention
and cleanup retry. They do not prove a complete live authorization task, real
login, arbitrary crash recovery or native UI integration.

The existing Core registration request now handles retained graph copy receipts.
It requires the same publishing token, journal and preview, plus all pinned
replacements and creations already published and restore backups still staged.
The existing registration preparation and writer are reused with the frozen graph
plan digest and original identity scope/state guard. Partial file publication is
rejected before registration preparation. The durable fourth record remains
metadata-only; the public pending selection and marker keep the new identity
unadmitted. A prepared binding may compile the candidate but cannot access state
or acquire its writer, and becomes unusable after transaction retirement.

Guarded cleanup retains the pending registry record when copy restoration is
incomplete or foreign, then rolls it back and removes owned artifacts only after
the full original graph is restored. Synthetic session tests cover repeated
registration, wrong tokens, closed state/writer admission and cleanup retry.
Filesystem restart tests cover bound copy registration and commit records,
unchanged read-only inspection for pending exchange and inactive save. Current
activation records are validated separately. Provisional registration itself is
provisional identity registration, not a completed save, runtime activation or
automatic crash recovery; complete live authorization and FFI/native acceptance
remain unverified or unimplemented.

Candidate runtime preparation also accepts the retained graph preview. It uses
the original graph root and the exact frozen full namespace, reusing the ordinary
isolated snapshot loader and post-build dependency checks. Before and after
construction, all pinned creations and replacements must be published and the
restore backups must remain staged. The prepared identity stays unadmitted;
construction alone does not append a runtime commit record or activate the candidate.
Synthetic session/file regressions check the retained namespace, missing receipt,
staged and partial publication rejection, complete publication acceptance and
retired preview rejection. They do not execute a complete authorized graph
candidate build; full authorized activation and native wiring remain unverified
or unimplemented.

After candidate verification, the existing live session commit-preparation request
accepts the graph preview and whole receipt. It reuses the ordinary durable writer,
binding version 2 and the frozen graph plan digest to the provisional registration,
candidate profile digest and original/next runtime revisions. Pinned creations
and replacements are checked around the write; the session rechecks its candidate
and restore backups. Retries keep the same intent; changed revisions cannot rebind
it. File regressions cover incomplete creation rejection without journal mutation,
idempotent preparation and bound commit records. This is a prepared intent, not identity admission,
runtime activation or automatic recovery. A full authorized graph candidate and
commit integration remains unverified.

Production candidate preparation uses the same frozen graph namespace and root,
existing runtime store selection and current/inactive listener-override rules.
Its postchecks retain original stores, revision, dependency and identity handoff
guards. The existing selection-exchange writer accepts the graph's borrowed
replacement plan; the session also checks all pinned creations and staged restore
backups around the exchange. The durable sixth record precedes reversible registry
selection exchange, keeping the pending identity unadmitted and old bindings under
the existing previous-runtime handoff. File tests check incomplete creation
rejection without journal changes, repeated exchange, six bound records, read-only
`selection_exchange_unconfirmed` and rollback. Seventh records accept valid inactive
save or current activation decisions. Complete live production construction/exchange
and activation remain unverified; FFI/native wiring remains pending.

Inactive graph saves reuse the ordinary final-decision writer and committed
identity permit. Before the durable seventh record, pinned creation files and
their directories are synchronized in addition to replacements; checks retain
the complete published graph and staged restore backups. The record binds the
unchanged active profile/revision. Once durable, rollback is fenced and the
existing registration handoff admits the saved identity without switching the
running profile. Successful sessions proceed to cleanup, not another identity
commit. Read-only restart
inspection reports `save_commit_unconfirmed`, never automatically adopts it.
The existing saved-session cleanup drops private graph receipts without restoring
published files or deleting committed identity state.

An isolated file/journal regression stages a synthetic identity from the actual
frozen copy scope, checks incomplete creation rejection without a decision,
final save, seven records, public identity binding admission, unchanged
active configuration text and forbidden rollback. It does not run a live
authorization task or prove an unchanged running snapshot. The separate rollback
regression retains the six-record exchange path. Complete owner/task save and
native acceptance remain unverified.

Current graph saves consume the existing exclusive production snapshot and typed
`ReloadCurrent` plan. The creation files and their directories are synchronized
before the seventh activation decision; checks also retain pinned replacements
and staged restore backups. This durable decision keeps the new identity closed
until the separate existing committed-identity handoff. The session then reuses
the ordinary runtime activation path, original revision/store ownership checks
and eighth completion receipt. Whole graph files are checked around identity
admission, before snapshot publication and before the completion receipt. After a
durable decision, the owning worker completes the handoff despite caller
cancellation; uncertain failures retain the transaction and cannot roll back.

A file/journal regression verifies missing-creation rejection without a decision,
idempotent decision preparation, closed admission before handoff, formal admission
after handoff and forbidden rollback. It inspects seven records and simulates an
eighth receipt solely to validate read-only restart classification; it does not
execute a snapshot swap or the real completion writer. A complete live graph
authorization/build/current commit, cache-generation handoff and native acceptance
remain unverified. No real account or traffic evidence is added.

The private authorization request now accepts `named_tunnel_copy_graph`, resolving
the same retained Core source object used by draft protocol tests. It requires a
dependency draft and excludes the inline copy-origin field. The FFI regression
covers requests with and without Keystore edits, unknown and frozen handles, and
ambiguous or missing drafts. This verifies request conversion only; graph final
save transport, native authorization wiring and live task execution remain pending.

The private save transport now exposes `prepare_copy_preview`,
`prepare_copy_files` and `begin_copy_files`. Core retains the graph preview and
pins all creation, replacement and restoration files in the original session
before writing the prepared journal and whole-file checkpoint. The preparation
worker uses the existing owner, permit, absolute deadline and cleanup ownership;
it does not publish files or grant identity admission. Preparation is single-use:
an uncertain result must be reconciled or cleaned up, not resubmitted. Later
registration/runtime/commit operations use the existing shared transport.
The synthetic-session file regression exercises both the separate receipt path
and combined preparation; it is not a live authorization or native-save test.
Native graph publication, installation and complete authorization acceptance
remain pending.

An isolated WireGuard configuration regression covers copied conditional sources
and nested module fields, with and without a Keystore draft. It compiles a private
target, preserves original fields and active revision, rejects occupied virtual
destinations and changed key sources, and retires the session without creating
copy files. This does not prove tunnel RTT or valid PKCS#12 material. All four
existing draft-configuration regressions pass on an unrestricted macOS host; in a
restricted sandbox the script and policy-list cases stop at loopback listener
creation with `EPERM`. Their assertions remain unchanged.

## Current Copy Activation Regression

`current_profile_copy_save_publishes_new_sources_and_activates_owned_snapshot`
adds the complete mock-daemon task path for a current-profile independent copy
with an external Tailscale source. It stages a fresh authorized identity, retains
the graph preview, prepares all new/replacement/restore files, publishes them,
registers the identity, exchanges selection and commits the production candidate.
Assertions cover a distinct active snapshot, incremented revision, unchanged
original tunnel source, published copy contents and the eighth activation record
before cleanup removes owned staging and the journal.

`current_profile_copy_save_keeps_activation_owner_after_caller_cancel_or_drop`
reuses that task path for cancellation and dropped callers after the durable
decision. It checks that the old snapshot remains active before activation,
the original task retains admission until completion, and the owned worker
finishes activation and cleanup even when its caller cannot receive success.

Both regressions pass on an unrestricted macOS host. In a restricted sandbox
their explicit loopback precheck fails with `EPERM` before any authorization,
publication or activation assertion runs. They use a mock daemon, so they are
not real-account or native-save evidence.
Native UI, real-account authorization, executed cancellation during a graph commit,
cache-generation handoff and crash recovery acceptance remain separate gates.
