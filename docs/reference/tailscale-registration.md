# Tailscale registration output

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
recipient. Its existing deadline and exit-status behavior remain in place,
including support for an already configured CLI that returns without emitting
an event. This reader is a prerequisite for native draft authorization, not an
implementation of its task lifecycle, identity publication, or login UI.
Existing authorized interactive state and auth-key registration remain the
supported runtime paths. Official daemon logging is a separate integration
boundary and is not made private by this progress reader.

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
does not yet implement the native authorization task registry, identity
publication receipt, or save/recovery journal.

The unit tests use in-memory fragmented output and isolated mock subprocesses;
they do not authorize a real account or establish reference interoperability.
