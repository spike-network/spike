# 003: Policy group failure semantics

## Status

Accepted. Empty policy groups use the availability-preserving substitution
behavior described by the profile compatibility contract. Cyclic groups fail
explicitly through the rejecting `FAILED` substitute.

## Context

A group may have no usable member because it is statically empty, a provider
has not populated it yet, or a successfully loaded provider list is empty.
The reference runtime falls back to a direct connection for this state, labels
the effective policy `SUBSTITUTE`, and emits a one-time warning.

This is distinct from a configured member that fails to connect. Ordinary dial
failures retain the group type's normal retry behavior and never turn into an
implicit direct connection.

## Decision

1. Empty groups are valid profile structures. Validation emits a warning, not
   an error, and check/start/reload may continue.
2. TCP, HTTP, and UDP resolution through an empty group uses the built-in
   `DIRECT` implementation while identifying the effective route node as
   `SUBSTITUTE`.
3. Group topology remains truthful: APIs continue to expose an empty `members`
   array. Effective selection and route explanation report `SUBSTITUTE` rather
   than injecting it into the configured member list.
4. The runtime warns once per empty group for the lifetime of a policy-engine
   snapshot. A reload creates a new snapshot and may warn again.
5. A successful provider refresh that yields no members may activate the empty
   group. Download, parse, and validation failures still preserve the previous
   transactional snapshot.
6. Cyclic group references emit a one-time warning containing the complete
   path and temporarily resolve to the rejecting policy label `FAILED`.
   A pure leaf `underlying-proxy` cycle is rejected while building the runtime
   snapshot. A cycle that exists only when a particular group member is chosen
   rejects that member at selection/probe time without rejecting the profile or
   making the leaf unusable outside that group.

## Observable contract

### Startup, check, and reload

- A static empty group produces a warning that `DIRECT` will be substituted.
- A remote `policy-path` with no cache does not block listener startup. Until
  populated, requests selecting that group use `SUBSTITUTE`.
- Failed provider downloads retain the previous snapshot. A valid empty list is
  a successful state and can be activated transactionally.

### Data plane and control API

- Empty-group traffic reaches the destination directly.
- Connection logs and route snapshots use a chain such as
  `Group -> SUBSTITUTE`; they do not misreport an explicit `DIRECT` member.
- Route explanation reports `builtin_action=direct`, selected policy
  `SUBSTITUTE`, and basis `empty_group_substitute`.
- `GET /groups` keeps `members=[]` and exposes `selected="SUBSTITUTE"`.
- Route explanation and data-plane logs expose cyclic group paths ending in
  `FAILED`; TCP, HTTP, and UDP all use the same rejecting substitute.
- Explicit group testing still has no concrete member to test and returns a
  `no members` error.

## Security consequence

An unavailable or empty provider can cause traffic assigned to that group to
leave directly. Operators that require fail-closed behavior must include an
explicit reject policy in the group or ensure provider availability. A
configured proxy that merely fails to dial does not trigger this substitution.
