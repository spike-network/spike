---
name: spike-deploy
description: Deploy, upgrade, validate, or roll back Spike on Linux using release archives, systemd, containers, or an authorized remote SSH host. Use for Spike deployment work, not ordinary local development or protocol testing.
---

# Deploy Spike

Deploy a known Spike revision without weakening the host, exposing credentials, or taking ownership of unrelated processes and network state.

## Read the relevant contract

- For release archives and checksum verification, read [release artifacts](../../../docs/guides/release.md).
- For the recommended long-running host service, read [systemd deployment](../../../docs/guides/systemd.md).
- For a read-only, non-root image or isolated capture namespace, read [container deployment](../../../docs/guides/container.md).
- For TUN, TPROXY, route, nftables, or gateway work, read [Linux capture](../../../docs/guides/linux-capture.md) before changing the host.

Read only the guide for the selected deployment mode. Use the repository `AGENTS.md` rules throughout, including the `rtk` command prefix.

## Choose the deployment mode

Prefer the least privileged mode that satisfies the request:

1. Use the hardened systemd service for a long-running explicit proxy on a Linux host.
2. Use the container image for an isolated, read-only, non-root runtime.
3. Use remote binary deployment only when the user asks to update an existing host or supplies an SSH target.
4. Enable TUN auto-route or managed TPROXY only when transparent capture is explicitly requested and the resource ownership boundary has been reviewed.

Do not treat macOS TUN, desktop system proxy integration, Kubernetes manifests, or cloud provisioning as implicit parts of a Linux deployment request.

## Authorization and safety

- Inspecting local repository state is allowed. Ask for explicit authorization immediately before the first remote write, service restart, privileged command, route/nft change, or production traffic cutover unless the user already authorized that exact action.
- Never invent a host, credential, Profile path, listener, port, capability, interface, CIDR, or service name. Discover non-secret values from the target or ask when they cannot be inferred safely.
- Never print, stage, commit, or copy a real Profile or credential unless the requested deployment explicitly requires transferring it. Prefer an existing protected Profile on the target.
- Do not change sysctls. Report missing forwarding or ping prerequisites and let the operator manage host policy.
- Do not stop unknown processes, delete unknown containers, remove external routes/nftables state, or clean shared directories.
- Do not build on a disk-constrained remote host when a compatible binary can be built locally and uploaded. Confirm the target OS, architecture, libc strategy, and required external protocol binaries first.

## Deployment workflow

### 1. Establish the baseline

Record enough state to roll back without exposing secrets:

- repository revision or release tag;
- target OS and architecture;
- current `spike --version`;
- deployment mode, service/container identity, binary path, and protected Profile path;
- current service state and readiness;
- existing writable cache, state, and runtime directories.

For a remote host, use read-only SSH commands first. Do not assume that a locally running process belongs to this task.

### 2. Validate before transfer

Use the candidate binary against a synthetic fixture first, then validate the deployment Profile in its protected location when authorized:

```bash
rtk spike check -f profile.conf --compat-strict --compat-partial warn
rtk spike effective -f profile.conf
rtk spike doctor -f profile.conf
```

For capture deployments also run `doctor --gateway` and the relevant `capture-plan` or `tproxy-plan` in dry-run form. A failure blocks deployment; do not silently downgrade to explicit proxy or `DIRECT`.

When using a GitHub release, pin an exact tag, verify the archive against `SHA256SUMS`, inspect `RELEASE-MANIFEST.json`, and confirm the extracted binary reports the expected version and commit.

### 3. Stage without cutover

- Upload or copy the candidate to a task-owned temporary path.
- Verify ownership, executable mode, architecture, and `--version` on the target.
- Preserve the currently installed binary at a task-owned rollback path when replacing it.
- Place the final candidate beside the destination and use a same-filesystem rename for atomic replacement.
- Do not overwrite the Profile, cache, state, runtime directory, unit, or drop-in unless that file is explicitly part of the requested change.

### 4. Cut over

For systemd, run `systemd-analyze verify` when the unit changed, then restart only the owned service. A binary replacement requires restart; a Profile-only change should use reload when preview reports no startup-only changes.

For containers, create the replacement with the same explicit mounts, user, capabilities, read-only policy, health check, and network mode. Do not remove the old container until the replacement is healthy or a reversible cutover is prepared.

For TUN/TPROXY, verify owner identifiers, route table, mark, priority, state directory, interface, CIDRs, and address families before activation. Multiple instances must not share managed identifiers.

### 5. Verify observable behavior

Verify all applicable layers:

```bash
rtk spike status --socket --json
rtk spike rule match example.com --port 443 --protocol HTTPS --socket --json
```

Also check service/container health, readiness, expected listeners, bounded startup logs, and one synthetic request through the configured explicit proxy. For capture deployments, verify the intended route/nft objects and confirm that unrelated baseline objects are unchanged.

Do not declare success from a running PID alone. A process can be live while its runtime is degraded or its listener/capture plan is incomplete.

### 6. Roll back or clean up

If readiness, listeners, routing, or the synthetic request fails:

- capture the bounded failure context;
- restore the previous binary or container definition;
- restart only the owned service/container;
- verify the previous version and readiness;
- retain Profile, cache, and state unless their migration was explicitly part of the failed change.

After success, remove only task-owned temporary uploads, rollback artifacts that the user does not want retained, and temporary validation resources. Report the deployed version/commit, mode, verification results, retained rollback point, and any manual host prerequisites.
