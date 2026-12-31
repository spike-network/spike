---
name: spike-deploy
description: Deploy, check, upgrade or roll back Spike on Linux using release archives, systemd, containers or SSH. On OpenWrt, use the installed spike-apply coordinator for independent Core, LuCI and coordinator updates. Excludes ordinary local development and protocol testing.
---

# Deploy Spike

Deploy a known Spike revision without weakening the host, exposing credentials, or taking ownership of unrelated processes and network state.

## Read the relevant contract

- For release archives and checksum verification, read [release artifacts](../../../docs/guides/release.md).
- For a package-managed OpenWrt device, read [online updates](../../../docs/guides/openwrt-updates.md).
- For the recommended long-running host service, read [systemd deployment](../../../docs/guides/systemd.md).
- For a read-only, non-root image or isolated capture namespace, read [container deployment](../../../docs/guides/container.md).
- For TUN, TPROXY, route, nftables, or gateway work, read [Linux capture](../../../docs/guides/linux-capture.md) before changing the host.

Read the guides for the selected mode. Follow local repository instructions where present. The `rtk` prefix in examples is for the development host.

## Choose the deployment mode

Identify the target's service manager first. For OpenWrt with the Spike package, follow the coordinator path below and skip the generic Linux cutover. Elsewhere, prefer the least privileged mode that satisfies the request.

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

## Select a release

Resolve each requested component to an exact version before installing. Use `v` on GitHub tags and omit it in coordinator arguments. Stable selects final releases. Beta also includes non-development prereleases. Dev uses `X.Y.Z-YYYYMMDDhhmmss-<sha8>` in UTC+8 and accepts older minute stamps. Compare base versions first, then timestamps. Equal timestamps have no hash-based ordering. Manual requires an exact version and skips discovery.

The Linux archive for `x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl` contains both `spike` and `spike-apply`. The same targets with a `-mimalloc` suffix differ only in the allocator. Keep the installed variant, which `spike api-info` reports as `allocator`, unless the user asks to switch. A Linux service upgrade normally needs only `spike`. The OpenWrt coordinator has its own installed version. LuCI has a separate repository, version and `luci-all` archive. Never infer that all three should move together.

## OpenWrt online updates

Use the package launcher `A=/usr/libexec/spike-apply` on the device. Leave the launcher, its `.pkg` and `.active` files, rollback storage and locks to the package and coordinator.

1. Read `"$A" update-status` and `"$A" status`. Record `installed`, `channel`, `prepared`, `rollback_available` and `recovery_pending` for the requested component. Older installations may expose only `core` and `luci`. Self-update then requires a compatible OpenWrt `spike` package and matching UI. Service scripts and dependency changes also require packages. Report missing prerequisites without widening a preflight or single-component request.
2. Submit one operation at a time. Track each accepted `operation_id` with `"$A" status "$id"` using bounded polling. A busy reply identifies the existing job. After a lost reply, inspect `status` and `history`. If ownership remains uncertain, report the result as unconfirmed. Never replay an uncertain installation or rollback.
3. A cached status lookup needs no network. For a fresh check use `"$A" submit check-updates`. After completion read `update-status` again and inspect each component's `failed` and `available` independently. Stop here for a check-only request. The shared download setting `auto` tries the verified running Mixed proxy, then direct on eligible transport failures. Preserve verification failures and explicit source choices.
4. Set `product` to `core`, `luci` or `apply` and `version` to an exact version allowed by that component's channel. Dev builds require `dev` or `manual`. Do not silently change channels. Run `"$A" submit "$product-prepare" "$version"`. Require `result=succeeded`, `phase=prepared` and a matching `prepared` version. Stop here for preflight alone. For an authorized installation run `"$A" submit "$product-install" "prepared:$version"`. A lost or invalid candidate requires fresh preflight. Never retry with a bare version.
5. Re-read installed versions and verify the changed component. Core may restart a running service. LuCI restarts rpcd and may require logging in again. For the coordinator verify `coordinator-info` and `update-status` through the launcher. Confirm untouched components kept their versions.
6. Use `"$A" submit "$product-rollback"` only for the intended recovery or rollback. Core and LuCI resolve pending recovery first. Recheck the result before considering another operation. A second coordinator rollback can switch back to the image just removed.

## Linux service and container workflow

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
rtk spike rule match example.test --port 443 --protocol HTTPS --destination-ip 192.0.2.10 --socket --json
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
