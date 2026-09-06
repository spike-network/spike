# Fault injection

Spike keeps the fault matrix explicit so a green run identifies the recovery
invariant that was exercised, rather than merely repeating the whole test suite.
The default matrix is unprivileged and uses only loopback fixtures:

| Case | Injected fault | Required invariant |
|---|---|---|
| `reload` | Replace the active Profile with a missing include | The previous runtime snapshot, revision and routing behavior remain active |
| `provider` | Fail a scheduled remote provider refresh | The old provider snapshot stays active, backoff advances, and a later refresh recovers atomically |
| `dns` | Return an empty response during optimistic refresh | The stale answer remains available and the bounded failure counter advances |
| `pool` | Fail first session initialization, then retry | The empty cell is not counted as reuse, retry succeeds, and invalidation removes the session |
| `capture` | Conflict a reload, terminate the process without cleanup, and restart | Owned route/nft state recovers while foreign routes remain untouched; final cleanup leaves no owned resources |

Run the default matrix:

```bash
scripts/fault-injection.sh
```

Select cases and an evidence directory explicitly:

```bash
SPIKE_FAULT_CASES=reload,dns,pool \
SPIKE_FAULT_OUTPUT_DIR=target/fault-evidence \
scripts/fault-injection.sh
```

`capture` is intentionally opt-in because it requires a disposable Linux
network namespace, root/capabilities, nftables, iproute2, `/dev/net/tun`, and
the prebuilt test binaries required by `privileged-capture-endurance.sh`:

```bash
SPIKE_FAULT_CASES=capture \
SPIKE_TEST_SPIKE_BINARY=/path/to/spike \
SPIKE_TUN_DEVICE_TEST_BINARY=/path/to/tun_device_test \
SPIKE_TUN_TCP_TEST_BINARY=/path/to/tun_tcp_test \
SPIKE_TUN_UDP_TEST_BINARY=/path/to/tun_udp_test \
SPIKE_TUN_DNS_TEST_BINARY=/path/to/tun_dns_test \
SPIKE_TUN_ROUTE_TEST_BINARY=/path/to/tun_route_test \
SPIKE_TUN_LOOP_TEST_BINARY=/path/to/tun_loop_test \
SPIKE_TPROXY_TEST_BINARY=/path/to/tproxy_test \
scripts/fault-injection.sh
```

Every selected case writes a separate log. `summary.json` contains only fixed
case names, pass/fail state and duration, so CI and soak tooling can consume it
without parsing human logs. The normal test job already executes the four
unprivileged assertions; the privileged capture matrix executes the same crash
recovery paths in isolated Linux namespaces.
