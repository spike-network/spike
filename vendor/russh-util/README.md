# Local runtime ownership patch

This is `russh-util` 0.52.0 from the Apache-2.0 licensed
[russh project](https://github.com/warp-tech/russh), with its public runtime
and time APIs preserved. The normalized registry manifest is adapted to local
paths and Spike's minimum Rust version. The sole source change replaces native `tokio::spawn` with
`spike_transport::tasks::spawn`; the WebAssembly path is unchanged.

The patch lets SSH client workers inherit the connector owner before key
exchange, including when the caller cancels before receiving a client handle.
Ordinary unscoped calls still use Tokio directly. No protocol, cryptography,
authentication, timing or SSH session policy is implemented here.

When updating russh, check its worker spawn sites and required russh-util
version, compare all three source files with upstream, and run the Core SSH
worker retirement tests. Remove this patch if upstream supplies an injectable
executor that can carry the same ownership through handshake cancellation.

Upstream crates.io archive SHA-256:
`668424a5dde0bcb45b55ba7de8476b93831b4aa2fa6947e145f3b053e22c60b6`.
