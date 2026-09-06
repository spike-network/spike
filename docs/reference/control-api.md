# Control API contract

Spike's native Control API is served below `/spike`. `GET /spike/api` reports
the current API version, the oldest compatible version, and a versioned feature
inventory. Individual responses keep their endpoint-specific `schema_version`;
those schema versions are independent from the global HTTP API contract.

Clients should send `Spike-Control-Api-Version: 1`. The header is optional for
legacy clients. A malformed value returns `400`; a valid but unsupported version
returns `426 Upgrade Required`. Every response includes the server's current
version in the same header, including authentication and negotiation failures.

The version header expresses wire compatibility. Feature versions describe the
minimum payload contract for optional capabilities and let thin clients fail
visibly instead of guessing support from missing fields.
