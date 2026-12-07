# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# Multi-platform Docker Official Image indexes, pinned by digest.
ARG RUST_IMAGE=docker.io/library/rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc
ARG NODE_IMAGE=docker.io/library/node:26-bookworm-slim@sha256:cd565714d4da3e84bfd341e31448f81d47c6362198f152345297c9c1154e6341
ARG RUNTIME_IMAGE=docker.io/library/debian:bookworm-20260713-slim@sha256:7b140f374b289a7c2befc338f42ebe6441b7ea838a042bbd5acbfca6ec875818

# --- SPA build stage: install ui/ dependencies and produce dist/ ---
FROM ${NODE_IMAGE} AS ui-builder
WORKDIR /ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY ui ./
RUN npm run build

FROM ${RUST_IMAGE} AS builder

ARG REVISION=unknown
ENV SPIKE_BUILD_GIT_COMMIT=${REVISION}

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY src ./src
COPY benches ./benches
# SPA sources plus the dependency tree and dist produced above. The app
# build.rs skips `npm ci` when node_modules is present and re-runs the Vite
# build here so the payloads are fingerprint-fresh for this checkout.
COPY --from=ui-builder /ui ./ui
# Node/npm for build.rs (vite + in-process brotli). Both stages are Debian
# 12 slim, so the self-contained node binary runs unmodified.
COPY --from=ui-builder /usr/local/bin/node /usr/local/bin/node
COPY --from=ui-builder /usr/local/lib/node_modules /usr/local/lib/node_modules
RUN ln -sf /usr/local/lib/node_modules/npm/bin/npm-cli.js /usr/local/bin/npm \
    && ln -sf /usr/local/lib/node_modules/npm/bin/npx-cli.js /usr/local/bin/npx
RUN cargo build --locked --release --package spike-app \
    && strip target/release/spike

FROM ${RUNTIME_IMAGE} AS runtime

ARG VERSION=0.1.0-beta.2
ARG REVISION=unknown
ARG IPROUTE2_VERSION=6.1.0-3
ARG NFTABLES_VERSION=1.0.6-2+deb12u2
LABEL org.opencontainers.image.title="Spike" \
      org.opencontainers.image.description="Linux headless runtime for Surge profiles" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.source="https://github.com/spike-network/spike" \
      org.opencontainers.image.licenses="MIT"

RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive \
        apt-get install --yes --no-install-recommends \
        "iproute2=${IPROUTE2_VERSION}" \
        "nftables=${NFTABLES_VERSION}" \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 65532 spike \
    && useradd --uid 65532 --gid 65532 --no-create-home \
        --home-dir /nonexistent --shell /usr/sbin/nologin \
        --key UID_MAX=65532 spike \
    && install -d -o spike -g spike -m 0700 \
        /var/cache/spike /var/lib/spike /run/spike \
    && install -d -o root -g spike -m 0750 /config

COPY --from=builder --chmod=0755 /build/target/release/spike /usr/local/bin/spike

ENV HOME=/nonexistent \
    XDG_CACHE_HOME=/var/cache \
    XDG_STATE_HOME=/var/lib \
    XDG_RUNTIME_DIR=/run

VOLUME ["/var/cache/spike", "/var/lib/spike", "/run/spike"]
WORKDIR /var/lib/spike
USER 65532:65532

EXPOSE 6152/tcp
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/bin/sh", "-ec", "test \"$(readlink /proc/1/exe)\" = /usr/local/bin/spike"]

ENTRYPOINT ["/usr/local/bin/spike"]
CMD ["run", "--file", "/config/profile.conf"]
