# Fil-C build for ionosphere (Linux x86_64 primary; aarch64-safe C11 source).
ARG FILC_BUILDER_IMAGE=ghcr.io/heliosec/filc-toolchain:latest
FROM ${FILC_BUILDER_IMAGE} AS builder
WORKDIR /work
COPY mesosphere/c ./mesosphere/c
COPY ionosphere ./ionosphere
WORKDIR /work/ionosphere
RUN make CC=filcc all

# Minimal runtime layer: binary + Fil-C runtime (libpizlo.so BSD-2-Clause, musl MIT) + /licenses/.
FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates iproute2 iptables \
    && rm -rf /var/lib/apt/lists/*
# Phase A parity uses iproute2/iptables via fork/execvp (no linked netfilter libraries);
# Phase B (direct AF_NETLINK UAPI) drops them completely.
COPY --from=builder /work/ionosphere/build/ionosphere /usr/local/bin/ionosphere
COPY ionosphere/LICENSE ionosphere/THIRD_PARTY_NOTICES.md /licenses/
EXPOSE 53/udp 53/tcp 8472 8771 9110
ENTRYPOINT ["/usr/local/bin/ionosphere"]
