# syntax=docker/dockerfile:1
# Builds natively on the build machine and cross-compiles for the target platform
# (linux/amd64 or linux/arm64), so multi-arch builds don't need CPU emulation.
FROM --platform=$BUILDPLATFORM rust:1-bookworm AS build
ARG TARGETARCH
ARG BUILDARCH
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) T=x86_64-unknown-linux-gnu; G=gcc-x86-64-linux-gnu ;; \
      arm64) T=aarch64-unknown-linux-gnu; G=gcc-aarch64-linux-gnu ;; \
      *) echo "unsupported TARGETARCH=$TARGETARCH" >&2; exit 1 ;; \
    esac; \
    if [ "$TARGETARCH" != "$BUILDARCH" ]; then \
      apt-get update && apt-get install -y --no-install-recommends "$G" libc6-dev-"$TARGETARCH"-cross \
      && rm -rf /var/lib/apt/lists/*; \
    fi; \
    rustup target add "$T"; \
    echo "$T" > /rust-target
ENV CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc \
    CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc \
    CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc
WORKDIR /src
COPY Cargo.toml Cargo.lock rustfmt.toml ./
COPY src ./src
COPY crates ./crates
COPY tests ./tests
COPY config.example.toml ./
RUN T="$(cat /rust-target)" \
 && cargo build --release --locked --bin veasna-relay --target "$T" \
 && mkdir -p /out/bin /out/var/lib/veasna-relay/certs \
 && cp "target/$T/release/veasna-relay" /out/bin/

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/bin/veasna-relay /usr/local/bin/veasna-relay
COPY config.example.toml /etc/veasna-relay/config.example.toml
COPY --from=build --chown=65532:65532 /out/var/lib/veasna-relay /var/lib/veasna-relay
VOLUME ["/var/lib/veasna-relay"]
# 80/tcp HTTP (+ captive portal), 443/tcp HTTPS (+ ACME TLS-ALPN), 7842/udp QUIC address discovery, 9091/tcp /healthz
EXPOSE 80/tcp 443/tcp 7842/udp 9091/tcp
ENV VEASNA_RELAY_CONFIG=/etc/veasna-relay/config.toml
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/usr/local/bin/veasna-relay", "healthcheck", "--addr", "127.0.0.1:9091"]
ENTRYPOINT ["/usr/local/bin/veasna-relay"]
CMD ["run"]
