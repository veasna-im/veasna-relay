# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rustfmt.toml ./
COPY src ./src
COPY tests ./tests
COPY config.example.toml ./
RUN cargo build --release --locked --bin veasna-relay \
 && mkdir -p /out/var/lib/veasna-relay/certs

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/veasna-relay /usr/local/bin/veasna-relay
COPY config.example.toml /etc/veasna-relay/config.example.toml
COPY --from=build --chown=65532:65532 /out/var/lib/veasna-relay /var/lib/veasna-relay
VOLUME ["/var/lib/veasna-relay"]
# 80/tcp HTTP (+ captive portal / ACME), 443/tcp HTTPS, 7842/udp QUIC address discovery, 9091/tcp /healthz
EXPOSE 80/tcp 443/tcp 7842/udp 9091/tcp
ENV VEASNA_RELAY_CONFIG=/etc/veasna-relay/config.toml
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s CMD ["/usr/local/bin/veasna-relay", "healthcheck", "--addr", "127.0.0.1:9091"]
ENTRYPOINT ["/usr/local/bin/veasna-relay"]
CMD ["run"]
