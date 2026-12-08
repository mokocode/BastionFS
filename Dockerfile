# Multi-stage production Dockerfile for BastionFS Server & CLI
FROM rust:1.86-slim-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY config ./config

RUN cargo build --release --bin bastion-server --bin bastion

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /var/lib/bastionfs --create-home bastion

COPY --from=builder /src/target/release/bastion-server /usr/local/bin/bastion-server
COPY --from=builder /src/target/release/bastion /usr/local/bin/bastion
COPY config/policies.cedar /etc/bastionfs/policies.cedar
COPY config/server.example.toml /etc/bastionfs/server.toml

RUN mkdir -p /var/lib/bastionfs/chunks /var/lib/bastionfs/pki \
    && chown -R bastion:bastion /var/lib/bastionfs /etc/bastionfs

USER bastion
EXPOSE 4433/udp 8443/tcp
VOLUME ["/var/lib/bastionfs"]

ENTRYPOINT ["/usr/local/bin/bastion-server"]
CMD ["/etc/bastionfs/server.toml"]
