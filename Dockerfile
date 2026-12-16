FROM rust:1.89-slim-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY genesis ./genesis
RUN cargo build --release --locked --bin qtmc-node --bin qtmc-wallet --bin qtmc-mcp-wallet

FROM debian:bookworm-slim
RUN groupadd --system --gid 10001 qtmc && useradd --system --uid 10001 --gid qtmc --home-dir /home/qtmc qtmc \
    && mkdir -p /data /wallet \
    && chown qtmc:qtmc /data /wallet
COPY --from=builder /build/target/release/qtmc-node /usr/local/bin/qtmc-node
COPY --from=builder /build/target/release/qtmc-wallet /usr/local/bin/qtmc-wallet
COPY --from=builder /build/target/release/qtmc-mcp-wallet /usr/local/bin/qtmc-mcp-wallet
USER 10001:10001
WORKDIR /data
VOLUME ["/data"]
ENTRYPOINT ["/usr/local/bin/qtmc-node"]
