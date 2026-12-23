# syntax=docker/dockerfile:1

FROM rust:1.95-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY templates ./templates
RUN cargo build --release --locked --bin authmonkey

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /var/lib/authmonkey --create-home authmonkey
COPY --from=builder /build/target/release/authmonkey /usr/local/bin/authmonkey
WORKDIR /var/lib/authmonkey
USER authmonkey
ENV AUTHMONKEY_LISTEN=0.0.0.0:7272 \
    AUTHMONKEY_PUBLIC_URL=http://localhost:7272 \
    AUTHMONKEY_DATABASE=/var/lib/authmonkey/authmonkey.db
EXPOSE 7272
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/authmonkey", "healthcheck"]
VOLUME ["/var/lib/authmonkey"]
ENTRYPOINT ["authmonkey"]
CMD ["serve"]
