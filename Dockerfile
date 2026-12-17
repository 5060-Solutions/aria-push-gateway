FROM rust:1.100-alpine AS builder

RUN apk add --no-cache musl-dev build-base cmake perl linux-headers pkgconfig

WORKDIR /build
COPY . .
RUN cargo build --release --locked

# ── Runtime ──────────────────────────────────────────────────────────────────
FROM alpine:3.25

RUN apk add --no-cache ca-certificates

COPY --from=builder /build/target/release/aria-gateway /usr/local/bin/aria-gateway

WORKDIR /data
VOLUME /data

EXPOSE 8090

ENTRYPOINT ["aria-gateway"]
CMD ["--config", "/data/gateway.toml"]
