# syntax=docker/dockerfile:1
FROM rust:1.97-alpine AS build
RUN apk add --no-cache musl-dev build-base
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM alpine:3.23
RUN apk add --no-cache ca-certificates tzdata \
    && (addgroup -g 100 -S akc 2>/dev/null || true) \
    && adduser -u 99 -S -D -H -G "$(awk -F: '$3==100 {print $1}' /etc/group)" akc \
    && mkdir -p /data /keys && chown 99:100 /data /keys
COPY --from=build /build/target/release/akc /usr/local/bin/akc
USER akc
EXPOSE 8787
ENTRYPOINT ["akc"]
# /data: encrypted DB + public certs. /keys: master key, token, TLS/CA private keys.
CMD ["--serve", "--db", "/data/akc.db", "--key-file", "/keys/master.key", "--token-file", "/keys/token", "--listen", "0.0.0.0:8787", "--tls-cert", "/data/tls/cert.pem", "--tls-key", "/keys/tls/key.pem"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD wget -q --no-check-certificate -O /dev/null "${AKC_HEALTH_URL:-https://127.0.0.1:8787/v1/healthz}" || exit 1
