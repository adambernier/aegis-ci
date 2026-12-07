# syntax=docker/dockerfile:1

FROM rust:1-alpine3.21 AS builder

RUN apk add --no-cache musl-dev

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src

RUN cargo build --release --locked \
    && strip /src/target/release/aegis-ci

FROM alpine:3.21

LABEL org.opencontainers.image.title="aegis-ci" \
      org.opencontainers.image.description="Fast single-binary Rust security scanner defending open-source repositories against AI-era threats and 1-day CVEs" \
      org.opencontainers.image.source="https://github.com/adambernier/aegis-ci" \
      org.opencontainers.image.licenses="MIT"

RUN apk add --no-cache git ca-certificates \
    && adduser -D -u 10001 aegis \
    && git config --system --add safe.directory '*'

COPY --from=builder /src/target/release/aegis-ci /usr/local/bin/aegis-ci

USER aegis
WORKDIR /workspace

ENTRYPOINT ["aegis-ci"]
CMD ["--help"]
