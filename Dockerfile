# Standalone Open-Source MorphPQ Reference CLI & Daemon Container (morphpq-cli v1.0.0-rc.1)
FROM rust:1-bookworm AS builder
WORKDIR /workspace
COPY . .
RUN mkdir -p /out /out/run-morphpq && \
    RUSTFLAGS="--remap-path-prefix=/workspace=/src" \
    cargo build --release -p morphpq-cli && \
    cp /workspace/target/release/morphpq-cli /out/morphpq-cli && \
    chown 65532:65532 /out/run-morphpq && chmod 0700 /out/run-morphpq

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /out/morphpq-cli /usr/local/bin/morphpq-cli
COPY --from=builder --chown=65532:65532 /out/run-morphpq /run/morphpq
ENTRYPOINT ["/usr/local/bin/morphpq-cli"]
