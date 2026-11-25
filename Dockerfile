# Multi-stage build for Sovereign Memory (100% local Rust binary, zero cloud calls)
FROM rust:1-bookworm AS builder

WORKDIR /src
COPY Cargo.toml ./
COPY crates ./crates

RUN cargo build --release -p sovereign-core

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tesseract-ocr tesseract-ocr-eng git \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /bin/bash sovereign

USER sovereign
WORKDIR /home/sovereign

COPY --from=builder /src/target/release/sovereign-memory /usr/local/bin/sovereign-memory
COPY --chown=sovereign:sovereign plugins /home/sovereign/plugins
COPY --chown=sovereign:sovereign schema /home/sovereign/schema

EXPOSE 8742

ENTRYPOINT ["sovereign-memory"]
CMD ["serve", "--addr", "127.0.0.1:8742", "--plugins-dir", "/home/sovereign/plugins", "--seed-demo"]
