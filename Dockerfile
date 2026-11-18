# syntax=docker/dockerfile:1.7
#
# factory-mcp container image. Build context: repository root.
#
#   docker build -t factory-mcp -f Dockerfile .

FROM lukemathwalker/cargo-chef:0.1.78-rust-1.98.1-bookworm AS chef
WORKDIR /src

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS build
COPY --from=planner /src/recipe.json recipe.json
RUN cargo chef cook --release --locked --recipe-path recipe.json --package factory-mcp
COPY . .
RUN cargo build --release --locked --package factory-mcp

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 65532 --system nonroot \
    && useradd --uid 65532 --gid 65532 --system --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin nonroot
LABEL org.opencontainers.image.source="https://github.com/marcjazz/factory-mcp" \
      org.opencontainers.image.description="Unified authkestra-mcp server with HumanApproved deploy and release gating for App Factory" \
      org.opencontainers.image.licenses="MIT"
COPY --from=build /src/target/release/factory-mcp /factory-mcp
USER 65532:65532
ENV LISTEN_ADDR=0.0.0.0:8091 \
    LOG_FORMAT=json
EXPOSE 8091
ENTRYPOINT ["/factory-mcp"]
