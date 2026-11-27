# Build from the repo root: docker build -f crates/comms-node/Dockerfile .
FROM rust:1-slim-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release -p comms-node && cp target/release/comms-node /comms-node

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=build /comms-node /usr/local/bin/comms-node
VOLUME /data
ENTRYPOINT ["comms-node"]
CMD ["/etc/comms/node.json"]
