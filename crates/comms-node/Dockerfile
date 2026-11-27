# Build from the repo root: docker build -f crates/comms-node/Dockerfile -t comms-node .
FROM rust:1-slim-trixie AS build
ARG TARGETPLATFORM
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
RUN --mount=type=cache,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=comms-target-${TARGETPLATFORM},target=/src/target,sharing=locked \
    cargo build --release -p comms-node && cp target/release/comms-node /comms-node

FROM debian:trixie-slim
LABEL org.opencontainers.image.source="https://github.com/team-mirae/comms" \
      org.opencontainers.image.description="comms proof-of-concept node" \
      org.opencontainers.image.licenses="CC0-1.0"
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
 && useradd --system --home /data comms && mkdir /data && chown comms /data
COPY --from=build /comms-node /usr/local/bin/comms-node
USER comms
ENV COMMS_DATA_DIR=/data COMMS_LISTEN=0.0.0.0:8080
VOLUME /data
EXPOSE 8080
# Configure with COMMS_* env vars, or pass a JSON config path as the argument / COMMS_CONFIG.
ENTRYPOINT ["comms-node"]
