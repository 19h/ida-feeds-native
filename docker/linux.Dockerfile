FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential ca-certificates cmake ninja-build \
    && rm -rf /var/lib/apt/lists/*
