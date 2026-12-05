# ---- web build ----
FROM node:22-alpine AS web
WORKDIR /app
COPY web/package.json web/package-lock.json* ./
RUN npm install --no-audit --no-fund
COPY web/ ./
RUN npm run build

# ---- rust build ----
FROM rust:1-bookworm AS backend
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY INSTRUCTIONS.md /app/INSTRUCTIONS.md
# web UI is embedded into the binary — dist must exist before cargo build
COPY --from=web /app/dist /app/web/dist
RUN cargo build --release -p ddm-server

# ---- bare binary (for release tarballs / bare-metal installs) ----
FROM scratch AS binary
COPY --from=backend /app/target/release/ddm-server /ddm-server

# ---- runtime ----
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates docker-cli docker-compose podman util-linux curl git \
    && rm -rf /var/lib/apt/lists/*
COPY --from=backend /app/target/release/ddm-server /usr/local/bin/ddm-server
COPY --from=web /app/dist /opt/ddm/web
COPY config.example.yaml /etc/ddm/config.yaml
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/ddm-server", "--config", "/etc/ddm/config.yaml", "serve"]
