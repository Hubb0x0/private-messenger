# Image du relais de réveil pm-wake. Construction depuis la racine du dépôt :
#   docker build -f wake/Dockerfile -t pm-wake .
# Le port 5224 ne doit PAS être publié sur Internet : seul le démon Tor (service onion) doit y accéder.
# Le relais ouvre des connexions sortantes HTTPS vers les services de push (UnifiedPush, APNs) :
# l'image de base fournit les certificats racines du système.

FROM rust:1.97.0-slim-bookworm AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends protobuf-compiler perl make \
 && rm -rf /var/lib/apt/lists/*
ENV RUSTUP_TOOLCHAIN=1.97.0
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p pm-wake

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/pm-wake /usr/local/bin/pm-wake
COPY wake/docker.toml /etc/pm-wake/wake.toml
USER nonroot
EXPOSE 5224
ENTRYPOINT ["/usr/local/bin/pm-wake", "--config", "/etc/pm-wake/wake.toml"]
