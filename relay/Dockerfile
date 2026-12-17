# Image du relais pm-relay. Construction depuis la racine du dépôt :
#   docker build -f relay/Dockerfile -t pm-relay .
# Le port 5223 ne doit PAS être publié sur Internet : seul le démon Tor (service onion) doit y accéder,
# par exemple via un réseau Docker interne partagé avec un conteneur Tor.

FROM rust:1.97.0-slim-bookworm AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends protobuf-compiler perl make \
 && rm -rf /var/lib/apt/lists/*
# Utilise le compilateur de l'image (même version que rust-toolchain.toml) sans installer clippy/rustfmt.
ENV RUSTUP_TOOLCHAIN=1.97.0
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p pm-relay

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/pm-relay /usr/local/bin/pm-relay
COPY relay/docker.toml /etc/pm-relay/relay.toml
USER nonroot
EXPOSE 5223
ENTRYPOINT ["/usr/local/bin/pm-relay", "--config", "/etc/pm-relay/relay.toml"]
