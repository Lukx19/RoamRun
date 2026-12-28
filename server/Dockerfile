FROM rust:1.95.0-bookworm AS build
WORKDIR /src
RUN apt-get update -qq && apt-get install -y --no-install-recommends musl-tools && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock policy.example.json ./
COPY src/*.rs ./src/
COPY public/index.html public/app.js public/style.css ./public/
RUN target="$(uname -m)-unknown-linux-musl" && rustup target add "$target" && \
    cargo build --locked --release --target "$target" && \
    install -m 0555 "target/$target/release/roamrun-server" /roamrun-server && \
    mkdir -m 0700 /state /control && touch /state/.volume /control/.volume

FROM scratch
COPY --from=build --chown=1000:1000 /state/ /state/
COPY --from=build --chown=1000:1000 /control/ /control/
COPY --from=build /roamrun-server /roamrun-server
COPY THIRD-PARTY-LICENSES.txt /THIRD-PARTY-LICENSES.txt
USER 1000:1000
ENTRYPOINT ["/roamrun-server"]
HEALTHCHECK --interval=15s --timeout=5s --start-period=5s CMD ["/roamrun-server","health"]
