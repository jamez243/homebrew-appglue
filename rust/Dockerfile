FROM rust:1.100-slim-trixie AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY templates templates
COPY static static
# Give a number here to leave some of a busy server's processor free.
ARG CARGO_BUILD_JOBS=default
RUN cargo build --release --locked --bin appglue

FROM debian:trixie-slim
# git and ssh are for the all-in-one mode, which also copies commits to your code homes.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git openssh-client tzdata && rm -rf /var/lib/apt/lists/* \
 && git config --system --add safe.directory '*'
ARG UID=10001
RUN useradd --uid "$UID" --no-create-home --home-dir /tmp appglue && install -d -o appglue -m 700 /data
COPY --from=build /src/target/release/appglue /usr/local/bin/appglue
USER appglue
VOLUME /data
ENV HOME=/tmp APPGLUE_DATA=/data APPGLUE_DOCKER=1
HEALTHCHECK --interval=60s --timeout=5s --start-period=15s CMD ["appglue", "health"]
# Settings are kept in /data. A file at /config/appglue.toml is used too, if there is one.
ENTRYPOINT ["appglue"]
CMD ["portal", "--host", "0.0.0.0"]
