FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY apps/accounts-api apps/accounts-api
COPY crates crates
RUN cargo build --release -p accounts-api

FROM debian:stable-slim
# CA certificates: Polar, mail and the error reporter are called over HTTPS.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 app
COPY --from=build /src/target/release/accounts-api /usr/local/bin/accounts-api
USER app
# Every product reaches it at http://accounts-api:8090 on the shared network.
ENV BIND_ADDR=0.0.0.0:8090
EXPOSE 8090
CMD ["accounts-api"]
