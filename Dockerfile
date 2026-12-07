# Build:  docker build -t agentsink .
# Run:    docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
#           -v "$PWD":/repo:ro agentsink scan /repo
FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
# A static binary, so the final image holds nothing else.
RUN target="$(uname -m)-unknown-linux-musl" \
 && rustup target add "$target" \
 && cargo build --release --locked --bin agentsink --target "$target" \
 && cp "target/$target/release/agentsink" /agentsink

FROM scratch
COPY --from=build /agentsink /usr/local/bin/agentsink
COPY LICENSE /LICENSE
USER 10001:10001
WORKDIR /repo
ENTRYPOINT ["/usr/local/bin/agentsink"]
CMD ["scan", "/repo"]
