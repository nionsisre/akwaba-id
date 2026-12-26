# Akwaba ID: a small image, the server only, run as an unprivileged user.
#   docker build -f deploy/Dockerfile -t akwaba-id .
#   docker run --read-only -v akwaba:/var/lib/akwaba-id -v ./config.json:/etc/akwaba-id/config.json:ro \
#     -p 8484:8484 akwaba-id
FROM rust:1.98-slim-bookworm AS build
WORKDIR /src
COPY . .
# The console is already built into crates/server/assets/console.
RUN cargo build --release --locked -p akwaba-id-server \
 && strip target/release/akwaba-id

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/akwaba-id /usr/local/bin/akwaba-id
USER nonroot:nonroot
VOLUME ["/var/lib/akwaba-id"]
EXPOSE 8484
# No shell or curl in the image: probe GET /health from the orchestrator.
ENTRYPOINT ["/usr/local/bin/akwaba-id"]
CMD ["run", "/etc/akwaba-id/config.json"]
