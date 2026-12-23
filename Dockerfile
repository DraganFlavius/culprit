FROM rust:1.100.1-trixie AS build
RUN apt-get update && apt-get install -y --no-install-recommends clang libbpf-dev linux-libc-dev
WORKDIR /src
COPY . .
RUN cargo build --release --locked && cp target/release/culprit /culprit

# No shell and no package manager. Root inside the container, because added
# capabilities only reach root; the chart drops all but the six it needs.
FROM gcr.io/distroless/cc-debian13
COPY --from=build /culprit /culprit
ENTRYPOINT ["/culprit"]
