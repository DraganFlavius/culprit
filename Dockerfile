# Same version as rust-toolchain.toml. Images are pinned by digest; Dependabot moves both.
FROM rust:1.97.0-trixie@sha256:b92b8c8574f8f3b207fcb0912fb3e2de4041580b5934d90312d53938c9a038a9 AS build
RUN apt-get update && apt-get install -y --no-install-recommends clang libbpf-dev linux-libc-dev
WORKDIR /src
COPY . .
RUN cargo build --release --locked && cp target/release/culprit /culprit

# No shell and no package manager. Root inside the container, because added
# capabilities only reach root; the chart drops all but the six it needs.
FROM gcr.io/distroless/cc-debian13:latest@sha256:d3060f1f46d2e4b2e11b5dfc1244df4402ec9f3e3cc2ecca5eae6bd1ee76890a
COPY --from=build /culprit /culprit
ENTRYPOINT ["/culprit"]
