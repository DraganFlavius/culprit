# Same version as rust-toolchain.toml. Images are pinned by digest; Dependabot moves both.
FROM rust:1.100.1-trixie@sha256:d8efef4176c256ac3b3a94cb964ce570e37906df5a818b4e8a0993a886b5932f AS build
RUN apt-get update && apt-get install -y --no-install-recommends clang libbpf-dev linux-libc-dev
WORKDIR /src
COPY . .
RUN cargo build --release --locked && cp target/release/culprit /culprit

FROM scratch AS binary
COPY --from=build /culprit /culprit

# No shell and no package manager. Root inside the container, because added
# capabilities only reach root; the chart drops all but the six it needs.
FROM gcr.io/distroless/cc-debian13:latest@sha256:d3060f1f46d2e4b2e11b5dfc1244df4402ec9f3e3cc2ecca5eae6bd1ee76890a
COPY --from=build /culprit /culprit
ENTRYPOINT ["/culprit"]
