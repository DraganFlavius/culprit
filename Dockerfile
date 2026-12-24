# Same version as rust-toolchain.toml. Images are pinned by digest; Dependabot moves both.
# Debian 12, whose C library is old enough: what is built with it starts on RHEL 9 too.
FROM rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS build
RUN apt-get update && apt-get install -y --no-install-recommends clang-19 libbpf-dev linux-libc-dev && ln -s clang-19 /usr/bin/clang
WORKDIR /src
COPY . .
RUN cargo build --release --locked && cp target/release/culprit /culprit

FROM scratch AS binary
COPY --from=build /culprit /culprit

# No shell and no package manager. Root inside the container, because added
# capabilities only reach root; the chart drops all but the six it needs.
FROM gcr.io/distroless/cc-debian13:latest@sha256:d3060f1f46d2e4b2e11b5dfc1244df4402ec9f3e3cc2ecca5eae6bd1ee76890a
COPY --from=build /culprit /culprit
LABEL org.opencontainers.image.source="https://github.com/DraganFlavius/culprit" \
      org.opencontainers.image.description="Cost and risk per workload and function, from one eBPF agent per node" \
      org.opencontainers.image.licenses="Apache-2.0 AND (GPL-2.0-only OR BSD-2-Clause)"
ENTRYPOINT ["/culprit"]
