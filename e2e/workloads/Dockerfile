# The demo shop as an image, for clusters that cannot take one from this machine.
FROM rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS build
COPY loads.c checkout.rs /src/
RUN cd /src && gcc -O2 -g -static -o loads loads.c -lm && rustc -O -g -o checkout checkout.rs

FROM debian:trixie-slim
COPY --from=build /src/loads /src/checkout /bin/
