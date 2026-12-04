# Guarded Kit realm server image (spec 2026-11-20, section 11).
#
# Build from the repository root:
#   docker build -f realm/Dockerfile --build-arg SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) -t onepass-realm .
#
# Same recipe as scripts/release-build.sh (docs/security/reproducible-builds.md):
# pinned toolchain, --locked, stripped, paths remapped. Pin both base images
# by digest at release time (the tags below are the human-readable form).
FROM rust:1.99.1-bookworm AS build
ARG SOURCE_DATE_EPOCH=0
ENV SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH} \
    TZ=UTC LC_ALL=C CARGO_INCREMENTAL=0 \
    RUSTFLAGS="-C strip=symbols --remap-path-prefix=/onepass=/onepass --remap-path-prefix=/usr/local/cargo=/cargo --remap-path-prefix=/usr/local/rustup=/rustup" \
    CFLAGS="-ffile-prefix-map=/onepass=/onepass -ffile-prefix-map=/usr/local/cargo=/cargo" \
    CXXFLAGS="-ffile-prefix-map=/onepass=/onepass -ffile-prefix-map=/usr/local/cargo=/cargo"
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang && rm -rf /var/lib/apt/lists/*
WORKDIR /onepass
COPY core/ core/
WORKDIR /onepass/core
RUN cargo build --locked --release -p onepass-realm --bin onepass-realm \
    && install -D target/release/onepass-realm /out/onepass-realm

# Runtime: glibc + CA bundle only, non-root, no shell.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /out/onepass-realm /usr/local/bin/onepass-realm
USER nonroot
EXPOSE 8443
ENTRYPOINT ["/usr/local/bin/onepass-realm"]
CMD ["serve"]
