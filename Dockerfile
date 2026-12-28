# Build stage. The compiler runs on the machine that builds, also for the other architecture:
# emulated, it takes hours. BuildKit gives BUILDPLATFORM and TARGETARCH.
# By digest, because it has the last word on the binary. The image of the runtime is not: that
# way each build takes the security updates of Debian.
FROM --platform=$BUILDPLATFORM rust:1.100.1-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS builder

# It puts the list of crates in the binary, for the SBOM and for whoever looks for vulnerable
# ones in the image (Trivy, Grype, `cargo audit bin`): without it they see no crate at all.
RUN cargo install --locked --version 0.7.8 cargo-auditable

ARG TARGETARCH

WORKDIR /app

# The C compiler (SQLite, cryptography, linker) and the standard library of the target
RUN case "$TARGETARCH" in \
        amd64) gcc=x86-64-linux-gnu; target=x86_64-unknown-linux-gnu ;; \
        arm64) gcc=aarch64-linux-gnu; target=aarch64-unknown-linux-gnu ;; \
        *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac \
    && if [ "$TARGETARCH" != "$(dpkg --print-architecture)" ]; then \
        apt-get update \
        && apt-get install -y --no-install-recommends \
            "gcc-$gcc" "libc6-dev-$TARGETARCH-cross" \
        && rm -rf /var/lib/apt/lists/*; \
    fi \
    && rustup target add "$target" \
    && printf '[build]\ntarget = "%s"\n[target.%s]\nlinker = "%s-gcc"\n' \
        "$target" "$target" "${target%%-*}-linux-gnu" > "$CARGO_HOME/config.toml"

# Copy manifests
COPY Cargo.toml Cargo.lock ./

# Create dummy main to cache dependencies
RUN mkdir src && echo "fn main() {}" > src/main.rs
RUN cargo auditable build --locked --release
RUN rm -rf src

# Copy source code
COPY build.rs ./
COPY src ./src
# Embedded into the binary by sqlx::migrate! (not needed at runtime)
COPY migrations ./migrations
COPY web ./web
# `netwatch licenses` shows it
COPY THIRD-PARTY-NOTICES.txt ./

# Build the actual application
RUN cargo auditable build --locked --release \
    && cp target/*-linux-gnu/release/netwatch /usr/local/bin/netwatch

# Only the binary, for the GitHub releases (--target binary)
FROM scratch AS binary
COPY --from=builder /usr/local/bin/netwatch /netwatch

# Runtime stage
FROM debian:bookworm-slim AS runtime

# Install runtime dependencies, including wget for HEALTHCHECK
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    libsqlite3-0 \
    iputils-ping \
    wget \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN groupadd --gid 1000 netwatch \
    && useradd --uid 1000 \
       --gid netwatch \
       --no-create-home \
       --shell /usr/sbin/nologin \
       netwatch

# Persistent compiled binary
RUN mkdir -p /data && chown netwatch:netwatch /data

# Copy binary from builder
COPY --from=builder /usr/local/bin/netwatch /usr/local/bin/netwatch
# For whoever passes the image on
COPY LICENSE-APACHE LICENSE-MIT THIRD-PARTY-NOTICES.txt /usr/share/doc/netwatch/
# It starts in this architecture, with the libraries of this image
RUN ["netwatch", "--version"]

# Switch to non-root user
USER netwatch

# Set working directory
WORKDIR /data

# Expose default port
EXPOSE 8080

# Health check
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:8080/health || exit 1

# Default command
ENTRYPOINT ["netwatch"]
CMD ["--config", "/data/netwatch.yaml"]