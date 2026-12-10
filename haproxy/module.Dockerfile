# Parameterized builder for the HAProxy Rust Lua modules. Produces a scratch
# image containing only /module.so, consumed by haproxy/Dockerfile via
# COPY --from=<module image> when the publish workflow supplies the
# *_MODULE_IMAGE build args (the in-file *-local stages remain the default
# for local/compose builds).
ARG MODULE
ARG MODULE_PKG
FROM rust:1.98-alpine AS build
ARG MODULE
ARG MODULE_PKG
# build-base is a superset of musl-dev and covers img_2_webp's gcc/make needs
# for the C-based image/webp crates.
RUN apk add --no-cache build-base
WORKDIR /build
COPY haproxy/${MODULE}/ ./
RUN set -e; \
    cargo build --release -p "${MODULE_PKG:?MODULE_PKG required}"; \
    so_name="lib$(printf '%s' "$MODULE_PKG" | tr '-' '_').so"; \
    cp "target/release/${so_name}" /module.so

FROM scratch
COPY --from=build /module.so /module.so
