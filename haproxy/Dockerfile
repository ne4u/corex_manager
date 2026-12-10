# Rust Lua module image sources. Each defaults to the in-file *-local compile
# stage below, so local/compose builds work unchanged. The publish workflow
# overrides them with the prebuilt scratch module images
# (ghcr.io/ne4u/corex-haproxy-mod-*), and BuildKit then lazily skips the
# corresponding *-local compile stage entirely.
# (FROM args must be declared before the first FROM.)
ARG GEOIP2_MODULE_IMAGE=geoip2-local
ARG COMPRESSION_MODULE_IMAGE=compression-local
ARG RESP_TRANSFORM_MODULE_IMAGE=resp-transform-local
ARG API_ARMOR_MODULE_IMAGE=api-armor-local
ARG IMG_2_WEBP_MODULE_IMAGE=img-2-webp-local
ARG REQ_FP_MODULE_IMAGE=req-fp-local

# Stage 1: Build the haproxy-geoip2 Rust Lua module
# The module is a cdylib (.so) that HAProxy loads via lua-load-per-thread.
# Built against musl (alpine) so the ABI matches the HAProxy runtime image.
FROM rust:1.98-alpine AS geoip2-local
RUN apk add --no-cache musl-dev
WORKDIR /build
COPY haproxy/geoip2/ ./
RUN cargo build --release -p haproxy-geoip2-module \
    && cp target/release/libhaproxy_geoip2_module.so /module.so

FROM ${GEOIP2_MODULE_IMAGE} AS geoip2-builder

# Stage 1b: Build the haproxy-compression Rust Lua module (brotli + zstd).
# Same musl/alpine toolchain as geoip2; produces a cdylib loaded via
# lua-load-per-thread when brotli or zstd compression is enabled.
FROM rust:1.98-alpine AS compression-local
RUN apk add --no-cache musl-dev
WORKDIR /build
COPY haproxy/compression/ ./
RUN cargo build --release -p haproxy-compression-module \
    && cp target/release/libhaproxy_compression_module.so /module.so

FROM ${COMPRESSION_MODULE_IMAGE} AS compression-builder

# Stage 1c: Build the haproxy-resp-transform Rust Lua module (response body
# rewrite/inject/mask). Same musl/alpine toolchain; produces a cdylib loaded
# via the combined modules.lua loader when response transforms are enabled.
FROM rust:1.98-alpine AS resp-transform-local
RUN apk add --no-cache musl-dev
WORKDIR /build
COPY haproxy/resp_transform/ ./
RUN cargo build --release -p haproxy_resp_transform_module \
    && cp target/release/libhaproxy_resp_transform_module.so /module.so

FROM ${RESP_TRANSFORM_MODULE_IMAGE} AS resp-transform-builder

# Stage 1d: Build the haproxy-api-armor Rust Lua module (body parsing, GraphQL
# analysis, schema validation, JWT validation). Shared workspace with 4 crates
# (body_parser, graphql, schema_validator, jwt_validator) + a combined module
# cdylib. Loaded via the combined modules.lua loader when API Armor is enabled.
FROM rust:1.98-alpine AS api-armor-local
RUN apk add --no-cache musl-dev
WORKDIR /build
COPY haproxy/api-armor/ ./
RUN cargo build --release -p haproxy-api-armor-module \
    && cp target/release/libhaproxy_api_armor_module.so /module.so

FROM ${API_ARMOR_MODULE_IMAGE} AS api-armor-builder

# Stage 1e: Build the haproxy-img-2-webp Rust Lua module (on-the-fly
# JPEG/PNG/GIF to WebP conversion). Same musl/alpine toolchain; produces a
# cdylib loaded via the combined modules.lua loader when image conversion is
# enabled in Global Options. The image and webp crates require a C compiler
# and make for libwebp-sys; musl-dev + build-base cover this.
FROM rust:1.98-alpine AS img-2-webp-local
RUN apk add --no-cache musl-dev build-base make
WORKDIR /build
COPY haproxy/img_2_webp/ ./
RUN cargo build --release -p haproxy-img-2-webp-module \
    && cp target/release/libhaproxy_img_2_webp_module.so /module.so

FROM ${IMG_2_WEBP_MODULE_IMAGE} AS img-2-webp-builder

# Stage 1f: Build the haproxy-req-fp Rust Lua module (HTTP request
# fingerprinting). Same musl/alpine toolchain; produces a cdylib loaded via
# the combined modules.lua loader when request fingerprinting is enabled in
# Global Options. API Armor depends on this module's txn subfields.
FROM rust:1.98-alpine AS req-fp-local
RUN apk add --no-cache musl-dev
WORKDIR /build
COPY haproxy/req_fp/ ./
RUN cargo build --release -p haproxy-req-fp-module \
    && cp target/release/libhaproxy_req_fp_module.so /module.so

FROM ${REQ_FP_MODULE_IMAGE} AS req-fp-builder

# Stage 2: HAProxy runtime
FROM haproxytech/haproxy-alpine:3.5.0

USER root
# No 3.5.x dataplaneapi release exists yet; the 3.4 series validates against
# the running haproxy binary so it stays compatible with 3.5.
ARG DATAPLANEAPI_VERSION=3.4.9
# dataplaneapi release arch is auto-detected from BuildKit's TARGETARCH
# (amd64->x86_64, 386->i386; arm64/arm/ppc64le/s390x match as-is).
# Requires BuildKit (DOCKER_BUILDKIT=1, default on modern Docker); the
# build fails if TARGETARCH is unavailable.
ARG TARGETARCH

RUN apk add --no-cache ca-certificates curl tar util-linux lua5.4 openssl keepalived \
    && apk upgrade --no-cache \
    && mkdir -p /tmp/dataplaneapi /usr/local/bin \
    && case "${TARGETARCH:?BuildKit required (DOCKER_BUILDKIT=1)}" in \
         amd64) dp_arch=linux_x86_64 ;; \
         386) dp_arch=linux_i386 ;; \
         *) dp_arch="linux_${TARGETARCH}" ;; \
       esac \
    && curl -L -o /tmp/dataplaneapi/dataplaneapi.tar.gz \
        "https://github.com/haproxytech/dataplaneapi/releases/download/v${DATAPLANEAPI_VERSION}/dataplaneapi_${DATAPLANEAPI_VERSION}_${dp_arch}.tar.gz" \
    && tar -xzf /tmp/dataplaneapi/dataplaneapi.tar.gz -C /tmp/dataplaneapi \
    && cp /tmp/dataplaneapi/dataplaneapi /usr/local/bin/dataplaneapi \
    && chmod +x /usr/local/bin/dataplaneapi \
    && rm -rf /tmp/dataplaneapi

COPY haproxy/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

# keepalived notify script — writes VRRP state to /app/data/keepalived.state
# so the backend HA health endpoint can report MASTER/BACKUP/FAULT.
COPY haproxy/keepalived_notify.sh /usr/local/bin/keepalived_notify.sh
RUN chmod +x /usr/local/bin/keepalived_notify.sh

# JA4 fingerprint Lua script for security rules
COPY haproxy/lua/ja4.lua /etc/haproxy/ja4.lua

# ACME HTTP-01 challenge file server (reads from shared webroot volume)
COPY haproxy/lua/acme.lua /etc/haproxy/acme.lua

# Risk Scoring engine: pure-Lua script providing risk_capture + risk_compute
# actions. Derives metadata fields from req_fp vars + sums per-rule points.
COPY haproxy/lua/risk_score.lua /etc/haproxy/risk_score.lua

# Captcha context store: stores challenge rule context in Valkey (server-side)
# and returns an opaque token, so internal rule details aren't exposed in URLs.
COPY haproxy/lua/captcha_ctx.lua /etc/haproxy/captcha_ctx.lua

# haproxy-geoip2 Rust Lua module (built in Stage 1)
# The .so is loaded via lua-prepend-path + lua-load-per-thread in the generated config.
COPY --from=geoip2-builder /module.so /etc/haproxy/haproxy_geoip2_module.so

# haproxy-compression Rust Lua module (brotli + zstd, built in Stage 1b)
# The .so is loaded via lua-prepend-path + lua-load-per-thread in the generated
# config when brotli or zstd compression is enabled on any listener.
COPY --from=compression-builder /module.so /etc/haproxy/haproxy_compression_module.so

# Compression module Lua loader (require + register the lua.compress filter)
COPY haproxy/compression/lua/compress.lua /etc/haproxy/compress.lua

# haproxy-resp-transform Rust Lua module (response body rewrite/inject/mask,
# built in Stage 1c). The .so is loaded via the combined modules.lua loader
# when response transforms are enabled in Global Options.
COPY --from=resp-transform-builder /module.so /etc/haproxy/haproxy_resp_transform_module.so

# Response transform Lua loader (RESP-over-core.tcp() Valkey client + Rust
# module registration; dofile-ed by the generated modules.lua with Valkey
# connection params injected from backend settings/env).
COPY haproxy/resp_transform/lua/resp_transform.lua /etc/haproxy/resp_transform.lua

# haproxy-api-armor Rust Lua module (body parsing, GraphQL analysis, schema
# validation, JWT validation, built in Stage 1d). The .so is loaded via the
# combined modules.lua loader when API Armor is enabled in Global Options.
COPY --from=api-armor-builder /module.so /etc/haproxy/haproxy_api_armor_module.so

# haproxy-img-2-webp Rust Lua module (on-the-fly JPEG/PNG/GIF to WebP,
# built in Stage 1e). The .so is loaded via the combined modules.lua loader
# when image conversion is enabled in Global Options.
COPY --from=img-2-webp-builder /module.so /etc/haproxy/haproxy_img_2_webp_module.so

# Image conversion module Lua loader (require + register the lua.img_2_webp
# filter). dofile-ed by the generated modules.lua when image conversion is on.
COPY haproxy/img_2_webp/lua/img_2_webp.lua /etc/haproxy/img_2_webp.lua

# haproxy-req-fp Rust Lua module (HTTP request fingerprinting, built in
# Stage 1f). The .so is loaded via the combined modules.lua loader when
# request fingerprinting is enabled in Global Options. API Armor depends
# on this module's txn subfields (req_fp_ctype, req_fp_method, etc.).
COPY --from=req-fp-builder /module.so /etc/haproxy/haproxy_req_fp_module.so

# Pre-create directories for runtime config and certs
RUN mkdir -p /app/data /app/data/api-armor /app/certs /var/run /etc/haproxy && chown -R haproxy:haproxy /app /var/run /etc/haproxy

# Data Plane API credentials — must be provided at runtime via environment
# variables or Docker secrets. No defaults are baked into the image.
# DATAPLANEAPI_USER and DATAPLANEAPI_PASS are consumed by entrypoint.sh.

EXPOSE 80 443/tcp 443/udp 8404 5555 10000

USER haproxy

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD []
