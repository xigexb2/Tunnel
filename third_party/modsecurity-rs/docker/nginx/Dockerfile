# syntax=docker/dockerfile:1
#
# nginx with the ModSecurity module of this repository (the Rust port of
# ModSecurity-nginx, with the engine linked in: one .so, no
# libmodsecurity.so.3), on the official nginx image.
#
# The module for the fingerprints of clients (JA3, JA4 and HTTP/2, as nginx
# variables: connectors/nginx-fingerprint) is there too.
#
# nginx, its other modules and OpenSSL are the image's own, as nginx and
# Debian publish them: the modules are built against the nginx source of the
# same version, configured as the official binary. The build stage is the
# official image, so the modules link the system libraries they find at run
# time.
#
#   docker build -f docker/nginx/Dockerfile -t nginx-modsecurity .
#   docker build -f docker/nginx/Dockerfile --build-arg NGINX_VERSION=1.30.9 .
#
# The modules are loaded, and ModSecurity is off until a server or location
# turns it on (see docker/nginx/README.md). `modsec-audit-decrypt` reads an
# encrypted JSON audit log (SecAuditLogEncryptedParts), and `jq` the JSON
# entries.

ARG NGINX_VERSION=1.30.9
# The engine uses libxml2 2.14 API (xmlCtxtSetOptions); Debian's is 2.9 (12)
# or 2.12 (13). This one is built here and shipped as libxml2.so.16, which
# does not clash with the system's libxml2.so.2 (nginx's XSLT module).
ARG LIBXML2_VERSION=2.14.6
ARG LIBXML2_SHA256=7ce458a0affeb83f0b55f1f4f9e0e55735dbfc1a9de124ee86fb4a66b597203a

FROM nginx:${NGINX_VERSION} AS build
ARG NGINX_VERSION
ARG LIBXML2_VERSION
ARG LIBXML2_SHA256
# The engine's system libraries (PCRE2; libxml2 below; Lua and LMDB are
# vendored by their crates, ssdeep is in Rust), libclang for ngx-rust's
# bindgen, and what nginx's ./configure needs (PCRE2, zlib, OpenSSL).
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl xz-utils build-essential pkg-config libclang-dev \
        libpcre2-dev zlib1g-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*
# libxml2, checked against the checksum GNOME publishes, into /usr/local.
RUN curl -fsSL -o /tmp/libxml2.tar.xz \
        "https://download.gnome.org/sources/libxml2/${LIBXML2_VERSION%.*}/libxml2-${LIBXML2_VERSION}.tar.xz" \
    && echo "${LIBXML2_SHA256}  /tmp/libxml2.tar.xz" | sha256sum -c - \
    && tar xJf /tmp/libxml2.tar.xz -C /usr/src \
    && cd "/usr/src/libxml2-${LIBXML2_VERSION}" \
    && ./configure --prefix=/usr/local --without-python --disable-static > /dev/null \
    && make -j"$(nproc)" > /dev/null \
    && make install > /dev/null
RUN curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
ENV PATH=/root/.cargo/bin:$PATH
# The nginx source, configured as the official binary (`nginx -V` of this
# image), for its headers: the modules are built against them, and nginx
# itself is not built. The arguments count: without HTTP/2, say, the
# ModSecurity module would take every response for an HTTP/1.x one.
RUN curl -fsSL "https://nginx.org/download/nginx-${NGINX_VERSION}.tar.gz" | tar xz -C /usr/src \
    && cd "/usr/src/nginx-${NGINX_VERSION}" \
    && args=$(nginx -V 2>&1 | sed -n 's/^configure arguments: //p') \
    && eval "./configure $args" > /dev/null
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/root/.cargo/registry \
    --mount=type=cache,target=/src/target \
    export NGINX_SOURCE_DIR="/usr/src/nginx-${NGINX_VERSION}" \
        NGINX_BUILD_DIR="/usr/src/nginx-${NGINX_VERSION}/objs" \
        RUSTFLAGS="-L native=/usr/local/lib" \
    && cargo build --release --locked -p modsecurity-nginx -p nginx-fingerprint \
    && cargo build --release --locked -p modsecurity --bin modsec-audit-decrypt \
    && cp target/release/libngx_http_modsecurity_module.so /ngx_http_modsecurity_module.so \
    && cp target/release/libngx_ssl_fingerprint_module.so /ngx_ssl_fingerprint_module.so \
    && cp target/release/modsec-audit-decrypt /modsec-audit-decrypt

FROM nginx:${NGINX_VERSION}
ARG NGINX_VERSION
LABEL org.opencontainers.image.description="nginx ${NGINX_VERSION} with the ModSecurity module of modsecurity-rs (a Rust implementation of libmodsecurity v3) and its module for client fingerprints"
LABEL org.opencontainers.image.licenses="Apache-2.0"
# PCRE2 comes with the image; libxml2 2.14 is the one built above.
COPY --from=build /usr/local/lib/libxml2.so.16* /usr/local/lib/
RUN ldconfig
COPY --from=build /ngx_http_modsecurity_module.so /ngx_ssl_fingerprint_module.so /usr/lib/nginx/modules/
# The audit log tools: modsec-audit-decrypt (built above, with the same
# libraries as the module) and jq.
RUN apt-get update \
    && apt-get install -y --no-install-recommends jq \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /modsec-audit-decrypt /usr/local/bin/
RUN modsec-audit-decrypt --help > /dev/null && jq --version && command -v curl > /dev/null
# A base configuration to include (DetectionOnly), with the unicode map it
# names.
COPY modsecurity.conf-recommended /etc/nginx/modsecurity/modsecurity.conf
COPY unicode.mapping /etc/nginx/modsecurity/unicode.mapping
# The rules for SecOpenApiSpec (docs/openapi.md), to include after it.
COPY rules/openapi.conf /etc/nginx/modsecurity/openapi.conf
# The JavaScript challenge (docs/challenge.md): the rules, the nginx snippet
# to include in a server block, the page's script, the crawlers' networks
# and the script that refreshes them (curl, jq). The key is made at the
# first start unless one is mounted.
COPY rules/challenge.conf /etc/nginx/modsecurity/challenge.conf
COPY rules/challenge/challenge.js rules/challenge/nginx.conf rules/challenge/crawlers.data rules/challenge/update.sh \
     /etc/nginx/modsecurity/challenge/
COPY docker/nginx/40-modsecurity-challenge-key.sh /docker-entrypoint.d/
# The block page (rules/block-page): the nginx snippet to include in a
# server block, and its HTML and JSON pages.
COPY rules/block-page/nginx.conf rules/block-page/blocked.html rules/block-page/blocked.json \
     /etc/nginx/modsecurity/block-page/
# Loaded for every configuration; checked here, so that an image whose
# modules nginx refuses is never built.
RUN sed -i '1i load_module modules/ngx_http_modsecurity_module.so;\nload_module modules/ngx_ssl_fingerprint_module.so;' /etc/nginx/nginx.conf \
    && nginx -t
