#!/bin/sh
# Builds what test/nginx/smoke.sh, test/nginx/stress.sh,
# test/nginx/http3.sh and test/nginx/fingerprint.sh need: an nginx with the
# modules they use, and the connector and the fingerprint module for it. CI
# runs it (.github/workflows/ci.yml); by hand it is the short way to the
# tests.
#
# It needs curl, a C compiler, make, the headers of PCRE2, zlib and OpenSSL
# (libpcre2-dev, zlib1g-dev, libssl-dev), and what the connector needs.
#
# Optional environment:
#   NGINX_VERSION  the nginx to build (default 1.30.9)
#   NGINX_SHA256   the checksum of its source archive (known for the
#                  default version; another version is not checked without)
#   WORK_DIR       where everything goes (default target/nginx-test)
#
# An nginx that is built already (same version, same options) is kept.
# What is printed sets NGINX_BIN, MODULE_SO, FINGERPRINT_MODULE_SO and
# ACCESS_MODULE_SO (a module of the smoke test, test/nginx/access-module):
#   eval "$(sh test/nginx/build.sh)"
#   sh test/nginx/smoke.sh && bash test/nginx/stress.sh && sh test/nginx/http3.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
version=${NGINX_VERSION:-1.30.9}
work=${WORK_DIR:-$root/target/nginx-test}
sha256=${NGINX_SHA256:-}
if [ -z "$sha256" ] && [ "$version" = 1.30.9 ]; then
    sha256=ac9d2bdee6da1f98e12eedf25775048dab2ca2253a4979f54f0402eaaf414039
fi
# What the tests use (the stress test uses what nginx has: see there).
options="--with-compat --with-threads --with-http_ssl_module --with-http_v2_module
    --with-http_v3_module --with-http_realip_module --with-http_auth_request_module --with-http_sub_module
    --with-http_addition_module --with-http_gunzip_module
    --with-stream --with-stream_ssl_module
    --add-dynamic-module=$here/access-module"

mkdir -p "$work"
work=$(cd "$work" && pwd)
source="$work/nginx-$version"
objs="$work/objs-$version"
stamp="$objs/built-with"
if [ ! -x "$objs/nginx" ] || [ "$(cat "$stamp" 2> /dev/null)" != "$options" ]; then
    archive="$work/nginx-$version.tar.gz"
    curl -fsSL --retry 3 -o "$archive" "https://nginx.org/download/nginx-$version.tar.gz"
    if [ -n "$sha256" ]; then
        echo "$sha256  $archive" | sha256sum -c - >&2
    else
        echo "nginx $version: no checksum known, the archive is not checked" >&2
    fi
    rm -rf "$source" "$objs"
    tar xzf "$archive" -C "$work"
    # shellcheck disable=SC2086 # The options are words.
    (cd "$source" && ./configure --prefix="$work/prefix-$version" --builddir="$objs" $options > "$work/configure.log" 2>&1) || {
        tail -20 "$work/configure.log" >&2
        exit 1
    }
    make -C "$source" -f "$objs/Makefile" -j"$(getconf _NPROCESSORS_ONLN)" > "$work/make.log" 2>&1 || {
        tail -30 "$work/make.log" >&2
        exit 1
    }
    printf '%s\n' "$options" > "$stamp"
fi

# The two modules, for that nginx; apart from the other builds of the
# workspace, which are for the nginx that nginx-sys ships.
CARGO_TARGET_DIR="$work/cargo" NGINX_SOURCE_DIR="$source" NGINX_BUILD_DIR="$objs" \
    cargo build --release -p modsecurity-nginx -p nginx-fingerprint >&2

echo "export NGINX_BIN=$objs/nginx"
echo "export ACCESS_MODULE_SO=$objs/ngx_http_test_ok_access_module.so"
echo "export MODULE_SO=$work/cargo/release/libngx_http_modsecurity_module.so"
echo "export FINGERPRINT_MODULE_SO=$work/cargo/release/libngx_ssl_fingerprint_module.so"
