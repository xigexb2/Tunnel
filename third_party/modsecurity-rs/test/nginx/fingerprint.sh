#!/bin/sh
# The fingerprint module (connectors/nginx-fingerprint) in an nginx: the
# JA3, JA4 and HTTP/2 fingerprints of clients that know their own
# (test/nginx/fingerprint.py), over TLS 1.2 and 1.3, with extensions nobody
# knows, a HelloRetryRequest, early data, HTTP/1.1, HTTP/2 (its first
# frames in pieces, or in the packet that ends the handshake), HTTP/2
# without TLS, the PROXY protocol, HTTP/3 and stream; the directives; and a
# reload that takes the module away.
#
# It builds nothing. Required environment:
#   NGINX_BIN              an nginx built --with-compat and with the http
#                          modules ssl, v2, v3 and realip, stream and
#                          stream_ssl
#   FINGERPRINT_MODULE_SO  the module, built against that nginx
# test/nginx/build.sh builds both.
# Optional: PYTHON (default python3; HTTP/3 is tested if it has aioquic),
# WORK_DIR (default target/nginx-fingerprint), PORT (default 18643, the
# first of nine), ROUNDS (the connections of a test that has many; default
# 400).
#
# With FINGERPRINT_MODULE_SO=static, nginx has a module with these
# variables already (nginx-ssl-fingerprint, say).
set -u
: "${NGINX_BIN:?}" "${FINGERPRINT_MODULE_SO:?}"
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
python=${PYTHON:-python3}
PORT=${PORT:-18643}
work=${WORK_DIR:-$root/target/nginx-fingerprint}

rm -rf "$work"
mkdir -p "$work/logs" "$work/tmp"
work=$(cd "$work" && pwd)
load=
if [ "$FINGERPRINT_MODULE_SO" != static ]; then
    cp "$FINGERPRINT_MODULE_SO" "$work/ngx_ssl_fingerprint_module.so"
    load="load_module $work/ngx_ssl_fingerprint_module.so;"
fi
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=fp.test \
    -keyout "$work/key.pem" -out "$work/cert.pem" 2> /dev/null || { echo "openssl could not make a certificate" >&2; exit 2; }

tls="ssl_certificate $work/cert.pem; ssl_certificate_key $work/key.pem; ssl_protocols TLSv1.2 TLSv1.3;"
all='$http_ssl_greased|$http_ssl_ja3|$http_ssl_ja3_hash|$http_ssl_ja4'
common="
worker_processes 2;
pid $work/nginx.pid;
error_log $work/logs/error.log info;
events { worker_connections 1024; }"
cat > "$work/nginx.conf" <<NGX
$load
$common
http {
    client_body_temp_path $work/tmp/client_body;
    proxy_temp_path $work/tmp/proxy;
    fastcgi_temp_path $work/tmp/fastcgi;
    uwsgi_temp_path $work/tmp/uwsgi;
    scgi_temp_path $work/tmp/scgi;
    log_format fp '\$uri|\$http_ssl_greased|\$http_ssl_ja3|\$http_ssl_ja3_hash|\$http_ssl_ja4|\$http2_fingerprint';
    access_log $work/logs/fp.log fp;
    $tls
    http2 on;
    keepalive_timeout 1s;
    ssl_early_data on;
    ssl_session_cache shared:fp:1m;
    set_real_ip_from 127.0.0.1;

    server {
        listen 127.0.0.1:$PORT ssl;
        # reuseport: without it, the two workers read from one socket, and a
        # packet that the wrong one gets ends the connection.
        listen 127.0.0.1:$PORT quic reuseport;
        listen 127.0.0.1:$((PORT + 2)) ssl proxy_protocol;
        server_name fp.test;
        location / { return 200 "$all\n"; }
        location /no-ja3/ { ja3 off; return 200 "$all\n"; }
        location /no-ja4/ { ja4 off; return 200 "$all\n"; }
        location /wire/ { ja3_hash_sorted off; return 200 "$all\n"; }
        location /if/ {
            if (\$arg_off) { ja4 off; return 200 "$all\n"; }
            return 200 "$all\n";
        }
    }
    server {
        listen 127.0.0.1:$PORT ssl;
        server_name other.test;
        location / { return 200 "other\n"; }
    }
    server {
        listen 127.0.0.1:$((PORT + 1));
        listen 127.0.0.1:$((PORT + 3)) proxy_protocol;
        location / { return 200 "plain\n"; }
    }
    # A client offers a key of another group first.
    server {
        listen 127.0.0.1:$((PORT + 4)) ssl;
        ssl_ecdh_curve secp384r1;
        location / { return 200 "retry\n"; }
    }
}
stream {
    $tls
    ja3_hash_sorted off;
    server {
        listen 127.0.0.1:$((PORT + 5)) ssl;
        ja3_hash_sorted on;
        ssl_alpn h2;
        return "\$stream_ssl_greased|\$stream_ssl_ja3|\$stream_ssl_ja3_hash|\$stream_ssl_ja4\n";
    }
    server {
        listen 127.0.0.1:$((PORT + 6)) ssl;
        ja4 off;
        return "\$stream_ssl_greased|\$stream_ssl_ja3|\$stream_ssl_ja3_hash|\$stream_ssl_ja4\n";
    }
    server {
        listen 127.0.0.1:$((PORT + 7));
        pass 127.0.0.1:$((PORT + 1));
    }
    server {
        listen 127.0.0.1:$((PORT + 8)) ssl;
        ssl_alpn h2;
        pass 127.0.0.1:$((PORT + 1));
    }
}
NGX

failed=0
pass() { echo "ok      $1"; }
fail() { echo "FAIL    $1"; failed=1; }
log="$work/logs/error.log"

"$NGINX_BIN" -p "$work" -c "$work/nginx.conf" || { echo "nginx did not start" >&2; exit 1; }
# nginx returns once it has started its master process, which writes the
# pid file a moment later.
i=0
while [ ! -s "$work/nginx.pid" ] && [ "$i" -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
nginx_pid=$(cat "$work/nginx.pid") || { echo "nginx wrote no pid file" >&2; exit 1; }
trap 'kill "$nginx_pid" 2> /dev/null' EXIT
trap 'exit 1' INT TERM

# An nginx before 1.29.1, or with an OpenSSL before 3.5.1, has its own code
# for QUIC in the place of OpenSSL's, which takes the callback the module
# needs: no TLS fingerprints over HTTP/3 there (the module's README).
version=$("$NGINX_BIN" -V 2>&1)
at_least() { [ "$(printf '%s\n' "$1" "$2" | sort -V | head -n 1)" = "$1" ]; }
at_least 1.29.1 "$(echo "$version" | sed -n 's#^nginx version: nginx/\([0-9.]*\).*#\1#p')" \
    && at_least 3.5.1 "$(echo "$version" | sed -n 's#^built with OpenSSL \([0-9.]*\).*#\1#p')" \
    || [ -z "$load" ] || export NO_QUIC_FINGERPRINT=1

timeout 300 "$python" -u "$here/fingerprint.py" "$work" "$PORT" "${ROUNDS:-400}" || failed=1

# The module is unloaded by a reload: nothing of it may be left behind in
# the master process, which the new workers are copies of.
if [ -n "$load" ]; then
    cat > "$work/nginx.conf" <<NGX
$common
http {
    access_log off;
    $tls
    server { listen 127.0.0.1:$PORT ssl; http2 on; location / { return 200 "without"; } }
}
NGX
    workers() { ps -o pid= --ppid "$nginx_pid" | sort | tr -d '\n'; }
    before=$(workers)
    kill -HUP "$nginx_pid"
    i=0
    while [ "$i" -lt 50 ] && ! curl -sk "https://127.0.0.1:$PORT/" | grep -q without; do sleep 0.1; i=$((i + 1)); done
    sleep 1
    after=$(workers)
    got=$(for _ in 1 2 3 4 5 6 7 8; do curl -sk "https://127.0.0.1:$PORT/"; done)
    if [ "$got" = withoutwithoutwithoutwithoutwithoutwithoutwithoutwithout ] && [ "$before" != "$after" ] && [ "$after" = "$(workers)" ]; then
        pass "a reload without the module"
    else
        fail "a reload without the module: '$got', workers $before, then $after, then $(workers)"
    fi
fi

kill -QUIT "$nginx_pid"
i=0
while kill -0 "$nginx_pid" 2> /dev/null && [ "$i" -lt 100 ]; do sleep 0.1; i=$((i + 1)); done
if kill -0 "$nginx_pid" 2> /dev/null; then fail "nginx did not quit in 10 seconds"; else pass "nginx quit"; fi
bad='\[(alert|emerg|crit)\]|exited on signal|internal error'
if grep -qaE "$bad" "$log"; then
    fail "the error log:"
    grep -aE "$bad" "$log" | head -10
else
    pass "the error log has no alert, crash or caught panic"
fi

if [ "$failed" = 0 ]; then echo "All checks passed."; else echo "work directory kept: $work"; fi
exit "$failed"
