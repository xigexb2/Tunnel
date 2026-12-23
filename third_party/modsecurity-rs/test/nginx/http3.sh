#!/bin/sh
# The nginx connector over HTTP/3 (QUIC), which test/nginx/smoke.sh and
# test/nginx/stress.sh do not reach (curl seldom has HTTP/3): what the
# rules see of the request (the protocol, the `:authority` as the `Host`
# header), an intervention in each phase, bodies with and without a
# length, 60 streams at once on a connection, streams and connections
# given up half way, and that nginx is well afterwards.
#
# It builds nothing. Required environment:
#   NGINX_BIN  an nginx built --with-compat and --with-http_v3_module
#   MODULE_SO  the connector, built against that nginx
# and a python3 with aioquic (`pip install aioquic`): PYTHON names it
# (default python3). test/nginx/build.sh builds the first two.
# Optional: WORK_DIR (default target/nginx-http3), PORT (default 18543, UDP
# and TCP; the backend is PORT + 1).
set -u
: "${NGINX_BIN:?}" "${MODULE_SO:?}"
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
python=${PYTHON:-python3}
PORT=${PORT:-18543}
work=${WORK_DIR:-$root/target/nginx-http3}

"$NGINX_BIN" -V 2>&1 | grep -q -- --with-http_v3_module || { echo "$NGINX_BIN has no HTTP/3 (--with-http_v3_module)" >&2; exit 2; }
"$python" -c 'import aioquic' 2> /dev/null || { echo "$python has no aioquic (pip install aioquic; PYTHON names the python)" >&2; exit 2; }

rm -rf "$work"
mkdir -p "$work/logs" "$work/tmp" "$work/html/static" "$work/data"
work=$(cd "$work" && pwd)
cp "$MODULE_SO" "$work/ngx_http_modsecurity_module.so"
printf 'plain\n' > "$work/html/static/plain.txt"
head -c 300000 /dev/zero | tr '\0' 'b' > "$work/html/static/big.txt"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=h3.test \
    -keyout "$work/key.pem" -out "$work/cert.pem" 2> /dev/null || { echo "openssl could not make a certificate" >&2; exit 2; }

cat > "$work/rules.conf" <<RULES
SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecTmpDir $work/tmp
SecDataDir $work/data
SecAuditEngine RelevantOnly
SecAuditLog $work/logs/audit.log
SecRule ARGS_GET:p1 "@streq deny" "id:1,phase:1,deny,status:403"
SecRule ARGS_POST:p2 "@streq deny" "id:2,phase:2,deny,status:403"
SecRule ARGS_GET:p3 "@streq deny" "id:3,phase:3,deny,status:403"
SecRule ARGS_GET:p4 "@streq deny" "id:4,phase:4,deny,status:403,chain"
SecRule RESPONSE_BODY "@contains backend"
# What the rules see of an HTTP/3 request to h3.test: 418 when it is not so.
SecRule ARGS_GET:check "@streq proto" "id:10,phase:1,deny,status:418,chain"
SecRule REQUEST_PROTOCOL "!@streq HTTP/3.0"
SecRule ARGS_GET:check "@streq host" "id:11,phase:1,deny,status:418,chain"
SecRule &REQUEST_HEADERS:Host "!@eq 1"
SecRule ARGS_GET:check "@streq hostvalue" "id:12,phase:1,deny,status:418,chain"
SecRule REQUEST_HEADERS:Host "!@streq h3.test"
SecRule ARGS_GET:check "@streq servername" "id:13,phase:1,deny,status:418,chain"
SecRule SERVER_NAME "!@streq h3.test"
RULES

cat > "$work/nginx.conf" <<CONF
load_module $work/ngx_http_modsecurity_module.so;
worker_processes 2;
pid $work/nginx.pid;
error_log $work/logs/error.log info;
events { worker_connections 1024; }
http {
    access_log off;
    client_body_temp_path $work/tmp/client_body;
    proxy_temp_path $work/tmp/proxy;
    fastcgi_temp_path $work/tmp/fastcgi;
    uwsgi_temp_path $work/tmp/uwsgi;
    scgi_temp_path $work/tmp/scgi;
    client_max_body_size 10m;
    server {
        listen 127.0.0.1:$PORT quic reuseport;
        listen 127.0.0.1:$PORT ssl;
        http3 on;
        ssl_certificate $work/cert.pem;
        ssl_certificate_key $work/key.pem;
        root $work/html;
        modsecurity on;
        modsecurity_rules_file $work/rules.conf;
        location /proxy/ { proxy_pass http://127.0.0.1:$((PORT + 1))/; }
    }
    server {
        listen 127.0.0.1:$((PORT + 1));
        location / { return 200 "backend\n"; }
    }
}
CONF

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

timeout 180 "$python" "$here/http3.py" "$PORT" || failed=1

"$NGINX_BIN" -p "$work" -c "$work/nginx.conf" -s quit
i=0
while kill -0 "$nginx_pid" 2> /dev/null && [ "$i" -lt 100 ]; do sleep 0.2; i=$((i + 1)); done
if kill -0 "$nginx_pid" 2> /dev/null; then fail "nginx did not quit in 20 seconds"; else pass "nginx quit"; fi
bad=$(grep -acE '\[(alert|emerg|crit)\]|exited on signal|panicked' "$log")
if [ "$bad" = 0 ]; then
    pass "the error log has no alert, crash or caught panic"
else
    fail "$bad lines of the error log:"
    grep -aE '\[(alert|emerg|crit)\]|exited on signal|panicked' "$log" | head -10
fi
left=$(find "$work/tmp/client_body" -type f 2> /dev/null | wc -l)
if [ "$left" = 0 ]; then pass "no request body is left on disk"; else fail "$left files left in tmp/client_body"; fi

if [ "$failed" = 0 ]; then echo "All checks passed."; else echo "work directory kept: $work"; fi
exit "$failed"
