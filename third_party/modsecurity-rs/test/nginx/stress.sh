#!/usr/bin/env bash
# A stress test of the nginx connector: what test/nginx/smoke.sh (one
# request at a time, each well formed) and the CRS run do not reach.
#
# nginx runs with two workers and a configuration that sends requests
# through everything a connector has to live with (a proxy, buffered or
# not, error pages, named locations, internal redirects, subrequests of
# auth_request, mirror and SSI, gzip, HTTP/2), with rules that interrupt in
# every phase. test/nginx/stress.py then does two things at once: requests
# with an exact expected result, and abuse (bodies cut short or invalid,
# clients that go away, pipelines, malformed requests), once as it is and
# once while nginx is reloaded several times. At the end nginx is asked to
# quit.
#
# What is checked:
#   - every probe got its exact result, and nothing hung;
#   - after the run a request is served and another is denied;
#   - the workers exit when asked to (a request whose reference count is
#     wrong keeps its worker alive for ever);
#   - the error log has no alert, no worker that died, no caught panic;
#   - no request body or upload is left on disk;
#   - with VALGRIND=1, no memory error and no leak that repeats.
#
# It builds nothing. Required environment:
#   NGINX_BIN  an nginx built --with-compat, --with-http_auth_request_module
#              and (for the HTTP/2 part) --with-http_v2_module
#   MODULE_SO  the connector, built against that nginx
# What nginx has more is used too: TLS (--with-http_ssl_module), sub_filter,
# add_before_body, a thread pool.
# Optional: FINGERPRINT_MODULE_SO (the fingerprint module, built against
# that nginx: used with the connector, over TLS), SECONDS_TO_RUN (30),
# THREADS (16), SEED (1), RELOADS (3), WORK_DIR (target/nginx-stress),
# PORT (18309; the backend is PORT + 1 and TLS PORT + 2),
# VALGRIND=1 (one worker in the foreground under valgrind: slow, so fewer
# threads are a good idea), KEEP=1 (leave the work directory).
set -u

: "${NGINX_BIN:?}" "${MODULE_SO:?}"
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=${WORK_DIR:-$root/target/nginx-stress}
PORT=${PORT:-18309}
BACKEND_PORT=$((PORT + 1))
TLS_PORT=$((PORT + 2))
seconds=${SECONDS_TO_RUN:-30}
threads=${THREADS:-16}
seed=${SEED:-1}
reloads=${RELOADS:-3}
valgrind=${VALGRIND:-}

rm -rf "$work"
mkdir -p "$work/logs" "$work/html/static" "$work/html/ssi" "$work/html/try" "$work/tmp" "$work/uploads" "$work/data"
cp "$MODULE_SO" "$work/ngx_http_modsecurity_module.so"
printf 'plain\n' > "$work/html/static/plain.txt"
head -c 300000 /dev/zero | tr '\0' 'b' > "$work/html/static/big.txt"
printf 'before <!--# include virtual="/proxy/ok" --> after\n' > "$work/html/ssi/page.txt"
printf 'error page 403\n' > "$work/html/403.txt"
printf 'error page 50x\n' > "$work/html/50x.txt"
printf 'error page 4xx\n' > "$work/html/4xx.txt"

cat > "$work/rules.conf" <<RULES
SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain text/html
SecRequestBodyLimit 1048576
SecRequestBodyNoFilesLimit 1048576
SecRequestBodyLimitAction Reject
SecResponseBodyLimit 524288
SecResponseBodyLimitAction ProcessPartial
SecTmpDir $work/tmp
SecDataDir $work/data
SecUploadDir $work/uploads
SecTmpSaveUploadedFiles On
SecUploadKeepFiles Off
SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^(?:5|4(?!04))"
SecAuditLogParts ABCEFHZ
SecAuditLogType Serial
SecAuditLog $work/logs/audit.log
SecAction "id:1,phase:1,pass,nolog,initcol:ip=%{REMOTE_ADDR},setvar:ip.hits=+1"
SecRule ARGS:p1 "@streq deny" "id:10,phase:1,deny,status:403,msg:'phase 1'"
SecRule ARGS:p1 "@streq redirect" "id:11,phase:1,redirect:http://stress.test/elsewhere"
SecRule ARGS:p1 "@streq drop" "id:12,phase:1,drop"
SecRule ARGS:p2 "@streq deny" "id:20,phase:2,deny,status:403,msg:'phase 2'"
SecRule REQUEST_BODY "@contains attack2" "id:21,phase:2,deny,status:403"
SecRule FILES_TMP_CONTENT "@contains evil-upload" "id:22,phase:2,deny,status:403"
SecRule ARGS:p3 "@streq deny" "id:30,phase:3,deny,status:403,msg:'phase 3'"
SecRule RESPONSE_HEADERS:X-Deny3 "@streq 1" "id:31,phase:3,deny,status:403"
SecRule ARGS:p3 "@streq redirect" "id:32,phase:3,redirect:http://stress.test/elsewhere"
SecRule ARGS:p4 "@streq deny" "id:40,phase:4,deny,status:403,msg:'phase 4'"
SecRule RESPONSE_BODY "@contains attack4-marker" "id:41,phase:4,deny,status:403"
SecRule ARGS:p5 "@streq log" "id:50,phase:5,pass,log,msg:'phase 5'"
SecRule ARGS:fp "@streq deny" "id:70,phase:1,deny,status:403,chain"
    SecRule TX:ja4 "@rx ^t1" "chain"
    SecRule TX:h2fp "@rx ^[0-9]"
SecRule ARGS:px "@streq pass" "id:60,phase:2,pass,log,auditlog,msg:'logged'"
RULES

# What this nginx was built with decides what is run.
has() { "$NGINX_BIN" -V 2>&1 | grep -q -- "--with-$1"; }
http2=
if has http_v2_module && curl --version | grep -q HTTP2; then
    http2="http2 on;"
fi
tls= tls_listen=
if has http_ssl_module && command -v openssl > /dev/null; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=stress.test \
        -keyout "$work/key.pem" -out "$work/cert.pem" > /dev/null 2>&1
    tls=$TLS_PORT
    tls_listen="listen 127.0.0.1:$TLS_PORT ssl; ssl_certificate $work/cert.pem; ssl_certificate_key $work/key.pem;"
fi
extra= kinds=
if has http_sub_module; then
    extra="$extra location /sub/ { sub_filter ok OK; sub_filter_types text/plain; proxy_pass http://backend; }"
    kinds="$kinds,sub"
fi
if has http_addition_module; then
    extra="$extra location /add/ { add_before_body /proxy/ok; add_after_body /proxy/ok; addition_types text/plain; proxy_pass http://backend; }"
    kinds="$kinds,add"
fi
if has threads; then
    extra="$extra location /threads/ { alias $work/html/static/; aio threads; sendfile off; output_buffers 2 16k; }"
    kinds="$kinds,threads"
fi
# The fingerprint module: the fingerprints of the client as nginx
# variables, which reach the rules as TX variables.
load_fingerprint=
if [ -n "${FINGERPRINT_MODULE_SO:-}" ] && [ -n "$tls" ] && [ -n "$http2" ]; then
    cp "$FINGERPRINT_MODULE_SO" "$work/ngx_ssl_fingerprint_module.so"
    load_fingerprint="load_module $work/ngx_ssl_fingerprint_module.so;"
    extra="$extra location /fp/ { modsecurity_tx_var ja4 \$http_ssl_ja4; modsecurity_tx_var h2fp \$http2_fingerprint; add_header X-FP \"ja4=\$http_ssl_ja4 h2=\$http2_fingerprint\"; proxy_pass http://backend; }"
    kinds="$kinds,fp"
fi

if [ -n "$valgrind" ]; then
    process="daemon off; master_process off;"
else
    process="worker_processes 2;"
fi

cat > "$work/nginx.conf" <<NGX
load_module $work/ngx_http_modsecurity_module.so;
$load_fingerprint
$process
pid $work/nginx.pid;
error_log $work/logs/error.log info;
worker_shutdown_timeout 10s;
events { worker_connections 1024; }
http {
    access_log off;
    client_body_temp_path $work/tmp/client_body;
    proxy_temp_path $work/tmp/proxy;
    fastcgi_temp_path $work/tmp/fastcgi;
    uwsgi_temp_path $work/tmp/uwsgi;
    scgi_temp_path $work/tmp/scgi;
    default_type text/plain;
    client_body_buffer_size 8k;
    client_max_body_size 4m;
    client_body_timeout 5s;
    client_header_timeout 5s;
    send_timeout 5s;
    keepalive_timeout 5s;
    proxy_connect_timeout 2s;
    proxy_cache_path $work/tmp/cache keys_zone=stress:1m max_size=20m;
    limit_req_zone \$binary_remote_addr zone=stress_rate:1m rate=50r/s;
    limit_req_status 429;
    modsecurity on;
    modsecurity_rules_file $work/rules.conf;
    upstream backend {
        server 127.0.0.1:$BACKEND_PORT;
        keepalive 8;
    }
    server {
        listen 127.0.0.1:$PORT backlog=1024;
        $tls_listen
        $http2
        server_name stress.test;
        root $work/html;
        proxy_http_version 1.1;
        proxy_set_header Connection "";

        # The error pages of requests nginx refuses before the access
        # phase, which then pass the module half read.
        error_page 400 413 414 /4xx.txt;

        location /static/ { }
        location /accel/ { proxy_pass http://backend; }
        location /internal/ { internal; alias $work/html/static/; }
        location /proxy/ { proxy_pass http://backend; }
        location /unbuffered/ { proxy_buffering off; proxy_request_buffering off; proxy_pass http://backend; }
        location /gzip/ { gzip on; gzip_min_length 1; gzip_types text/plain; proxy_pass http://backend; }
        location /auth/ { auth_request /authcheck; proxy_pass http://backend; }
        location = /authcheck {
            internal;
            proxy_pass http://backend/ok;
            proxy_pass_request_body off;
            proxy_set_header Content-Length "";
            proxy_set_header Connection "";
        }
        location /mirror/ { mirror /mirror-sink; proxy_pass http://backend; }
        location = /mirror-sink { internal; proxy_pass http://backend/ok; }
        location /errpage/ {
            proxy_intercept_errors on;
            error_page 403 /403.txt;
            error_page 500 502 503 504 /50x.txt;
            proxy_pass http://backend;
        }
        location /named/ { error_page 403 = @fallback; proxy_pass http://backend; }
        location @fallback { proxy_pass http://backend; proxy_method GET; proxy_pass_request_body off; proxy_set_header Content-Length ""; proxy_set_header Connection ""; rewrite ^ /ok break; }
        location /rewrite/ { rewrite ^/rewrite/(.*)\$ /proxy/\$1 last; }
        location /try/ { try_files \$uri /proxy/ok; }
        location /ssi/ { ssi on; ssi_types text/plain; }
        location /return/ { return 200 "returned\n"; }
        location /off/ { modsecurity off; proxy_pass http://backend; }
        location /detect/ { modsecurity_rules 'SecRuleEngine DetectionOnly'; proxy_pass http://backend; }
        location /dead/ { proxy_pass http://127.0.0.1:1; }
        location /slowup/ { proxy_read_timeout 1s; proxy_pass http://backend; }
        location /cache/ { proxy_cache stress; proxy_cache_valid 200 2s; proxy_pass http://backend; }
        location /limit/ { limit_req zone=stress_rate burst=5 nodelay; proxy_pass http://backend; }
        $extra
    }
}
NGX

failed=0
pass() { echo "ok      $1"; }
fail() { echo "FAILED  $1"; failed=1; }

python3 "$here/stress.py" backend "$BACKEND_PORT" 2> "$work/logs/backend.log" &
backend_pid=$!
nginx_pid=
cleanup() {
    kill "$backend_pid" 2>/dev/null
    [ -n "$nginx_pid" ] && kill -9 "$nginx_pid" 2>/dev/null
    [ -f "$work/nginx.pid" ] && kill -9 "$(cat "$work/nginx.pid")" 2>/dev/null
    [ -z "${KEEP:-}" ] && [ "$failed" = 0 ] && rm -rf "$work"
}
trap cleanup EXIT

if [ -n "$valgrind" ]; then
    valgrind --quiet --leak-check=full --show-leak-kinds=definite --num-callers=30 --keep-debuginfo=yes \
        --suppressions="$here/valgrind.supp" --log-file="$work/logs/valgrind.log" \
        "$NGINX_BIN" -p "$work" -c "$work/nginx.conf" &
    nginx_pid=$!
else
    "$NGINX_BIN" -p "$work" -c "$work/nginx.conf" || { fail "nginx did not start"; exit 1; }
fi
base="http://127.0.0.1:$PORT"
for _ in $(seq 1 300); do
    curl -s -o /dev/null "$base/static/plain.txt" && break
    sleep 0.2
done
[ -z "$nginx_pid" ] && nginx_pid=$(cat "$work/nginx.pid")

# A round without reloads, in which a connection is never closed under a
# probe, then one with reloads (not under valgrind, which runs one process
# in the foreground).
python3 "$here/stress.py" client "$PORT" "$seconds" "$threads" "$seed" ${http2:+--h2} ${tls:+--tls "$tls"} --kinds "$kinds" > "$work/logs/client.log" 2>&1
client_status=$?
cat "$work/logs/client.log"
if [ "$client_status" = 0 ]; then pass "every probe got its result"; else fail "probes (see above)"; fi

if [ -z "$valgrind" ] && [ "$reloads" -gt 0 ]; then
    (
        for _ in $(seq 1 "$reloads"); do
            sleep $((seconds / (reloads + 1)))
            "$NGINX_BIN" -p "$work" -c "$work/nginx.conf" -s reload
        done
    ) &
    python3 "$here/stress.py" client "$PORT" "$seconds" "$threads" "$((seed + 1))" ${http2:+--h2} ${tls:+--tls "$tls"} --kinds "$kinds" --reloading \
        > "$work/logs/client-reloading.log" 2>&1
    client_status=$?
    grep FAILED "$work/logs/client-reloading.log"
    if [ "$client_status" = 0 ]; then
        pass "every probe got its result while nginx was reloaded $reloads times"
    else
        fail "probes while nginx was reloaded"
    fi
fi

# The workers that served the abuse still serve.
status=$(curl -s -o /dev/null -w '%{http_code}' --max-time 20 "$base/static/plain.txt")
[ "$status" = 200 ] && pass "a request is served after the run" || fail "a request after the run: $status"
status=$(curl -s -o /dev/null -w '%{http_code}' --max-time 20 "$base/proxy/ok?p1=deny")
[ "$status" = 403 ] && pass "a request is denied after the run" || fail "a denied request after the run: $status"

# nginx sends the backend whole, well formed requests whatever the clients
# do: the backend writes down every one that is not.
if [ -s "$work/logs/backend.log" ]; then
    fail "the backend got $(wc -l < "$work/logs/backend.log") requests that were not whole: $(head -3 "$work/logs/backend.log")"
else
    pass "the backend got only whole requests"
fi

# A rotation that renames the audit log: the next entry is in a new file at
# the path, without a signal or a reload.
mv "$work/logs/audit.log" "$work/logs/audit.log.1"
curl -s -o /dev/null --max-time 20 "$base/static/plain.txt?p1=deny"
if grep -aq 'p1=deny' "$work/logs/audit.log" 2>/dev/null; then pass "the audit log follows its path after a rotation"
else fail "the audit log was not opened again after a rotation"; fi
cat "$work/logs/audit.log" >> "$work/logs/audit.log.1" 2>/dev/null
mv "$work/logs/audit.log.1" "$work/logs/audit.log"

# Let the requests the abuse left behind time out (5 s), then ask nginx to
# quit: every worker must exit, which it does only when no request is
# left.
sleep 7
kill -QUIT "$nginx_pid"
limit=$([ -n "$valgrind" ] && echo 600 || echo 100)
for _ in $(seq 1 "$limit"); do
    kill -0 "$nginx_pid" 2>/dev/null || break
    sleep 0.2
done
if kill -0 "$nginx_pid" 2>/dev/null; then
    fail "nginx did not quit (a request is still held)"
else
    pass "nginx quit"
fi

log="$work/logs/error.log"
# ("no valid HTTP/1.0 header": a connection to the backend that was kept
# with bytes of a response still on it.)
bad=$(grep -aE '\[(alert|emerg|crit)\]|internal error in|exited on signal|open socket|upstream sent no valid' "$log" |
    sed -E 's/^[0-9/]+ [0-9:]+ //; s/[0-9]+#[0-9]+: (\*[0-9]+ )?//; s/[0-9]{2,}/N/g' | sort | uniq -c | sort -rn)
if [ -z "$bad" ]; then
    pass "the error log has no alert, crash or caught panic"
else
    fail "the error log:"
    echo "$bad" | head -20
fi

left=$(find "$work/tmp/client_body" "$work/uploads" -type f 2>/dev/null | wc -l)
[ "$left" = 0 ] && pass "no request body or upload is left on disk" || fail "$left files left in tmp/client_body and uploads"

if [ -n "$valgrind" ]; then
    wait "$nginx_pid" 2>/dev/null
    # A block lost once is a value the module keeps for the life of the
    # process (its server id, the time zone, the environment of the
    # persistent collections), which nginx forgets when it unloads the
    # module at exit. A leak of the request path is lost once per request.
    vg="$work/logs/valgrind.log"
    errors=$(grep -cE 'Invalid (read|write|free)|uninitialised|Mismatched free|overlap|Jump to the invalid' "$vg")
    repeated=$(grep -E 'definitely lost in loss record' "$vg" | grep -vcE ' in 1 blocks are ')
    if [ "$errors" = 0 ] && [ "$repeated" = 0 ]; then
        pass "valgrind found no memory error and no leak that repeats"
    else
        fail "valgrind: $errors memory errors, $repeated leaks that repeat (see $vg)"
        grep -E -A12 'Invalid (read|write|free)|uninitialised|Mismatched free|overlap|Jump to the invalid' "$vg" | head -40
        grep -E 'definitely lost in loss record' "$vg" | grep -vE ' in 1 blocks are '
    fi
fi

requests=$(grep -c . "$work/logs/audit.log" 2>/dev/null || echo 0)
echo "        (audit log: $requests lines; error log: $(wc -l < "$log") lines)"
if [ "$failed" = 0 ]; then echo "All checks passed."; else echo "work directory kept: $work"; fi
exit "$failed"
