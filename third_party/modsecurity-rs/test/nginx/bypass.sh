#!/bin/sh
# The ways around: for each way nginx has to route a request (satisfy,
# auth_request, try_files, error_page, rewrite, mirror, an `if`, a body
# passed on unbuffered, post_action, X-Accel-Redirect, the cache, another
# module's access handler, ...) and to send it (each method, HTTP/1.0, /0.9
# and /2, an absolute URI, chunked, in pieces, pipelined, with a body nginx
# gives up on or refuses, ...), a request the rules deny gets 403 and never
# reaches the backend, in whole or in part; and for each way to build a
# response (the proxy, a subrequest of
# SSI or of the addition module, an error page, gzip, sub_filter, the
# cache, a file by sendfile or a thread pool, a range, ...), a response the
# rules deny does not reach the client. test/nginx/bypass.py has the cases
# and the list of the checks known to fail.
#
# It builds nothing; it needs python3 and curl (with HTTP/2). Required
# environment:
#   NGINX_BIN  an nginx built --with-compat, --with-threads and with the
#              v2, auth_request, sub and addition modules (test/nginx/build.sh)
#   MODULE_SO  the connector module to load, built against that nginx
# Optional: WORK_DIR (default target/nginx-bypass), PORT (default 18509; the
# backend listens on PORT + 1), ACCESS_MODULE_SO (the module of
# test/nginx/access-module: an access handler that runs before this
# module's and admits /okfirst/).
#
# Every check is run and reported; the exit status is 1 when one failed.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
for v in NGINX_BIN MODULE_SO; do
    eval "test -n \"\${$v:-}\"" || { echo "set $v" >&2; exit 2; }
done
PORT=${PORT:-18509}
BACKEND_PORT=$((PORT + 1))
work=${WORK_DIR:-$root/target/nginx-bypass}
rm -rf "$work"
mkdir -p "$work/logs" "$work/tmp" "$work/cache" "$work/html/static" "$work/html/addition" "$work/html/ssi-page"
work=$(cd "$work" && pwd)
cp "$MODULE_SO" "$work/ngx_http_modsecurity_module.so"

printf 'a file that holds bypass-secret-body in its text, and some more text after it to make ranges of\n' \
    > "$work/html/static/secret.txt"
printf 'a file the rules have nothing against, long enough for a range\n' > "$work/html/static/plain.txt"
printf 'a file of a type the rules do not inspect: bypass-secret-body\n' > "$work/html/static/data.bin"
printf 'the page\n' > "$work/html/addition/page.txt"
printf 'before <!--# include virtual="/plain/secret-body" --> after\n' > "$work/html/ssi-page/page.txt"
printf 'before <!--# include virtual="/static-sendfile/data.bin" --> after\n' > "$work/html/ssi-page/file.txt"
# user:password
printf 'user:{PLAIN}password\n' > "$work/htpasswd"

cat > "$work/rules.conf" <<'RULES'
SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecRule ARGS_GET:attack "@streq p1" "id:1,phase:1,deny,status:403"
SecRule REQUEST_HEADERS:X-Attack "@streq p1" "id:2,phase:1,deny,status:403"
SecRule ARGS_POST:attack "@streq p2" "id:3,phase:2,deny,status:403"
SecRule REQUEST_HEADERS:X-Attack "@streq p2" "id:6,phase:2,deny,status:403"
SecRule RESPONSE_HEADERS:X-Leak "@streq bypass-secret-header" "id:4,phase:3,deny,status:403"
SecRule RESPONSE_BODY "@contains bypass-secret-body" "id:5,phase:4,deny,status:403"
SecRule REQUEST_URI "@beginsWith /lax-carry/" "id:7,phase:1,pass,nolog,setvar:tx.from=lax"
SecRule REQUEST_HEADERS:X-Count "@rx ." "id:8,phase:1,pass,log,msg:'counted'"
SecRule REQUEST_FILENAME "@streq /" "id:9,phase:1,deny,status:418,chain"
SecRule ARGS_GET:root "@streq deny"
SecRule SERVER_NAME "@streq named.test" "id:10,phase:1,deny,status:403,chain"
SecRule ARGS_GET:server "@streq deny"
SecRule REQUEST_HEADERS:X-Deny3 "@streq 1" "id:12,phase:3,deny,status:403"
SecRule REQUEST_HEADERS:X-Proto "@streq 1.1" "id:11,phase:1,deny,status:403,chain"
SecRule REQUEST_PROTOCOL "!@streq HTTP/1.1"
RULES

access_module=${ACCESS_MODULE_SO:+load_module $ACCESS_MODULE_SO;}
cat > "$work/nginx.conf" <<CONF
$access_module
load_module $work/ngx_http_modsecurity_module.so;
worker_processes 1;
pid $work/nginx.pid;
error_log $work/logs/error.log info;
thread_pool default threads=2;
events { worker_connections 256; }
http {
    access_log off;
    types { text/plain txt; application/octet-stream bin; }
    default_type text/plain;
    client_body_temp_path $work/tmp/client_body;
    proxy_temp_path $work/tmp/proxy;
    fastcgi_temp_path $work/tmp/fastcgi;
    uwsgi_temp_path $work/tmp/uwsgi;
    scgi_temp_path $work/tmp/scgi;
    client_body_buffer_size 8k;
    client_max_body_size 1m;
    proxy_cache_path $work/cache keys_zone=bypass:1m;
    limit_req_zone \$binary_remote_addr zone=bypass_rate:1m rate=1000r/s;
    upstream be { server 127.0.0.1:$BACKEND_PORT; }

    log_format time '\$http_x_time \$modsecurity_time \$request_time';

    # A value that runs a regular expression of its own when it is read.
    map \$http_x_request_id \$bypass_id_nogroup { "~^[\w.-]{8,64}\$" \$http_x_request_id; default \$request_id; }
    map \$http_x_request_id \$bypass_id_group { "~^([\w.-]{8,64})\$" \$1; default \$request_id; }

    server {
        listen 127.0.0.1:$PORT;
        http2 on;
        root $work/html;
        modsecurity on;
        modsecurity_rules_file $work/rules.conf;
        access_log $work/logs/time.log time if=\$http_x_time;

        rewrite ^/srv-rewrite/(.*)\$ /plain/\$1 last;

        location /plain/ { proxy_pass http://be; }
        location /off/ { modsecurity off; proxy_pass http://be; }

        # The access phase: other handlers that admit the client.
        location /satisfy-allow/ { satisfy any; allow all; proxy_pass http://be; }
        location /satisfy-basic/ {
            satisfy any;
            allow 127.0.0.1;
            auth_basic "bypass";
            auth_basic_user_file $work/htpasswd;
            proxy_pass http://be;
        }
        location /authreq/ { auth_request /authreq-check; proxy_pass http://be; }
        location /authreq-any/ { satisfy any; deny all; auth_request /authreq-check; proxy_pass http://be; }
        location = /authreq-check {
            internal;
            proxy_pass_request_body off;
            proxy_set_header Content-Length "";
            proxy_pass http://be/auth\$is_args\$args;
        }
        location /limit/ { limit_req zone=bypass_rate burst=1000 nodelay; proxy_pass http://be; }
        location /okfirst/ { satisfy any; proxy_pass http://be; }

        # Another location takes the request over.
        location /tryfiles-named/ { try_files \$uri @be; }
        location @be { proxy_pass http://be; }
        location /tryfiles-uri/ { try_files \$uri /plain/fallback\$is_args\$args; }
        location /errorpage-404/ { error_page 404 = /plain\$uri\$is_args\$args; }
        location /errorpage-named/ { error_page 404 = @be; }
        # An error page for an error nginx answers with before the access
        # phase, or in a location without ModSecurity: the location the
        # page is in has its rules.
        location /errorpage-return/ { error_page 404 = /plain\$uri\$is_args\$args; return 404; }
        location /errorpage-off/ { modsecurity off; error_page 404 = /plain\$uri\$is_args\$args; }
        location /rewrite-last/ { rewrite ^/rewrite-last/(.*)\$ /plain/\$1 last; }
        location /rewrite-break/ { rewrite ^/rewrite-break/(.*)\$ /rb/\$1 break; proxy_pass http://be; }
        location /if/ {
            if (\$request_method) { set \$seen 1; }
            if (\$arg_id) { proxy_pass http://be; }
            proxy_pass http://be;
        }
        location /nested/ { location /nested/inner/ { proxy_pass http://be; } }
        location ~ ^/regex-loc/ { proxy_pass http://be; }
        location /return/ { return 200 "returned\n"; }

        # More requests than the client's own.
        location /mirror/ { mirror /mirror-sink; proxy_pass http://be; }
        location = /mirror-sink { internal; proxy_pass http://be/mirror-sink\$is_args\$args; }
        location /post-action/ { post_action /post-action-sink; proxy_pass http://be; }
        location = /post-action-sink { internal; proxy_pass http://be/post-action-sink\$is_args\$args; }
        # A post_action after a location that did not inspect the request:
        # the transaction starts in that pass.
        location /pa-return/ { post_action /post-action-sink; return 204; }
        location /pa-off/ { modsecurity off; post_action /post-action-sink; proxy_pass http://be; }
        location /pa-okfirst/ { post_action /okfirst/pa-sink; proxy_pass http://be; }
        location = /okfirst/pa-sink { satisfy any; proxy_pass http://be/post-action-sink\$is_args\$args; }
        location /accel/ { proxy_pass http://be; }
        location /internal/ { internal; proxy_pass http://be; }

        # A location with rules of its own, and the ways into it from a
        # location that has the rules of the server only.
        location /strict/ {
            modsecurity_rules '
                SecRule ARGS_GET:only "@streq strict" "id:50,phase:1,deny,status:403"
                SecRule ARGS_GET:resp "@streq strict" "id:51,phase:3,deny,status:403,chain"
                SecRule RESPONSE_STATUS "@streq 200"';
            proxy_pass http://be;
        }
        location /strict-internal/ {
            internal;
            modsecurity_rules 'SecRule ARGS_GET:only "@streq strict" "id:50,phase:1,deny,status:403"';
            proxy_pass http://be;
        }
        location @strict {
            modsecurity_rules 'SecRule ARGS_GET:only "@streq strict" "id:50,phase:1,deny,status:403"';
            proxy_pass http://be;
        }
        location /okfirst/strict/ {
            satisfy any;
            modsecurity_rules '
                SecRule ARGS_GET:only "@streq strict" "id:50,phase:1,deny,status:403"
                SecRule ARGS_POST:only "@streq strict" "id:53,phase:2,deny,status:403"
                SecRule ARGS_GET:resp "@streq strict" "id:51,phase:3,deny,status:403,chain"
                SecRule RESPONSE_STATUS "@streq 200"';
            proxy_pass http://be;
        }
        location /lax-okfirst/ { try_files \$uri /okfirst/strict/x\$is_args\$args; }
        location /lax-tryfiles/ { try_files \$uri /strict/x\$is_args\$args; }
        location /lax-errorpage/ { error_page 404 = /strict/x\$is_args\$args; }
        location /lax-named/ { try_files \$uri @strict; }
        location /lax-accel/ { proxy_pass http://be/accel-strict/; }
        # Two locations that have the rules of the server, both: a request
        # that goes from one to the other keeps its transaction.
        location /same-tryfiles/ { try_files \$uri /plain/x\$is_args\$args; }
        # A request the rules inspected, served by a location with
        # `modsecurity off`.
        location /on-to-off/ { try_files \$uri /off/secret-body\$is_args\$args; }
        # The values of a location are evaluated for a request that comes
        # to it with a transaction: a variable of the module in them is
        # that transaction's.
        location /lax-carry/ { try_files \$uri /strict-carry/x\$is_args\$args; }
        location /strict-carry/ {
            modsecurity_rules '
                SecRule TX:carried "@streq lax" "id:52,phase:1,deny,status:418,chain"
                SecRule UNIQUE_ID "@streq carry-lax"';
            modsecurity_tx_var carried \$modsecurity_tx_from;
            modsecurity_transaction_id "carry-\$modsecurity_tx_from";
            proxy_pass http://be;
        }
        # A variable of the module in a header nginx adds to a response
        # this module held, or put its own in the place of.
        location /held-vars/ {
            add_header X-Denied "denied=\$modsecurity_deny" always;
            proxy_pass http://be;
        }

        # A body nginx gives up on while it reads it, and an error page
        # that is passed to a backend.
        location /ep413/ { client_max_body_size 20k; error_page 413 = /plain/ep413; proxy_pass http://be; }
        location /ep413-named/ { client_max_body_size 20k; error_page 413 = @be; proxy_pass http://be; }
        location /ep400/ { error_page 400 = /plain/ep400; proxy_pass http://be; }

        # A body nginx has read where ModSecurity is off (into a file
        # without a name, when it is long), and a location with ModSecurity
        # that the request goes on to.
        location /off-accel/ { modsecurity off; proxy_pass http://be/accel/; }
        location /fileonly/ { client_body_in_file_only clean; proxy_pass http://be; }

        # The body, to the backend as it comes.
        location /nobuf/ { proxy_request_buffering off; proxy_http_version 1.1; proxy_pass http://be; }

        # Responses.
        location /cache/ {
            proxy_cache bypass;
            proxy_cache_valid 200 1m;
            proxy_cache_key \$uri;
            proxy_pass http://be;
        }
        location /addition/ { addition_types text/plain; add_after_body /plain/secret-body; }
        location /ssi-page/ { ssi on; ssi_types text/plain; }
        location /intercept/ {
            proxy_intercept_errors on;
            error_page 404 = /plain/secret-body;
            proxy_pass http://be;
        }
        location /gzip/ {
            gzip on;
            gzip_types text/plain;
            gzip_min_length 1;
            gzip_proxied any;
            gzip_http_version 1.0;
            proxy_pass http://be;
        }
        location /sub/ {
            sub_filter 'ok' 'fine';
            sub_filter_types text/plain;
            sub_filter_once off;
            proxy_pass http://be;
        }
        location /nobuf-response/ { proxy_buffering off; proxy_pass http://be; }
        # A page of the site's own for the status of an intervention.
        location /deny-page/ { error_page 403 /static/plain.txt; proxy_pass http://be; }
        # A page of the site's own with a text the rules of phase 4 refuse.
        location /deny-page-own/ { error_page 403 /static/secret.txt; proxy_pass http://be; }
        location /limit-partial/ {
            modsecurity_rules 'SecResponseBodyLimit 1000
                               SecResponseBodyLimitAction ProcessPartial';
            proxy_pass http://be;
        }
        location /limit-reject/ {
            modsecurity_rules 'SecResponseBodyLimit 1000
                               SecResponseBodyLimitAction Reject';
            proxy_pass http://be;
        }
        location /limit-detect/ {
            modsecurity_rules 'SecRuleEngine DetectionOnly
                               SecResponseBodyLimit 1000';
            proxy_buffering off;
            proxy_pass http://be;
        }
        location /engine-off/ {
            modsecurity_rules 'SecRuleEngine Off';
            proxy_buffering off;
            proxy_pass http://be;
        }
        # A response that a page takes the place of (the 412 of a failed
        # If-Match, the page of an intervention), to a client that reads
        # slowly: the handler of the response goes on with its body.
        location /static-slow/ { limit_rate 150; sendfile off; alias $work/html/static/; }
        location /deny-page-200/ { error_page 403 =200 /static-slow/plain.txt; proxy_pass http://be; }
        # The captures of a location, and a value of this module's
        # directives that runs a regular expression when it is read.
        location ~ ^/txid-nogroup/(\w+)\$ { modsecurity_transaction_id \$bypass_id_nogroup; proxy_pass http://be/cap/\$1\$is_args\$args; }
        location ~ ^/txid-group/(\w+)\$ { modsecurity_transaction_id \$bypass_id_group; proxy_pass http://be/cap/\$1\$is_args\$args; }
        location ~ ^/txvar-group/(\w+)\$ { modsecurity_tx_var rid \$bypass_id_group; proxy_pass http://be/cap/\$1\$is_args\$args; }
        # The page of an intervention that a backend serves.
        location /ep403-uri/ { error_page 403 /plain/ep403-page; proxy_pass http://be; }
        # The page of an intervention in a named location: the request
        # goes there as it is.
        location /ep403-named/ { error_page 403 = @be; proxy_pass http://be; }
        location /static/ { sendfile off; }
        location /static-sendfile/ { sendfile on; alias $work/html/static/; }
        location /static-aio/ { aio threads; sendfile off; alias $work/html/static/; }
    }

    # A server where ModSecurity is off, but for one location.
    server {
        listen 127.0.0.1:$PORT;
        server_name paoff.test;
        modsecurity off;
        location /on-pa/ { modsecurity on; modsecurity_rules_file $work/rules.conf; post_action /sink; proxy_pass http://be; }
        location = /sink { proxy_pass http://be/post-action-sink\$is_args\$args; }
    }

    # The errors nginx answers with before it has a location (a body with
    # a framing it refuses), with an error page that is passed to a backend.
    server {
        listen 127.0.0.1:$PORT;
        server_name refused.test;
        http2 on;
        modsecurity on;
        modsecurity_rules_file $work/rules.conf;
        error_page 400 405 501 = /plain/refused;
        location /plain/ { proxy_pass http://be; }
    }
}
CONF

"$NGINX_BIN" -t -q -p "$work" -c "$work/nginx.conf" -e "$work/logs/config-test.log" || {
    cat "$work/logs/config-test.log" >&2
    exit 2
}

backend_pid=
cleanup() {
    "$NGINX_BIN" -p "$work" -c "$work/nginx.conf" -s quit 2>/dev/null || true
    if [ -n "$backend_pid" ]; then kill "$backend_pid" 2>/dev/null || true; fi
}
trap cleanup EXIT

python3 "$here/bypass.py" backend "$BACKEND_PORT" &
backend_pid=$!
"$NGINX_BIN" -p "$work" -c "$work/nginx.conf"
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    if curl -s -o /dev/null "http://127.0.0.1:$BACKEND_PORT/__seen?none" \
        && curl -s -o /dev/null "http://127.0.0.1:$PORT/off/ready"; then
        break
    fi
    sleep 0.25
done

status=0
python3 "$here/bypass.py" client "$PORT" "$BACKEND_PORT" ${ACCESS_MODULE_SO:+has-access-module} || status=$?
# A response that ended before its last buffer (the backend left) has its
# response body phase too, when the request is logged: the client got none
# of it (it is held), and the log says what the rules found in it.
if grep -a 'ModSecurity: Access denied' "$work/logs/error.log" | grep -a -q '/plain/secret-cut'; then
    echo "ok     a response the backend cut short: the response body phase ran on what came"
else
    echo "FAIL   a response the backend cut short: no line of the response body phase in the error log"
    status=1
fi
if grep -a 'ModSecurity: Warning' "$work/logs/error.log" | grep -a -q '/limit-detect/secret-body'; then
    echo "ok     limit, DetectionOnly: the response body phase ran on what the rules kept"
else
    echo "FAIL   limit, DetectionOnly: no line of the response body phase in the error log"
    status=1
fi
# A request is inspected again where the rules are other ones, and only
# there: the rule that logs each transaction of a request with X-Count.
for case in "same 1" "other 2"; do
    set -- $case
    lines=$(grep -a 'ModSecurity: Warning' "$work/logs/error.log" | grep -a -c "count-$1" || true)
    if [ "$lines" = "$2" ]; then
        echo "ok     a request that comes to a location with the $1 rules: $2 transaction(s)"
    else
        echo "FAIL   a request that comes to a location with the $1 rules: $lines transaction(s) logged, not $2"
        status=1
    fi
done
# \$modsecurity_time, from the access log of the requests with X-Time: the
# time ModSecurity spent on the request, in seconds with six decimals.
time_line() {
    awk -v name="$1" '$1 == name { print $2, $3 }' "$work/logs/time.log"
}
time_check() {
    if [ "$2" = yes ]; then echo "ok     \$modsecurity_time: $1"; else echo "FAIL   \$modsecurity_time: $1 (got '$3')"; status=1; fi
}
line=$(time_line time-plain)
time_check "a request that is inspected has a time, and it is short" \
    "$(echo "$line" | awk '$1 ~ /^[0-9]+\.[0-9][0-9][0-9][0-9][0-9][0-9]$/ && $1 > 0 && $1 < 0.5 { print "yes" }')" "$line"
# A response the backend takes three seconds for, held all that time:
# the wait is nginx's and the backend's.
line=$(time_line time-slow)
time_check "the time a held response waits for its backend does not count" \
    "$(echo "$line" | awk '$1 > 0 && $1 < 0.5 && $2 >= 3 { print "yes" }')" "$line"
line=$(time_line time-off)
time_check "a request that is not inspected has none" "$([ "${line%% *}" = - ] && echo yes)" "$line"
if grep -a -E '\[(alert|emerg)\]|panicked|SIGSEGV|exited on signal' "$work/logs/error.log" | head -5 | grep -a .; then
    echo "FAIL   the error log of nginx has an alert (above)"
    status=1
fi
exit $status
