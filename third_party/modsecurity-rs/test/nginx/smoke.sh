#!/bin/sh
# A smoke test of the nginx connector with SecRuleEngine On, for what the
# CRS run (test/crs/run.sh: DetectionOnly behind a proxy) does not reach:
# interventions in each phase, static files, headers added by other
# modules, subrequests, a spooled request body, a request body rejected
# part way with an error_page, a response body rejected part way, and a
# request body nginx cannot read (an invalid chunked body) with an
# error_page, the QUERY method (a body with GET's meaning), the response
# headers nginx generates as the client gets them, modsecurity_tx_var, the
# module's variables ($modsecurity_intervention, ...), the country and
# autonomous system of an address (SecGeoLookupDb, SecAsnLookupDb) as
# $modsecurity_tx_<name>, and WebSocket (the
# handshake is inspected, the messages are not).
#
# It builds nothing; it needs curl and bash, and python3 for the WebSocket
# checks (test/nginx/websocket.py, skipped without it). Required environment:
#   NGINX_BIN  an nginx binary built --with-compat and
#              --with-http_auth_request_module (test/crs/run.sh builds one at
#              target/crs-<name>/nginx/sbin/nginx)
#   MODULE_SO  the connector module to load, built against that nginx
#              (NGINX_SOURCE_DIR/NGINX_BUILD_DIR, see connectors/nginx)
# Optional: WORK_DIR (default target/nginx-smoke), PORT (default 18209; the
# WebSocket backend listens on PORT + 1), ACCESS_MODULE_SO (the module of
# test/nginx/access-module built for that nginx, which test/nginx/build.sh
# does: an access handler that runs before this module's).
#
# Every check is run and reported; the exit status is 1 when one failed.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
for v in NGINX_BIN MODULE_SO; do
    eval "test -n \"\${$v:-}\"" || { echo "set $v" >&2; exit 2; }
done
PORT=${PORT:-18209}
WS_PORT=$((PORT + 1))
work=${WORK_DIR:-$root/target/nginx-smoke}
rm -rf "$work"
mkdir -p "$work/logs" "$work/tmp" "$work/html/static" "$work/html/added" "$work/html/protected" \
    "$work/html/server" "$work/html/upload" "$work/html/errbody" "$work/html/errpage" "$work/html/bigresp" \
    "$work/html/query" "$work/html/empty" "$work/html/noconn" \
    "$work/html/ssi" "$work/html/reldir" "$work/html/reldir-off" "$work/html/reldir-name"
work=$(cd "$work" && pwd)
cp "$MODULE_SO" "$work/ngx_http_modsecurity_module.so"

printf 'plain static file\n' > "$work/html/static/plain.txt"
printf 'this file holds smoke-secret-body in its text\n' > "$work/html/static/secret.txt"
printf 'added\n' > "$work/html/added/index.txt"
printf 'protected\n' > "$work/html/protected/index.txt"
printf 'server\n' > "$work/html/server/index.txt"
printf 'upload\n' > "$work/html/upload/index.txt"
printf 'errbody\n' > "$work/html/errbody/index.txt"
printf 'query\n' > "$work/html/query/index.txt"
mkdir -p "$work/html/txvar" "$work/html/txvar-inherit" "$work/html/txid"
printf 'txid\n' > "$work/html/txid/index.txt"
printf 'txvar\n' > "$work/html/txvar/index.txt"
printf 'txvar-inherit\n' > "$work/html/txvar-inherit/index.txt"
mkdir -p "$work/html/vars-errpage" "$work/html/vars-off" "$work/html/vars-txvar"
printf 'vars\n' | tee "$work/html/vars-errpage/index.txt" "$work/html/vars-off/index.txt" \
    "$work/html/vars-txvar/index.txt" > /dev/null
: > "$work/html/empty/zero.txt"
printf 'noconn\n' > "$work/html/noconn/index.txt"
printf 'chunked\n' > "$work/html/ssi/te.txt"
mkdir -p "$work/html/sendfile" "$work/html/any" "$work/html/okfirst"
printf 'this file holds smoke-secret-body in its text\n' > "$work/html/sendfile/secret.txt"
printf 'before <!--# include virtual="/sendfile/secret.txt" --> after\n' > "$work/html/ssi/include.txt"
printf 'any\n' | tee "$work/html/any/index.txt" "$work/html/okfirst/index.txt" > /dev/null
printf 'close\n' > "$work/html/ssi/close.txt"
printf 'the error page\n' > "$work/html/errpage/err.txt"
mkdir -p "$work/html/geo" && printf 'geo\n' > "$work/html/geo/index.txt"
head -c 200000 /dev/zero | tr '\0' b > "$work/html/bigresp/big.txt"

cat > "$work/rules.conf" <<'RULES'
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 1000
SecRequestBodyLimitAction Reject
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
# phase 1: deny and redirect
SecRule REQUEST_URI "@beginsWith /deny" "id:1001,phase:1,deny,status:403,tag:deny-tag"
SecRule REQUEST_URI "@beginsWith /quiet" "id:1090,phase:1,deny,status:403,nolog,tag:quiet-tag"
SecRule REQUEST_URI "@beginsWith /redirect" "id:1002,phase:1,redirect:http://example.com/target"
# An intervention under "satisfy any", a redirect of phase 3, a redirect
# to a URL with the client's line ends in it.
SecRule ARGS_GET:smoke "@streq deny" "id:1100,phase:1,deny,status:403"
SecRule REQUEST_URI "@beginsWith /static/plain.txt?to3" "id:1101,phase:3,redirect:http://example.com/target3"
SecRule REQUEST_URI "@beginsWith /static/plain.txt?next" "id:1102,phase:1,redirect:/landing?next=%{ARGS_GET.next}"
# phase 3: a header that the headers filter (add_header) adds
SecRule RESPONSE_HEADERS:X-Smoke-Added "@streq smoke-header-value" "id:1003,phase:3,deny,status:403"
# phase 3: the status of a subrequest must not be seen as the response's
SecRule RESPONSE_STATUS "@streq 204" "id:1004,phase:3,deny,status:403"
# phase 3: the Server header nginx sends (server_tokens off)
SecRule REQUEST_URI "@beginsWith /server/" "id:1005,phase:3,deny,status:403,chain"
    SecRule RESPONSE_HEADERS:Server "@streq nginx"
# phase 4: the body of a static file
SecRule RESPONSE_BODY "@contains smoke-secret-body" "id:1006,phase:4,deny,status:403"
# The QUERY method: its JSON body is parsed and inspected
SecRule REQUEST_URI "@beginsWith /query/" "id:1007,phase:1,pass,nolog,chain"
    SecRule REQUEST_HEADERS:Content-Type "^application/json" "ctl:requestBodyProcessor=JSON"
SecRule REQUEST_METHOD "@streq QUERY" "id:1008,phase:2,deny,status:403,chain"
    SecRule ARGS:json.q "@contains smoke-query-secret"
# phase 3: the Content-Length of an empty response
SecRule REQUEST_URI "@beginsWith /empty/" "id:1009,phase:3,deny,status:403,chain"
    SecRule RESPONSE_HEADERS:Content-Length "@streq 0"
# phase 3: a response without a Connection header (HTTP/2 has none)
SecRule REQUEST_URI "@beginsWith /noconn/" "id:1010,phase:3,deny,status:403,chain"
    SecRule &RESPONSE_HEADERS:Connection "@eq 0"
# phase 3: Transfer-Encoding and Connection of a response of unknown length
SecRule REQUEST_URI "@beginsWith /ssi/te" "id:1011,phase:3,deny,status:403,chain"
    SecRule RESPONSE_HEADERS:Transfer-Encoding "@streq chunked"
SecRule REQUEST_URI "@beginsWith /ssi/close" "id:1012,phase:3,deny,status:403,chain"
    SecRule RESPONSE_HEADERS:Connection "@streq close"
# phase 3: the Location of a redirect nginx makes (a directory without its
# slash), which is relative until nginx's header filter writes it
SecRule REQUEST_URI "@streq /reldir" "id:1013,phase:3,deny,status:403,chain"
    SecRule RESPONSE_HEADERS:Location "@rx ^http://127\.0\.0\.1:[0-9]+/reldir/$"
SecRule REQUEST_URI "@streq /reldir-off" "id:1014,phase:3,deny,status:403,chain"
    SecRule RESPONSE_HEADERS:Location "@streq /reldir-off/"
SecRule REQUEST_URI "@streq /reldir-name" "id:1015,phase:3,deny,status:403,chain"
    SecRule RESPONSE_HEADERS:Location "@streq http://smoke.test/reldir-name/"
# modsecurity_tx_var: values nginx gives the rules as TX:<key>
# - phase 1, the key in another case than the directive's
SecRule REQUEST_URI "@beginsWith /txvar" "id:1016,phase:1,deny,status:403,chain"
    SecRule TX:SSL_JA4 "@streq bad-fingerprint"
# - phase 2
SecRule REQUEST_URI "@beginsWith /txvar" "id:1017,phase:2,deny,status:403,chain"
    SecRule TX:ssl_ja4 "@streq phase-2-fingerprint"
# - a rule on the variable alone
SecRule TX:ssl_ja4 "@streq lone-fingerprint" "id:1035,phase:1,deny,status:403"
# - an empty value leaves the variable unset
SecRule REQUEST_HEADERS:X-Expect-Unset "@streq 1" "id:1018,phase:1,deny,status:409,chain"
    SecRule &TX:ssl_ja4 "@eq 0"
# modsecurity_transaction_id: a logged request, to read its id
SecRule REQUEST_URI "@beginsWith /txid/" "id:1020,phase:1,pass,log"
# - a level's own list replaces the inherited one
SecRule REQUEST_URI "@beginsWith /txvar" "id:1019,phase:1,deny,status:403,chain"
    SecRule TX:tenant "@streq blocked-tenant"
# The variables: a deny followed by an error_page
# (and $modsecurity_tx_case_score, set before the deny, after the redirect
#   of the error_page)
SecRule REQUEST_URI "@beginsWith /vars-errpage/" "id:1021,phase:1,deny,status:403,setvar:tx.case_score=9"
# - a rule that matches twice (multiMatch), and another one: each id once,
#   and each tag once (a tag with a macro is expanded)
SecRule REQUEST_HEADERS:X-Case "@rx (?i)^multi" "id:1022,phase:1,pass,log,multiMatch,t:none,t:lowercase,tag:shared,tag:'case-%{REQUEST_HEADERS.X-Case}'"
#   (and $modsecurity_tx_case_score: TX keys ignore case)
SecRule REQUEST_HEADERS:X-Case "@rx (?i)^multi" "id:1023,phase:2,pass,log,tag:second,tag:shared,setvar:tx.Case_Score=2"
# - a deny with status 200, which the engine answers with a 403
SecRule REQUEST_HEADERS:X-Case "@streq deny200" "id:1025,phase:1,deny,status:200"
# - a variable of the module in a modsecurity_tx_var, evaluated before
#   ModSecurity has a transaction
SecRule REQUEST_URI "@beginsWith /vars-txvar/" "id:1024,phase:1,deny,status:409,chain"
    SecRule TX:seen "!@streq 0"
# WebSocket: the handshake is inspected like any request, in phases 1 and 2,
# and its 101 response in phase 3
SecRule ARGS:ws "@streq smoke-ws-attack" "id:1030,phase:1,deny,status:403"
SecRule REQUEST_HEADERS:Sec-WebSocket-Protocol "@streq smoke-ws-proto" "id:1031,phase:2,deny,status:403"
SecRule REQUEST_URI "@beginsWith /ws/101" "id:1032,phase:3,deny,status:403,chain"
    SecRule RESPONSE_STATUS "@streq 101" "chain"
    SecRule RESPONSE_HEADERS:Upgrade "@streq websocket" "chain"
    SecRule RESPONSE_HEADERS:Connection "@streq upgrade"
# - the messages are not: neither phase 2 nor phase 4 sees them
SecRule REQUEST_BODY "@contains smoke-ws-frame" "id:1033,phase:2,deny,status:403"
SecRule RESPONSE_BODY "@contains smoke-ws-frame" "id:1034,phase:4,deny,status:403"
RULES
# SecGeoLookupDb and SecAsnLookupDb with the test databases: the country
# and the autonomous system of the address in X-Geo-Addr, given to nginx as
# $modsecurity_tx_country and $modsecurity_tx_asn (/geo/ sends them back).
cat >> "$work/rules.conf" <<GEO
SecGeoLookupDb $root/test/test-cases/data/GeoIP2-City-Test.mmdb
SecAsnLookupDb $root/test/test-cases/data/GeoLite2-ASN-Test.mmdb
SecRule REQUEST_HEADERS:X-Geo-Addr "@geoLookup" "id:1036,phase:1,pass,nolog,setvar:tx.country=%{GEO.COUNTRY_CODE},setvar:tx.asn=%{GEO.ASN}"
GEO

# A configuration written in JSON (docs/json-configuration.md): a text
# SecLang cannot hold, with quotes, what looks like a macro and a backslash
# at its end.
cat > "$work/custom.json" <<'JSON'
{"directives": [
  {
    "directive": "SecRule",
    "variables": [{"name": "REQUEST_HEADERS", "key": "X-Json-Rule"}],
    "operator": {"name": "streq", "value": "say \"hi\" to %{name}\\"},
    "actions": [{"name": "id", "value": 1900}, {"name": "phase", "value": 1}, {"name": "deny"}, {"name": "status", "value": 418}]
  }
]}
JSON

# HTTP/2 (cleartext, with prior knowledge) is checked when nginx and curl
# have it.
http2=
if "$NGINX_BIN" -V 2>&1 | grep -q -e --with-http_v2_module && curl -V | grep -q HTTP2; then
    http2='http2 on;'
fi

# Loaded after the connector, so that its access handler runs first.
access_module=${ACCESS_MODULE_SO:+load_module $ACCESS_MODULE_SO;}
cat > "$work/nginx.conf" <<NGX
load_module $work/ngx_http_modsecurity_module.so;
$access_module
worker_processes 1;
pid $work/nginx.pid;
error_log $work/logs/error.log info;
events { worker_connections 64; }
http {
    access_log $work/logs/access.log;
    log_format vars '\$http_x_case intervention=\$modsecurity_intervention deny=\$modsecurity_deny rules=\$modsecurity_triggered_rules tags=\$modsecurity_triggered_tags tx=\$modsecurity_tx_case_score';
    client_body_temp_path $work/tmp/client_body;
    proxy_temp_path $work/tmp/proxy;
    fastcgi_temp_path $work/tmp/fastcgi;
    uwsgi_temp_path $work/tmp/uwsgi;
    scgi_temp_path $work/tmp/scgi;
    default_type text/plain;
    server_tokens off;
    # Request bodies over 1k go to a file (SecRequestBodyLimit is 1000).
    client_body_buffer_size 1k;
    modsecurity on;
    modsecurity_rules_file $work/rules.conf;
    modsecurity_rules_file $work/custom.json;
    server {
        listen 127.0.0.1:$PORT;
        $http2
        server_name smoke.test;
        root $work/html;
        access_log $work/logs/access.log;
        access_log $work/logs/vars.log vars;
        modsecurity_tx_var tenant \$http_x_tenant;
        # Its own list: no tenant.
        location /txvar/ { modsecurity_tx_var ssl_ja4 \$http_x_ja4; }
        # None of its own: the server's tenant.
        location /txvar-inherit/ { }
        location /txid/ { modsecurity_transaction_id "smoke-txid-\$request_id"; }
        location /vars-errpage/ { error_page 403 /errpage/err.txt; }
        location /vars-off/ { modsecurity off; }
        location /vars-txvar/ { modsecurity_tx_var seen \$modsecurity_intervention; }
        location /ws/ {
            proxy_pass http://127.0.0.1:$WS_PORT;
            proxy_http_version 1.1;
            proxy_set_header Upgrade \$http_upgrade;
            proxy_set_header Connection upgrade;
            proxy_read_timeout 10s;
        }
        location /added/ { add_header X-Smoke-Added smoke-header-value; }
        location /geo/ {
            add_header X-Country \$modsecurity_tx_country;
            add_header X-Asn \$modsecurity_tx_asn;
        }
        location /protected/ { auth_request /auth; }
        location = /auth { internal; return 204; }
        location /upload/ { error_page 405 =200 \$uri; }
        location /badbody/ { error_page 400 /errpage/err.txt; }
        # A response whose length nginx does not know (SSI removes it).
        location /ssi/ { ssi on; ssi_types text/plain; }
        location /sendfile/ { sendfile on; }
        location /any/ { satisfy any; allow 127.0.0.1; deny all; }
        location /okfirst/ { satisfy any; }
        # Redirects with a relative Location, sent as it is and with the
        # server's name.
        location /reldir-off { absolute_redirect off; }
        location /reldir-name { server_name_in_redirect on; port_in_redirect off; }
        # The static handler answers QUERY with 405: a request ModSecurity
        # let through gets the file.
        location /query/ { error_page 405 =200 \$uri; }
        # A body in memory, in several buffers (one per chunk).
        location /errbody/ { client_body_buffer_size 16k; error_page 403 /errpage/err.txt; }
        # The response read in several buffers, over its limit.
        location /bigresp/ {
            sendfile off;
            output_buffers 2 4k;
            modsecurity_rules 'SecResponseBodyLimit 2000
SecResponseBodyLimitAction Reject';
        }
    }
}
NGX

ws_pid=
cleanup() {
    "$NGINX_BIN" -p "$work" -c "$work/nginx.conf" -s quit 2>/dev/null || true
    if [ -n "$ws_pid" ]; then kill "$ws_pid" 2>/dev/null || true; fi
}
trap cleanup EXIT
"$NGINX_BIN" -p "$work" -c "$work/nginx.conf"
base="http://127.0.0.1:$PORT"
for _ in $(seq 1 50); do
    curl -s -o /dev/null "$base/static/plain.txt" && break
    sleep 0.1
done

failed=0
pass() { echo "ok      $1"; }
fail() { echo "FAILED  $1: $2"; failed=1; }

# check <name> <expected status> <curl args...>: the status of the response.
check() {
    name=$1 want=$2
    shift 2
    got=$(curl -s -o "$work/body" -w '%{http_code}' "$@") || true
    if [ "$got" = "$want" ]; then pass "$name"; else fail "$name" "status $got, expected $want"; fi
}

check "a request no rule matches is served" 200 "$base/static/plain.txt"

# geo <name> <address> <expected X-Country>|<expected X-Asn>: the headers
# /geo/ sends for X-Geo-Addr: <address> (empty when not sent).
geo() {
    got=$(curl -s -o /dev/null -D - -H "X-Geo-Addr: $2" "$base/geo/index.txt" | tr -d '\r' |
        awk -F': ' 'tolower($1) == "x-country" { c = $2 } tolower($1) == "x-asn" { a = $2 } END { print c "|" a }')
    if [ "$got" = "$3" ]; then pass "$1"; else fail "$1" "got '$got', expected '$3'"; fi
}
geo "geo: the country of SecGeoLookupDb as \$modsecurity_tx_country" 200.249.12.31 'BR|'
geo "geo: the autonomous system of SecAsnLookupDb as \$modsecurity_tx_asn" 1.0.0.1 '|15169'
geo "geo: an address no database knows sets neither" 10.0.0.1 '|'


check "phase 1 deny" 403 "$base/deny"
check "a rule of a JSON file matches its text as it is" 418 -H 'X-Json-Rule: say "hi" to %{name}\' \
    "$base/static/plain.txt"
check "a rule of a JSON file does not match another text" 200 -H 'X-Json-Rule: say \"hi\" to %{name}\\' \
    "$base/static/plain.txt"
# A rule with nolog interrupts without a line in the error log.
check "phase 1 deny with nolog" 403 "$base/quiet"
if grep -q 'id "1090"' "$work/logs/error.log" || grep -qE '\[error\][^,]*: \*[0-9]+ *, client' "$work/logs/error.log"; then
    fail "a deny with nolog writes no error log line" "$(grep -E 'id "1090"|\[error\][^,]*: \*[0-9]+ *, client' "$work/logs/error.log" | head -2)"
elif ! grep -q 'id "1001"' "$work/logs/error.log"; then
    fail "a deny with nolog writes no error log line" "the deny of rule 1001 is not in the error log either"
else
    pass "a deny with nolog writes no error log line"
fi

got=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' "$base/redirect") || true
if [ "$got" = "302 http://example.com/target" ]; then pass "phase 1 redirect"
else fail "phase 1 redirect" "got '$got', expected '302 http://example.com/target'"; fi

check "phase 3 sees a header added by add_header" 403 "$base/added/index.txt"

# nginx closes the connection of a response a filter made, so the response
# says so: a client that believed "keep-alive" would send its next request
# into a closed connection.
got=$(curl -s -o /dev/null -D - --http1.1 "$base/added/index.txt" | tr -d '\r' | grep -i '^connection:' | tr 'A-Z' 'a-z') || true
if [ "$got" = "connection: close" ]; then pass "a phase 3 deny says Connection: close"
else fail "a phase 3 deny says Connection: close" "got '$got'"; fi

check "phase 3 sees the Server header without a NUL byte" 403 "$base/server/index.txt"

check "a 204 auth_request subrequest is not the response's status" 200 "$base/protected/index.txt"

check "phase 3 sees the Content-Length of an empty response" 403 "$base/empty/zero.txt"

# nginx writes a Connection header in an HTTP/1.x response, and none in an
# HTTP/2 one.
check "phase 3 sees the Connection header of an HTTP/1.1 response" 200 "$base/noconn/index.txt"
if [ -n "$http2" ]; then
    check "phase 3 sees no Connection header in an HTTP/2 response" 403 \
        --http2-prior-knowledge "$base/noconn/index.txt"
else
    echo "skipped phase 3 sees no Connection header in an HTTP/2 response: nginx or curl without HTTP/2"
fi

# A response of unknown length: nginx sends it in chunks to an HTTP/1.1
# client, and closes the connection to end it for an HTTP/1.0 client, even
# one that asked for keep-alive. It decides after the connector's header
# filter ran.
check "phase 3 sees the Transfer-Encoding of a response of unknown length" 403 "$base/ssi/te.txt"
check "phase 3 sees no Transfer-Encoding in a response to HTTP/1.0" 200 --http1.0 "$base/ssi/te.txt"
check "phase 3 sees Connection: close for a response of unknown length to HTTP/1.0" 403 \
    --http1.0 -H 'Connection: keep-alive' "$base/ssi/close.txt"
check "phase 3 sees Connection: keep-alive for a response sent in chunks" 200 "$base/ssi/close.txt"
if [ -n "$http2" ]; then
    check "phase 3 sees no Transfer-Encoding in an HTTP/2 response" 200 --http2-prior-knowledge "$base/ssi/te.txt"
else
    echo "skipped phase 3 sees no Transfer-Encoding in an HTTP/2 response: nginx or curl without HTTP/2"
fi

# nginx redirects a directory without its slash to a relative Location,
# which its header filter makes absolute (absolute_redirect,
# server_name_in_redirect, port_in_redirect) after the connector's ran. The
# rules see what the client gets: the first check is of nginx itself (with
# a query string, no rule matches).
got=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' "$base/reldir-name?q") || true
if [ "$got" = "301 http://smoke.test/reldir-name/?q" ]; then pass "nginx makes a relative Location absolute"
else fail "nginx makes a relative Location absolute" "got '$got'"; fi
check "phase 3 sees the absolute Location nginx sends" 403 "$base/reldir"
check "phase 3 sees the relative Location with absolute_redirect off" 403 "$base/reldir-off"
check "phase 3 sees the Location with the server's name and no port" 403 "$base/reldir-name"
if [ -n "$http2" ]; then
    check "phase 3 sees the absolute Location of an HTTP/2 response" 403 --http2-prior-knowledge "$base/reldir"
else
    echo "skipped phase 3 sees the absolute Location of an HTTP/2 response: nginx or curl without HTTP/2"
fi

# A response whose body is inspected is held until phase 4 has run: its
# deny is the response.
got=$(curl -s -o "$work/body" -w '%{http_code}' "$base/static/secret.txt") || true
if grep -q smoke-secret-body "$work/body"; then
    fail "phase 4 sees the body of a static file" "the body reached the client"
elif [ "$got" != 403 ]; then
    fail "phase 4 sees the body of a static file" "status $got"
elif ! grep -q 'id "1006"' "$work/logs/error.log"; then
    fail "phase 4 sees the body of a static file" "rule 1006 did not match"
else
    pass "phase 4 sees the body of a static file"
fi

head -c 5000 /dev/zero | tr '\0' a > "$work/large-body"
check "a request body over SecRequestBodyLimit is rejected" 403 \
    -H 'Content-Type: text/plain' --data-binary "@$work/large-body" "$base/upload/index.txt"

check "a request body under SecRequestBodyLimit is accepted" 200 \
    -H 'Content-Type: text/plain' --data-binary 'small body' "$base/upload/index.txt"

# The limit is crossed by the second of three chunks, in memory: the
# error page is served, not given the body again (which would reject it
# too, and nginx would answer with its own 403 page).
chunk=$(head -c 700 /dev/zero | tr '\0' a)
got=$( (printf %s "$chunk"; sleep 0.3; printf %s "$chunk"; sleep 0.3; printf %s "$chunk") |
    curl -s -o "$work/body" -w '%{http_code}' -X POST -H 'Content-Type: text/plain' \
        -H 'Transfer-Encoding: chunked' -T - "$base/errbody/index.txt") || true
if [ "$got" = 403 ] && grep -q 'the error page' "$work/body"; then
    pass "a request body rejected part way gets its error_page"
else fail "a request body rejected part way gets its error_page" "status $got, body $(head -c 60 "$work/body")"; fi

# The response body limit is crossed in the middle of the body: the
# response, which is held, is replaced by the status of the limit, and
# none of the body reaches the client.
got=$(curl -s -o "$work/body" -w '%{http_code}' "$base/bigresp/big.txt") || true
if [ "$got" -ge 400 ] && ! grep -q bbbbbbbb "$work/body" \
    && grep -q 'Response body limit is marked to reject' "$work/logs/error.log"; then
    pass "a response body over SecResponseBodyLimit is not sent on"
else fail "a response body over SecResponseBodyLimit is not sent on" "status $got, $(wc -c < "$work/body") bytes"; fi

# An invalid chunked body, after a valid chunk: nginx ends the request with
# 400 while ModSecurity waits for the body (pause 0.5), or before it does
# (pause 0). The error page is served, and the request ends.
for pause in 0.5 0; do
    got=$(bash -c '
        exec 3<>"/dev/tcp/127.0.0.1/$1" || exit 1
        printf "POST /badbody/index.txt HTTP/1.1\r\nHost: x\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n" >&3
        sleep "$2"
        printf "zz-not-a-chunk-size\r\n\r\n" >&3
        timeout 3 cat <&3 | tr -d "\r" | tr "\n" " "' sh "$PORT" "$pause") || true
    case "$got" in
    "HTTP/1.1 400 "*"the error page"*) pass "an unreadable request body gets its error_page (pause $pause)" ;;
    *) fail "an unreadable request body gets its error_page (pause $pause)" "got '$(printf %s "$got" | head -c 80)'" ;;
    esac
done

# QUERY (draft-ietf-httpbis-safe-method-w-body): nginx takes the method,
# ModSecurity sees it and inspects the body.
check "a QUERY request no rule matches is served" 200 -X QUERY -H 'Content-Type: application/json' \
    --data-binary '{"q":"hello"}' "$base/query/index.txt"
check "the body of a QUERY request is inspected" 403 -X QUERY -H 'Content-Type: application/json' \
    --data-binary '{"q":"a smoke-query-secret"}' "$base/query/index.txt"

# modsecurity_tx_var: TX:ssl_ja4 from X-Ja4 (/txvar/), TX:tenant from
# X-Tenant (the server's, which /txvar/ replaces and /txvar-inherit/ keeps).
check "a tx var no rule matches is served" 200 -H 'X-Ja4: good-fingerprint' "$base/txvar/index.txt"
check "phase 1 sees a tx var, the key in any case" 403 -H 'X-Ja4: bad-fingerprint' "$base/txvar/index.txt"
check "phase 2 sees a tx var" 403 -H 'X-Ja4: phase-2-fingerprint' "$base/txvar/index.txt"
check "a rule on a tx var alone sees it" 403 -H 'X-Ja4: lone-fingerprint' "$base/txvar/index.txt"
check "an empty tx var is unset" 409 -H 'X-Expect-Unset: 1' "$base/txvar/index.txt"
check "a set tx var is set" 200 -H 'X-Expect-Unset: 1' -H 'X-Ja4: something' "$base/txvar/index.txt"
check "a location's tx vars replace the inherited ones" 200 -H 'X-Tenant: blocked-tenant' "$base/txvar/index.txt"
check "a location without tx vars inherits them" 403 -H 'X-Tenant: blocked-tenant' "$base/txvar-inherit/index.txt"

# modsecurity_transaction_id: the id is nginx's value, without the NUL
# byte that ends the C string the C module makes of it.
check "a request with modsecurity_transaction_id is served" 200 "$base/txid/index.txt"
if grep -qE 'id "1020".*unique_id "smoke-txid-[0-9a-f]{32}"' "$work/logs/error.log"; then
    pass "the transaction id is nginx's value"
else
    fail "the transaction id is nginx's value" "$(grep -oE 'unique_id "smoke-txid-[^]]*' "$work/logs/error.log" | head -1)"
fi

# The variables, from the access log of each request (X-Case names it).
check "variables: a request no rule matches" 200 -H 'X-Case: clean' "$base/static/plain.txt"
check "variables: a deny" 403 -H 'X-Case: deny' "$base/deny"
check "variables: a deny with nolog" 403 -H 'X-Case: quiet' "$base/quiet"
check "variables: a redirect" 302 -H 'X-Case: redirect' "$base/redirect"
check "variables: a rule that logs and passes" 200 -H 'X-Case: logged' "$base/txid/index.txt"
check "variables: a deny with an error_page" 403 -H 'X-Case: errpage' "$base/vars-errpage/index.txt"
check "variables: modsecurity off" 200 -H 'X-Case: off' "$base/vars-off/index.txt"
check "variables: rules that match twice and once" 200 -H 'X-Case: MULTI' "$base/static/plain.txt"
check "variables: in a modsecurity_tx_var" 200 -H 'X-Case: txvar' "$base/vars-txvar/index.txt"
check "variables: a deny with status 200" 403 -H 'X-Case: deny200' "$base/static/plain.txt"
check "variables: a redirect that is refused" 500 -H 'X-Case: crlf' "$base/static/plain.txt?next=a%0d%0aX-Smoke-Injected:%201"
check "variables: a request body over the limit" 403 -H 'X-Case: bodylimit' \
    --data-binary "$(head -c 2000 /dev/zero | tr '\0' a)" "$base/upload/index.txt"
# The access log line of a request is written after its response.
vars_line() {
    for _ in $(seq 1 20); do
        line=$(grep "^$1 " "$work/logs/vars.log" || true)
        [ -n "$line" ] && break
        sleep 0.1
    done
    if [ "$line" = "$1 $2" ]; then pass "variables: $1"; else fail "variables: $1" "got '$line', expected '$1 $2'"; fi
}
vars_line clean 'intervention=0 deny=0 rules=- tags=- tx=-'
vars_line deny 'intervention=1 deny=1 rules=1001 tags=deny-tag tx=-'
vars_line quiet 'intervention=1 deny=1 rules=- tags=- tx=-'
vars_line redirect 'intervention=1 deny=0 rules=1002 tags=- tx=-'
vars_line logged 'intervention=0 deny=0 rules=1020 tags=- tx=-'
vars_line errpage 'intervention=1 deny=1 rules=1021 tags=- tx=9'
vars_line off 'intervention=0 deny=0 rules=- tags=- tx=-'
vars_line MULTI 'intervention=0 deny=0 rules=1022,1023 tags=shared,case-MULTI,second tx=2'
vars_line txvar 'intervention=0 deny=0 rules=- tags=- tx=-'
vars_line bodylimit 'intervention=1 deny=1 rules=- tags=- tx=-'
# The variables say what was done with the request: a redirect that
# could not be sent ended it with an error. (It was deny=0, for the
# action of the rule.)
vars_line deny200 'intervention=1 deny=1 rules=1025 tags=- tx=-'
vars_line crlf 'intervention=1 deny=1 rules=1102 tags=- tx=-'

# WebSocket, through a proxied echo backend (test/nginx/websocket.py).
# ModSecurity inspects the handshake, a GET request, and its 101 response;
# after the upgrade nginx relays the bytes of the messages between the two
# connections, past the filters, so no phase sees them.
if command -v python3 > /dev/null; then
    python3 "$here/websocket.py" server "$WS_PORT" "$work/logs/ws-backend.log" &
    ws_pid=$!
    : > "$work/logs/ws-backend.log"
    for _ in $(seq 1 50); do
        bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"' sh "$WS_PORT" 2> /dev/null && break
        sleep 0.1
    done
    # ws_check <name> <expected output> <client args...>: the status of the
    # handshake and the echo of each message, on one line.
    ws_check() {
        name=$1 want=$2
        shift 2
        got=$(python3 "$here/websocket.py" client "$PORT" "$@" 2>&1 | tr '\n' ' ') || true
        got=${got% }
        if [ "$got" = "$want" ]; then pass "$name"; else fail "$name" "got '$got', expected '$want'"; fi
    }
    ws_check "WebSocket: a handshake no rule matches is upgraded and messages go both ways" \
        '101 echo hello echo world' -H 'X-Case: ws' /ws/echo hello world
    ws_check "WebSocket: phase 1 denies a handshake" 403 -H 'X-Case: ws-deny' '/ws/echo?ws=smoke-ws-attack' hello
    ws_check "WebSocket: phase 2 denies a handshake" 403 -H 'X-Case: ws-proto' \
        -H 'Sec-WebSocket-Protocol: smoke-ws-proto' /ws/echo hello
    ws_check "WebSocket: phase 3 sees the 101 response and its Upgrade and Connection" 403 \
        -H 'X-Case: ws-101' /ws/101 hello
    # The backend has seen the handshakes nginx let through: a phase 3 deny
    # comes after the backend's answer.
    got=$(cut -d' ' -f1 "$work/logs/ws-backend.log" | tr '\n' ' ')
    if [ "$got" = 'ws ws-101 ' ]; then pass "WebSocket: a handshake denied in phase 1 or 2 does not reach the backend"
    else fail "WebSocket: a handshake denied in phase 1 or 2 does not reach the backend" "the backend got: $got"; fi
    ws_check "WebSocket: the messages are not inspected" '101 echo a smoke-ws-frame' /ws/echo 'a smoke-ws-frame'
    if grep -qE 'id "103[34]"' "$work/logs/error.log"; then
        fail "WebSocket: no rule saw a message" "$(grep -E 'id "103[34]"' "$work/logs/error.log" | head -2)"
    else
        pass "WebSocket: no rule saw a message"
    fi
    vars_line ws 'intervention=0 deny=0 rules=- tags=- tx=-'
    vars_line ws-deny 'intervention=1 deny=1 rules=1030 tags=- tx=-'
    vars_line ws-101 'intervention=1 deny=1 rules=1032 tags=- tx=-'
else
    echo "skipped WebSocket: no python3"
fi

# "satisfy any": the access phase takes a 403 as the vote of one handler,
# and `allow` admits the client here.
check "satisfy any: a request no rule matches is served" 200 "$base/any/index.txt"
check "satisfy any: a deny is applied although allow admits the client" 403 "$base/any/index.txt?smoke=deny"
# And a handler that runs before this module's ends the access phase: the
# rules run in the precontent phase.
if [ -n "${ACCESS_MODULE_SO:-}" ]; then
    check "satisfy any: served when another module admits first" 200 "$base/okfirst/index.txt"
    check "satisfy any: a deny is applied when another module admits first" 403 "$base/okfirst/index.txt?smoke=deny"
else
    echo "skipped the access module loaded after this one: no ACCESS_MODULE_SO (test/nginx/build.sh builds it)"
fi

# A redirect of phase 3 is sent with its Location, and nothing of the
# response it replaces.
got=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' "$base/static/plain.txt?to3") || true
if [ "$got" = "302 http://example.com/target3" ]; then pass "phase 3 redirect"
else fail "phase 3 redirect" "got '$got', expected '302 http://example.com/target3'"; fi
# A redirect whose URL holds a line end of the client's is not sent.
got=$(curl -s -D - -o /dev/null "$base/static/plain.txt?next=a%0d%0aX-Smoke-Injected:%201" | tr -d '\r' | grep -icE '^(location|x-smoke-injected):') || true
status=$(curl -s -o /dev/null -w '%{http_code}' "$base/static/plain.txt?next=a%0d%0aX-Smoke-Injected:%201") || true
if [ "$got $status" = "0 500" ]; then pass "a redirect URL with CR or LF is refused"
else fail "a redirect URL with CR or LF is refused" "status $status, $got Location or injected headers"; fi
got=$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' "$base/static/plain.txt?next=ok") || true
if [ "$got" = "302 $base/landing?next=ok" ]; then pass "a redirect URL made from the request"
else fail "a redirect URL made from the request" "got '$got'"; fi

# A file an SSI page includes, sent with sendfile, is inspected in phase 4.
got=$(curl -s -o "$work/body" -w '%{http_code}' "$base/ssi/include.txt") || true
if grep -q 'smoke-secret-body' "$work/body" 2> /dev/null || [ "$got" != 403 ]; then
    fail "phase 4 sees a file included by SSI and sent with sendfile" "status $got, the client got $(head -c 60 "$work/body")"
else
    pass "phase 4 sees a file included by SSI and sent with sendfile"
fi

# `modsecurity_transaction_id` takes one argument.
# (With a log of its own: the refusal is an [emerg] line.)
sed -e 's|modsecurity_transaction_id "smoke-txid-\$request_id";|modsecurity_transaction_id one two;|' \
    -e 's|logs/error.log|logs/txid-error.log|' "$work/nginx.conf" > "$work/nginx-txid.conf"
if "$NGINX_BIN" -t -e "$work/logs/txid-error.log" -p "$work" -c "$work/nginx-txid.conf" 2>&1 | grep -q 'invalid number of arguments in "modsecurity_transaction_id"'; then
    pass "modsecurity_transaction_id with two arguments is refused"
else
    fail "modsecurity_transaction_id with two arguments is refused" "$("$NGINX_BIN" -t -e "$work/logs/txid-error.log" -p "$work" -c "$work/nginx-txid.conf" 2>&1 | head -2)"
fi

# No request ended with a second response head, which nginx would report
# as the alert "header already sent".
if grep -qE '\[(alert|emerg|crit)\]|exited on signal' "$work/logs/error.log"; then
    fail "nginx error log" "$(grep -E '\[(alert|emerg|crit)\]|exited on signal' "$work/logs/error.log" | head -3)"
else
    pass "no alert and no worker crash in the error log"
fi

[ "$failed" -eq 0 ] && echo "All checks passed." || echo "Some checks failed (logs in $work/logs)."
exit "$failed"
