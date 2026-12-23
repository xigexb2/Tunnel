#!/bin/sh
# The block page (rules/block-page/): the page of a request ModSecurity
# blocked, in HTML and in JSON, with the request's id (which is the
# transaction's unique_id in the audit log) and the client's address
# (behind a proxy too, with nginx's realip module); the page of nginx's own
# errors; and, with the JavaScript challenge snippet included after it, the
# challenge page for a page load and the block page for the other 403s.
#
# It builds nothing. Required environment:
#   NGINX_BIN  an nginx built --with-compat and --with-http_realip_module
#   MODULE_SO  the connector, built against that nginx
# and curl and python3. test/nginx/build.sh builds the first two.
# Optional: WORK_DIR (default target/nginx-block-page), PORT (default 18587,
# and the next one).
set -u
: "${NGINX_BIN:?}" "${MODULE_SO:?}"
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
PORT=${PORT:-18587}
CHALLENGE_PORT=$((PORT + 1))
work=${WORK_DIR:-$root/target/nginx-block-page}

rm -rf "$work"
mkdir -p "$work/logs" "$work/tmp" "$work/html/off"
work=$(cd "$work" && pwd)
cp "$MODULE_SO" "$work/ngx_http_modsecurity_module.so"
printf 'page\n' > "$work/html/index.html"
printf 'off\n' > "$work/html/off/index.html"
# The snippets as they are shipped, with the files where this checkout has
# them.
sed "s|alias /etc/nginx/modsecurity/block-page/|alias $root/rules/block-page/|" \
    "$root/rules/block-page/nginx.conf" > "$work/block-page-nginx.conf"
sed "s|alias /etc/nginx/modsecurity/challenge/challenge.js;|alias $root/rules/challenge/challenge.js;|" \
    "$root/rules/challenge/nginx.conf" > "$work/challenge-nginx.conf"

# The page's own response is inspected too (SecResponseBodyAccess): it
# must come through.
cat > "$work/rules.conf" <<RULES
SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/html application/json
SecTmpDir $work/tmp
SecDataDir $work/tmp
SecAuditEngine RelevantOnly
SecAuditLogParts ABZ
SecAuditLogType Serial
SecAuditLog $work/logs/audit.log
SecRule ARGS:attack "@streq 1" "id:1,phase:1,deny,status:403,log"
SecRule ARGS:attack "@streq 2" "id:2,phase:1,deny,status:400,log"
RULES
cat > "$work/challenge-rules.conf" <<RULES
Include $work/rules.conf
SecChallengeDifficulty 10
Include $root/rules/challenge.conf
RULES

cat > "$work/nginx.conf" <<CONF
load_module $work/ngx_http_modsecurity_module.so;
error_log $work/logs/error.log info;
pid $work/nginx.pid;
events { worker_connections 64; }
http {
    access_log off;
    client_body_temp_path $work/tmp;
    proxy_temp_path $work/tmp;
    fastcgi_temp_path $work/tmp;
    uwsgi_temp_path $work/tmp;
    scgi_temp_path $work/tmp;
    # The client's address from the proxy in front (here, the test).
    set_real_ip_from 127.0.0.1;
    real_ip_header X-Forwarded-For;
    server {
        listen 127.0.0.1:$PORT;
        root $work/html;
        modsecurity on;
        modsecurity_rules_file $work/rules.conf;
        include $work/block-page-nginx.conf;
        location /off/ {
            modsecurity off;
        }
    }
    server {
        listen 127.0.0.1:$CHALLENGE_PORT;
        root $work/html;
        modsecurity on;
        modsecurity_rules_file $work/challenge-rules.conf;
        include $work/block-page-nginx.conf;
        include $work/challenge-nginx.conf;
    }
}
CONF

"$NGINX_BIN" -p "$work" -c "$work/nginx.conf" || { cat "$work/logs/error.log" >&2; exit 2; }
trap '"$NGINX_BIN" -p "$work" -c "$work/nginx.conf" -s quit 2> /dev/null' EXIT
sleep 1

failed=0
ok() { echo "ok   $1"; }
fail() { echo "FAIL $1"; failed=1; }
# get NAME PORT PATH [curl options]: the status in $status, the body in
# $work/body, the headers in $work/headers.
get() {
    name=$1 port=$2 path=$3; shift 3
    status=$(curl -s -o "$work/body" -D "$work/headers" -w '%{http_code}' "$@" "http://127.0.0.1:$port$path")
}
header() { sed -n "s/^$1: *\\([^\r]*\\)\r*$/\\1/Ip" "$work/headers" | head -n 1; }
has() { grep -q -- "$1" "$work/body"; }

# The id of the last transaction in the audit log, which the page must
# show.
last_id() { sed -n 's/^\[[^]]*\] \([^ ]*\) .*/\1/p' "$work/logs/audit.log" | tail -n 1; }

# A request a rule denies, from a browser.
get blocked "$PORT" '/?attack=1' -H 'Accept: text/html'
id=$(last_id)
if [ "$status" = 403 ] && has '<h1>Request blocked</h1>' && has "<dd>$id</dd>" && has '<dd>127.0.0.1</dd>' \
    && [ "$(header Content-Type)" = 'text/html; charset=utf-8' ] && [ "$(header Cache-Control)" = no-store ]; then
    ok "a blocked request gets the page, with its id in the audit log ($id) and its address"
else
    fail "a blocked request: $status $(header Content-Type) $(header Cache-Control) id=$id"; cat "$work/body"
fi

# Behind a proxy: the address the proxy gives (realip).
get proxied "$PORT" '/?attack=1' -H 'Accept: text/html' -H 'X-Forwarded-For: 203.0.113.7'
if [ "$status" = 403 ] && has '<dd>203.0.113.7</dd>'; then
    ok "behind a proxy, the page has the client's address"
else
    fail "behind a proxy: $status"; cat "$work/body"
fi

# An API client gets JSON.
get json "$PORT" '/?attack=2' -H 'Accept: application/json' -H 'X-Forwarded-For: 2001:db8::7'
id=$(last_id)
if [ "$status" = 400 ] && [ "$(header Content-Type)" = application/json ] && python3 -c '
import json, sys
page = json.load(open(sys.argv[1]))
assert page["status"] == 400 and page["error"] == "blocked", page
assert page["reference"] == sys.argv[2] and page["client_address"] == "2001:db8::7", page
assert set(page) == {"status", "error", "reference", "client_address", "time"}, page
' "$work/body" "$id"; then
    ok "an API client gets the page in JSON (400)"
else
    fail "JSON: $status $(header Content-Type)"; cat "$work/body"
fi

# nginx's own errors: the page, without "blocked".
get missing "$PORT" /missing.html
if [ "$status" = 404 ] && has '<h1>Error 404</h1>' && ! has 'blocked'; then
    ok "nginx's own 404 gets the page, not as blocked"
else
    fail "a missing file: $status"; cat "$work/body"
fi
get off "$PORT" /off/missing.html -H 'Accept: application/json'
if [ "$status" = 404 ] && has '"error": "error"'; then
    ok "a 404 where ModSecurity is off gets the page, not as blocked"
else
    fail "a missing file, ModSecurity off: $status"; cat "$work/body"
fi
get pass "$PORT" '/?attack=0'
if [ "$status" = 200 ] && has page; then ok "a request that passes is served"; else fail "a request that passes: $status"; fi
get internal "$PORT" /.modsecurity/blocked.html
if [ "$status" = 404 ] && has '<h1>Error 404</h1>'; then
    ok "the page cannot be asked for"
else
    fail "the page asked for: $status"; cat "$work/body"
fi

# With the challenge: a page load gets the challenge page, the other 403s
# the block page.
get challenge "$CHALLENGE_PORT" / -H 'Accept: text/html' -A 'Mozilla/5.0 (test)'
if [ "$status" = 403 ] && has 'name="msc-challenge" content="1\.' && ! has 'Request blocked'; then
    ok "with the challenge, a page load gets the challenge page"
else
    fail "the challenge page: $status"; cat "$work/body"
fi
get challenge-api "$CHALLENGE_PORT" /api -H 'Accept: application/json' -A 'Mozilla/5.0 (test)'
if [ "$status" = 403 ] && has '"error": "blocked"'; then
    ok "with the challenge, a request it denies gets the block page"
else
    fail "a request the challenge denies: $status"; cat "$work/body"
fi
get challenge-rule "$CHALLENGE_PORT" '/?attack=1' -H 'Accept: text/html' -A 'Mozilla/5.0 (test)'
if [ "$status" = 403 ] && has '<h1>Request blocked</h1>'; then
    ok "with the challenge, a request a rule denies gets the block page"
else
    fail "a request a rule denies, with the challenge: $status"; cat "$work/body"
fi

if grep -a -E '\[(alert|emerg|crit)\]' "$work/logs/error.log"; then
    fail "nginx logged an alert"
fi
[ $failed = 0 ] && echo "All checks passed."
exit $failed
