#!/bin/sh
# The JavaScript challenge (rules/challenge.conf, rules/challenge/nginx.conf,
# docs/challenge.md) through nginx with four workers and no SecChallengeKey:
# the page and its script, what passes without a solved challenge, and that
# a solved one passes in every worker (they share the key nginx made when
# it loaded the rules), before and after a reload, and for its client only.
#
# It builds nothing. Required environment:
#   NGINX_BIN  an nginx built --with-compat
#   MODULE_SO  the connector, built against that nginx
# and python3. test/nginx/build.sh builds the first two.
# Optional: WORK_DIR (default target/nginx-challenge), PORT (default 18561).
set -u
: "${NGINX_BIN:?}" "${MODULE_SO:?}"
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
PORT=${PORT:-18561}
work=${WORK_DIR:-$root/target/nginx-challenge}

rm -rf "$work"
mkdir -p "$work/logs" "$work/tmp" "$work/html"
work=$(cd "$work" && pwd)
cp "$MODULE_SO" "$work/ngx_http_modsecurity_module.so"
printf 'page\n' > "$work/html/index.html"
printf 'User-agent: *\n' > "$work/html/robots.txt"
# The server side of the challenge as it is shipped, with the script where
# this checkout has it.
sed "s|alias /etc/nginx/modsecurity/challenge/challenge.js;|alias $root/rules/challenge/challenge.js;|" \
    "$root/rules/challenge/nginx.conf" > "$work/challenge-nginx.conf"

cat > "$work/rules.conf" <<RULES
SecRuleEngine On
SecTmpDir $work/tmp
SecDataDir $work/tmp
# Little work: the test solves it in Python.
SecChallengeDifficulty 10
Include $root/rules/challenge.conf
RULES

cat > "$work/nginx.conf" <<CONF
load_module $work/ngx_http_modsecurity_module.so;
worker_processes 4;
error_log $work/logs/error.log info;
pid $work/nginx.pid;
events { worker_connections 256; }
http {
    access_log off;
    client_body_temp_path $work/tmp;
    proxy_temp_path $work/tmp;
    fastcgi_temp_path $work/tmp;
    uwsgi_temp_path $work/tmp;
    scgi_temp_path $work/tmp;
    server {
        # reuseport: the kernel spreads the connections over the workers.
        listen 127.0.0.1:$PORT reuseport;
        root $work/html;
        modsecurity on;
        modsecurity_rules_file $work/rules.conf;
        include $work/challenge-nginx.conf;
        # The worker that answered.
        add_header X-Worker \$pid always;
    }
}
CONF

"$NGINX_BIN" -p "$work" -c "$work/nginx.conf" || { cat "$work/logs/error.log" >&2; exit 2; }
trap '"$NGINX_BIN" -p "$work" -c "$work/nginx.conf" -s quit 2> /dev/null' EXIT
sleep 1

python3 "$here/challenge.py" "$PORT" "$NGINX_BIN" "$work"
status=$?
if grep -a -E '\[(alert|emerg|crit)\]' "$work/logs/error.log"; then
    echo "FAILED: nginx logged an alert"
    status=1
fi
exit $status
