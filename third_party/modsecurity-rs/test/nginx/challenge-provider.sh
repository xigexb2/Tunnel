#!/bin/sh
# A challenge provider in place of the proof of work
# (modsecurity_challenge_provider, modsecurity_challenge_verify,
# docs/challenge.md) through nginx, against a siteverify of the test's own
# (challenge-provider.py): the page names the provider, an answer the
# provider vouches for gives the client a pass that the rules let through,
# and every other answer is refused; a provider that does not answer is
# refused or passed as on_error says, without holding the worker; a test
# secret of the provider is warned about, and its verdicts are taken for any
# site and challenge; a rule's level (challenge:pow, challenge:interactive)
# picks the proof of work or the provider, and a plain challenge asks for
# the provider where there is one; and the directive refuses bad arguments.
#
# It builds nothing. Required environment:
#   NGINX_BIN  an nginx built --with-compat --with-threads
#   MODULE_SO  the connector, built against that nginx
# and python3. test/nginx/build.sh builds the first two.
# Optional: WORK_DIR (default target/nginx-challenge-provider), PORT
# (default 18571; the test uses PORT to PORT+4).
set -u
: "${NGINX_BIN:?}" "${MODULE_SO:?}"
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
PORT=${PORT:-18571}
work=${WORK_DIR:-$root/target/nginx-challenge-provider}
verify_port=$((PORT + 3))

rm -rf "$work"
mkdir -p "$work/logs" "$work/tmp" "$work/html"
work=$(cd "$work" && pwd)
cp "$MODULE_SO" "$work/ngx_http_modsecurity_module.so"
printf 'page\n' > "$work/html/index.html"
printf 'User-agent: *\n' > "$work/html/robots.txt"
mkdir -p "$work/html/pow" "$work/html/interactive"
printf 'pow\n' > "$work/html/pow/index.html"
printf 'interactive\n' > "$work/html/interactive/index.html"
printf '  0x4AAAAAAAtestsecret\n\n' > "$work/secret"
printf '1x0000000000000000000000000000000AA\n' > "$work/test-secret"
: > "$work/empty-secret"
sed "s|alias /etc/nginx/modsecurity/challenge/challenge.js;|alias $root/rules/challenge/challenge.js;|" \
    "$root/rules/challenge/nginx.conf" > "$work/challenge-nginx.conf"

cat > "$work/rules.conf" <<RULES
SecRuleEngine On
SecTmpDir $work/tmp
SecDataDir $work/tmp
SecChallengeDifficulty 10
SecChallengeLifetime 900
# A level of their own, instead of challenge.conf's.
SecRule REQUEST_FILENAME "@beginsWith /pow/" \\
    "id:100,phase:1,challenge:pow,nolog,skipAfter:END_CHALLENGE"
SecRule REQUEST_FILENAME "@beginsWith /interactive/" \\
    "id:101,phase:1,challenge:interactive,nolog,skipAfter:END_CHALLENGE"
Include $root/rules/challenge.conf
RULES

# $1: the provider directive(s) of the first server.
write_conf() {
    cat > "$work/nginx.conf" <<CONF
load_module $work/ngx_http_modsecurity_module.so;
worker_processes 1;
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
    modsecurity on;
    modsecurity_rules_file $work/rules.conf;
    server {
        listen 127.0.0.1:$PORT;
        root $work/html;
        $1
        include $work/challenge-nginx.conf;
    }
    server {
        listen 127.0.0.1:$((PORT + 1));
        root $work/html;
        # No name: hCaptcha.
        modsecurity_challenge_provider site_key=10000000-ffff-ffff-ffff-000000000001
            secret=$work/secret verify_url=http://127.0.0.1:$verify_port/siteverify
            timeout=1s on_error=pass;
        include $work/challenge-nginx.conf;
    }
    server {
        listen 127.0.0.1:$((PORT + 2));
        root $work/html;
        include $work/challenge-nginx.conf;
    }
    server {
        listen 127.0.0.1:$((PORT + 4));
        root $work/html;
        modsecurity_challenge_provider turnstile site_key=1x00000000000000000000AA
            secret=$work/test-secret verify_url=http://127.0.0.1:$verify_port/siteverify;
        include $work/challenge-nginx.conf;
    }
}
CONF
}

status=0
# The directive's arguments: nginx -t refuses each of these.
for bad in \
    "modsecurity_challenge_provider captcha site_key=k secret=$work/secret;|unknown provider" \
    "modsecurity_challenge_provider turnstile site_key=k;|site_key= and secret= are needed" \
    "modsecurity_challenge_provider turnstile site_key=k secret=$work/none;|cannot read the secret" \
    "modsecurity_challenge_provider turnstile site_key=k secret=$work/empty-secret;|is empty" \
    "modsecurity_challenge_provider turnstile site_key=k secret=$work/secret timeout=2m;|invalid timeout=2m" \
    "modsecurity_challenge_provider turnstile site_key=k secret=$work/secret on_error=maybe;|invalid on_error=maybe" \
    "modsecurity_challenge_provider turnstile site_key=k secret=$work/secret colour=red;|unknown parameter" \
    "modsecurity_challenge_provider turnstile site_key=k secret=$work/secret key;|is not key=value" \
    "modsecurity_challenge_provider turnstile site_key=k<b> secret=$work/secret;|characters a key does not have" \
    "modsecurity_challenge_provider turnstile site_key=k secret=$work/secret; modsecurity_challenge_provider turnstile site_key=k secret=$work/secret;|is duplicate"
do
    directive=${bad%%|*} expected=${bad#*|}
    write_conf "$directive"
    out=$("$NGINX_BIN" -t -p "$work" -c "$work/nginx.conf" 2>&1)
    if [ $? -ne 0 ] && printf '%s' "$out" | grep -q -- "$expected"; then
        echo "ok   nginx -t refuses: $expected"
    else
        echo "FAIL nginx -t with \"$directive\": $out"
        status=1
    fi
done

# The errors of nginx -t are in the log: the run starts with a new one.
: > "$work/logs/error.log"
write_conf "modsecurity_challenge_provider turnstile site_key=0x4AAAAAAAsitekey secret=$work/secret
            verify_url=http://127.0.0.1:$verify_port/siteverify timeout=1s;"
out=$("$NGINX_BIN" -t -p "$work" -c "$work/nginx.conf" 2>&1)
if printf '%s' "$out" | grep -q 'has a test secret of turnstile'; then
    echo "ok   nginx -t warns of a test secret"
else
    echo "FAIL nginx -t does not warn of the test secret: $out"
    status=1
fi
if [ "$(printf '%s' "$out" | grep -c 'test secret')" -ne 1 ]; then
    echo "FAIL nginx -t warns of a secret that is not a test secret: $out"
    status=1
fi
"$NGINX_BIN" -p "$work" -c "$work/nginx.conf" || { cat "$work/logs/error.log" >&2; exit 2; }
trap '"$NGINX_BIN" -p "$work" -c "$work/nginx.conf" -s quit 2> /dev/null' EXIT
sleep 1

python3 "$here/challenge-provider.py" "$PORT" "$verify_port" "$work" || status=1
if grep -a -E '\[(alert|emerg|crit)\]|panicked|exited on signal' "$work/logs/error.log"; then
    echo "FAIL nginx logged an alert"
    status=1
fi
[ $status -eq 0 ] && echo "All checks passed."
exit $status
