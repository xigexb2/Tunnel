#!/bin/sh
# Checks an image built from docker/nginx/Dockerfile: nginx starts with
# ModSecurity on (the image's base configuration and a rule of the test),
# serves a request, and denies one the rule matches; over HTTP/2, phase 3
# sees the response headers nginx sends (no Connection); in a location that
# encrypts parts of the JSON audit log (with the test keys of the
# repository), the entry hides the request's query string, and
# modsec-audit-decrypt and jq in the image give it back; over TLS, nginx
# gives the JA3, JA4 and HTTP/2 fingerprints of the client
# with ModSecurity on; with an OpenAPI document
# and the image's rules for it, a request the document does not allow is
# denied, and a location with its own document uses it; with the image's
# challenge rules and nginx snippet, a page load gets the challenge page, a
# solved challenge (solved here with python3) gets the page, and other
# denials stay plain 403s; with the image's block page, a denied request
# gets it, in HTML or JSON, with the id of its audit log entry and the
# client's address; nginx and nginx-debug load every module of the image.
#
#   docker/nginx/smoke-test.sh IMAGE
set -eu
image=$1
keys=$(cd "$(dirname "$0")/../../crates/modsecurity/tests/data/audit-log-encryption" && pwd)
conf=$(mktemp -d)
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -keyout "$conf/key.pem" -out "$conf/cert.pem" 2> /dev/null
cat > "$conf/default.conf" <<'NGX'
server {
    listen 80;
    http2 on;
    modsecurity on;
    # The image's base configuration, then the rule engine On: in one
    # load, the later setting counts (across two directives, the first one
    # set would).
    modsecurity_rules '
        Include /etc/nginx/modsecurity/modsecurity.conf
        SecRuleEngine On
        SecAuditLogFormat JSON
        SecRule ARGS:attack "@streq 1" "id:1,phase:1,deny,status:403,log"
        SecRule REQUEST_URI "@beginsWith /h2/" "id:2,phase:3,deny,status:403,chain"
            SecRule &RESPONSE_HEADERS:Connection "@eq 0"
    ';
    location / {
        root /usr/share/nginx/html;
    }
    location /h2/ {
        alias /usr/share/nginx/html/;
    }
    location /encrypted/ {
        modsecurity_rules '
            SecAuditLogEncryptionKey /keys/x25519-public.pem
            SecAuditLogEncryptedParts BH
        ';
    }
}
server {
    listen 443 ssl;
    http2 on;
    ssl_certificate /tls/cert.pem;
    ssl_certificate_key /tls/key.pem;
    modsecurity on;
    modsecurity_rules '
        SecRuleEngine On
        SecRule ARGS:attack "@streq 1" "id:1,phase:1,deny,status:403,log"
    ';
    location / {
        root /usr/share/nginx/html;
    }
    # (return answers before ModSecurity runs)
    location = /fp {
        default_type text/plain;
        return 200 "ja3=$http_ssl_ja3_hash ja4=$http_ssl_ja4 h2=$http2_fingerprint\n";
    }
}
# The image's rules for SecOpenApiSpec, with the document of the engine's
# tests for the server, and a document of its own for /v2/. A request for a
# path the server's document does not have is let through
# (tx.openapi_block_unmatched=0), so that / serves the static page.
server {
    listen 8080;
    modsecurity on;
    modsecurity_rules '
        Include /etc/nginx/modsecurity/modsecurity.conf
        SecRuleEngine On
        SecOpenApiSpec /conf/pets.yaml
        SecAction "id:1000,phase:1,pass,nolog,setvar:tx.openapi_block_unmatched=0"
        Include /etc/nginx/modsecurity/openapi.conf
    ';
    location / {
        root /usr/share/nginx/html;
    }
    location /v2/ {
        modsecurity_rules 'SecOpenApiSpec /conf/v2.yaml';
        alias /usr/share/nginx/html/;
    }
}
# The image's challenge: its rules, after a rule that stands for the CRS,
# and its nginx snippet (the key is the one the image made at start).
server {
    listen 8081;
    modsecurity on;
    modsecurity_rules '
        Include /etc/nginx/modsecurity/modsecurity.conf
        SecRuleEngine On
        SecChallengeKey /etc/nginx/modsecurity/challenge.key
        SecChallengeDifficulty 12
        SecRule ARGS:attack "@streq 1" "id:1,phase:1,deny,status:403,log"
        Include /etc/nginx/modsecurity/challenge.conf
    ';
    include /etc/nginx/modsecurity/challenge/nginx.conf;
    location / {
        root /usr/share/nginx/html;
    }
}
# The image's block page.
server {
    listen 8082;
    modsecurity on;
    modsecurity_rules '
        Include /etc/nginx/modsecurity/modsecurity.conf
        SecRuleEngine On
        SecRule ARGS:attack "@streq 1" "id:1,phase:1,deny,status:403,log"
    ';
    include /etc/nginx/modsecurity/block-page/nginx.conf;
    location / {
        root /usr/share/nginx/html;
    }
}
NGX
cp "$(dirname "$0")/../../test/test-cases/data/openapi-pets.yaml" "$conf/pets.yaml"
cat > "$conf/v2.yaml" <<'YAML'
openapi: 3.0.3
info: { title: v2, version: "2" }
paths:
  /v2/index.html:
    get:
      parameters:
        - { name: n, in: query, schema: { type: integer } }
      responses: { "200": { description: The page } }
YAML
cid=$(docker run -d -p 127.0.0.1::80 -p 127.0.0.1::443 -p 127.0.0.1::8080 -p 127.0.0.1::8081 -p 127.0.0.1::8082 \
    -v "$conf/default.conf:/etc/nginx/conf.d/default.conf:ro" \
    -v "$conf:/tls:ro" -v "$conf:/conf:ro" -v "$keys:/keys:ro" "$image")
trap 'docker rm -f "$cid" > /dev/null; rm -rf "$conf"' EXIT
port=$(docker port "$cid" 80 | head -n 1 | sed 's/.*://')
api_port=$(docker port "$cid" 8080 | head -n 1 | sed 's/.*://')
tls_port=$(docker port "$cid" 443 | head -n 1 | sed 's/.*://')
challenge_port=$(docker port "$cid" 8081 | head -n 1 | sed 's/.*://')
block_port=$(docker port "$cid" 8082 | head -n 1 | sed 's/.*://')

ready=no
for _ in $(seq 30); do
    if curl -fs -o /dev/null "http://127.0.0.1:$port/"; then ready=yes; break; fi
    sleep 1
done
if [ "$ready" != yes ]; then
    echo "nginx did not answer"; docker logs "$cid"; exit 1
fi

# check PATH STATUS [CURL OPTIONS...], on port $at (80 by default)
check() {
    path=$1 want=$2
    shift 2
    got=$(curl -s -o /dev/null -w '%{http_code}' "$@" "http://127.0.0.1:${at:-$port}$path")
    if [ "$got" != "$want" ]; then
        echo "FAIL $path $*: $got, expected $want"; docker logs "$cid"; exit 1
    fi
    echo "ok   $path $*: $got"
}
check / 200
check '/?attack=1' 403
check '/?attack=2' 200
# nginx writes a Connection header in an HTTP/1.1 response and none in an
# HTTP/2 one; phase 3 sees the headers of the protocol of the response.
check /h2/index.html 200
check /h2/index.html 403 --http2-prior-knowledge
if ! docker logs "$cid" 2>&1 | grep -q 'ModSecurity: Access denied with code 403'; then
    echo "FAIL the denial is not in the error log"; docker logs "$cid"; exit 1
fi
echo "ok   the denial is in the error log"

# The encrypted entry: the query string is only in the sealed entry.
check '/encrypted/?attack=1&token=secret-token' 403
decrypted=
for _ in $(seq 10); do
    decrypted=$(docker exec "$cid" sh -c 'modsec-audit-decrypt -k /keys/x25519-private.pem /var/log/modsec_audit.log \
        | jq -r "select(.transaction.request.uri | startswith(\"/encrypted/\")) | .transaction.request.uri"') || true
    [ -z "$decrypted" ] || break
    sleep 1
done
if docker exec "$cid" grep -q secret-token /var/log/modsec_audit.log; then
    echo "FAIL the audit log has the encrypted query string in clear"; docker exec "$cid" cat /var/log/modsec_audit.log; exit 1
fi
if ! docker exec "$cid" grep -q '"encrypted":{' /var/log/modsec_audit.log; then
    echo "FAIL no encrypted entry in the audit log"; docker exec "$cid" cat /var/log/modsec_audit.log; exit 1
fi
echo "ok   the audit log entry is encrypted"
if [ "$decrypted" != '/encrypted/?attack=1&token=secret-token' ]; then
    echo "FAIL modsec-audit-decrypt | jq gave '$decrypted'"; docker exec "$cid" cat /var/log/modsec_audit.log; exit 1
fi
echo "ok   modsec-audit-decrypt and jq read it: $decrypted"

# OpenAPI: the server's document, and the one of /v2/.
at=$api_port
check / 200
# (conforming: let through, and nginx has no such file)
check '/pets?limit=5' 404 -H 'X-Api-Key: k'
check '/pets?limit=many' 400 -H 'X-Api-Key: k'
check '/pets?limit=5' 400
check /pets/rex 400
check /pets 415 -H 'Content-Type: text/plain' --data-raw 'name=Rex'
check /pets 400 -H 'Content-Type: application/json' --data-raw '{"age": 1}'
check '/v2/index.html?n=5' 200
check '/v2/index.html?n=five' 400
at=
if ! docker logs "$cid" 2>&1 | grep -q 'OPENAPI_VIOLATIONS:query:n=invalid_type:expected:integer'; then
    echo "FAIL the OpenAPI violation is not in the error log"; docker logs "$cid"; exit 1
fi
echo "ok   the OpenAPI violation is in the error log"

# The challenge.
if ! docker logs "$cid" 2>&1 | grep -q 'made /etc/nginx/modsecurity/challenge.key'; then
    echo "FAIL the image made no challenge key"; docker logs "$cid"; exit 1
fi
echo "ok   the image made a challenge key"
at=$challenge_port
check / 403
check /.msc/challenge.js 200
page=$(curl -s -H 'Accept: text/html' "http://127.0.0.1:$at/")
token=$(echo "$page" | sed -n 's/.*<meta name="msc-challenge" content="\(1\.[0-9]*\.12\.[A-Za-z0-9_-]*\)">.*/\1/p')
if [ -z "$token" ]; then
    echo "FAIL a page load got no challenge page: $page"; docker logs "$cid"; exit 1
fi
echo "ok   a page load gets the challenge page: $token"
if curl -s "http://127.0.0.1:$at/" | grep -q msc-challenge; then
    echo "FAIL curl got the challenge page"; exit 1
fi
echo "ok   other requests get a plain 403"
# What challenge.js does: the first nonce whose SHA-256 starts with 12 zero bits.
pass=$(python3 -c '
import hashlib, sys
token = sys.argv[1]
n = 0
while int.from_bytes(hashlib.sha256(f"{token}.{n}".encode()).digest()[:2], "big") >> 4:
    n += 1
print(f"{token}.{n}")' "$token")
check / 200 -H 'Accept: text/html' -b "msc_pass=$pass"
check /index.html 200 -b "msc_pass=$pass"
check / 403 -H 'Accept: text/html' -b "msc_pass=$pass" -A 'another browser'
if [ "$(curl -s -b "msc_pass=$pass" "http://127.0.0.1:$at/?attack=1" | grep -c msc-challenge)" != 0 ]; then
    echo "FAIL a denial by another rule got the challenge page"; exit 1
fi
check '/?attack=1' 403 -b "msc_pass=$pass"
echo "ok   a denial by another rule is a plain 403"
at=

# The block page: the reference on it is the request's id in the audit log.
page=$(curl -s -H 'Accept: text/html' "http://127.0.0.1:$block_port/?attack=1")
reference=$(echo "$page" | sed -n 's|^<dt>Reference</dt><dd>\([0-9a-f]\{32\}\)</dd>$|\1|p')
address=$(echo "$page" | sed -n 's|^<dt>Your address</dt><dd>\([0-9.]*\)</dd>$|\1|p')
if ! echo "$page" | grep -q '<h1>Request blocked</h1>' || [ -z "$reference" ] || [ -z "$address" ]; then
    echo "FAIL the block page: $page"; docker logs "$cid"; exit 1
fi
found=no
for _ in $(seq 10); do
    if docker exec "$cid" grep -q "$reference" /var/log/modsec_audit.log; then found=yes; break; fi
    sleep 1
done
if [ "$found" != yes ]; then
    echo "FAIL the reference $reference is not in the audit log"; docker exec "$cid" cat /var/log/modsec_audit.log; exit 1
fi
echo "ok   a denied request gets the block page, with the id of its audit log entry ($reference) and the address $address"
json=$(curl -s -H 'Accept: application/json' "http://127.0.0.1:$block_port/?attack=1")
if ! echo "$json" | python3 -c '
import json, re, sys
page = json.load(sys.stdin)
assert page["status"] == 403 and page["error"] == "blocked" and re.fullmatch("[0-9a-f]{32}", page["reference"]), page'; then
    echo "FAIL the block page in JSON: $json"; exit 1
fi
echo "ok   an API client gets it in JSON"
if ! curl -s "http://127.0.0.1:$block_port/missing" | grep -q '<h1>Error 404</h1>'; then
    echo "FAIL nginx's own 404 did not get the page"; exit 1
fi
echo "ok   nginx's own 404 gets the page, not as blocked"

# The fingerprints, over TLS and HTTP/2, in a server with ModSecurity on.
fp=$(curl -sk --http2 "https://127.0.0.1:$tls_port/fp")
if ! echo "$fp" | grep -Eq '^ja3=[0-9a-f]{32} ja4=t1[23][di][0-9]{4}[a-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12} h2=[^ ]+$'; then
    echo "FAIL the fingerprints: '$fp'"; docker logs "$cid"; exit 1
fi
echo "ok   the fingerprints: $fp"
got=$(curl -sk -o /dev/null -w '%{http_code}' --http2 "https://127.0.0.1:$tls_port/?attack=1")
if [ "$got" != 403 ]; then
    echo "FAIL https /?attack=1: $got, expected 403"; docker logs "$cid"; exit 1
fi
echo "ok   https /?attack=1: 403"

# Every module of the image loads into the nginx it is for.
docker run --rm "$image" sh -ec '
    for bin in nginx nginx-debug; do
        conf=/tmp/$bin.conf; : > "$conf"
        # nginx-debug: the -debug modules, and the modules of this repository
        # (one file for both).
        for m in /usr/lib/nginx/modules/*.so; do
            case $m in
                *-debug.so) for_bin=nginx-debug ;;
                */ngx_http_modsecurity_module.so | */ngx_ssl_fingerprint_module.so) for_bin=$bin ;;
                *) for_bin=nginx ;;
            esac
            [ "$for_bin" != "$bin" ] || echo "load_module $m;" >> "$conf"
        done
        printf "events {}\nhttp {}\n" >> "$conf"
        $bin -t -c "$conf" 2> /tmp/out || { cat /tmp/out; exit 1; }
        echo "ok   $bin loads $(grep -c load_module "$conf") modules"
    done'
