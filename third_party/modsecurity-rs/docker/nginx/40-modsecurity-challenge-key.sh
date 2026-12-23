#!/bin/sh
# Makes the key of the JavaScript challenge (SecChallengeKey,
# docs/challenge.md) at the first start, unless one is there (mounted, or
# made before). Run by the image's /docker-entrypoint.sh.
key=/etc/nginx/modsecurity/challenge.key
[ -e "$key" ] && exit 0
if (umask 077 && od -An -tx1 -N32 /dev/urandom | tr -d ' \n' > "$key"); then
    echo "$0: made $key"
else
    rm -f "$key"
    echo "$0: could not make $key; mount one (openssl rand -hex 32)" >&2
fi
