#!/bin/sh
# Refreshes crawlers.data, the networks of the search engines' crawlers that
# rules/challenge.conf lets through without a challenge, from the lists
# Google, Microsoft and Apple publish.
#
#   rules/challenge/update.sh [DIR]
#
# DIR is where crawlers.data is (default: the directory of this script).
# The file is replaced only when every download succeeded, so a failure
# keeps the old one and the script exits with 1. Reload nginx afterwards.
# Run it once a day or a week (cron); the networks change slowly. Needs
# curl and jq (both in the nginx image).
set -u
dir=${1:-$(dirname "$0")}
tmp=$(mktemp "$dir/.crawlers.data.XXXXXX")
trap 'rm -f "$tmp"' EXIT

# crawler NAME URL: the networks of one list,
# {"prefixes": [{"ipv4Prefix": ...} | {"ipv6Prefix": ...}]}, after a
# comment with its name; fails when there are none.
crawler() {
    networks=$(curl -fsSL --retry 2 --max-time 60 "$2" |
        jq -r '.prefixes[] | .ipv4Prefix // .ipv6Prefix // empty' | sort -u)
    if [ -z "$networks" ]; then
        echo "update.sh: no networks from $2" >&2
        return 1
    fi
    printf '# %s\n%s\n' "$1" "$networks"
}

{
    echo "# The networks of the search engines' crawlers: a request from one of them is"
    echo "# not challenged (rules/challenge.conf, 200302). Written by update.sh from"
    echo "# the lists Google, Microsoft and Apple publish; do not edit by hand."
    crawler googlebot https://developers.google.com/static/search/apis/ipranges/googlebot.json &&
        crawler bingbot https://www.bing.com/toolbox/bingbot.json &&
        crawler applebot https://search.developer.apple.com/applebot.json
} > "$tmp" || {
    echo "update.sh: crawlers.data not updated" >&2
    exit 1
}
chmod 644 "$tmp"
mv "$tmp" "$dir/crawlers.data"
echo "crawlers.data: $(grep -vc '^#' "$dir/crawlers.data") networks"
