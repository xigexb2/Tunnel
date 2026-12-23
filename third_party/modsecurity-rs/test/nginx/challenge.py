#!/usr/bin/env python3
"""The client of test/nginx/challenge.sh: challenge.py PORT NGINX_BIN WORK_DIR."""
import hashlib
import http.client
import re
import subprocess
import sys
import time

PORT, NGINX_BIN, WORK = int(sys.argv[1]), sys.argv[2], sys.argv[3]
BROWSER = "Mozilla/5.0 (test)"
failed = 0


def check(name, ok, detail=""):
    global failed
    if ok:
        print(f"ok   {name}")
    else:
        failed += 1
        print(f"FAIL {name}: {detail}")


def request(path="/", method="GET", cookie=None, user_agent=BROWSER, accept="text/html"):
    """One request on a connection of its own: (status, headers, body)."""
    connection = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    headers = {"User-Agent": user_agent, "Accept": accept}
    if cookie:
        headers["Cookie"] = "msc_pass=" + cookie
    connection.request(method, path, headers=headers)
    response = connection.getresponse()
    body = response.read().decode("utf-8", "replace")
    connection.close()
    return response.status, response, body


def solve(token):
    """The token with a nonce that gives its SHA-256 the zero bits it asks for."""
    difficulty = int(token.split(".")[2])
    nonce = 0
    while True:
        value = f"{token}.{nonce}"
        digest = int.from_bytes(hashlib.sha256(value.encode()).digest(), "big")
        if digest >> (256 - difficulty) == 0:
            return value
        nonce += 1


def passes(cookie, count=120, **kwargs):
    """How many of `count` requests with `cookie` are let through, and by how many workers."""
    let_through, workers = 0, set()
    for _ in range(count):
        status, response, _ = request(cookie=cookie, **kwargs)
        workers.add(response.getheader("X-Worker"))
        let_through += status == 200
    return let_through, len(workers)


# Without a solved challenge.
status, response, body = request()
token = re.search(r'<meta name="msc-challenge" content="([^"]+)">', body)
check("a page load without a cookie gets the challenge page", status == 403 and token, f"{status} {body[:80]!r}")
check("the page is not cached", response.getheader("Cache-Control") == "no-store", response.getheader("Cache-Control"))
status, _, body = request("/.msc/challenge.js", accept="*/*")
check("the script of the page is served", status == 200 and "msc_pass" in body, f"{status}")
status, _, body = request(accept="application/json")
check("another request without a cookie is denied, without the page", status == 403 and "msc-challenge" not in body, f"{status}")
status, _, body = request(method="POST")
check("a POST without a cookie is denied, without the page", status == 403 and "msc-challenge" not in body, f"{status}")
status, _, _ = request("/robots.txt", accept="*/*")
check("robots.txt needs no challenge", status == 200, f"{status}")
if not token:
    sys.exit(1)

# With one.
solved = solve(token.group(1))
let_through, workers = passes(solved)
check("the workers answer in turn", workers > 1, f"{workers} worker(s) answered")
check("a solved challenge passes in every worker", let_through == 120, f"{let_through} of 120")
status, _, _ = request(cookie=solved, accept="application/json")
check("a solved challenge passes another request", status == 200, f"{status}")
# (405: the static file of the test takes no POST.)
status, _, _ = request(cookie=solved, method="POST")
check("a solved challenge passes a POST", status == 405, f"{status}")
status, _, _ = request(cookie=solved, user_agent="curl/8")
check("a solved challenge of another browser is refused", status == 403, f"{status}")
status, _, _ = request(cookie=token.group(1) + ".0")
check("a token without the work is refused", status == 403, f"{status}")
status, _, _ = request(cookie=solved[:-1] + ("1" if solved[-1] != "1" else "2") + "x")
check("a changed value is refused", status == 403, f"{status}")

# The key lasts across a reload (new workers of the same nginx).
subprocess.run([NGINX_BIN, "-p", WORK, "-c", WORK + "/nginx.conf", "-s", "reload"], check=True)
time.sleep(2)
let_through, workers = passes(solved)
check("a solved challenge passes after a reload", let_through == 120 and workers > 1, f"{let_through} of 120, {workers} worker(s)")

print(f"{'FAILED' if failed else 'passed'}: {failed} failed")
sys.exit(1 if failed else 0)
