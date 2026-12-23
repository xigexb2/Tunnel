#!/usr/bin/env python3
"""The client of test/nginx/challenge-provider.sh, and the provider's
siteverify: challenge-provider.py PORT VERIFY_PORT WORK_DIR.

The siteverify answers by the widget's answer it is asked about:
  ok.<data>     success, for the host 127.0.0.1, echoing <data>
  otherhost     success, for another host
  refused       no success (invalid-input-response)
  slow.<data>   as ok, after 0.6 s (the provider's timeout is 1 s)
  stall         after 3 s (beyond the timeout)
  error         500
"""
import hashlib
import http.client
import json
import re
import socket
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT, VERIFY_PORT, WORK = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
TURNSTILE, HCAPTCHA, PROOF_OF_WORK, TEST_SECRET = PORT, PORT + 1, PORT + 2, PORT + 4
BROWSER = "Mozilla/5.0 (test)"
failed = 0
asked = []


def check(name, ok, detail=""):
    global failed
    if ok:
        print(f"ok   {name}")
    else:
        failed += 1
        print(f"FAIL {name}: {detail}")


class SiteVerify(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        form = dict(urllib.parse.parse_qsl(body))
        asked.append({"form": form, "headers": {k.lower(): v for k, v in self.headers.items()}, "path": self.path})
        response = form.get("response", "")
        kind, _, data = response.partition(".")
        verdict = {"success": True, "hostname": "127.0.0.1", "error-codes": []}
        if kind == "slow":
            time.sleep(0.6)
        if kind == "stall":
            time.sleep(3)
        if kind == "error":
            self.send_response(500)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if kind == "otherhost":
            verdict["hostname"] = "evil.example"
        if kind == "refused":
            verdict = {"success": False, "error-codes": ["invalid-input-response"]}
        if data:
            verdict["cdata"] = data
        out = json.dumps(verdict).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


server = ThreadingHTTPServer(("127.0.0.1", VERIFY_PORT), SiteVerify)
threading.Thread(target=server.serve_forever, daemon=True).start()


def request(port, path="/", method="GET", cookie=None, user_agent=BROWSER, body=None, headers=None):
    """One request on a connection of its own: (status, response, body)."""
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    all_headers = {"User-Agent": user_agent, "Accept": "text/html"}
    if cookie:
        all_headers["Cookie"] = "msc_pass=" + cookie
    if body is not None:
        all_headers["Content-Type"] = "application/x-www-form-urlencoded"
    all_headers.update(headers or {})
    connection.request(method, path, body=body, headers=all_headers)
    response = connection.getresponse()
    text = response.read().decode("utf-8", "replace")
    connection.close()
    return response.status, response, text


def meta_of(body):
    return dict(re.findall(r'<meta name="(msc-[a-z-]+)" content="([^"]*)">', body))


def page(port, user_agent=BROWSER):
    """The challenge page: its status, token, provider and site key."""
    status, _, body = request(port, user_agent=user_agent)
    meta = meta_of(body)
    return status, meta.get("msc-challenge", ""), meta.get("msc-provider"), meta.get("msc-site-key")


def level(port, path="/", cookie=None):
    """The status of a page load, and the level its page asks for."""
    status, _, body = request(port, path, cookie=cookie)
    return status, meta_of(body).get("msc-level")


def solve(token):
    """The token with the nonce of the proof of work (challenge.js)."""
    bits = int(token.split(".")[2])
    nonce = 0
    while int.from_bytes(hashlib.sha256(f"{token}.{nonce}".encode()).digest()[:4], "big") >> (32 - bits):
        nonce += 1
    return f"{token}.{nonce}"


def post(port, token, response, user_agent=BROWSER, headers=None):
    body = urllib.parse.urlencode({"token": token, "response": response})
    return request(port, "/.msc/verify", "POST", user_agent=user_agent, body=body, headers=headers)


def data(token):
    return token.replace(".", "_")


def error_log():
    with open(f"{WORK}/logs/error.log", encoding="utf-8", errors="replace") as log:
        return log.read()


# The page names the provider of its server.
status, token, provider, site_key = page(TURNSTILE)
check("the page of a server with Turnstile", (status, provider, site_key) == (403, "turnstile", "0x4AAAAAAAsitekey"),
      (status, provider, site_key))
check("its token", re.fullmatch(r"1\.\d+\.10\.[A-Za-z0-9_-]{22}", token) is not None, token)
check("the page of a server with hCaptcha (the provider when none is named)",
      page(HCAPTCHA)[2:] == ("hcaptcha", "10000000-ffff-ffff-ffff-000000000001"), page(HCAPTCHA))
check("the page of a server without a provider", page(PROOF_OF_WORK)[2:] == ("", ""), page(PROOF_OF_WORK))

# An answer the provider vouches for: a pass.
status, response, _ = post(TURNSTILE, token, "ok." + data(token))
cookie = response.getheader("Set-Cookie") or ""
check("a good answer gets 204 and a cookie", status == 204 and cookie.startswith("msc_pass=2."), (status, cookie))
check("the cookie's attributes", "; Path=/; Max-Age=900; SameSite=Lax; HttpOnly" in cookie and "Secure" not in cookie,
      cookie)
check("the answer is not cached", response.getheader("Cache-Control") == "no-store", response.getheader("Cache-Control"))
pass_value = cookie.split(";")[0].split("=", 1)[1] if "=" in cookie else ""
check("the pass lets the page through", request(TURNSTILE, cookie=pass_value)[0] == 200)
check("the pass lets it through on another server with the same key", request(PROOF_OF_WORK, cookie=pass_value)[0] == 200)
check("the pass is for its client only", request(TURNSTILE, cookie=pass_value, user_agent="Other/1.0")[0] == 403)

last = asked[-1] if asked else {"form": {}, "headers": {}, "path": ""}
check("siteverify is posted the secret, the answer and the address",
      last["form"] == {"secret": "0x4AAAAAAAtestsecret", "response": "ok." + data(token), "remoteip": "127.0.0.1"},
      last["form"])
check("as a form, without ModSecurity's headers",
      last["headers"].get("content-type") == "application/x-www-form-urlencoded"
      and not any(h.startswith("modsec-") for h in last["headers"]), last["headers"])
check("at the verify_url", last["path"] == "/siteverify", last["path"])

# Answers that are refused.
for name, response, status_expected, logged in [
    ("the provider refuses it", "refused", 403, "the provider refused the answer: invalid-input-response"),
    ("an answer for another site", "otherhost." + data(token), 403, "the answer is for another site (evil.example)"),
    ("an answer for another challenge", "ok.1_2_3", 403, "the answer is for another challenge"),
    ("a provider that fails", "error", 503, "the challenge provider cannot be asked"),
    ("a provider that does not answer in time", "stall", 503, "the challenge provider cannot be asked"),
]:
    status, response, _ = post(TURNSTILE, token, response)
    check(name, status == status_expected and response.getheader("Set-Cookie") is None, status)
    check(f"{name}: logged", logged in error_log(), logged)

# Refused before the provider is asked.
before = len(asked)
other_token = page(TURNSTILE, user_agent="Other/1.0")[1]
for name, args, status_expected in [
    ("the token of another client", (TURNSTILE, other_token, "ok." + data(other_token)), 403),
    ("a solved token", (TURNSTILE, token + ".1", "ok." + data(token)), 403),
    ("no token", (TURNSTILE, "", "ok"), 400),
    ("an answer that is not a token", (TURNSTILE, token, "<script>"), 400),
]:
    check(name, post(*args)[0] == status_expected, post(*args)[0])
check("posted from another site", post(TURNSTILE, token, "ok." + data(token),
                                        headers={"Sec-Fetch-Site": "cross-site"})[0] == 403)
check("a GET", request(TURNSTILE, "/.msc/verify")[0] == 405)
check("a body that is too long", request(TURNSTILE, "/.msc/verify", "POST", body="token=" + "a" * 9000)[0] == 400)
check("a server without a provider", post(PROOF_OF_WORK, token, "ok")[0] == 404)
check("none of these asked the provider", len(asked) == before, len(asked) - before)

# on_error=pass: a provider that does not answer gives a pass (hCaptcha
# echoes no data).
hcaptcha_token = page(HCAPTCHA)[1]
status, response, _ = post(HCAPTCHA, hcaptcha_token, "stall")
check("on_error=pass: a pass when the provider does not answer",
      status == 204 and (response.getheader("Set-Cookie") or "").startswith("msc_pass=2."), status)
check("hCaptcha: a good answer", post(HCAPTCHA, hcaptcha_token, "ok")[0] == 204)

# A test secret: the provider's verdicts for its test keys are for a site of
# its own and echo no data (Turnstile's: example.com), and are taken as they
# are; a refusal is still one.
test_token = page(TEST_SECRET)[1]
status, response, _ = post(TEST_SECRET, test_token, "otherhost")
check("a test secret: a verdict for another site, without data, gives a pass",
      status == 204 and (response.getheader("Set-Cookie") or "").startswith("msc_pass=2."), status)
check("a test secret: a refusal is one", post(TEST_SECRET, test_token, "refused")[0] == 403)
check("a test secret: the token of the page is still checked",
      post(TEST_SECRET, page(TEST_SECRET, user_agent="Other/1.0")[1], "otherhost")[0] == 403)

# The levels. challenge.conf's plain challenge asks for the provider where
# there is one, else for the work; a rule's level is its own.
check("the level of a page with a provider", level(TURNSTILE) == (403, "interactive"), level(TURNSTILE))
check("the level of a page without one", level(PROOF_OF_WORK) == (403, "pow"), level(PROOF_OF_WORK))
check("challenge:pow with a provider", level(TURNSTILE, "/pow/") == (403, "pow"), level(TURNSTILE, "/pow/"))
check("challenge:interactive with a provider", level(TURNSTILE, "/interactive/") == (403, "interactive"),
      level(TURNSTILE, "/interactive/"))
solved = solve(page(PROOF_OF_WORK)[1])
check("the work lets a page through where there is no provider", level(PROOF_OF_WORK, cookie=solved)[0] == 200)
check("and a page of challenge:pow where there is one", level(TURNSTILE, "/pow/", cookie=solved)[0] == 200)
check("but not the provider's", level(TURNSTILE, cookie=solved) == (403, "interactive"),
      level(TURNSTILE, cookie=solved))
check("nor challenge:interactive", level(TURNSTILE, "/interactive/", cookie=solved) == (403, "interactive"))
warning = "there is no challenge provider here"
check("challenge:interactive without a provider: not warned of before", warning not in error_log())
check("challenge:interactive without a provider: the page asks for it",
      level(PROOF_OF_WORK, "/interactive/") == (403, "interactive"))
level(PROOF_OF_WORK, "/interactive/")
check("and the server log says that no client can pass it, once", error_log().count(warning) == 1,
      error_log().count(warning))
check("a pass lets every level through", all(
    level(port, path, cookie=pass_value)[0] == 200
    for port in (TURNSTILE, PROOF_OF_WORK) for path in ("/", "/pow/", "/interactive/")))

# The worker serves other requests while the provider is asked.
result = {}
thread = threading.Thread(target=lambda: result.update(status=post(TURNSTILE, token, "slow." + data(token))[0]))
thread.start()
time.sleep(0.15)
started = time.monotonic()
other = request(TURNSTILE, "/robots.txt")[0]
waited = time.monotonic() - started
thread.join()
check("another request is served while the provider is asked", other == 200 and waited < 0.3, (other, waited))
check("then the slow answer gets its pass", result.get("status") == 204, result)

# A client that leaves while the provider is asked.
connection = socket.create_connection(("127.0.0.1", TURNSTILE))
body = urllib.parse.urlencode({"token": token, "response": "slow." + data(token)})
connection.sendall(
    f"POST /.msc/verify HTTP/1.1\r\nHost: 127.0.0.1\r\nUser-Agent: {BROWSER}\r\n"
    f"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(body)}\r\n\r\n{body}".encode())
time.sleep(0.1)
connection.close()
time.sleep(1)
check("after a client left during the check, the server goes on", request(TURNSTILE, "/robots.txt")[0] == 200)

server.shutdown()
print(f"{'passed' if not failed else 'failed'}: {failed} failed")
sys.exit(1 if failed else 0)
