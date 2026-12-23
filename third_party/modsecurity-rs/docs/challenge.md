# The JavaScript challenge

`rules/challenge.conf` keeps clients that run no JavaScript away from a
site: curl, HTTP libraries and scripts, most vulnerability scanners
(nikto, sqlmap, nuclei, ffuf, ...) and most scrapers. A browser loading a
page for the first time gets a small page instead. The page does a short
proof of work in JavaScript, stores the result in a cookie and loads the
page again. That takes a fraction of a second. From then on, for an hour,
every request of that browser carries the cookie and goes through.

Nothing is stored on the server. The engine signs a token (HMAC-SHA256)
and later checks the cookie against it. The cookie is bound to the
client's address and `User-Agent`: copied to another machine or into a
script that sends another `User-Agent`, it fails.

A headless browser (Chrome driven by Puppeteer or Playwright) runs
JavaScript and passes. The challenge makes it pay for the work once per
address and per hour, but it does not stop it.

`challenge.conf` challenges every request. A rule of your own can
challenge only what it matches, with the `challenge` action: see
[A challenge in a rule](#a-challenge-in-a-rule).

## Quick start (nginx)

The container image has the files in `/etc/nginx/modsecurity/`:

```nginx
server {
    listen 443 ssl;
    modsecurity on;
    modsecurity_rules '
        Include /etc/nginx/modsecurity/modsecurity.conf
        SecRuleEngine On
        SecChallengeKey /etc/nginx/modsecurity/challenge.key
        # Include /etc/nginx/modsecurity/crs-setup.conf and the CRS rules here.
        Include /etc/nginx/modsecurity/challenge.conf
    ';
    include /etc/nginx/modsecurity/challenge/nginx.conf;

    location / {
        proxy_pass http://app;
    }
}
```

The image makes `challenge.key` when it first starts, unless one is
mounted. Elsewhere, make one with `openssl rand -hex 32 >
/etc/nginx/modsecurity/challenge.key`.

`challenge/nginx.conf` does two things:

- It sends a 403 from ModSecurity to a named location. That location
  answers with the challenge page when the rules issued a token
  (`$modsecurity_tx_challenge`), and with nginx's usual 403 otherwise, for
  a request the CRS blocked.
- It serves the page's script, `/.msc/challenge.js`, without ModSecurity.

A location that has its own `error_page 403` replaces the one of the
snippet. Give that location the same `error_page`.

With the block page (`rules/block-page/nginx.conf`, see the connector's
README), include the block page's snippet first: it hands the page loads
with a token to the challenge page, and gives the other 403s the block
page instead of nginx's.

## What a request gets

| request | answer | rule |
|---|---|---|
| from a network of Google's, Bing's or Apple's crawlers | goes on | 200302 |
| `/robots.txt`, `/.well-known/...` | goes on | 200303 |
| a cookie `msc_pass` with a challenge solved by this client (where there is a [provider](#a-challenge-provider-turnstile-hcaptcha-recaptcha), its pass), not expired | goes on to the other rules | 200310, 200320 |
| `GET` or `HEAD` of a page (`Sec-Fetch-Mode: navigate` or `Accept` with `text/html`) | 403 with the challenge page | 200310 |
| anything else (an image, a script, a `fetch()`, a form `POST`, an API client) | 403 (logged) | 200320 |

Rules 200310 and 200320 do it with the `challenge` action.

curl, whose `Accept` is `*/*`, gets the plain 403 of 200320.

## How it works

1. The `challenge` action of rule 200310 sets `TX:challenge` to a new
   token for this client (`CHALLENGE_TOKEN`): `1.<time>.<difficulty>.<mac>`. The mac covers the time,
   the difficulty, the client's address (the /64 of an IPv6 address) and
   its `User-Agent`, under the key.
2. nginx puts the token in the page, as `<meta name="msc-challenge">`.
3. `challenge.js` looks for the first number `n` for which
   SHA-256(`<token>.<n>`) starts with `<difficulty>` zero bits: about
   260,000 tries on average at 18 bits. It then sets the cookie
   `msc_pass=<token>.<n>` (`SameSite=Lax`, `Secure` over HTTPS) and loads
   the page again. If the cookie does not come back (cookies blocked, or an
   address that changes on every request), the page says so after three
   tries instead of reloading forever.
4. The `challenge` action checks the cookie (as `@verifyChallenge`
   does), once per request. The mac must be
   right for this client under one of the keys, the token must be younger
   than `SecChallengeLifetime`, and the work must be done. Checking costs
   one HMAC and one SHA-256.

Once the lifetime is over, the next page load is challenged again.

## Settings

| directive | default | |
|---|---|---|
| `SecChallengeKey <file>` | a random key made when nginx starts | at least 32 bytes. Every server behind the same address needs the same key. Give the directive twice to replace a key: the first one signs, both verify. Drop the old one after a lifetime. |
| `SecChallengeDifficulty <bits>` | 18 | 0 to 32. Each bit doubles the work. |
| `SecChallengeLifetime <seconds>` | 3600 | |

Without `SecChallengeKey`, each nginx makes its own key when it starts.
The key lasts across reloads, but after a restart every client is
challenged again, and two servers do not accept each other's cookies.

`tx.challenge_other_requests` (set before the file is included, for
example with `SecAction "id:1001,phase:1,pass,nolog,setvar:tx.challenge_other_requests=pass"`)
is `deny` by default, or `pass`. With `pass`, a request that is not a page
load goes through without a challenge. Consider `pass` if other sites
embed this site's pictures, or if non-browser clients call it and are not
excepted below. A browser does not send the cookie to this site from a
page of another site.

## A challenge in a rule

The `challenge` action challenges what its rule matches, as the
alternative to `deny`, `allow` and `pass`:

```apache
# The login page, and what posts to it.
SecRule REQUEST_URI "@beginsWith /login" \
    "id:1100,phase:1,challenge,log,msg:'Challenge on the login page'"
# A request the CRS finds suspicious, under its threshold (after the CRS:
# the CRS denies from the threshold on).
SecRule TX:BLOCKING_INBOUND_ANOMALY_SCORE "@ge 3" \
    "id:1101,phase:2,challenge,log,msg:'Challenge: anomaly score %{TX.BLOCKING_INBOUND_ANOMALY_SCORE}'"
```

When the rule matches:

- a client with a solved challenge (`msc_pass`, for this client, not
  expired) goes on, and the rule's message is not logged: the client
  proved itself;
- a page load (`GET` or `HEAD`, `Sec-Fetch-Mode: navigate` or an `Accept`
  with `text/html`) gets the challenge page;
- anything else is denied (403, or the status of a `status` action), or
  goes on when `tx.challenge_other_requests` is `pass`. A page cannot be
  shown to a `fetch()` or a form `POST`, so match the page that has the
  form too (`GET /login`): the browser solves the challenge there.

It needs `challenge/nginx.conf` in the server (the page), but not
`challenge.conf`, which challenges every request. The settings above
apply. `challenge` is for phases 1 and 2, where a page can still answer
the request; a rule of a later phase with it is refused. A rule with
`block` challenges when its phase's `SecDefaultAction` has `challenge`.
With `SecRuleEngine DetectionOnly` nothing is challenged, and the rule
is logged only for the requests that would have been.

A rule can ask for the proof of work or for a challenge provider's
widget: `challenge:pow`, `challenge:interactive` (see
[Levels](#levels-proof-of-work-or-provider)).

A challenge is not a defense against attacks: a client that solved it
once goes on. Keep the CRS's denial for a high anomaly score, and
challenge below it, as above.

## A challenge provider (Turnstile, hCaptcha, reCAPTCHA)

The page can show the widget of a challenge provider instead of doing a
proof of work: Cloudflare Turnstile, hCaptcha or Google reCAPTCHA (v2).
The provider is harder for a headless browser to get through, and for a
person it is a checkbox at most. The nginx module asks the provider once
per visitor. A visitor the provider vouches for gets the same cookie,
`msc_pass`, checked on each request by the `challenge` action without the
provider, for `SecChallengeLifetime`.

```nginx
server {
    modsecurity on;
    modsecurity_rules '...as in the quick start...';
    modsecurity_challenge_provider hcaptcha
        site_key=10000000-ffff-ffff-ffff-000000000001
        secret=/etc/nginx/modsecurity/hcaptcha.secret;
    include /etc/nginx/modsecurity/challenge/nginx.conf;
    ...
}
```

The site key above is hCaptcha's test key: with its test secret,
`0x0000000000000000000000000000000000000000`, in the file, the page works
before the site has keys of its own (see the test keys below). Take the
site key and the secret from the provider's dashboard, and add the site's
host names there. The secret goes in a file that only root and nginx
can read. nginx reads it when it loads its configuration.

1. A page load without the cookie gets the challenge page, as before. The
   page names the provider and the site key, and `challenge.js` loads the
   provider's widget.
2. When the widget is solved, the page posts its answer and the page's
   token to `/.msc/verify` (`challenge/nginx.conf` has the location).
3. The module checks the token: it must have been given to this client (its
   address and `User-Agent`) and not be expired. Only then does it ask the
   provider (its `siteverify`, with the secret and the client's address).
   This runs in a thread of nginx's thread pool, so the worker goes on
   serving other requests.
4. The answer is good when the provider says so, for a page of this site
   (the request's host) and, with Turnstile, for this page's token (sent
   to the widget as its `cData`). The module then sets the cookie
   (`HttpOnly`, `SameSite=Lax`, `Secure` over HTTPS) and the page loads
   again.

With a provider, the `challenge` of `challenge.conf` asks for the
provider's pass: a cookie with a solved proof of work does not let a
client through there, or a bot could do the work and skip the widget.

`modsecurity_challenge_provider` takes the provider's name, `hcaptcha`,
`turnstile` or `recaptcha` (without one, `hcaptcha`), then:

| parameter | default | |
|---|---|---|
| `site_key=` | | the provider's site key (public: it is in the page) |
| `secret=` | | a file with the provider's secret key |
| `timeout=` | `5s` | how long the provider may take (`500ms`, `5s`; at most `60s`) |
| `on_error=` | `deny` | when the provider cannot be asked (no answer in time, an error): `deny` refuses (503) and the page says to try again; `pass` gives the visitor the cookie anyway |
| `check_hostname=` | `on` | `off` stops comparing the host the provider names with the request's |
| `verify_url=` | the provider's | another `siteverify` that speaks the same protocol |
| `thread_pool=` | `default` | the `thread_pool` the provider is asked in |

It is valid in `http`, `server` and `location`, and inherited. nginx must
be built `--with-threads`, as the official packages and the container image
are (in an nginx without threads, only this directive is refused). Without
a provider, `/.msc/verify` answers 404 and the page does the proof of work.

To try it out, use the test keys the providers publish (Turnstile's
[testing keys](https://developers.cloudflare.com/turnstile/troubleshooting/testing/),
hCaptcha's [test key set](https://docs.hcaptcha.com/),
reCAPTCHA's [test keys](https://developers.google.com/recaptcha/docs/faq)).
Their servers answer for a site of their own (`example.com`,
`dummy-key-pass`, `testkey.google.com`) and without the page's token, so
with one of their test secrets the module takes the verdict as it is and
compares neither, and nginx warns of the test secret when it loads the
configuration. A test secret lets every visitor in (or none, with
Turnstile's failing ones): never use one on a site that is not a test.

A refused answer is logged at `info` level ("ModSecurity: challenge answer
refused: ..."): to see why `/.msc/verify` answered 403, set the server's
`error_log` to `info`.

Before using a provider, consider:

- **The page loads the provider's script** from the provider's domain. A
  `Content-Security-Policy` on the challenge page must allow it, and the
  provider learns the visitor's address and browser. Check what that means
  for the site's privacy notice.
- **When the provider is down,** visitors without a cookie are refused
  (`on_error=deny`) or let in (`on_error=pass`). There is no fall back to
  the proof of work: a bot would block the widget's script to get it.
- **`/.msc/verify` makes the server call the provider.** It does so only
  for a token it gave this client, but a client can get tokens. Limit it
  per address with `limit_req` (the zone is declared in `http`):

  ```nginx
  limit_req_zone $binary_remote_addr zone=msc_verify:1m rate=10r/m;
  # in the server, before the include of challenge/nginx.conf:
  location = /.msc/verify { limit_req zone=msc_verify burst=5; modsecurity_challenge_verify; }
  ```

  This location replaces the snippet's, so remove that one from your copy
  of `challenge/nginx.conf`.

## Levels: proof of work or provider

A client passes one of two levels:

| level | the client | the cookie `msc_pass` |
|---|---|---|
| `pow` | did the proof of work | `1.<issued>.<difficulty>.<mac>.<nonce>` |
| `interactive` | was vouched for by the challenge provider | `2.<issued>.<mac>` |

The `challenge` action asks for one: `challenge:pow` or
`challenge:interactive`. A pass of the provider does for both, a solved
proof of work for `pow` only. `challenge` without a level asks for
`interactive` where the server has a provider
(`modsecurity_challenge_provider`), and for `pow` where it has none:

```apache
# The work for every page, the provider's widget for the login.
SecRule REQUEST_URI "@beginsWith /login" \
    "id:1100,phase:1,challenge:interactive,log,msg:'Challenge on the login page'"
SecAction "id:1101,phase:1,challenge:pow,nolog"
```

The page does what its rule asked for: `TX:challenge_level` (`pow` or
`interactive`) is in the page as `<meta name="msc-level">`, and
`challenge.js` does the work for `pow` also where there is a provider.
Where there is none, an `interactive` challenge cannot be passed: the page
says that the site cannot check the browser, and the server log says
that a rule asks for one (once a minute at most). A pass from another
server with a provider and the same `SecChallengeKey` still does.

`@verifyChallenge` accepts both levels.

## Exceptions

Put a rule like this before `challenge.conf`:

```apache
# An API with its own authentication, and a webhook.
SecRule REQUEST_URI "@rx ^/(?:api/|hooks/)" \
    "id:1000,phase:1,pass,nolog,ctl:ruleRemoveByTag=challenge"
# A monitoring service, by address.
SecRule REMOTE_ADDR "@ipMatch 203.0.113.0/24" \
    "id:1002,phase:1,pass,nolog,ctl:ruleRemoveByTag=challenge"
```

Link previews (Slack, WhatsApp, Facebook, LinkedIn, ...) fetch a page
without JavaScript. They get the challenge page, so a shared link shows no
title or picture. They are not let through by `User-Agent`, since anyone
can send one. Add an exception by `User-Agent` if previews matter more
than that:

```apache
SecRule REQUEST_HEADERS:User-Agent "@pm Slackbot-LinkExpanding facebookexternalhit LinkedInBot WhatsApp" \
    "id:1003,phase:1,pass,nolog,ctl:ruleRemoveByTag=challenge"
```

## Crawlers

`rules/challenge/crawlers.data` has the networks Google, Microsoft and
Apple publish for their crawlers. `rules/challenge/update.sh` refreshes the
file; run it from cron (daily or weekly), then reload nginx. It needs curl
and jq.

## Watching it

Log the challenge in the access log:

```nginx
log_format challenge '$remote_addr "$request" $status '
                     'challenged=$modsecurity_tx_challenge';
```

A 403 with a token is a challenge page. A 403 without one is a request
that was denied. To try the rules without blocking, run with
`SecRuleEngine DetectionOnly`: nothing is denied, and rule 200320 logs what
it would have challenged or denied.

## Where to include it

Include `challenge.conf` after the other rules, and after the OWASP CRS.
When rules are loaded, the engine works out what the CRS's settings are
and skips the rules that cannot match. A rule that may deny in phase 1
before those settings stops that, and the CRS then runs about a quarter
slower. After the CRS, the challenge costs one cookie check per request.

## Other servers

The engine part (the `challenge` action, `CHALLENGE_TOKEN`,
`@verifyChallenge`, the directives) does not depend on nginx. A challenge provider needs the server to ask it
without blocking: the nginx module does that; the engine's Rust API has the
parts (`modsecurity::challenge::provider`, `Transaction::issue_challenge_pass`). Another server needs to do what
`challenge/nginx.conf` does: answer a denial that has `TX:challenge` with
a page that carries the token and loads `challenge.js`, and serve that
script without ModSecurity.
