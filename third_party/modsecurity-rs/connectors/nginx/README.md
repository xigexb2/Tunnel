# ModSecurity-nginx, in Rust

The nginx connector of this repository, in Rust. It started as a port of
[ModSecurity-nginx](https://github.com/owasp-modsecurity/ModSecurity-nginx)
v1.0.4, the nginx connector for libmodsecurity, and the C module's
commits through v1.0.5 were checked against it (see
[UPSTREAM.md](../../UPSTREAM.md)). It is built as a dynamic nginx module
on top of the engine (this repository's `crates/modsecurity`), which it
links in directly, so the module is a single `.so` with no dependency on
`libmodsecurity.so.3`.

The directives, their semantics and the request processing (access phase,
header and body filters, log phase, interventions, configuration merging)
are those of the C module; see [MIGRATION.md](MIGRATION.md) for the mapping
and the differences.

# Compilation

The module is built with [ngx-rust](https://github.com/nginx/ngx-rust)
against a configured nginx source tree (bindgen needs libclang). Configure
nginx with `--with-compat` (and the modules you use), then, from the
repository root (the module is a workspace member that plain `cargo build`
skips, since it needs the nginx tree):

```sh
export NGINX_SOURCE_DIR=/path/to/nginx-1.30.9
export NGINX_BUILD_DIR=/path/to/nginx-1.30.9/objs   # the configured build dir
cargo build --release -p modsecurity-nginx
cp target/release/libngx_http_modsecurity_module.so /path/to/nginx/modules/ngx_http_modsecurity_module.so
```

and load it in `nginx.conf`:

```nginx
load_module modules/ngx_http_modsecurity_module.so;
```

The module must be loaded by an nginx built from the same source with the
same `./configure` options (nginx checks the module signature).

Cargo features: `sanity-checks` (C `MODSECURITY_SANITY_CHECKS`) and `ddebug`
(C `MODSECURITY_DDEBUG`), both off by default.

# Usage

ModSecurity for nginx extends your nginx configuration directives.
It has seven directives: the six of the C module v1.0.4, and
`modsecurity_tx_var`.

modsecurity
-----------
**syntax:** *modsecurity on | off*

**context:** *http, server, location*

**default:** *off*

Turns on or off ModSecurity functionality.
Note that this configuration directive is no longer related to the SecRule state.
Instead, it now serves solely as an nginx flag to enable or disable the module.

modsecurity_rules_file
----------------------
**syntax:** *modsecurity_rules_file &lt;path to rules file&gt;*

**context:** *http, server, location*

**default:** *no*

Specifies the location of the modsecurity configuration file, e.g.:

```nginx
server {
    modsecurity on;
    location / {
        root /var/www/html;
        modsecurity_rules_file /etc/my_modsecurity_rules.conf;
    }
}
```

A file whose name ends in `.json` holds
[a configuration written in JSON](../../docs/json-configuration.md), for
the programs that write one.

modsecurity_rules_remote
------------------------
**syntax:** *modsecurity_rules_remote &lt;key&gt; &lt;URL to rules&gt;*

**context:** *http, server, location*

**default:** *no*

Specifies from where (on the internet) a modsecurity configuration file will be downloaded.
It also specifies the key that will be used to authenticate to that server:

```nginx
server {
    modsecurity on;
    location / {
        root /var/www/html;
        modsecurity_rules_remote my-server-key https://my-own-server/rules/download;
    }
}
```

modsecurity_rules
-----------------
**syntax:** *modsecurity_rules &lt;modsecurity rule&gt;*

**context:** *http, server, location*

**default:** *no*

Allows for the direct inclusion of a ModSecurity rule into the nginx configuration.
The following example is loading rules from a file and injecting specific configurations per directory/alias:

```nginx
server {
    modsecurity on;
    location / {
        root /var/www/html;
        modsecurity_rules_file /etc/my_modsecurity_rules.conf;
    }
    location /ops {
        root /var/www/html/opts;
        modsecurity_rules '
          SecRuleEngine On
          SecDebugLog /tmp/modsec_debug.log
          SecDebugLogLevel 9
          SecRuleRemoveById 10
        ';
    }
}
```

modsecurity_transaction_id
--------------------------
**syntax:** *modsecurity_transaction_id string*

**context:** *http, server, location*

**default:** *no*

Allows to pass transaction ID from nginx instead of generating it in the library.
This can be useful for tracing purposes, e.g. consider this configuration:

```nginx
log_format extended '$remote_addr - $remote_user [$time_local] '
                    '"$request" $status $body_bytes_sent '
                    '"$http_referer" "$http_user_agent" $request_id';

server {
    server_name host1;
    modsecurity on;
    modsecurity_transaction_id "host1-$request_id";
    access_log logs/host1-access.log extended;
    error_log logs/host1-error.log;
    location / {
        ...
    }
}

server {
    server_name host2;
    modsecurity on;
    modsecurity_transaction_id "host2-$request_id";
    access_log logs/host2-access.log extended;
    error_log logs/host2-error.log;
    location / {
        ...
    }
}
```

Using a combination of log_format and modsecurity_transaction_id you will
be able to find correlations between access log and error log entries
using the same unique identificator.

String can contain variables.

modsecurity_tx_var
------------------
**syntax:** *modsecurity_tx_var &lt;key&gt; &lt;value&gt;*

**context:** *http, server, location*

**default:** *none*

Gives the rules a value from nginx as `TX:<key>`, as if a
`setvar:tx.<key>=<value>` action had set it. The value may contain nginx
variables, so the rules can use what nginx knows and the request alone does
not, such as a TLS fingerprint (here the one of
[nginx-fingerprint](../nginx-fingerprint/README.md)).

The directive may be given several times, one per variable:

```nginx
server {
    listen 8080;
    modsecurity on;

    modsecurity_tx_var ssl_ja4 $http_ssl_ja4;
    modsecurity_tx_var tenant  $http_x_tenant;

    modsecurity_rules '
        SecRuleEngine On
        SecRule TX:ssl_ja4 "@pm t13d1516h2_8daaf6152771_02713d6af862" \
            "id:1000,phase:1,log,deny,status:403,msg:\'blocked JA4 fingerprint\'"
    ';
}
```

Notes:

* The values are set before the rules of phase 1 run, so the rules of every
  phase see them.
* `TX` keys ignore case: `TX:ssl_ja4` and `TX:SSL_JA4` are the same variable.
* An empty value (when the nginx variable is not set, for instance) leaves
  `TX:<key>` unset, so that rules can tell no value from an empty one
  (`&TX:<key>` is 0).
* As with most nginx array directives, the `modsecurity_tx_var` directives
  of a level (a `location`, say) replace the ones it would inherit; a level
  without any inherits them.

This directive is not in the C module (ModSecurity-nginx).

modsecurity_challenge_provider
------------------------------
**syntax:** *modsecurity_challenge_provider [hcaptcha | turnstile | recaptcha] site_key=&lt;key&gt; secret=&lt;file&gt; [timeout=&lt;time&gt;] [on_error=deny | pass] [check_hostname=on | off] [verify_url=&lt;url&gt;] [thread_pool=&lt;name&gt;]*

**context:** *http, server, location*

**default:** *none*

The challenge page of `rules/challenge.conf` shows the widget of this
challenge provider (Cloudflare Turnstile, hCaptcha, Google reCAPTCHA v2)
instead of doing a proof of work; hCaptcha when the directive names none.
A visitor the provider vouches for gets the challenge's cookie. See
[docs/challenge.md](../../docs/challenge.md).
nginx must be built `--with-threads`: the provider is asked in a thread of
its thread pool. In an nginx without threads the module still loads, and
only this directive is refused.

This directive is not in the C module (ModSecurity-nginx).

modsecurity_challenge_verify
----------------------------
**syntax:** *modsecurity_challenge_verify*

**context:** *location*

**default:** *none*

The location answers the challenge page's post of the widget's answer:
with 204 and the cookie when the provider vouches for the visitor, 403 when
it does not, 503 when it cannot be asked (with `on_error=deny`), 404
without a provider. `rules/challenge/nginx.conf` has it, as
`location = /.msc/verify`.

This directive is not in the C module (ModSecurity-nginx).

modsecurity_use_error_log
-------------------------
**syntax:** *modsecurity_use_error_log on | off*

**context:** *http, server, location*

**default:** *on*

Turns on or off ModSecurity error log functionality.

## Responses

* **A response whose body the rules inspect is held.** With
  `SecResponseBodyAccess On`, a rule engine that is not off and a content
  type of `SecResponseBodyMimeType`, the client gets nothing of the
  response until the rules of phase 4 have run, so that a rule of that
  phase can still answer with a status of its own. They run at the end of
  the body, or when the body passes `SecResponseBodyLimit` (512 KB when it
  is not set). At the limit, a response the engine does not reject
  (`SecResponseBodyLimitAction ProcessPartial`, or a rule engine that only
  detects) is sent, and the rest of it follows as it comes; with `Reject`
  and `SecRuleEngine On` the client gets a 403.
* **A response that comes slowly is delayed.** The client gets the first
  byte after the rules read the last one they take. A response that is a
  stream (server-sent events, long polling, NDJSON, a page the backend
  flushes in parts) waits for its end or for the limit. Keep the content
  types of such responses out of `SecResponseBodyMimeType` (the
  recommended configuration lists `text/plain text/html text/xml`), or
  turn response body inspection off where they are served:
  `modsecurity_rules 'SecResponseBodyAccess Off';` in the location.
* **Memory.** A response that is held is copied, up to the limit and one
  buffer of nginx. `SecResponseBodyLimit 0` is no limit, for the copy too.
* **Other responses pass as they come:** those without a body, those of a
  content type that is not listed, and all of them with
  `SecResponseBodyAccess Off`. A rule of phase 4 that denies one of them
  (on something else than the body) cuts the connection: the head is with
  the client.
* **`modsecurity off` starts no inspection; it does not end one.** A
  request that was inspected where it arrived and comes to a location
  with `modsecurity off` by an internal redirect (`try_files`,
  `error_page`, `X-Accel-Redirect`) keeps its transaction: its response
  is inspected with the rules of the location it came from, held as
  above, and logged. The C module does the same. To serve such a location
  without response inspection, give it `modsecurity on` and rules of its
  own that say so (`SecResponseBodyAccess Off`, or `SecRuleEngine Off`):
  a request that comes to a location with other rules is inspected again,
  with those.

## Block page

What a blocked client sees is nginx's to serve: the module only gives
nginx the status of the intervention. An `error_page` for that status
makes it a page of your own, and the page's request has the variables of
the request it stands for: its id, the client's address, and whether
ModSecurity blocked it (`$modsecurity_deny`). With nginx's SSI, a page
can show them:

```nginx
server {
    modsecurity on;
    modsecurity_rules_file /etc/nginx/modsecurity/main.conf;
    # The request's id is its transaction's id: the reference on the page
    # is the unique_id of its entry in the audit log.
    modsecurity_transaction_id "$request_id";
    error_page 403 /blocked.html;
    location = /blocked.html {
        internal;
        root /var/www/errors;
        ssi on;
        add_header Cache-Control "no-store" always;
    }
    ...
}
```

```html
<h1>Request blocked</h1>
<p>Reference: <!--# echo var="request_id" --></p>
<p>Your address: <!--# echo var="remote_addr" --></p>
```

`rules/block-page/` has one ready to include (the docker image has it in
`/etc/nginx/modsecurity/block-page/`): `include
/etc/nginx/modsecurity/block-page/nginx.conf;` in a server block. It
answers the statuses the deny rules use (400, 403, 404, 405, 413, 415),
in JSON when the client's `Accept` asks for it, and says "blocked" only
when ModSecurity blocked the request; nginx's own errors of these
statuses get it as "Error 404" and the like. Its `blocked.html` and
`blocked.json` are templates to change; the snippet's comments say what
it sets.

* **The client's address:** behind a load balancer or a CDN,
  `$remote_addr` is theirs until nginx's realip module takes the client's
  from their header (`set_real_ip_from`, `real_ip_header`), which
  ModSecurity's `REMOTE_ADDR` then is too.
* **Show a reference, not the rules:** the ids of the rules that matched
  (`$modsecurity_triggered_rules`) tell an attacker which rule to get
  around. They belong in the logs, which the reference finds.
* **The page is a response too:** with `SecResponseBodyAccess On` and its
  content type in `SecResponseBodyMimeType`, the rules of phase 4 of the
  blocked request's location inspect it. A page with nothing a response
  rule looks for (no stack trace, no SQL error) passes.
* **With the JavaScript challenge**, include the block page's snippet
  before `rules/challenge/nginx.conf`: the first `error_page 403` of a
  server is the one nginx uses. The block page then hands the page loads
  the challenge rules answered with a token to the challenge page. In the
  other order, the challenge answers every 403, with nginx's own page for
  the ones without a token.
* A location with an `error_page` of its own for one of these statuses
  replaces the server's: give it the same.

## WebSocket

A WebSocket connection proxied by nginx (`proxy_pass` with the `Upgrade`
and `Connection` headers set) is inspected up to the upgrade:

* The handshake is a `GET` request like any other: the rules of phases 1
  and 2 see its URI, arguments and headers (`Sec-WebSocket-Protocol`,
  `Origin`, ...), and a deny answers it before it reaches the backend.
* Phase 3 sees the backend's `101 Switching Protocols` response, with its
  `Upgrade: websocket` and `Connection: upgrade` headers. A deny there
  answers the client with the deny's status instead of the `101`.
* The messages are not inspected. After the `101`, nginx relays the bytes of
  both connections directly, past the module, so neither `REQUEST_BODY` nor
  `RESPONSE_BODY` sees them. The C module behaves the same.
* The transaction ends when the connection does: phase 5 and the access log
  line come when either side closes it.

## Variables

The module gives nginx these variables, for `log_format` and anywhere else
nginx takes variables. They are not in the C module (ModSecurity-nginx).

modsecurity_intervention
------------------------
`1` when ModSecurity interrupted the request with a disruptive action:
`deny`, `drop`, `redirect`, a `block` that resolves to one of those, or a
body limit with `Reject`. `0` otherwise. A `status` action without a
disruptive action is not an intervention, and in `DetectionOnly` there is
none.

modsecurity_deny
----------------
As `$modsecurity_intervention`, except that a `redirect` gives `0`. A
redirect that could not be sent (its URL has a line end in it, and the
request is answered 500) gives `1`.

modsecurity_triggered_rules
---------------------------
The ids of the rules that matched, separated by commas, in the order they
first matched (`941100,949110`), or `-` when none did. Each id is listed
once, also for a rule with `multiMatch` that matched several times. Only
the rules whose match is logged count: a rule with `nolog` (which implies
`noauditlog`) is not listed. This leaves out, for instance, CRS's
initialisation and paranoia level rules.

modsecurity_triggered_tags
--------------------------
The tags of the rules of `$modsecurity_triggered_rules` (the rules that
matched and are logged), separated by commas, or `-` when there are none.
Each tag is listed once, in the order it first comes: a tag that several
rules have, such as CRS's `OWASP_CRS` or `paranoia-level/1`, is listed once.
A tag with a macro (`tag:'%{TX.0}'`) is listed as the match expanded it; an
empty tag is left out, and a tag with a comma in it is listed as it is. For
a CRS SQL injection at PL1, for instance (rules `942100,949110`):
`application-multi,language-multi,platform-multi,attack-sqli,paranoia-level/1,OWASP_CRS,capec/1000/152/248/66,PCI/6.5.2,anomaly-evaluation`.

modsecurity_tx_*name*
--------------------
The value of `TX:name` as the rules have set it so far, a score for
instance: `$modsecurity_tx_bot_score` is `TX:bot_score`. Names ignore
case, as `TX` keys do. When the variable is not set, the nginx variable is
not found, which a log writes as `-`. It is the other direction of
`modsecurity_tx_var`, which gives the rules a value from nginx.

modsecurity_time
----------------
The time ModSecurity spent on the request so far, in seconds with six
decimals (`0.000184`), to read next to `$request_time`. It is the time of
the work, not of the wait: giving the request and the response to the
engine, running the rules of phases 1 to 4, and holding a response. The
time nginx reads the request body or waits for the backend is not in it.
Phase 5 and the audit log are not in it either: nginx writes its access
log before them. For a request ModSecurity does not inspect, the variable
is not found, which a log writes as `-`.

modsecurity_challenge_provider, modsecurity_challenge_site_key
---------------------------------------------------------------
The challenge provider of the location (`turnstile`, `hcaptcha`,
`recaptcha`) and its site key, as `modsecurity_challenge_provider` sets
them, or empty without one. The challenge page of
`rules/challenge/nginx.conf` puts them in its `<meta>` tags.

```nginx
log_format modsec '$remote_addr [$time_local] "$request" $status '
                  'intervention=$modsecurity_intervention '
                  'deny=$modsecurity_deny '
                  'rules=$modsecurity_triggered_rules '
                  'tags=$modsecurity_triggered_tags '
                  'anomaly=$modsecurity_tx_blocking_inbound_anomaly_score '
                  'time=$request_time waf=$modsecurity_time';

server {
    listen 8080;
    modsecurity on;
    modsecurity_rules_file /etc/modsecurity.d/modsecurity.conf;
    access_log logs/modsec-access.log modsec;
}
```

A rule can copy what nginx should see into `TX`. The country and the
autonomous system of the client, for the log or for the application:

```nginx
modsecurity_rules '
    SecGeoLookupDb /etc/geo/GeoLite2-Country.mmdb
    SecAsnLookupDb /etc/geo/GeoLite2-ASN.mmdb
    SecRule REMOTE_ADDR "@geoLookup" "id:100,phase:1,pass,nolog,setvar:tx.country=%{GEO.COUNTRY_CODE},setvar:tx.asn=%{GEO.ASN},setvar:tx.asn_org=%{GEO.ASN_ORG}"
';
proxy_set_header X-Country $modsecurity_tx_country;
proxy_set_header X-ASN     $modsecurity_tx_asn;
```

Notes:

* A request ModSecurity does not inspect (`modsecurity off`, a subrequest)
  has `0`, `0`, `-` and `-`, no `$modsecurity_tx_*name*` and no
  `$modsecurity_time`.
* The values show what ModSecurity has done so far. In the access log that
  is everything but phase 5, which runs after nginx has written the log. A
  variable evaluated earlier, by `add_header` for example, does not yet
  show what comes later. In a `modsecurity_tx_var` or
  `modsecurity_transaction_id`, evaluated before ModSecurity has seen the
  request, the values are `0`, `0`, `-` and `-`.
* After an `error_page`, the values are those of the original request,
  whose transaction the error page shares.

# Testing

* `test/nginx/build.sh` builds an nginx with the modules the tests below
  use, and the connector and the fingerprint module for it; it prints
  `NGINX_BIN`, `MODULE_SO` and the other variables the scripts take (see
  the script header).
* A smoke test of the module with `SecRuleEngine On` (interventions in each
  phase, the response headers rules see, the variables, WebSocket):
  `test/nginx/smoke.sh`, with `NGINX_BIN` and `MODULE_SO` (see the script
  header).
* A stress test: concurrent clients that check every answer, clients that
  break the protocol, and reloads, with a check of the error log and of what
  is left on disk afterwards; under valgrind with `VALGRIND=1`:
  `test/nginx/stress.sh` (see the script header).
* The ways around the module: each way nginx has to route, send or build
  a request or a response, with a request or response the rules deny:
  `test/nginx/bypass.sh` (its cases include those of the C module's own
  tests).
* The JavaScript challenge through nginx with several workers and
  reloads: `test/nginx/challenge.sh`.
* The block page (`rules/block-page/`), alone and with the challenge:
  `test/nginx/block-page.sh`.
* HTTP/3 (QUIC): `test/nginx/http3.sh`.
* The fingerprint module (`connectors/nginx-fingerprint`):
  `test/nginx/fingerprint.sh`.
* CI (`.github/workflows/ci.yml`) runs `build.sh`, then the smoke,
  bypass, challenge, block page, stress, HTTP/3 and fingerprint tests.
* OWASP CRS regression suite through a real nginx:
  `test/crs/run.sh` (at the repository root) with `MODULE_SO` set to the built
  module (see the script header).
* The C module's own nginx-tests (`tests/*.t` of ModSecurity-nginx) run with
  `TEST_NGINX_GLOBALS="load_module /path/to/ngx_http_modsecurity_module.so;"`
  and `TEST_NGINX_BINARY=/path/to/nginx prove modsecurity*.t` from an
  nginx-tests checkout.

# License

Apache License 2.0, like the original project (see `LICENSE`).
