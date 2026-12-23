# Client fingerprints for nginx

An nginx module that gives the fingerprints of a client as variables: JA3
and JA4 of its TLS handshake, and the one of how it opens an HTTP/2
connection. A browser, a library or a bot sends the same ones on every
connection, whatever its `User-Agent` says.

It works with nginx and OpenSSL as they are: no patch, no rebuild, one
`.so` to load. It does not need the ModSecurity module, and gives its rules
their values if it is there ([below](#in-modsecurity-rules)).

## Use

```nginx
load_module modules/ngx_ssl_fingerprint_module.so;

http {
    log_format fp '$remote_addr "$request" $status ja4=$http_ssl_ja4 h2=$http2_fingerprint';

    server {
        listen 443 ssl;
        http2 on;
        ssl_certificate     cert.pem;
        ssl_certificate_key key.pem;
        access_log logs/access.log fp;

        location / {
            proxy_set_header X-JA4 $http_ssl_ja4;
            proxy_pass http://backend;
        }
    }
}
```

| Variable | |
| --- | --- |
| `$http_ssl_ja3`, `$http_ssl_ja3_hash` | [JA3](https://github.com/salesforce/ja3) and its MD5 |
| `$http_ssl_ja4` | [JA4](https://github.com/FoxIO-LLC/ja4) |
| `$http_ssl_greased` | `1` if the ClientHello has GREASE values, else `0` |
| `$http2_fingerprint` | the [HTTP/2 fingerprint](https://www.blackhat.com/docs/eu-17/materials/eu-17-Shuster-Passive-Fingerprinting-Of-HTTP2-Clients-wp.pdf): settings, window update, priorities, the order of the pseudo-headers |
| `$stream_ssl_ja3`, `$stream_ssl_ja3_hash`, `$stream_ssl_ja4`, `$stream_ssl_greased` | the same in `stream`, for servers with `listen ... ssl` |

A variable has no value (`-` in a log) where there is nothing to make it
of: the TLS ones without TLS, the HTTP/2 one for another protocol. The TLS
ones work for HTTP/3 too, with nginx 1.29.1 or newer built with OpenSSL
3.5.1 or newer (as the official packages for Debian 13 are). Else nginx has
its own code for QUIC, which takes the callback this module needs, and the
variables have no value in HTTP/3 requests.

| Directive | Default | |
| --- | --- | --- |
| `ja3 on \| off` | `on` | `off`: the JA3 variables and `..._greased` have no value |
| `ja4 on \| off` | `on` | `off`: the JA4 variable has no value |
| `ja3_hash_sorted on \| off` | `on` | `on`: JA3 with the extensions sorted. Browsers send them in a random order, so that the JA3 as it was published (`off`) differs on each of their connections |

Context: `http`, `server`, `location`, `if in location`; and `stream`,
`server`.

### In ModSecurity rules

```nginx
modsecurity_tx_var ssl_ja4 $http_ssl_ja4;
modsecurity_rules '
    SecRule TX:ssl_ja4 "@streq t13d1516h2_8daaf6152771_02713d6af862" "id:1000,phase:1,deny,status:403,log"
';
```

## Build

As [the ModSecurity module](../nginx/README.md#compilation), against a
configured nginx source tree of the version and options that will load it:

```sh
export NGINX_SOURCE_DIR=/path/to/nginx-1.30.9
export NGINX_BUILD_DIR=/path/to/nginx-1.30.9/objs
cargo build --release -p nginx-fingerprint
cp target/release/libngx_ssl_fingerprint_module.so /path/to/nginx/modules/ngx_ssl_fingerprint_module.so
```

nginx must have been configured with `--with-http_ssl_module`, and with
`--with-http_v2_module` and `--with-stream --with-stream_ssl_module` for
what is about them. An nginx with its own OpenSSL inside must export it to
modules, which is what a packaged nginx, linked to the system's, does by
itself. BoringSSL and LibreSSL were not tried.

## How it works

- **TLS:** OpenSSL gives each handshake message as it came to a callback
  (`SSL_CTX_set_msg_callback`). The module keeps the ClientHello, and takes
  the callback off the connection when the handshake is complete.
- **HTTP/2:** nginx reads a connection through a function pointer. The
  module puts its own function there before nginx reads the first byte, and
  takes it out when the headers of the first request were read.

A fingerprint is made when a variable first asks for it, and kept for the
connection. The requests after the first cost nothing more. Measured with one worker, in
CPU time per new connection with one request (aarch64, OpenSSL 3.5):

| | without the module | loaded | all variables used |
| --- | ---: | ---: | ---: |
| TLS, HTTP/1.1 | 213 µs | 217 µs | 218 µs |
| TLS, HTTP/2 | 298 µs | 304 µs | 310 µs |
| Next request of a connection | 4.4 µs | 4.5 µs | 4.6 µs |

The parsing of what a client sends is the crate
[client-fingerprint](../../crates/client-fingerprint/), which has no
`unsafe` code and is fuzzed (`fuzz/`, the target `fingerprint`).

## Differences from nginx-ssl-fingerprint

The variables and directives have the names of
[nginx-ssl-fingerprint](https://github.com/phuslu/nginx-ssl-fingerprint),
which patches nginx and OpenSSL, and the values are the same
(compared with its commit `3c58abe`; `test/nginx/fingerprint.sh` runs on
both), but for:

- **`$http2_fingerprint` is the one of the connection:** every request has
  the value of the first. There, the priority and pseudo-header parts are
  those of the request, so that one client has several values.
- **`ja3_hash_sorted` is that of the request's location:** there, the first
  request of a connection decides for the others.
- **Limits:** at most 32 settings of an HTTP/2 client are in its
  fingerprint, and the headers of a first request that are over 64 KB are
  not read to their end.

## Tests

`test/nginx/build.sh`, then `test/nginx/fingerprint.sh` (see there).
