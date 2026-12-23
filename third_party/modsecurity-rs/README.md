# ModSecurity, in Rust

A Rust implementation of [libmodsecurity v3](https://github.com/owasp-modsecurity/ModSecurity),
the engine of the ModSecurity web application firewall. It runs the same
rules, such as the [OWASP Core Rule Set](https://coreruleset.org) (CRS),
7 to 10 times faster and with less than half the memory.

## A drop-in replacement

It builds `libmodsecurity.so.3` with the same C API and ABI as the C++
library, so the connectors built for it, such as ModSecurity-nginx, use it
without a change: replace the library and restart.

```sh
cargo build --release    # target/release/libmodsecurity.so
```

Or use [the nginx module](connectors/nginx/README.md) of this repository:
one `.so` with the engine inside, and the same `modsecurity*` directives.

## Run it with Docker

The image is the official nginx image with the module loaded. Put the
rules in your nginx configuration, `default.conf`:

```nginx
server {
    listen 80;
    modsecurity on;
    modsecurity_rules '
        Include /etc/nginx/modsecurity/modsecurity.conf
        SecRuleEngine On
        Include /crs/crs-setup.conf.example
        Include /crs/rules/*.conf
    ';
    location / {
        proxy_pass http://app:8080;
    }
}
```

and run it with a [CRS checkout](https://github.com/coreruleset/coreruleset):

```sh
docker run -p 8080:80 \
    -v $PWD/default.conf:/etc/nginx/conf.d/default.conf:ro \
    -v $PWD/coreruleset:/crs:ro \
    ghcr.io/modsecurity-rs/nginx-modsecurity
```

[docker/nginx/README.md](docker/nginx/README.md) shows what else the image
can do.

## Benchmark

| CRS 4.8 | C++ (req/s) | Rust (req/s) | Speedup | p99 C++ | p99 Rust |
|---|---:|---:|---:|---:|---:|
| Paranoia level 1 | 1,087 | 7,589 | **7.0×** | 20.4 ms | 1.0 ms |
| Paranoia level 2 | 746 | 5,069 | **6.8×** | 31.3 ms | 1.6 ms |
| Paranoia level 3 | 656 | 4,445 | **6.8×** | 36.4 ms | 1.9 ms |
| Paranoia level 4 | 650 | 4,273 | **6.6×** | 37.3 ms | 2.0 ms |
| One request, level 1 ([C++'s benchmark](https://github.com/owasp-modsecurity/ModSecurity/tree/v3/master/test/benchmark)) | 1,329 | 9,109 | **6.9×** | 0.8 ms | 0.1 ms |

With CRS loaded, the process uses 48 MB (C++) and 25 MB (Rust); loading
CRS takes 38 ms and 83 ms.

CRS 4.8 on 60 requests (pages, forms, the attacks CRS covers, every kind of
request body), through the C API, one thread on one CPU. Both libraries
block the same requests. C++ is v3.0.18 with `-O2` and the same optional
libraries. Median of 10 rounds that alternate the two; counted in CPU
instructions, Rust does 7 to 9 times less work per request.
[How to run it](test/benchmark/run_library.sh).

In nginx, what the module costs a request for a small static page:

| nginx 1.28, one worker | req/s | p99 |
|---|---:|---:|
| nginx without the module | 229,836 | 0.2 ms |
| C++, module on, no rules | 40,080 | 0.9 ms |
| Rust, module on, no rules | 100,364 | 0.4 ms |
| C++, CRS at paranoia level 1 | 1,341 | 37.1 ms |
| Rust, CRS at paranoia level 1 | 8,642 | 3.7 ms |

With CRS, an SQL injection is blocked 2,211 (C++) and 12,210 (Rust) times
a second, and a form of 1 KB is inspected 276 and 4,078 times. C++ is
ModSecurity-nginx 1.0.5 with libmodsecurity 3.0.18, Rust is this
repository's module; 30 connections, median of 5 rounds that alternate
the three. [How to run it](test/benchmark/run_nginx.sh).

## Main features

- **Compatible:** it passes ModSecurity's own test suites and the CRS
  regression suite. Every difference from C++ is listed, with its reason,
  in [MIGRATION.md](MIGRATION.md).
- **Memory safe:** the engine has no `unsafe` code.
- **More than the C++ library:**
  - a [JavaScript challenge](docs/challenge.md) that keeps bots out;
  - requests checked against an [OpenAPI document](docs/openapi.md);
  - [JA3, JA4 and HTTP/2 fingerprints](connectors/nginx-fingerprint/README.md)
    of clients;
  - the client's autonomous system (`@geoLookup`);
  - an [encrypted audit log](docs/audit-log-encryption.md);
  - [transformations written in Lua](docs/lua-transformation.md);
  - [a configuration written in JSON](docs/json-configuration.md), for
    the programs that write one: a text needs no escaping, and every text
    can be written.
- **A Rust API**, and a tower middleware ([example](examples/axum)).

## Read more

- [docs/reference-manual.md](docs/reference-manual.md): every directive,
  variable, transformation, action and operator
- [docs/building.md](docs/building.md): building, the cargo features, the
  Rust API, testing
- [connectors/nginx](connectors/nginx/README.md): the nginx module
- [docker/nginx](docker/nginx/README.md): the container image
- [MIGRATION.md](MIGRATION.md): what differs from the C++ library
- [ARCHITECTURE.md](ARCHITECTURE.md): how the code is organised
- [docs/](docs/): the features above, in detail

## License

Apache License 2.0 (see [LICENSE](LICENSE)).
