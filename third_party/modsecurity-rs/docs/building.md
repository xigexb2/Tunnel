# Building and using the library

## Build

```sh
cargo build --release
```

You need stable Rust, a C compiler and the libxml2 development package
(2.14 or newer). Lua, LMDB and, when it is not installed, PCRE2 are built
from bundled sources. `--all-features` also needs libfuzzy (the ssdeep
development package), which the tests compare `@fuzzyHash` with. The
result is `target/release/libmodsecurity.so` (the C library) and the
`modsecurity` Rust crate.

To use it in place of the C++ library, install `libmodsecurity.so` as
`libmodsecurity.so.3`; ModSecurity-nginx and the other connectors load it
as they are. The nginx module of this repository, which has the engine
inside, is built as described in
[connectors/nginx/README.md](../connectors/nginx/README.md).

## Cargo features

On by default:

| Feature | Enables |
|---|---|
| `libxml2` | XML bodies, `@validateSchema`, `@validateDTD` |
| `lua` | `SecRuleScript`, Lua in `@inspectFile`, transformations in Lua (`t:lua:script.lua`) |
| `maxmind` | `@geoLookup` (`SecGeoLookupDb`, and `SecAsnLookupDb` for the autonomous system) |
| `lmdb` | persistent collections (`IP`, `SESSION`, `USER`, ...) shared between processes |
| `ssdeep` | `@fuzzyHash` |
| `https-client` | `SecRemoteRules`, the HTTPS audit log, remote `@pmFromFile` and `@ipMatchFromFile` lists |
| `audit-log-encryption` | parts of the JSON audit log encrypted to a public key (`SecAuditLogEncryptedParts`), and `modsec-audit-decrypt` |
| `openapi` | `SecOpenApiSpec`: requests checked against an OpenAPI document |

The first six are the optional dependencies of the C++ build; the last two
are not in the C++ library. Off by default: `redb` (persistent collections
in a pure Rust store instead of LMDB), `http` and `tower` (the Rust
middleware), and `regex-dollar-endonly` (`$` in `@rx` matches only at the
end of the value, as with the C++ build option
`MODSEC_REGEX_DOLLAR_ENDONLY`). `--no-default-features` builds the core
alone.

## From Rust

```rust
use modsecurity::inspection::Inspection;
use modsecurity::{ModSecurity, RulesBuilder};

let engine = ModSecurity::new();
let mut rules = RulesBuilder::new();
rules.load_from_uri("modsecurity.conf").ok();
// The rules transactions run: they do not change any more.
let rules = rules.build();

// Each step returns `Err(Blocked)` when the rules interrupt the exchange.
let outcome = (|| {
    let client = "10.0.0.7:51234".parse().unwrap();
    let server = "10.0.0.1:80".parse().unwrap();
    let head = Inspection::new(&engine, &rules).connection(client, server)?;
    let body = head.request_head(b"GET", b"/?id=1", b"1.1", [("Host", "example.com")])?;
    let response = body.finish()?;
    response.response_head(200, "HTTP 1.1", [("Content-Type", "text/html")])?.finish()
})();
if let Err(blocked) = outcome {
    println!("blocked with status {}", blocked.intervention().status);
}
```

With the `tower` feature, `modsecurity::middleware::ModSecurityLayer` puts
the firewall in front of any tower service (axum, hyper, ...): see
[examples/axum](../examples/axum).

## Testing

```sh
cargo test
```

runs the unit tests and the original ModSecurity regression and unit
suites. `test/crs/run.sh` runs the OWASP CRS regression suite through
nginx, and `test/differential/run.sh` compares the outputs with the C++
library's on CRS traffic. [CLAUDE.md](../CLAUDE.md) has the full checklist
for a change.
