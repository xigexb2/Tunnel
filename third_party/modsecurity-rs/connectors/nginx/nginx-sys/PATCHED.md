# nginx-sys 0.5.0, built with bindgen 0.73.2

This is the `nginx-sys` 0.5.0 crate as published on crates.io (ngx-rust
commit `11282803e1`, see `.cargo_vcs_info.json`) with two changes. Its build
dependency `bindgen` is `0.73.2` instead of `0.72` (`Cargo.toml` and
`Cargo.toml.orig`). The workspace uses it in place of the published crate
(`[patch.crates-io]` in the root `Cargo.toml`).

`Cargo.toml` also allows the lint `suspicious_runtime_symbol_definitions`
(Rust 1.100), which the generated declarations of libc's `memcpy`,
`strlen`, ... trigger (`c_ulong` sizes; the same type as `usize` on the
targets built). Cargo caps the lints of a crate from the registry; a path
dependency gets them, so they would show in every build of the connector.

## Why

bindgen 0.72 computes the position of a bit field itself, and gets it wrong
when the bit fields start in the middle of a storage unit and one of them
would cross into the next unit: the C compiler starts that field in the next
unit, bindgen does not (rust-lang/rust-bindgen#3384). nginx 1.29.3 added
`in_port_t port` right before the flags of `ngx_http_request_t`, which puts
them there. Built against nginx 1.30.8 with bindgen 0.72.1, 57 of the
request's flags are 2 bits off, from `uri_changes` on: the connector read
`keepalive`, `chunked`, `header_sent`, `error_page` and the request body
flags wrong, and setting `request_body_in_single_buf` and the others wrote
into other flags. `size_of` agrees, so only a comparison of the bits shows
it. The smoke test and the CRS suite failed through nginx 1.30.8 (a request
body over the limit let through, `Connection: close` for a kept-alive
response, nginx's error page instead of the configured one).

bindgen 0.73.2 places every bit field where the C compiler does: compared
for all 125 bit fields of `ngx_http_request_t`, `ngx_buf_t`,
`ngx_variable_value_t`, `ngx_http_core_loc_conf_t`, `ngx_http_headers_in_t`
and `ngx_connection_t` on nginx 1.30.8 (gcc 13.3, x86-64), where 0.72.1
has the 57 above wrong. nginx 1.28 is not affected by the bug (its flags
start at an aligned offset), and 0.73.2 gives it the same layout as before.

ngx-rust has the update on its main branch (commit `1070e74170`, "update
bindgen to 0.73", nginx/ngx-rust#338) but no release with it yet; main also
has breaking changes to the crate's API. Remove this copy and the patch when
an `nginx-sys` release depends on bindgen 0.73 or later.

License: Apache-2.0, as the crate (`LICENSE`).
