//! The header filter, which feeds the response status line and headers to
//! ModSecurity.

use nginx_sys::{
    NGX_HTTP_INTERNAL_SERVER_ERROR, ngx_http_output_header_filter_pt, ngx_http_request_t, ngx_http_top_header_filter,
    ngx_int_t,
};

use crate::context::{Ctx, Response, finalize_from_filter, finalize_intervention_from_filter};
use crate::intervention::{Intervention, process_intervention};
use crate::nginx::{Framing, Request, catch_panic};

static mut NGX_HTTP_NEXT_HEADER_FILTER: ngx_http_output_header_filter_pt = None;

/// Sends one response header to ModSecurity (recording it for the sanity
/// checks when they are compiled in).
fn add_header(ctx: &mut Ctx, name: &[u8], value: &[u8]) {
    #[cfg(feature = "sanity-checks")]
    store_header(ctx, name, value);
    ctx.transaction.add_response_header(name, value);
}

/// Records a header sent to ModSecurity, for the sanity checks
/// (`ngx_http_modsecurity_store_ctx_header`).
#[cfg(feature = "sanity-checks")]
pub fn store_header(ctx: &mut Ctx, name: &[u8], value: &[u8]) {
    ctx.sanity_headers_out.push(crate::context::Header { name: name.to_vec(), value: value.to_vec() });
}

/// Sends the headers nginx keeps outside of the list of response headers
/// (`ngx_http_modsecurity_headers_out`), in the order of the C module.
fn add_headers_nginx_generates(request: &Request<'_>, ctx: &mut Ctx) {
    // `Server`, `Date` and `Last-Modified` are written by nginx unless
    // the list of headers has them (those of a proxied response that are
    // passed on): then the list gives them, once and under the name sent.
    if let Some(server) = request.server_header() {
        add_header(ctx, b"Server", server);
    }
    if let Some(date) = request.date_header() {
        add_header(ctx, b"Date", &date);
    }
    // `Connection`, `Keep-Alive` and `Transfer-Encoding` are fields of an
    // HTTP/1.x response head only: HTTP/2 and HTTP/3 have no such fields,
    // and their header filters write none.
    let framing = (!request.is_http2() && !request.is_http3()).then(|| request.http1_framing());
    // A body sent in chunks has no `Content-Length`: the chunked filter
    // removes the one of a response with trailers.
    if let Some(length) = request.content_length().filter(|_| !framing.as_ref().is_some_and(|f| f.chunked)) {
        add_header(ctx, b"Content-Length", length.to_string().as_bytes());
    }
    if let Some(content_type) = request.content_type() {
        add_header(ctx, b"Content-Type", content_type);
    }
    if let Some(last_modified) = request.last_modified_header() {
        add_header(ctx, b"Last-Modified", &last_modified);
    }

    if let Some(framing) = framing {
        add_connection_headers(request, &framing, ctx);
    }
    if request.gzip_vary() {
        add_header(ctx, b"Vary", b"Accept-Encoding");
    }
}

/// Sends the headers about the connection that nginx writes in an HTTP/1.x
/// response head.
fn add_connection_headers(request: &Request<'_>, framing: &Framing, ctx: &mut Ctx) {
    let connection: &[u8] = if request.is_upgrade() {
        b"upgrade"
    } else if framing.keepalive {
        if let Some(timeout) = request.keepalive_header_timeout() {
            add_header(ctx, b"Keep-Alive", format!("timeout={}", timeout).as_bytes());
        }
        b"keep-alive"
    } else {
        b"close"
    };
    add_header(ctx, b"Connection", connection);

    if framing.chunked {
        add_header(ctx, b"Transfer-Encoding", b"chunked");
    }
}

/// Puts this module's header filter at the top of nginx's chain.
///
/// # Safety
/// Called once from postconfiguration.
pub unsafe fn ngx_http_modsecurity_header_filter_init() -> ngx_int_t {
    // SAFETY: nginx configures filters single-threaded.
    unsafe {
        NGX_HTTP_NEXT_HEADER_FILTER = ngx_http_top_header_filter;
        ngx_http_top_header_filter = Some(ngx_http_modsecurity_header_filter);
    }
    nginx_sys::NGX_OK as ngx_int_t
}

pub(crate) fn next_header_filter(request: &mut Request<'_>) -> ngx_int_t {
    // SAFETY: the next filter was saved at init, and is given the request
    // this filter was called with.
    unsafe {
        match NGX_HTTP_NEXT_HEADER_FILTER {
            Some(f) => f(request.as_ptr()),
            None => nginx_sys::NGX_OK as ngx_int_t,
        }
    }
}

/// Gives the response headers and status to ModSecurity and runs its
/// response headers phase: the intervention that comes of it.
fn inspect_headers(request: &Request<'_>, ctx: &mut Ctx) -> Intervention {
    // Not every header is in the list of response headers: nginx keeps some
    // as fields of `headers_out`, and `ngx_http_header_filter`, which writes
    // the response head straight to the write filter, generates others.
    // Those are worked out as nginx will send them; then the list is read,
    // which other modules in the chain may have added to.
    add_headers_nginx_generates(request, ctx);
    request.for_each_header_out(|name, value| add_header(ctx, name, value));

    // nginx answers with HTTP/1.1, unless the request came over HTTP/2 or
    // HTTP/3.
    let version = if request.is_http2() {
        "HTTP 2.0"
    } else if request.is_http3() {
        "HTTP 3.0"
    } else {
        "HTTP 1.1"
    };

    ctx.transaction.process_response_headers(u16::try_from(request.response_status()).unwrap_or(0), version);
    // Also for the response of an `error_page` (see the access handler).
    let intervention = process_intervention(ctx, request, false);

    if intervention.status().is_none() && ctx.transaction.response_body_is_inspected() {
        // The body filter is given the body in memory. Only for a body
        // the rules inspect: any other file is nginx's to send as it does
        // best (`sendfile`). (Before, every response of a request that is
        // inspected was read into memory, as in the C module.)
        request.keep_response_in_memory();
        // A body the rules inspect goes out whole. nginx cuts the ranges
        // of a `Range` request out of a file or a cached response before
        // the body filter of this module: the rules would see the pieces
        // the client chose, with the part headers of nginx between them,
        // and a client could take a text they refuse in two requests, or
        // in two ranges of one.
        request.send_no_ranges();
    }
    intervention
}

/// The header filter.
///
/// # Safety
/// Called by nginx with a valid request.
pub unsafe extern "C" fn ngx_http_modsecurity_header_filter(r: *mut ngx_http_request_t) -> ngx_int_t {
    // SAFETY: nginx calls the filter with a valid request.
    let Some(mut request) = (unsafe { Request::new(r) }) else {
        return nginx_sys::NGX_ERROR as ngx_int_t;
    };
    catch_panic(
        &mut request,
        "the header filter",
        |request| finalize_from_filter(request, NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t),
        header_filter,
    )
}

/// What the filter does with the head of a response.
enum Head {
    /// Pass it to the next filter.
    Pass,
    /// Keep it until the body is inspected ([`Response::Holding`]).
    Hold,
    /// End the request with the status of an intervention
    /// ([`Intervention::Status`]).
    Refuse { status: ngx_int_t, redirect: bool },
}

fn header_filter(request: &mut Request<'_>) -> ngx_int_t {
    // The response of a subrequest is not the response to the client: its
    // headers pass untouched (it has no context). Its body may become
    // part of the response (an SSI include, `add_after_body`), which the
    // body filter then sees as output of the main request: it is in
    // memory when the main response is
    // ([`Request::keep_response_in_memory`]). (With `sendfile`, an
    // included file was a buffer without data, and passed the response
    // body rules unseen.)
    let head = match Ctx::of(request) {
        Some((ctx, request)) => ctx.timed(|ctx| inspect_head(request, ctx)),
        None => Head::Pass,
    };
    match head {
        Head::Pass => next_header_filter(request),
        Head::Hold => nginx_sys::NGX_OK as ngx_int_t,
        Head::Refuse { status, redirect } => finalize_intervention_from_filter(request, redirect, status),
    }
}

/// Gives the head of the response to ModSecurity, when it is the response
/// the transaction inspects.
fn inspect_head(request: &Request<'_>, ctx: &mut Ctx) -> Head {
    if ctx.ended.is_some() || !matches!(ctx.response, Response::NotSeen) {
        // A second head for the request: nginx answers with an error in
        // the place of the response that is held.
        if matches!(ctx.response, Response::Holding(_)) {
            ctx.response = Response::Passing { has_body: true };
        }
        return Head::Pass;
    }

    ctx.response = Response::Passing { has_body: false };
    // The page nginx sends in the place of a response that is refused is
    // the site's answer, and no response for the rules: the request has
    // ended ([`Ctx::ended`]).
    if let Intervention::Status { status, redirect } = inspect_headers(request, ctx) {
        return Head::Refuse { status, redirect };
    }
    let has_body = !request.response_has_no_body();
    ctx.response = Response::Passing { has_body };

    // A response whose body the rules inspect is held until they have: the
    // head is not passed on now, the body filter does it.
    if ctx.transaction.response_body_is_inspected() && has_body {
        ctx.response = Response::Holding(Vec::new());
        return Head::Hold;
    }

    // The content length is left as it is, so the response body cannot be
    // changed in size. (The C module has the line that would unset it,
    // `r->headers_out.content_length_n = -1;`, commented out for its spdy
    // test.)
    Head::Pass
}
