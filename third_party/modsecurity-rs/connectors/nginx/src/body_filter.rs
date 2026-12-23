//! The body filter, which feeds the response body to ModSecurity.

use nginx_sys::{
    NGX_HTTP_INTERNAL_SERVER_ERROR, NGX_LOG_ERR, ngx_chain_t, ngx_http_output_body_filter_pt, ngx_http_request_t,
    ngx_http_top_body_filter, ngx_int_t, ngx_uint_t,
};

use crate::context::{Ctx, Response, finalize_from_filter, finalize_intervention_from_filter};
use crate::header_filter::next_header_filter;
use crate::intervention::{Intervention, process_intervention};
use crate::nginx::{Buffers, Request, catch_panic, consume};

static mut NGX_HTTP_NEXT_BODY_FILTER: ngx_http_output_body_filter_pt = None;

/// Puts this module's body filter at the top of nginx's chain.
///
/// # Safety
/// Called once from postconfiguration.
pub unsafe fn ngx_http_modsecurity_body_filter_init() -> ngx_int_t {
    // SAFETY: nginx configures filters single-threaded.
    unsafe {
        NGX_HTTP_NEXT_BODY_FILTER = ngx_http_top_body_filter;
        ngx_http_top_body_filter = Some(ngx_http_modsecurity_body_filter);
    }
    nginx_sys::NGX_OK as ngx_int_t
}

/// Gives `chain` to the filter after this one.
///
/// # Safety
/// `chain` must be null or a valid chain of the request.
unsafe fn next_body_filter(request: &mut Request<'_>, chain: *mut ngx_chain_t) -> ngx_int_t {
    // SAFETY: the next filter was saved at init; the chain is the caller's.
    unsafe {
        match NGX_HTTP_NEXT_BODY_FILTER {
            Some(f) => f(request.as_ptr(), chain),
            None => nginx_sys::NGX_OK as ngx_int_t,
        }
    }
}

/// What the filter does with the chain once ModSecurity has seen it.
enum Outcome {
    /// Pass it to the next filter.
    Pass,
    /// Return this to nginx.
    Return(ngx_int_t),
    /// End the request with this status.
    Finalize(ngx_int_t),
    /// End the request without a response: its head is out already, so
    /// nginx closes the connection and the client sees a body cut short.
    Abort,
    /// Nothing: the response is held ([`Response::Holding`]), and the
    /// chain was kept.
    Held,
    /// Send the response that was held, to which the chain was the last
    /// to be added; `last`: its body ends there.
    Release { last: bool },
    /// End the request with the status of an intervention
    /// ([`Intervention::Status`]), in the place of the response that was
    /// held.
    Refuse { status: ngx_int_t, redirect: bool },
    /// Send none of it: the response is over ([`Ctx::response_over`]).
    Drop,
}

/// Sanity checks (`MODSECURITY_SANITY_CHECKS`): the number of response
/// headers that were not inspected by ModSecurity.
#[cfg(feature = "sanity-checks")]
fn headers_not_inspected(request: &Request<'_>, ctx: &Ctx) -> usize {
    let mut worth_to_fail = 0;
    request.for_each_header_out(|name, value| {
        let found = ctx.sanity_headers_out.iter().any(|h| name == h.name.as_slice() && value == h.value.as_slice());
        if !found {
            worth_to_fail += 1;
        }
    });
    worth_to_fail
}

/// Gives the buffers of the response body to ModSecurity, and runs its
/// response body phase after the last one.
fn inspect_body(request: &Request<'_>, ctx: &mut Ctx, buffers: Buffers<'_>) -> Outcome {
    for buffer in buffers {
        ctx.transaction.append_response_body(buffer.data);
        // An intervention while the body goes out (the body limit) ends the
        // request; once the headers are sent, nginx closes the connection,
        // as for one after the last buffer below.
        match process_intervention(ctx, request, false) {
            Intervention::Status { status, .. } => return Outcome::Finalize(status),
            Intervention::HeadersSent => return Outcome::Abort,
            Intervention::None => {}
        }

        // Only `last_buf` ends the body: `last_in_chain` ends the output of
        // a subrequest, which this filter passes on untouched.
        if buffer.last {
            ctx.transaction.process_response_body();
            ctx.response = Response::Inspected(Vec::new());

            // The body is passed on as nginx produced it: it is not replaced
            // with ModSecurity's copy (nor its length adjusted, as
            // `xslt_body_filter()` would do).
            match process_intervention(ctx, request, false) {
                Intervention::Status { status, .. } => return Outcome::Return(status),
                Intervention::HeadersSent => return Outcome::Abort,
                Intervention::None => {}
            }
            // A filter before this one may put buffers after the last one
            // of the response (`sub_filter`, gzip): the transaction has
            // its whole body.
            break;
        }
    }
    Outcome::Pass
}

/// The body filter.
///
/// # Safety
/// Called by nginx with a valid request and output chain.
pub unsafe extern "C" fn ngx_http_modsecurity_body_filter(
    r: *mut ngx_http_request_t,
    input: *mut ngx_chain_t,
) -> ngx_int_t {
    // SAFETY: nginx calls the filter with a valid request.
    let Some(mut request) = (unsafe { Request::new(r) }) else {
        return nginx_sys::NGX_ERROR as ngx_int_t;
    };
    catch_panic(
        &mut request,
        "the body filter",
        |request| finalize_from_filter(request, NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t),
        // SAFETY: the chain nginx called the filter with.
        |request| unsafe { body_filter(request, input) },
    )
}

/// # Safety
/// `input` must be null or the chain the filter was called with.
unsafe fn body_filter(request: &mut Request<'_>, input: *mut ngx_chain_t) -> ngx_int_t {
    // The output of a subrequest (an SSI include, `add_after_body`) passes
    // untouched: the transaction is the main request's.
    let outcome = match Ctx::of(request) {
        // A response ends once: with its last buffer, or with the last
        // buffer of the page that took its place (the 412 nginx answers a
        // failed `If-Match` with, the page of an intervention). A page
        // that could not be written at once does not stop the handler of
        // the response it replaced (a file, a directory listing, a
        // cached response): it goes on and sends its body here, after the
        // response body phase and after the end of the page. Nothing of
        // that reaches the client. (It was passed on: a file the rules of
        // phase 4 deny followed the 412 page to a client that reads
        // slowly.)
        Some((ctx, request)) if !input.is_null() && !request.is_subrequest() => {
            if ctx.response_over {
                Outcome::Drop
            } else {
                // SAFETY: the chain the filter was called with.
                let outcome = ctx.timed(|ctx| unsafe { inspect(request, ctx, input) });
                ctx.response_over = match outcome {
                    // SAFETY: the chain of this call, which `inspect`
                    // left as it was.
                    Outcome::Pass => unsafe { Buffers::new(input) }.any(|buffer| buffer.last),
                    Outcome::Release { last } => last,
                    _ => false,
                };
                outcome
            }
        }
        _ => Outcome::Pass,
    };
    match outcome {
        // SAFETY: what this filter was called with.
        Outcome::Pass => unsafe { next_body_filter(request, input) },
        Outcome::Return(rc) => rc,
        Outcome::Finalize(rc) => finalize_from_filter(request, rc),
        // What `ngx_http_filter_finalize_request` comes to once the head
        // is sent, without its attempt at an error page (an "header
        // already sent" alert in the error log for every such request).
        Outcome::Abort => nginx_sys::NGX_ERROR as ngx_int_t,
        Outcome::Held => nginx_sys::NGX_OK as ngx_int_t,
        Outcome::Release { last } => release(request, last),
        Outcome::Refuse { status, redirect } => finalize_intervention_from_filter(request, redirect, status),
        Outcome::Drop => {
            // SAFETY: the chain of this call, which is not passed on.
            unsafe { consume(input) };
            // What is left of the page still has to go out. (With nothing
            // left, a call without a chain would reach nginx's write
            // filter with nothing to write.)
            if request.output_pending() {
                // SAFETY: no chain.
                unsafe { next_body_filter(request, core::ptr::null_mut()) }
            } else {
                nginx_sys::NGX_OK as ngx_int_t
            }
        }
    }
}

/// Gives `input` to ModSecurity, when the transaction still inspects the
/// body of the response.
///
/// # Safety
/// `input` must be the non-null chain the filter was called with.
unsafe fn inspect(request: &Request<'_>, ctx: &mut Ctx, input: *mut ngx_chain_t) -> Outcome {
    let holding = matches!(ctx.response, Response::Holding(_));
    if !holding && (ctx.ended.is_some() || matches!(ctx.response, Response::Inspected(_))) {
        return Outcome::Pass;
    }
    #[cfg(feature = "sanity-checks")]
    if headers_not_inspected(request, ctx) > 0 {
        return Outcome::Finalize(NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t);
    }
    if holding {
        // SAFETY: the chain the filter was called with.
        return unsafe { hold_body(request, ctx, input) };
    }
    // SAFETY: nginx's chain, unchanged until it is passed on.
    inspect_body(request, ctx, unsafe { Buffers::new(input) })
}

/// The body filter for a response that is held ([`Response::Holding`]):
/// gives `input` to ModSecurity and keeps it. Once the response body
/// phase has run (at the end of the body, or when ModSecurity has all it
/// takes of it: a body over `SecResponseBodyLimit` that is not rejected),
/// the head and what was kept go to the next filters, or the status of an
/// intervention does in their place.
///
/// # Safety
/// `input` must be the non-null chain the filter was called with.
unsafe fn hold_body(request: &Request<'_>, ctx: &mut Ctx, input: *mut ngx_chain_t) -> Outcome {
    let mut last = false;
    // SAFETY: nginx's chain, unchanged until it is consumed below.
    for buffer in unsafe { Buffers::new(input) } {
        // The header filter asked for the body in memory. A filter that
        // puts a part of a file in the chain all the same has made a body
        // the rules cannot be given: it is not sent, rather than sent
        // without that part (which is what keeping the data comes to) or
        // without the rules.
        if buffer.file_only {
            let message = b"ModSecurity: a buffer of the response body is a file that is not in memory: \
                            the response cannot be inspected";
            request.log().error(NGX_LOG_ERR as ngx_uint_t, message);
            return Outcome::Finalize(NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t);
        }
        if let Response::Holding(_) = ctx.response {
            ctx.transaction.append_response_body(buffer.data);
            // The body limit, with `Reject` and the rule engine on.
            if let Intervention::Status { status, redirect } = process_intervention(ctx, request, false) {
                return refuse(ctx, status, redirect);
            }
            // Past the limit the rules get no more of the body, with
            // `ProcessPartial` and with a `Reject` that only detects:
            // holding the rest would keep a body of any length in memory,
            // and the client waiting for it, for nothing.
            if buffer.last || ctx.transaction.response_body_limit_reached() {
                ctx.transaction.process_response_body();
                if let Response::Holding(held) = core::mem::take(&mut ctx.response) {
                    ctx.response = Response::Inspected(held);
                }
                if let Intervention::Status { status, redirect } = process_intervention(ctx, request, false) {
                    return refuse(ctx, status, redirect);
                }
            }
        }
        // What is held is sent in one piece, with the rest of this chain.
        if let Response::Holding(held) | Response::Inspected(held) = &mut ctx.response {
            held.extend_from_slice(buffer.data);
        }
        last |= buffer.last;
    }
    // The data is kept in a copy: whoever made the buffers has them back.
    // SAFETY: the chain of this call, which is not passed on.
    unsafe { consume(input) };

    match ctx.response {
        Response::Holding(_) => Outcome::Held,
        _ => Outcome::Release { last },
    }
}

/// A response that is held gets the status of an intervention in its
/// place: the client has nothing of it yet, so it gets that status and
/// its page (or the redirect), and none of what was held.
fn refuse(ctx: &mut Ctx, status: ngx_int_t, redirect: bool) -> Outcome {
    ctx.response = match ctx.response {
        Response::Inspected(_) => Response::Inspected(Vec::new()),
        _ => Response::Passing { has_body: true },
    };
    Outcome::Refuse { status, redirect }
}

/// Sends the response that was held, now that the rules have seen its
/// body ([`Response::Inspected`]): the head, then the body, which ends
/// there with `last`.
fn release(request: &mut Request<'_>, last: bool) -> ngx_int_t {
    let rc = next_header_filter(request);
    if rc == nginx_sys::NGX_ERROR as ngx_int_t || rc > nginx_sys::NGX_OK as ngx_int_t {
        return rc;
    }
    let chain = match Ctx::of(request) {
        Some((Ctx { response: Response::Inspected(held), .. }, _)) if held.is_empty() && !last => return rc,
        // SAFETY: what `Response::Inspected` has is not written again, and
        // the context it is in lives until the request pool is destroyed.
        Some((Ctx { response: Response::Inspected(held), .. }, request)) => unsafe { request.memory_chain(held, last) },
        _ => None,
    };
    match chain {
        // SAFETY: a chain made for the next filter.
        Some(chain) => unsafe { next_body_filter(request, chain) },
        None => nginx_sys::NGX_ERROR as ngx_int_t,
    }
}
