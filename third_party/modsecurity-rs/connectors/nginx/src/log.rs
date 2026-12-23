//! The log phase handler.

use nginx_sys::{NGX_ERROR, NGX_OK, ngx_http_request_t, ngx_int_t};

use crate::context::{Ctx, Response};
use crate::intervention::record_intervention;
use crate::nginx::{Request, catch_panic};

/// The log phase handler: logs the transaction, unless an intervention
/// already did, after the response body phase when the response ended
/// before it ran.
///
/// # Safety
/// Called by nginx (log phase) with a valid request.
pub unsafe extern "C" fn ngx_http_modsecurity_log_handler(r: *mut ngx_http_request_t) -> ngx_int_t {
    // SAFETY: nginx calls the handler with a valid request.
    let Some(mut request) = (unsafe { Request::new(r) }) else {
        return NGX_OK as ngx_int_t;
    };
    catch_panic(
        &mut request,
        "the log handler",
        |_| NGX_ERROR as ngx_int_t,
        |request| {
            if let Some((ctx, request)) = Ctx::of(request)
                && !ctx.logged
            {
                // The body filter runs the response body phase at the last
                // buffer of the response. A response that ends without one
                // (the backend left before the end of the body, the client
                // went away) did not get there: the phase runs here, on
                // what came of the body. Nothing can be done about the
                // response any more: an intervention is written to the
                // error log, the rules that match are logged, and the audit
                // log has the body.
                let unfinished = matches!(ctx.response, Response::Passing { has_body: true } | Response::Holding(_));
                if unfinished && ctx.ended.is_none() {
                    ctx.response = Response::Inspected(Vec::new());
                    ctx.transaction.process_response_body();
                    record_intervention(ctx, request);
                }
                ctx.transaction.process_logging();
            }
            NGX_OK as ngx_int_t
        },
    )
}
