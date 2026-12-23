//! Applying an intervention of ModSecurity to the request.

use nginx_sys::{NGX_HTTP_INTERNAL_SERVER_ERROR, NGX_LOG_ERR, ngx_int_t, ngx_uint_t};

use crate::context::{Ctx, Ended, loc_conf};
use crate::nginx::Request;

/// What a pending intervention of ModSecurity asks of the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Intervention {
    /// Nothing to do.
    None,
    /// End the request with this HTTP status; `redirect`: it is one of a
    /// redirect, whose `Location` the response has now.
    Status { status: ngx_int_t, redirect: bool },
    /// A status or a redirection, too late: the response headers were
    /// already sent.
    HeadersSent,
}

impl Intervention {
    /// The status to end the request with, if any.
    pub fn status(self) -> Option<ngx_int_t> {
        match self {
            Intervention::Status { status, .. } => Some(status),
            _ => None,
        }
    }
}

/// The pending intervention of the transaction, if any, written to the
/// error log.
fn take_intervention(ctx: &mut Ctx, request: &Request<'_>) -> Option<modsecurity::Intervention> {
    let it = ctx.transaction.intervention()?;

    // `modsecurity_use_error_log off` keeps the intervention out of the
    // nginx error log, and so does `nolog` in the rule that interrupted:
    // its intervention has no log text.
    if loc_conf(request).is_some_and(|conf| conf.use_error_log != 0) && !it.log.is_empty() {
        request.log().error(NGX_LOG_ERR as ngx_uint_t, it.log.as_bytes());
    }
    Some(it)
}

/// Takes a pending intervention that comes when the response is over (the
/// log phase): it is written to the error log and recorded for the
/// variables, and nothing else can be done with it.
pub fn record_intervention(ctx: &mut Ctx, request: &Request<'_>) {
    if let Some(it) = take_intervention(ctx, request) {
        ctx.ended = Some(if it.url.is_some() { Ended::Redirected } else { Ended::Denied });
    }
}

/// Applies a pending intervention to the request
/// (`ngx_http_modsecurity_process_intervention`), and records how it ends
/// the request ([`Ctx::ended`]).
///
/// With `early_log`, the transaction is logged right away when the
/// intervention has no redirection: nginx may not reach the log phase for
/// it.
pub fn process_intervention(ctx: &mut Ctx, request: &Request<'_>, early_log: bool) -> Intervention {
    let Some(it) = take_intervention(ctx, request) else {
        return Intervention::None;
    };
    let intervention = apply(ctx, request, &it, early_log);
    ctx.ended = Some(match intervention {
        Intervention::Status { redirect: true, .. } => Ended::Redirected,
        _ => Ended::Denied,
    });
    intervention
}

/// What `it` asks of the request, with what is done for it at once: the
/// `Location` of a redirect, the status for the audit log.
fn apply(ctx: &mut Ctx, request: &Request<'_>, it: &modsecurity::Intervention, early_log: bool) -> Intervention {
    let error = Intervention::Status { status: NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t, redirect: false };
    let Some(conf) = loc_conf(request) else {
        return error;
    };

    // The C connector reads the url as a C string: up to its first NUL.
    if let Some(url) = it.url.as_deref().map(crate::nginx::c_str) {
        // nginx writes the `Location` as it is given: a line end in it
        // would be the end of the header, and what follows a header of the
        // client's making (`redirect:/login?next=%{ARGS.next}`).
        if url.iter().any(|&b| b == b'\r' || b == b'\n') {
            if conf.use_error_log != 0 {
                let message = b"ModSecurity: the redirect URL contains CR or LF, not redirecting";
                request.log().error(NGX_LOG_ERR as ngx_uint_t, message);
            }
            return if request.header_sent() { Intervention::HeadersSent } else { error };
        }
        if request.header_sent() {
            return Intervention::HeadersSent;
        }
        let Some(_location) = request.set_location(url) else {
            return error;
        };
        #[cfg(feature = "sanity-checks")]
        crate::header_filter::store_header(ctx, _location.0, _location.1);
        return Intervention::Status { status: it.status as ngx_int_t, redirect: true };
    }

    // An intervention without a redirection has a status of its own: the
    // engine gives a `deny` with `status:200` a 403, as one without a
    // status. (The C module takes a 200 for no intervention.)
    //
    // The status is recorded for the audit log, which would otherwise lack
    // it when, for example, an `error_page` redirect follows. The rest of
    // that response, such as its headers, still does not reach it.
    ctx.transaction.update_status_code(it.status);
    if early_log {
        ctx.transaction.process_logging();
        ctx.logged = true;
    }
    if request.header_sent() {
        return Intervention::HeadersSent;
    }
    Intervention::Status { status: it.status as ngx_int_t, redirect: false }
}
