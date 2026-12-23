//! Versions, the module's configuration structures, and the per-request
//! context with its creation and lookup.

use core::ffi::c_void;
use core::ptr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use modsecurity::{LoadError, ModSecurity, Rules, RulesBuilder, Transaction};
use nginx_sys::{ngx_flag_t, ngx_http_complex_value_t, ngx_int_t, ngx_uint_t};

use crate::module::ngx_http_modsecurity_module;
use crate::nginx::Request;

/// The connector this module stands in for, as ModSecurity reports it.
pub const MODSECURITY_NGINX_WHOAMI: &str = "ModSecurity-nginx v1.0.4";

/// `ngx_http_modsecurity_header_t` (sanity checks): a header sent to
/// ModSecurity.
#[cfg(feature = "sanity-checks")]
pub struct Header {
    pub name: Vec<u8>,
    pub value: Vec<u8>,
}

/// Per-request state (`ngx_http_modsecurity_ctx_t`).
///
/// The C struct is allocated from the request pool and its transaction is
/// freed by a pool cleanup; here the context is boxed and the same pool
/// cleanup drops it (see [`Ctx::start`]).
pub struct Ctx {
    pub transaction: Transaction<'static>,
    /// The rules the transaction has ([`LevelRules::built`]).
    pub rules: *const Rules,
    /// The response headers sent to ModSecurity, to compare with the headers
    /// sent to the client: other modules can change the headers after this
    /// one read them, so ModSecurity may have inspected only part of them.
    #[cfg(feature = "sanity-checks")]
    pub sanity_headers_out: Vec<Header>,
    pub body: RequestBody,
    pub response: Response,
    /// The last buffer of the response went to the next filters: what a
    /// handler still sends is not part of the response (see
    /// `body_filter::body_filter`).
    pub response_over: bool,
    /// The transaction was logged (early, on an intervention).
    pub logged: bool,
    /// How an intervention of ModSecurity ended the request, when one did
    /// (`$modsecurity_intervention`): ModSecurity is not asked about the
    /// rest of the request, nor about the response that takes its place.
    pub ended: Option<Ended>,
    /// The request phases run in the precontent phase: the access phase
    /// ended before this module's handler (see `access::precontent`).
    pub access_fallback: bool,
    /// The time this module spent on the request so far
    /// (`$modsecurity_time`, [`Ctx::timed`]). The log handler is not
    /// timed: nginx has written its access log by then, and nothing reads
    /// the variable after it.
    pub spent: Duration,
}

/// How an intervention ended a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    /// With the redirect of a `redirect` action.
    Redirected,
    /// Without one (`$modsecurity_deny`): the status of a `deny`, a
    /// `drop`, a `block` that is one of those or a body limit that
    /// rejects; an error in the place of a redirect that could not be
    /// sent; or, when the response was on its way, the end of the
    /// connection.
    Denied,
}

/// How far ModSecurity is with the response.
///
/// A response whose body the rules inspect is not sent as it comes: its
/// head and its body are held until the response body phase has run, so
/// that a rule of that phase can still refuse it with a status of its own.
/// (Passed on as it came, all but its last piece was with the client when
/// the rules saw it.)
#[derive(Debug, Default)]
pub enum Response {
    /// It has seen nothing of one.
    #[default]
    NotSeen,
    /// It has seen the head, and the response is passed on as it comes:
    /// its body is not inspected, or it has none (`has_body`: it is not
    /// the response to a `HEAD`, nor a 204, a 304 or a 101, as the header
    /// filter saw it; a `post_action` changes the request before the log
    /// phase). Also the response that took the place of one that was held
    /// (an error of nginx, the status of an intervention), of which
    /// nothing is kept. The response body phase runs at the end of the
    /// body, unless an intervention ended the request.
    Passing { has_body: bool },
    /// It has seen the head, which is not sent, and this is the body so
    /// far.
    Holding(Vec<u8>),
    /// The response body phase ran: what comes after the last buffer of
    /// the response is not given to ModSecurity. With what was held, if
    /// the response was: once it is released, nginx reads the body from
    /// here until the request is over, and it is not touched again.
    Inspected(Vec<u8>),
}

/// Where the request body is (`body_requested`, `waiting_more_body` and
/// `request_body_processed` of the C module).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestBody {
    /// Not asked for yet.
    NotRequested,
    /// Asked for, and read: ModSecurity can have it.
    Read,
    /// nginx is still reading it; the access handler runs again when it
    /// has, or when it gave up (`access::next_step`).
    Reading,
    /// Given to ModSecurity, and its request body phase run.
    Inspected,
    /// nginx refused it when it was asked for (an invalid chunk in what
    /// came with the headers), and ended the request with an error. The
    /// `error_page` of that error is given what nginx had read.
    Failed,
    /// nginx has it in a file this module could not read: the rules have
    /// not seen it, and the request is not served, also not by the
    /// `error_page` of the 500 it gets.
    Unreadable,
}

/// `ngx_http_modsecurity_main_conf_t`
pub struct MainConf {
    pub modsec: ModSecurity,
    pub rules_inline: ngx_uint_t,
    pub rules_file: ngx_uint_t,
    pub rules_remote: ngx_uint_t,
}

/// `ngx_http_modsecurity_conf_t`: per-location configuration. The flags are
/// `ngx_flag_t` so that nginx's `ngx_conf_set_flag_slot` sets them (and
/// reports errors) exactly as for the C module.
pub struct LocConf {
    pub rules: LevelRules,
    pub enable: ngx_flag_t,
    pub use_error_log: ngx_flag_t,
    /// `modsecurity_transaction_id` of this level, or the one it inherits.
    pub transaction_id: Option<ptr::NonNull<ngx_http_complex_value_t>>,
    /// The `modsecurity_tx_var` directives of this level, or the ones it
    /// inherits when it has none (`None` until merged).
    pub tx_vars: Option<Vec<TxVar>>,
    /// `modsecurity_challenge_provider` of this level, or the one it
    /// inherits.
    pub challenge: Option<std::rc::Rc<crate::challenge::ProviderConf>>,
}

/// The rules of a configuration level (`http`, a `server`, a `location`).
/// Its `modsecurity_rules*` directives load into a builder. When nginx
/// merges the level with its parent, the rules of the parent are added and
/// the whole is built. A level without such a directive has the rules of
/// its parent, the very same ones: a thousand locations that inherit their
/// rules have one rule set and one plan. (Each had a copy, 0.5 MB with
/// CRS.)
#[derive(Default)]
pub struct LevelRules {
    /// The rules of the level's own directives, until they are built.
    own: Option<RulesBuilder>,
    built: Option<Arc<Rules>>,
}

impl LevelRules {
    /// The builder of the level's own rules, for a directive to load into.
    pub fn builder(&mut self) -> &mut RulesBuilder {
        // nginx merges a level, which builds its rules, when it has read
        // all its directives.
        assert!(self.built.is_none(), "a directive after the rules of its level were built");
        self.own.get_or_insert_with(RulesBuilder::new)
    }

    /// Completes the rules of the level with those of `parent`, whose
    /// configuration is complete: its rules are built (once, for all its
    /// children).
    pub fn inherit(&mut self, parent: &mut LevelRules) -> Result<(), LoadError> {
        let parent = parent.build();
        match &mut self.own {
            Some(own) => own.merge(&parent).map(drop),
            None => {
                self.built = Some(parent);
                Ok(())
            }
        }
    }

    /// The rules, built now if they are not yet.
    pub fn build(&mut self) -> Arc<Rules> {
        let own = self.own.take();
        Arc::clone(self.built.get_or_insert_with(|| Arc::new(own.unwrap_or_default().build())))
    }

    /// The rules, when they are built.
    pub fn built(&self) -> Option<&Rules> {
        self.built.as_deref()
    }

    #[cfg(feature = "ddebug")]
    pub fn dump(&self) {
        match (&self.built, &self.own) {
            (Some(rules), _) => rules.dump(),
            (None, Some(builder)) => builder.dump(),
            (None, None) => {}
        }
    }
}

/// A `modsecurity_tx_var <key> <value>`: `TX:key` is set to the value,
/// evaluated for each request (it may hold nginx variables).
#[derive(Clone)]
pub struct TxVar {
    pub key: Vec<u8>,
    /// Compiled in the configuration pool, which outlives the requests.
    pub value: ptr::NonNull<ngx_http_complex_value_t>,
}

/// The module's configuration of the location of `request`.
pub fn loc_conf<'r>(request: &Request<'r>) -> Option<&'r LocConf> {
    // SAFETY: the location configuration of this module is a `LocConf`
    // (`ngx_http_modsecurity_create_conf`).
    unsafe { request.loc_conf(ptr::addr_of!(ngx_http_modsecurity_module)) }
}

/// The module's main configuration.
fn main_conf<'r>(request: &Request<'r>) -> Option<&'r MainConf> {
    // SAFETY: the main configuration of this module is a `MainConf`
    // (`ngx_http_modsecurity_create_main_conf`).
    unsafe { request.main_conf(ptr::addr_of!(ngx_http_modsecurity_module)) }
}

/// `ngx_http_filter_finalize_request(r, &ngx_http_modsecurity_module, rc)`:
/// ends the request from one of this module's filters, with `rc`.
pub fn finalize_from_filter(request: &mut Request<'_>, rc: ngx_int_t) -> ngx_int_t {
    // SAFETY: the callers are this module's filters.
    unsafe { request.finalize_from_filter(ptr::addr_of_mut!(ngx_http_modsecurity_module), rc) }
}

/// Ends the request from one of this module's filters with the status of
/// an intervention, which [`crate::intervention::process_intervention`]
/// just gave: its page, or with `redirect` the redirect whose `Location`
/// the response has (it is kept).
pub fn finalize_intervention_from_filter(request: &mut Request<'_>, redirect: bool, status: ngx_int_t) -> ngx_int_t {
    // nginx closes the connection of a request that a filter ended
    // (`ngx_http_finalize_request`, for `r->filter_finalize`), after a
    // response head it writes from `r->keepalive`: without this the client
    // is told `Connection: keep-alive`, and loses the next request it sends
    // on the connection.
    request.close_after_response();
    if !redirect {
        return finalize_from_filter(request, status);
    }
    // SAFETY: the callers are this module's filters.
    unsafe { request.finalize_redirect_from_filter(ptr::addr_of_mut!(ngx_http_modsecurity_module), status) }
}

/// Request pool cleanup releasing the context, and with it the
/// transaction (`ngx_http_modsecurity_cleanup`).
///
/// # Safety
/// Called by nginx with the context pointer registered in [`Ctx::start`].
pub unsafe extern "C" fn ngx_http_modsecurity_cleanup(data: *mut c_void) {
    if !data.is_null() {
        // SAFETY: data is the Box<Ctx> leaked by `create`, released once.
        let ctx = unsafe { Box::from_raw(data as *mut Ctx) };
        let what = "ModSecurity: internal error in the request cleanup";
        nginx_common::catch_panic(nginx_common::cycle_log(), what, || (), || drop(ctx));
    }
}

/// The cleanup handler as registered on request pools. Requests are
/// recognised by this exact value (see [`Ctx::find`]), so it is taken from
/// one static rather than from the function item at each use (Rust does
/// not guarantee a function has a single address).
static CLEANUP_HANDLER: unsafe extern "C" fn(*mut c_void) = ngx_http_modsecurity_cleanup;

impl Ctx {
    /// A context for `request`, with a transaction that has the rules of
    /// its location. `None` when the location has no configuration of
    /// this module, or when its `modsecurity_transaction_id` or a
    /// `modsecurity_tx_var` cannot be evaluated.
    fn new(request: &mut Request<'_>) -> Option<Ctx> {
        let started = Instant::now();
        let (main, conf) = (main_conf(request)?, loc_conf(request)?);

        // SAFETY (lifetime): the ModSecurity instance and the rule set live
        // in nginx's configuration pool, which outlives every request served
        // with that configuration (the C module relies on the same
        // guarantee with raw pointers). The transaction is dropped by the
        // request pool cleanup, before the configuration can go away.
        let ms: &'static ModSecurity = unsafe { &*ptr::addr_of!(main.modsec) };
        // SAFETY: as above.
        // An enabled level's rules are built when its configuration is
        // merged.
        let rules: &'static Rules = unsafe { &*ptr::addr_of!(conf.rules) }.built()?;
        let log = Some(Box::new(request.log()) as Box<dyn core::any::Any + Send>);

        // The values of the configuration may hold a variable of this
        // module, whose handler reads the context the request has now:
        // none, or after an internal redirect the one whose transaction
        // inspected the request so far.
        let mut transaction = if let Some(id) = conf.transaction_id {
            // SAFETY: compiled by the `modsecurity_transaction_id` directive.
            let id = unsafe { request.complex_value(id.as_ptr()) }?;
            Transaction::with_id(ms, rules, &String::from_utf8_lossy(&id), log)
        } else {
            Transaction::new(ms, rules, log)
        };

        // With a provider (`modsecurity_challenge_provider`) the page offers
        // its interactive challenge, which a rule's `challenge` without a
        // level then asks for.
        if conf.challenge.is_some() {
            transaction.offer_interactive_challenge();
        }

        // `modsecurity_tx_var`: the values nginx has that the request does
        // not (a TLS fingerprint, ...), for the rules of every phase. An
        // empty one leaves the variable unset, so that rules tell no value
        // from an empty one.
        for var in conf.tx_vars.as_deref().unwrap_or_default() {
            // SAFETY: compiled by the `modsecurity_tx_var` directive.
            let value = unsafe { request.complex_value(var.value.as_ptr()) }?;
            if !value.is_empty() {
                transaction.set_tx_var(&var.key, &value);
            }
        }

        Some(Ctx {
            transaction,
            rules,
            #[cfg(feature = "sanity-checks")]
            sanity_headers_out: Vec::with_capacity(12),
            body: RequestBody::NotRequested,
            response: Response::NotSeen,
            response_over: false,
            logged: false,
            ended: None,
            access_fallback: false,
            spent: started.elapsed(),
        })
    }

    /// Starts the inspection of `request` with the rules of the location
    /// it is in: a context with a new transaction, which the request's
    /// pool releases (`ngx_http_modsecurity_create_ctx`). A request that
    /// has a context (it came to a location with other rules,
    /// [`Ctx::has_other_rules`]) keeps it: the transaction so far is
    /// logged, and the new one takes its place. `false` when there is no
    /// context to make ([`Ctx::new`]) or nginx is out of memory; the
    /// request is then as it was.
    pub fn start(request: &mut Request<'_>) -> bool {
        let Some(mut new) = Ctx::new(request) else {
            return false;
        };
        if let Some((ctx, _)) = Ctx::of(request) {
            if !ctx.logged {
                ctx.timed(|ctx| ctx.transaction.process_logging());
            }
            // The time is the request's, whatever its transactions.
            new.spent += ctx.spent;
            *ctx = new;
            return true;
        }
        let ctx = Box::into_raw(Box::new(new));

        // SAFETY: the handler drops the box, which the context is until
        // then, and nothing else frees it.
        if !unsafe { request.add_cleanup(CLEANUP_HANDLER, ctx as *mut c_void) } {
            // SAFETY: the box made above, which nothing else has.
            drop(unsafe { Box::from_raw(ctx) });
            return false;
        }

        // SAFETY: this module is an HTTP module.
        unsafe { request.set_module_ctx(ptr::addr_of!(ngx_http_modsecurity_module), ctx as *mut c_void) };
        true
    }

    /// Runs `work`, a piece of what this module does for the request with
    /// ModSecurity (giving it the request or the response, running a
    /// phase), and adds the time it takes to [`Ctx::spent`]. Not for what
    /// nginx does meanwhile: the callers ask nginx for nothing that takes
    /// time (the next filters, the body of the request) with the context
    /// in hand.
    pub fn timed<T>(&mut self, work: impl FnOnce(&mut Ctx) -> T) -> T {
        let started = Instant::now();
        let result = work(self);
        self.spent += started.elapsed();
        result
    }

    /// Whether the request has come, by an internal redirect, to a
    /// location with other rules than the ones the transaction has, at a
    /// point where it can still be inspected with them: the transaction
    /// did not disrupt it, and has seen nothing of a response.
    pub fn has_other_rules(&self, request: &Request<'_>) -> bool {
        let rules = loc_conf(request).and_then(|conf| conf.rules.built());
        rules.is_some_and(|rules| !ptr::eq(rules, self.rules))
            && self.ended.is_none()
            && matches!(self.response, Response::NotSeen)
            && !request.header_sent()
    }

    /// The context of `request`, and the request for what the context is
    /// used with; `None` when ModSecurity does not inspect the request.
    ///
    /// The context is borrowed from the request: while it is in use, the
    /// request cannot be used `&mut`, which is how nginx is asked for what
    /// can call another handler of this module ([`Request`]). That
    /// handler takes the context here too.
    pub fn of<'a, 'r>(request: &'a mut Request<'r>) -> Option<(&'a mut Ctx, &'a Request<'r>)> {
        let ctx = Ctx::find(request);
        // SAFETY: the context is a box the pool of the request drops,
        // which is after the handler that has `request`. No other
        // reference to it is live: a handler has one `Request`
        // (`Request::new`), whose borrow the reference holds, and the
        // handlers nginx calls from this one run inside a call that needs
        // that borrow.
        unsafe { ctx.as_mut() }.map(|ctx| (ctx, &*request))
    }

    /// The context of `request`, or null (`ngx_http_modsecurity_get_module_ctx`).
    ///
    /// A subrequest has none: the transaction is the client's request's,
    /// and a subrequest (an `auth_request`, an SSI include) is not that
    /// request. It shares the pool of its main request, so the lookup of
    /// the pool cleanup below would find the main request's context.
    fn find(request: &Request<'_>) -> *mut Ctx {
        // SAFETY: this module is an HTTP module.
        let ctx = unsafe { request.module_ctx(ptr::addr_of!(ngx_http_modsecurity_module)) } as *mut Ctx;
        if !ctx.is_null() || request.is_subrequest() {
            return ctx;
        }
        // nginx clears the module contexts on an internal redirect; the
        // context is then found through its pool cleanup, as
        // `ngx_http_realip_module.c` finds its own.
        request.cleanup_data(CLEANUP_HANDLER).map_or(ptr::null_mut(), |data| data as *mut Ctx)
    }
}
