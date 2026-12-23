//! A challenge provider (Cloudflare Turnstile, hCaptcha, Google reCAPTCHA
//! v2) in place of the proof of work of the challenge page
//! (docs/challenge.md):
//!
//! - `modsecurity_challenge_provider` names the provider, the site's keys
//!   and what to do when the provider cannot be asked;
//! - `$modsecurity_challenge_provider` and `$modsecurity_challenge_site_key`
//!   put them in the page, whose script shows the provider's widget;
//! - `modsecurity_challenge_verify` (the location `/.msc/verify`) takes the
//!   widget's answer, asks the provider in a thread of nginx's thread pool,
//!   and gives a client the provider vouched for a pass: the cookie
//!   `msc_pass`, which `@verifyChallenge` then checks on each request,
//!   without the provider.

use core::ffi::{c_char, c_void};
use core::ptr;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use modsecurity::challenge::provider::{Answer, Provider, Verdict, Verifier};
use nginx_sys::{
    NGX_DONE, NGX_ERROR, NGX_HTTP_BAD_REQUEST, NGX_HTTP_FORBIDDEN, NGX_HTTP_INTERNAL_SERVER_ERROR, NGX_HTTP_NO_CONTENT,
    NGX_HTTP_NOT_ALLOWED, NGX_HTTP_NOT_FOUND, NGX_HTTP_SERVICE_UNAVAILABLE, NGX_HTTP_SPECIAL_RESPONSE, NGX_LOG_INFO,
    NGX_LOG_WARN, NGX_OK, ngx_command_t, ngx_conf_t, ngx_http_core_loc_conf_t, ngx_http_core_module,
    ngx_http_request_t, ngx_http_variable_value_t, ngx_int_t, ngx_uint_t,
};

use crate::context::{Ctx, LocConf, loc_conf};
use crate::module::{NGX_CONF_ERROR, NGX_CONF_OK, conf_catch_panic, conf_loc_conf, pool_cstr};
use crate::nginx::{Log, Request, bytes, catch_panic};

/// The most the page may post to `/.msc/verify`, in bytes: a token and an
/// answer of at most 4096 bytes each, and the names of the fields.
const MAX_BODY: usize = 8 * 1024;

/// How long the provider may take to answer when the directive does not
/// say.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

/// The provider when the directive names none.
const DEFAULT_PROVIDER: Provider = Provider::HCaptcha;

/// What to do when the provider cannot be asked (it does not answer in
/// time, or not with a verdict).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnError {
    /// Refuse the answer (503): the page says to try again.
    Deny,
    /// Give the client a pass, as if the provider had vouched for it.
    Pass,
}

/// `modsecurity_challenge_provider` of a configuration level.
pub struct ProviderConf {
    pub provider: Provider,
    pub site_key: Vec<u8>,
    pub on_error: OnError,
    /// Whether the host the provider says the widget was solved on must be
    /// the request's.
    pub check_hostname: bool,
    /// Whether the secret is one the provider publishes for tests: its
    /// verdicts are for a site of the provider's and without the page's
    /// data, so only whether the provider says yes is checked.
    test_secret: bool,
    /// What the thread that asks the provider needs.
    remote: Arc<Remote>,
    /// The thread pool the provider is asked in.
    #[cfg(ngx_feature = "threads")]
    pool: ptr::NonNull<nginx_sys::ngx_thread_pool_t>,
    #[cfg(ngx_feature = "threads")]
    threads: &'static ThreadPoolFns,
}

/// nginx's thread pool functions, looked up in the running nginx instead of
/// linked. A module built for an nginx with threads (with --with-compat)
/// also loads into one built without them, which lacks these functions:
/// linked, they would make nginx refuse to load the module at all, provider
/// or not. Looked up, only `modsecurity_challenge_provider` is refused.
#[cfg(ngx_feature = "threads")]
struct ThreadPoolFns {
    pool_add: PoolAdd,
    task_alloc: TaskAlloc,
    task_post: TaskPost,
}

/// `ngx_thread_pool_add`, `ngx_thread_task_alloc` and `ngx_thread_task_post`
/// (src/core/ngx_thread_pool.h).
#[cfg(ngx_feature = "threads")]
type PoolAdd = unsafe extern "C" fn(*mut ngx_conf_t, *mut nginx_sys::ngx_str_t) -> *mut nginx_sys::ngx_thread_pool_t;
#[cfg(ngx_feature = "threads")]
type TaskAlloc = unsafe extern "C" fn(*mut nginx_sys::ngx_pool_t, usize) -> *mut nginx_sys::ngx_thread_task_t;
#[cfg(ngx_feature = "threads")]
type TaskPost = unsafe extern "C" fn(*mut nginx_sys::ngx_thread_pool_t, *mut nginx_sys::ngx_thread_task_t) -> ngx_int_t;

#[cfg(ngx_feature = "threads")]
impl ThreadPoolFns {
    /// The functions, or `None` when this nginx has no thread pools.
    fn get() -> Option<&'static ThreadPoolFns> {
        static FNS: std::sync::OnceLock<Option<ThreadPoolFns>> = std::sync::OnceLock::new();
        FNS.get_or_init(|| {
            let find = |name: &core::ffi::CStr| {
                // SAFETY: a lookup in the global symbols (nginx's and the
                // libraries it loaded) by a NUL-terminated name.
                ptr::NonNull::new(unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) })
            };
            let (pool_add, task_alloc, task_post) =
                (find(c"ngx_thread_pool_add")?, find(c"ngx_thread_task_alloc")?, find(c"ngx_thread_task_post")?);
            // SAFETY: nginx's functions of these names, whose C signatures
            // the types repeat.
            unsafe {
                Some(ThreadPoolFns {
                    pool_add: core::mem::transmute::<*mut c_void, PoolAdd>(pool_add.as_ptr()),
                    task_alloc: core::mem::transmute::<*mut c_void, TaskAlloc>(task_alloc.as_ptr()),
                    task_post: core::mem::transmute::<*mut c_void, TaskPost>(task_post.as_ptr()),
                })
            }
        })
        .as_ref()
    }
}

/// The client of the provider and the site's secret.
struct Remote {
    verifier: Verifier,
    secret: Vec<u8>,
}

/// The arguments of `modsecurity_challenge_provider`.
#[derive(Debug, PartialEq, Eq)]
struct ProviderArgs<'a> {
    provider: Provider,
    site_key: &'a [u8],
    secret_file: &'a [u8],
    timeout: Duration,
    on_error: OnError,
    check_hostname: bool,
    verify_url: Option<&'a str>,
    thread_pool: Option<&'a [u8]>,
}

/// Reads `[NAME] key=value ...`.
fn parse_args<'a>(args: &[&'a [u8]]) -> Result<ProviderArgs<'a>, String> {
    // The provider's name, unless the first argument is a parameter: then
    // hCaptcha.
    let (provider, params) = match args.split_first() {
        Some((name, params)) if !name.contains(&b'=') => {
            let name = String::from_utf8_lossy(name);
            let provider = Provider::from_name(&name)
                .ok_or_else(|| format!("unknown provider \"{name}\" (turnstile, hcaptcha or recaptcha)"))?;
            (provider, params)
        }
        _ => (DEFAULT_PROVIDER, args),
    };
    let mut parsed = ProviderArgs {
        provider,
        site_key: &[],
        secret_file: &[],
        timeout: DEFAULT_TIMEOUT,
        on_error: OnError::Deny,
        check_hostname: true,
        verify_url: None,
        thread_pool: None,
    };
    for param in params {
        let Some(eq) = param.iter().position(|&b| b == b'=') else {
            return Err(format!("\"{}\" is not key=value", String::from_utf8_lossy(param)));
        };
        let (key, value) = (&param[..eq], &param[eq + 1..]);
        let bad = || format!("invalid {}", String::from_utf8_lossy(param));
        if value.is_empty() {
            return Err(bad());
        }
        match key {
            b"site_key" => parsed.site_key = value,
            b"secret" => parsed.secret_file = value,
            b"timeout" => parsed.timeout = parse_duration(value).ok_or_else(bad)?,
            b"on_error" => {
                parsed.on_error = match value {
                    b"deny" => OnError::Deny,
                    b"pass" => OnError::Pass,
                    _ => return Err(bad()),
                }
            }
            b"check_hostname" => {
                parsed.check_hostname = match value {
                    b"on" => true,
                    b"off" => false,
                    _ => return Err(bad()),
                }
            }
            b"verify_url" => parsed.verify_url = Some(std::str::from_utf8(value).map_err(|_| bad())?),
            b"thread_pool" => parsed.thread_pool = Some(value),
            _ => return Err(format!("unknown parameter \"{}\"", String::from_utf8_lossy(key))),
        }
    }
    if parsed.site_key.is_empty() || parsed.secret_file.is_empty() {
        return Err("site_key= and secret= are needed".to_string());
    }
    // The page puts the key in an attribute: no quote, no markup.
    if !parsed.site_key.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')) {
        return Err("the site key has characters a key does not have".to_string());
    }
    Ok(parsed)
}

/// `5s`, `500ms`, `5` (seconds), between 1 ms and 60 s.
fn parse_duration(text: &[u8]) -> Option<Duration> {
    let text = std::str::from_utf8(text).ok()?;
    let duration = if let Some(ms) = text.strip_suffix("ms") {
        Duration::from_millis(ms.parse().ok()?)
    } else {
        Duration::from_secs(text.strip_suffix('s').unwrap_or(text).parse().ok()?)
    };
    (Duration::from_millis(1)..=Duration::from_secs(60)).contains(&duration).then_some(duration)
}

/// Reads the secret file: its bytes without the white space around them.
fn read_secret(file: &[u8]) -> Result<Vec<u8>, Option<String>> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::path::Path::new(std::ffi::OsStr::from_bytes(file));
    let secret = std::fs::read(path).map_err(|e| Some(format!("cannot read the secret {}: {e}", path.display())))?;
    let secret = secret.trim_ascii();
    if secret.is_empty() {
        return Err(Some(format!("the secret {} is empty", path.display())));
    }
    Ok(secret.to_vec())
}

/// `modsecurity_challenge_provider [NAME] site_key=KEY secret=FILE
/// [timeout=5s] [on_error=deny|pass] [check_hostname=on|off]
/// [verify_url=URL] [thread_pool=NAME]`
///
/// # Safety
/// Called by nginx with the configuration and this module's location
/// configuration.
pub unsafe extern "C" fn ngx_conf_set_challenge_provider(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    conf: *mut c_void,
) -> *mut c_char {
    let mcf = conf as *mut LocConf;
    // SAFETY: nginx calls setters with a valid configuration and our conf.
    unsafe {
        conf_catch_panic(cf, "modsecurity_challenge_provider", NGX_CONF_ERROR, || {
            // nginx names the directive before the message.
            let error = |message: String| pool_cstr((*cf).pool, &message);
            if (*mcf).challenge.is_some() {
                return error("is duplicate".to_string());
            }
            let count = (*(*cf).args).nelts;
            let args: Vec<&[u8]> = (1..count).map(|n| bytes(arg_ref(cf, n))).collect();
            let parsed = match parse_args(&args) {
                Ok(parsed) => parsed,
                Err(message) => return error(message),
            };
            match provider_conf(cf, &parsed) {
                Ok(provider) => {
                    (*mcf).challenge = Some(Rc::new(provider));
                    NGX_CONF_OK
                }
                Err(Some(message)) => error(message),
                // nginx has logged why.
                Err(None) => NGX_CONF_ERROR,
            }
        })
    }
}

/// The configuration of `parsed`: its secret read, its thread pool added.
/// An error says why, or is `None` when nginx logged it.
///
/// # Safety
/// `cf` must be the current configuration.
#[cfg(ngx_feature = "threads")]
unsafe fn provider_conf(cf: *mut ngx_conf_t, parsed: &ProviderArgs<'_>) -> Result<ProviderConf, Option<String>> {
    let threads = ThreadPoolFns::get().ok_or_else(|| Some(NEEDS_THREADS.to_string()))?;
    let secret = read_secret(parsed.secret_file)?;
    let test_secret = parsed.provider.is_test_secret(&secret);
    if test_secret {
        // SAFETY: the current configuration's log.
        unsafe { Log::new((*cf).log) }.error(
            NGX_LOG_WARN as ngx_uint_t,
            format!(
                "ModSecurity: modsecurity_challenge_provider has a test secret of {}: the provider's verdict is \
                 the secret's, for any site and any challenge; not for production",
                parsed.provider.name()
            )
            .as_bytes(),
        );
    }
    // Named, or the default one (as `aio threads` asks for it), which
    // nginx makes when it starts the workers.
    let mut name = parsed.thread_pool.map(|n| nginx_sys::ngx_str_t { len: n.len(), data: n.as_ptr() as *mut u8 });
    let name = name.as_mut().map_or(ptr::null_mut(), |n| n as *mut _);
    // SAFETY: the current configuration; nginx copies the name's
    // `ngx_str_t`, whose bytes are the argument's, in the configuration's
    // pool.
    let pool = ptr::NonNull::new(unsafe { (threads.pool_add)(cf, name) }).ok_or(None)?;
    let url = parsed.verify_url.unwrap_or(parsed.provider.verify_url());
    Ok(ProviderConf {
        provider: parsed.provider,
        site_key: parsed.site_key.to_vec(),
        on_error: parsed.on_error,
        check_hostname: parsed.check_hostname,
        test_secret,
        remote: Arc::new(Remote { verifier: Verifier::new(url, parsed.timeout), secret }),
        pool,
        threads,
    })
}

#[cfg(not(ngx_feature = "threads"))]
unsafe fn provider_conf(_cf: *mut ngx_conf_t, _parsed: &ProviderArgs<'_>) -> Result<ProviderConf, Option<String>> {
    Err(Some(NEEDS_THREADS.to_string()))
}

/// Why `modsecurity_challenge_provider` is refused by an nginx without
/// thread pools.
const NEEDS_THREADS: &str = "needs an nginx built with --with-threads";

/// The `n`-th argument of the directive, in place.
///
/// # Safety
/// `cf` must be a configuration with at least `n + 1` arguments.
unsafe fn arg_ref<'a>(cf: *mut ngx_conf_t, n: usize) -> &'a nginx_sys::ngx_str_t {
    // SAFETY: per the contract; the arguments live in the configuration's
    // pool, as long as the configuration.
    unsafe { &*((*(*cf).args).elts as *const nginx_sys::ngx_str_t).add(n) }
}

/// `modsecurity_challenge_verify`: the location answers the challenge page
/// with [`ngx_http_modsecurity_challenge_verify_handler`].
///
/// # Safety
/// Called by nginx with a location's configuration.
pub unsafe extern "C" fn ngx_conf_set_challenge_verify(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    _conf: *mut c_void,
) -> *mut c_char {
    // SAFETY: nginx calls setters with a valid configuration.
    unsafe {
        conf_catch_panic(cf, "modsecurity_challenge_verify", NGX_CONF_ERROR, || {
            let clcf = conf_loc_conf(cf, ptr::addr_of!(ngx_http_core_module)) as *mut ngx_http_core_loc_conf_t;
            (*clcf).handler = Some(ngx_http_modsecurity_challenge_verify_handler);
            NGX_CONF_OK
        })
    }
}

// ---------------------------------------------------------------------------
// The page's variables
// ---------------------------------------------------------------------------

/// `$modsecurity_challenge_provider`: the provider of the location
/// (`turnstile`, ...), empty without one.
///
/// # Safety
/// Called by nginx, as a variable handler.
pub unsafe extern "C" fn provider_variable(
    r: *mut ngx_http_request_t,
    v: *mut ngx_http_variable_value_t,
    _: usize,
) -> ngx_int_t {
    // SAFETY: called by nginx.
    unsafe { conf_variable(r, v, "$modsecurity_challenge_provider", |c| c.provider.name().as_bytes().to_vec()) }
}

/// `$modsecurity_challenge_site_key`: the provider's site key, empty
/// without a provider.
///
/// # Safety
/// Called by nginx, as a variable handler.
pub unsafe extern "C" fn site_key_variable(
    r: *mut ngx_http_request_t,
    v: *mut ngx_http_variable_value_t,
    _: usize,
) -> ngx_int_t {
    // SAFETY: called by nginx.
    unsafe { conf_variable(r, v, "$modsecurity_challenge_site_key", |c| c.site_key.clone()) }
}

/// Gives nginx `value` of the provider of the request's location, or an
/// empty value.
///
/// # Safety
/// Called by nginx, from a variable handler, with its arguments.
unsafe fn conf_variable(
    r: *mut ngx_http_request_t,
    v: *mut ngx_http_variable_value_t,
    name: &str,
    value: impl FnOnce(&ProviderConf) -> Vec<u8>,
) -> ngx_int_t {
    // SAFETY: nginx calls a variable handler with a valid request.
    let Some(mut request) = (unsafe { Request::new(r) }) else {
        return NGX_ERROR as ngx_int_t;
    };
    catch_panic(
        &mut request,
        name,
        |_| NGX_ERROR as ngx_int_t,
        |request| {
            let value = loc_conf(request).and_then(|c| c.challenge.as_deref()).map(value).unwrap_or_default();
            // SAFETY: the value nginx called the handler with.
            if unsafe { request.set_variable(v, &value) } { NGX_OK as ngx_int_t } else { NGX_ERROR as ngx_int_t }
        },
    )
}

// ---------------------------------------------------------------------------
// /.msc/verify
// ---------------------------------------------------------------------------

/// The content handler of `modsecurity_challenge_verify`: reads the body
/// the page posts, then goes on in [`body_read`].
///
/// # Safety
/// Called by nginx with a valid request.
pub unsafe extern "C" fn ngx_http_modsecurity_challenge_verify_handler(r: *mut ngx_http_request_t) -> ngx_int_t {
    // SAFETY: nginx calls a content handler with a valid request.
    let Some(mut request) = (unsafe { Request::new(r) }) else {
        return NGX_ERROR as ngx_int_t;
    };
    catch_panic(
        &mut request,
        "the challenge verification",
        |_| NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t,
        |request| {
            if request.method_name() != b"POST" {
                return NGX_HTTP_NOT_ALLOWED as ngx_int_t;
            }
            // SAFETY: a content handler may read the body; nothing borrowed
            // from the request is used after the call.
            let rc = unsafe { request.read_body(Some(body_read)) };
            if rc >= NGX_HTTP_SPECIAL_RESPONSE as ngx_int_t {
                return rc;
            }
            // `body_read` ends the request (`ngx_http_finalize_request`),
            // now or when the provider has answered.
            NGX_DONE as ngx_int_t
        },
    )
}

/// The body is read: checks it, and has the provider asked.
unsafe extern "C" fn body_read(r: *mut ngx_http_request_t) {
    // SAFETY: nginx calls the body handler with the request.
    let Some(mut request) = (unsafe { Request::new(r) }) else {
        return;
    };
    let rc =
        catch_panic(&mut request, "the challenge verification", |_| NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t, start);
    if rc != NGX_DONE as ngx_int_t {
        // SAFETY: nothing borrowed from the request is used after.
        unsafe { request.finalize(rc) };
    }
}

/// What the thread that asks the provider is given, and what it gives
/// back.
struct Job {
    /// The request; not touched by the thread.
    request: *mut ngx_http_request_t,
    remote: Arc<Remote>,
    response: String,
    remote_ip: String,
    /// The request's host, and the data the provider must echo.
    host: String,
    data: Option<String>,
    check_hostname: bool,
    on_error: OnError,
    /// The provider's verdict, or why there is none: set by the thread.
    result: Option<Result<Verdict, String>>,
}

/// Checks what the page posted, then has the provider asked: `NGX_DONE`,
/// or the status the request ends with.
fn start(request: &mut Request<'_>) -> ngx_int_t {
    let log = request.log();
    let refuse = |status: u32, why: &str| {
        log.error(NGX_LOG_INFO as ngx_uint_t, format!("ModSecurity: challenge answer refused: {why}").as_bytes());
        status as ngx_int_t
    };
    let Some(conf) = loc_conf(request).and_then(|c| c.challenge.clone()) else {
        return refuse(NGX_HTTP_NOT_FOUND, "no modsecurity_challenge_provider for this location");
    };
    // The page posts from the site itself: a browser says so.
    let mut fetch_site = None;
    request.for_each_header_in(|name, value| {
        if name.eq_ignore_ascii_case(b"sec-fetch-site") {
            fetch_site = Some(value.to_vec());
        }
    });
    if fetch_site.is_some_and(|site| site != b"same-origin") {
        return refuse(NGX_HTTP_FORBIDDEN, "posted from another site");
    }
    let mut body = Vec::new();
    let read = request.for_each_body_piece(|piece| {
        body.extend_from_slice(piece);
        if body.len() > MAX_BODY { core::ops::ControlFlow::Break(()) } else { core::ops::ControlFlow::Continue(()) }
    });
    match read {
        Ok(core::ops::ControlFlow::Continue(())) => {}
        Ok(core::ops::ControlFlow::Break(())) => return refuse(NGX_HTTP_BAD_REQUEST, "the body is too long"),
        Err(e) => return refuse(NGX_HTTP_INTERNAL_SERVER_ERROR, &format!("the body cannot be read: {e}")),
    }
    let answer = match Answer::parse(&body) {
        Ok(answer) => answer,
        Err(why) => return refuse(NGX_HTTP_BAD_REQUEST, why),
    };
    let remote_ip = String::from_utf8_lossy(request.client_addr()).into_owned();
    let host = String::from_utf8_lossy(request.host_name().unwrap_or_default()).into_owned();
    // Only a client that was given a challenge page has the provider
    // asked: the token of the page, for this client, not expired.
    let Some((ctx, _)) = Ctx::of(request) else {
        return refuse(NGX_HTTP_INTERNAL_SERVER_ERROR, "ModSecurity is off in this location");
    };
    if let Err(why) = ctx.transaction.verify_challenge_token(answer.token.as_bytes()) {
        return refuse(NGX_HTTP_FORBIDDEN, why);
    }
    let job = Job {
        request: request.as_ptr(),
        remote: Arc::clone(&conf.remote),
        data: (conf.provider.echoes_data() && !conf.test_secret).then(|| answer.echoed_data()),
        response: answer.response,
        remote_ip,
        host,
        check_hostname: conf.check_hostname && !conf.test_secret,
        on_error: conf.on_error,
        result: None,
    };
    ask(request, &conf, job)
}

/// Posts `job` to the thread pool: `NGX_DONE`, or 503 when the pool's
/// queue is full.
#[cfg(ngx_feature = "threads")]
fn ask(request: &mut Request<'_>, conf: &ProviderConf, job: Job) -> ngx_int_t {
    use nginx_sys::{ngx_http_request_empty_handler, ngx_thread_task_t};
    let r = request.as_ptr();
    // SAFETY: the task is allocated from the request's pool, which nginx
    // keeps while the request is `blocked` (`ngx_http_close_request` does
    // not free a blocked request); its context is a pointer to the job,
    // which `provider_answered` takes back. The thread reads and writes
    // the job only.
    unsafe {
        let task = (conf.threads.task_alloc)((*r).pool, core::mem::size_of::<*mut Job>()) as *mut ngx_thread_task_t;
        if task.is_null() {
            return NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t;
        }
        let job = Box::into_raw(Box::new(job));
        ((*task).ctx as *mut *mut Job).write(job);
        (*task).handler = Some(ask_provider);
        (*task).event.data = task as *mut c_void;
        (*task).event.handler = Some(provider_answered);
        if (conf.threads.task_post)(conf.pool.as_ptr(), task) != NGX_OK as ngx_int_t {
            drop(Box::from_raw(job));
            request.log().error(
                NGX_LOG_WARN as ngx_uint_t,
                b"ModSecurity: the challenge provider cannot be asked: the thread pool's queue is full",
            );
            return NGX_HTTP_SERVICE_UNAVAILABLE as ngx_int_t;
        }
        // As nginx does for its own thread tasks: the request is kept until
        // the task is done, and writes wait for it.
        (*(*r).main).set_blocked((*(*r).main).blocked() + 1);
        (*r).set_aio(1);
        (*r).write_event_handler = Some(ngx_http_request_empty_handler);
    }
    NGX_DONE as ngx_int_t
}

#[cfg(not(ngx_feature = "threads"))]
fn ask(_request: &mut Request<'_>, _conf: &ProviderConf, _job: Job) -> ngx_int_t {
    // `modsecurity_challenge_provider` refuses to be configured.
    NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t
}

/// In a thread of the pool: asks the provider.
///
/// # Safety
/// `data` is the context of a task [`ask`] posted.
#[cfg(ngx_feature = "threads")]
unsafe extern "C" fn ask_provider(data: *mut c_void, _log: *mut nginx_sys::ngx_log_t) {
    // SAFETY: the context is the pointer to the job, which only this
    // thread uses until the task is done.
    let job = unsafe { &mut **(data as *mut *mut Job) };
    let asked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        job.remote.verifier.verify(&job.remote.secret, &job.response, &job.remote_ip)
    }));
    job.result = Some(asked.unwrap_or_else(|_| Err("internal error".to_string())));
}

/// Back in the worker's thread, the provider asked: answers the request.
///
/// # Safety
/// Called by nginx with the event of a task [`ask`] posted.
#[cfg(ngx_feature = "threads")]
unsafe extern "C" fn provider_answered(ev: *mut nginx_sys::ngx_event_t) {
    use nginx_sys::{ngx_http_run_posted_requests, ngx_thread_task_t};
    // SAFETY: the event is the task's; its context the job `ask` boxed,
    // taken back here once. The request is alive: it is blocked.
    unsafe {
        let task = (*ev).data as *mut ngx_thread_task_t;
        let job = Box::from_raw(*((*task).ctx as *mut *mut Job));
        let r = job.request;
        let c = (*r).connection;
        (*(*r).main).set_blocked((*(*r).main).blocked() - 1);
        (*r).set_aio(0);
        // nginx ended the request while the provider was asked
        // (`ngx_http_terminate_request`: the connection is in error), and
        // left it a handler that finalizes it.
        if (*c).error() != 0 {
            if let Some(handler) = (*r).write_event_handler {
                handler(r);
            }
            ngx_http_run_posted_requests(c);
            return;
        }
        let Some(mut request) = Request::new(r) else { return };
        let rc = catch_panic(
            &mut request,
            "the challenge verification",
            |_| NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t,
            |request| answer(request, *job),
        );
        request.finalize(rc);
        ngx_http_run_posted_requests(c);
    }
}

/// The response to the page, from the provider's verdict.
#[cfg_attr(not(ngx_feature = "threads"), allow(dead_code))]
fn answer(request: &mut Request<'_>, job: Job) -> ngx_int_t {
    let log = request.log();
    match job.result.unwrap_or_else(|| Err("no answer".to_string())) {
        Ok(verdict) => match verdict.check(&job.host, job.data.as_deref(), job.check_hostname) {
            Ok(()) => give_pass(request),
            Err(why) => {
                log.error(
                    NGX_LOG_INFO as ngx_uint_t,
                    format!("ModSecurity: challenge answer refused: {why}").as_bytes(),
                );
                NGX_HTTP_FORBIDDEN as ngx_int_t
            }
        },
        Err(why) => {
            log.error(
                NGX_LOG_WARN as ngx_uint_t,
                format!("ModSecurity: the challenge provider cannot be asked: {why}").as_bytes(),
            );
            match job.on_error {
                OnError::Deny => NGX_HTTP_SERVICE_UNAVAILABLE as ngx_int_t,
                OnError::Pass => give_pass(request),
            }
        }
    }
}

/// Answers 204 with the cookie `msc_pass`: a pass for the client, for
/// `SecChallengeLifetime`.
fn give_pass(request: &mut Request<'_>) -> ngx_int_t {
    let Some((ctx, _)) = Ctx::of(request) else {
        return NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t;
    };
    let pass = ctx.transaction.issue_challenge_pass();
    let lifetime = ctx.transaction.challenge_lifetime();
    // The page's script never reads it (HttpOnly); it is sent back to this
    // site only, also on a link from another site (SameSite=Lax).
    let mut cookie = format!("msc_pass={pass}; Path=/; Max-Age={lifetime}; SameSite=Lax; HttpOnly");
    if request.is_tls() {
        cookie.push_str("; Secure");
    }
    if !request.add_header_out(c"Set-Cookie", cookie.as_bytes())
        || !request.add_header_out(c"Cache-Control", b"no-store")
    {
        return NGX_ERROR as ngx_int_t;
    }
    // SAFETY: the content of the request is this handler's.
    unsafe { request.send_header_only(NGX_HTTP_NO_CONTENT as ngx_uint_t) }
}
