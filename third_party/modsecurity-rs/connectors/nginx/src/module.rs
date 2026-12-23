//! The nginx module: its definition, its directives and configuration, and
//! the registration of its handlers and filters.

use core::ffi::{c_char, c_void};
use core::mem::offset_of;
use core::ptr;
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use modsecurity::{
    LoadError, MODSECURITY_MAJOR, MODSECURITY_MINOR, MODSECURITY_PATCHLEVEL, ModSecurity, ServerLogEntry,
    ServerLogFormat,
};
use nginx_sys::{
    NGX_CONF_1MORE, NGX_CONF_FLAG, NGX_CONF_NOARGS, NGX_CONF_TAKE1, NGX_CONF_TAKE2, NGX_CONF_UNSET, NGX_HTTP_LOC_CONF,
    NGX_HTTP_LOC_CONF_OFFSET, NGX_HTTP_MAIN_CONF, NGX_HTTP_MODULE, NGX_HTTP_SRV_CONF, NGX_LOG_INFO, NGX_LOG_NOTICE,
    NGX_LOG_WARN, NGX_OK, ngx_array_push, ngx_command_t, ngx_conf_set_flag_slot, ngx_conf_t, ngx_flag_t,
    ngx_http_compile_complex_value, ngx_http_compile_complex_value_t, ngx_http_complex_value_t, ngx_http_conf_ctx_t,
    ngx_http_core_main_conf_t, ngx_http_core_module, ngx_http_handler_pt, ngx_http_module_t,
    ngx_http_phases_NGX_HTTP_ACCESS_PHASE, ngx_http_phases_NGX_HTTP_LOG_PHASE,
    ngx_http_phases_NGX_HTTP_PRECONTENT_PHASE, ngx_int_t, ngx_module_t, ngx_palloc, ngx_pnalloc, ngx_str_t, ngx_uint_t,
};

use crate::access::{ngx_http_modsecurity_access_handler, ngx_http_modsecurity_precontent_handler};
use crate::body_filter::ngx_http_modsecurity_body_filter_init;
use crate::context::{LevelRules, LocConf, MODSECURITY_NGINX_WHOAMI, MainConf, TxVar};
use crate::header_filter::ngx_http_modsecurity_header_filter_init;
use crate::log::ngx_http_modsecurity_log_handler;
use crate::nginx::{Log, bytes, ngx_string, pool_move};

/// `NGX_CONF_OK`
pub(crate) const NGX_CONF_OK: *mut c_char = ptr::null_mut();
/// `NGX_CONF_ERROR`
pub(crate) const NGX_CONF_ERROR: *mut c_char = usize::MAX as *mut c_char;

// ---------------------------------------------------------------------------
// Helpers for the configuration callbacks
// ---------------------------------------------------------------------------

/// `ngx_http_conf_get_module_main_conf(cf, module)`
///
/// # Safety
/// `cf` must be an HTTP configuration context.
unsafe fn conf_main_conf(cf: *mut ngx_conf_t, module: *const ngx_module_t) -> *mut c_void {
    // SAFETY: in the http block cf->ctx is an ngx_http_conf_ctx_t.
    unsafe {
        let ctx = (*cf).ctx as *mut ngx_http_conf_ctx_t;
        *(*ctx).main_conf.add((*module).ctx_index)
    }
}

/// `ngx_http_conf_get_module_loc_conf(cf, module)`
///
/// # Safety
/// `cf` must be an HTTP configuration context.
pub(crate) unsafe fn conf_loc_conf(cf: *mut ngx_conf_t, module: *const ngx_module_t) -> *mut c_void {
    // SAFETY: in the http block cf->ctx is an ngx_http_conf_ctx_t.
    unsafe {
        let ctx = (*cf).ctx as *mut ngx_http_conf_ctx_t;
        *(*ctx).loc_conf.add((*module).ctx_index)
    }
}

/// Copies `s` into `pool` as a NUL terminated string (directive error
/// messages returned to nginx; the C code returns a `strdup`ed string).
///
/// # Safety
/// `pool` must be a valid pool.
pub(crate) unsafe fn pool_cstr(pool: *mut nginx_sys::ngx_pool_t, s: &str) -> *mut c_char {
    let bytes = crate::nginx::c_str(s.as_bytes());
    let end = bytes.len();
    // SAFETY: allocates end + 1 bytes from the pool and fills them.
    unsafe {
        let p = ngx_pnalloc(pool, end + 1) as *mut u8;
        if p.is_null() {
            return NGX_CONF_ERROR;
        }
        ptr::copy_nonoverlapping(bytes.as_ptr(), p, end);
        *p.add(end) = 0;
        p as *mut c_char
    }
}

/// [`nginx_common::catch_panic`] for a configuration callback: a panic is
/// logged on the configuration's log and gives `on_panic`.
///
/// # Safety
/// `cf` must be the configuration nginx called the callback with.
pub(crate) unsafe fn conf_catch_panic<T>(cf: *mut ngx_conf_t, handler: &str, on_panic: T, f: impl FnOnce() -> T) -> T {
    // SAFETY: a configuration has a log, valid while nginx configures.
    let log = unsafe { Log::new((*cf).log) };
    nginx_common::catch_panic(log, format_args!("ModSecurity: internal error in {handler}"), || on_panic, f)
}

// ---------------------------------------------------------------------------
// Directives
// ---------------------------------------------------------------------------

/// The value of the directive's `n`-th argument.
///
/// # Safety
/// `cf` must be a configuration with at least `n + 1` arguments.
unsafe fn arg(cf: *mut ngx_conf_t, n: usize) -> ngx_str_t {
    // SAFETY: per the contract.
    unsafe { *((*(*cf).args).elts as *mut ngx_str_t).add(n) }
}

/// Shared tail of the `modsecurity_rules*` setters: counts the loaded rules
/// or returns the parser error to nginx.
///
/// # Safety
/// `cf` must be the current configuration.
unsafe fn rules_result(
    cf: *mut ngx_conf_t,
    res: Result<usize, LoadError>,
    counter: fn(&mut MainConf) -> &mut ngx_uint_t,
) -> *mut c_char {
    // SAFETY: cf is valid during directive handling.
    unsafe {
        let n = match res {
            Ok(n) => n,
            Err(error) => return pool_cstr((*cf).pool, error.message()),
        };
        let mmcf = conf_main_conf(cf, ptr::addr_of!(ngx_http_modsecurity_module)) as *mut MainConf;
        *counter(&mut *mmcf) += n as ngx_uint_t;
    }
    NGX_CONF_OK
}

/// `modsecurity_rules <rules>`
unsafe extern "C" fn ngx_conf_set_rules(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    conf: *mut c_void,
) -> *mut c_char {
    let mcf = conf as *mut LocConf;
    // SAFETY: nginx calls setters with a valid configuration and our conf.
    unsafe {
        conf_catch_panic(cf, "modsecurity_rules", NGX_CONF_ERROR, || {
            let rules = arg(cf, 1);
            let res = (*mcf).rules.builder().load_bytes(bytes(&rules), "");
            rules_result(cf, res, |m| &mut m.rules_inline)
        })
    }
}

/// `modsecurity_rules_file <path>`
unsafe extern "C" fn ngx_conf_set_rules_file(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    conf: *mut c_void,
) -> *mut c_char {
    let mcf = conf as *mut LocConf;
    // SAFETY: as above.
    unsafe {
        conf_catch_panic(cf, "modsecurity_rules_file", NGX_CONF_ERROR, || {
            let file = arg(cf, 1);
            let res = (*mcf).rules.builder().load_file(Path::new(OsStr::from_bytes(bytes(&file))));
            rules_result(cf, res, |m| &mut m.rules_file)
        })
    }
}

/// `modsecurity_rules_remote <key> <url>`
unsafe extern "C" fn ngx_conf_set_rules_remote(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    conf: *mut c_void,
) -> *mut c_char {
    let mcf = conf as *mut LocConf;
    // SAFETY: as above.
    unsafe {
        conf_catch_panic(cf, "modsecurity_rules_remote", NGX_CONF_ERROR, || {
            let (key, server) = (arg(cf, 1), arg(cf, 2));
            // The key and the URL are text; the rules downloaded are bytes.
            let res = (*mcf)
                .rules
                .builder()
                .load_remote(&String::from_utf8_lossy(bytes(&key)), &String::from_utf8_lossy(bytes(&server)));
            rules_result(cf, res, |m| &mut m.rules_remote)
        })
    }
}

/// Compiles the directive's `n`-th argument as a complex value (a string
/// with nginx variables) in the configuration pool; `None` on failure (nginx
/// has logged why). Its values are the bytes nginx makes, without a
/// terminating NUL byte (the C module asks for one, for a C string; here
/// the length would count it).
///
/// # Safety
/// `cf` must be a configuration with at least `n + 1` arguments.
unsafe fn compile_complex_value(cf: *mut ngx_conf_t, n: usize) -> Option<ptr::NonNull<ngx_http_complex_value_t>> {
    // SAFETY: per the contract; the compiled value is copied into the conf
    // pool, which outlives the requests that evaluate it.
    unsafe {
        let mut value = arg(cf, n);
        let mut cv: ngx_http_complex_value_t = core::mem::zeroed();
        let mut ccv: ngx_http_compile_complex_value_t = core::mem::zeroed();
        ccv.cf = cf;
        ccv.value = &mut value;
        ccv.complex_value = &mut cv;
        if ngx_http_compile_complex_value(&mut ccv) != NGX_OK as ngx_int_t {
            return None;
        }
        let size = core::mem::size_of::<ngx_http_complex_value_t>();
        let p = ptr::NonNull::new(ngx_palloc((*cf).pool, size) as *mut ngx_http_complex_value_t)?;
        p.write(cv);
        Some(p)
    }
}

/// `modsecurity_transaction_id <complex value>`
unsafe extern "C" fn ngx_conf_set_transaction_id(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    conf: *mut c_void,
) -> *mut c_char {
    let mcf = conf as *mut LocConf;
    // SAFETY: as above.
    unsafe {
        conf_catch_panic(cf, "modsecurity_transaction_id", NGX_CONF_ERROR, || {
            let Some(id) = compile_complex_value(cf, 1) else {
                return NGX_CONF_ERROR;
            };
            (*mcf).transaction_id = Some(id);
            NGX_CONF_OK
        })
    }
}

/// `modsecurity_tx_var <key> <value>`: `TX:key` is set to the value (which
/// may hold nginx variables) before the rules of phase 1 run. Repeated, one
/// per variable; a level that has some replaces the ones it would inherit.
unsafe extern "C" fn ngx_conf_set_tx_var(
    cf: *mut ngx_conf_t,
    _cmd: *mut ngx_command_t,
    conf: *mut c_void,
) -> *mut c_char {
    let mcf = conf as *mut LocConf;
    // SAFETY: as above.
    unsafe {
        conf_catch_panic(cf, "modsecurity_tx_var", NGX_CONF_ERROR, || {
            let key = bytes(&arg(cf, 1)).to_vec();
            if key.is_empty() {
                return pool_cstr((*cf).pool, "modsecurity_tx_var: the variable needs a name");
            }
            let Some(value) = compile_complex_value(cf, 2) else {
                return NGX_CONF_ERROR;
            };
            (*mcf).tx_vars.get_or_insert_with(Vec::new).push(TxVar { key, value });
            NGX_CONF_OK
        })
    }
}

const ANY_CONF: u32 = NGX_HTTP_LOC_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_MAIN_CONF;

static mut NGX_HTTP_MODSECURITY_COMMANDS: [ngx_command_t; 10] = [
    ngx_command_t {
        name: ngx_string(c"modsecurity"),
        type_: (ANY_CONF | NGX_CONF_FLAG) as ngx_uint_t,
        set: Some(ngx_conf_set_flag_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET as ngx_uint_t,
        offset: offset_of!(LocConf, enable) as ngx_uint_t,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string(c"modsecurity_rules"),
        type_: (ANY_CONF | NGX_CONF_TAKE1) as ngx_uint_t,
        set: Some(ngx_conf_set_rules),
        conf: NGX_HTTP_LOC_CONF_OFFSET as ngx_uint_t,
        // The setter reads the whole configuration, not one field.
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string(c"modsecurity_rules_file"),
        type_: (ANY_CONF | NGX_CONF_TAKE1) as ngx_uint_t,
        set: Some(ngx_conf_set_rules_file),
        conf: NGX_HTTP_LOC_CONF_OFFSET as ngx_uint_t,
        // The setter reads the whole configuration, not one field.
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string(c"modsecurity_rules_remote"),
        type_: (ANY_CONF | NGX_CONF_TAKE2) as ngx_uint_t,
        set: Some(ngx_conf_set_rules_remote),
        conf: NGX_HTTP_LOC_CONF_OFFSET as ngx_uint_t,
        // The setter reads the whole configuration, not one field.
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string(c"modsecurity_transaction_id"),
        type_: (ANY_CONF | NGX_CONF_TAKE1) as ngx_uint_t,
        set: Some(ngx_conf_set_transaction_id),
        conf: NGX_HTTP_LOC_CONF_OFFSET as ngx_uint_t,
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string(c"modsecurity_tx_var"),
        type_: (ANY_CONF | NGX_CONF_TAKE2) as ngx_uint_t,
        set: Some(ngx_conf_set_tx_var),
        conf: NGX_HTTP_LOC_CONF_OFFSET as ngx_uint_t,
        // The setter adds to a list, not one field.
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string(c"modsecurity_challenge_provider"),
        type_: (ANY_CONF | NGX_CONF_1MORE) as ngx_uint_t,
        set: Some(crate::challenge::ngx_conf_set_challenge_provider),
        conf: NGX_HTTP_LOC_CONF_OFFSET as ngx_uint_t,
        // The setter reads the whole configuration, not one field.
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string(c"modsecurity_challenge_verify"),
        type_: (NGX_HTTP_LOC_CONF | NGX_CONF_NOARGS) as ngx_uint_t,
        set: Some(crate::challenge::ngx_conf_set_challenge_verify),
        conf: NGX_HTTP_LOC_CONF_OFFSET as ngx_uint_t,
        // The setter sets the content handler of the location.
        offset: 0,
        post: ptr::null_mut(),
    },
    ngx_command_t {
        name: ngx_string(c"modsecurity_use_error_log"),
        type_: (ANY_CONF | NGX_CONF_FLAG) as ngx_uint_t,
        set: Some(ngx_conf_set_flag_slot),
        conf: NGX_HTTP_LOC_CONF_OFFSET as ngx_uint_t,
        offset: offset_of!(LocConf, use_error_log) as ngx_uint_t,
        post: ptr::null_mut(),
    },
    ngx_command_t::empty(),
];

static NGX_HTTP_MODSECURITY_CTX: ngx_http_module_t = ngx_http_module_t {
    preconfiguration: Some(ngx_http_modsecurity_preconfiguration),
    postconfiguration: Some(ngx_http_modsecurity_init),
    create_main_conf: Some(ngx_http_modsecurity_create_main_conf),
    init_main_conf: Some(ngx_http_modsecurity_init_main_conf),
    create_srv_conf: None,
    merge_srv_conf: None,
    create_loc_conf: Some(ngx_http_modsecurity_create_conf),
    merge_loc_conf: Some(ngx_http_modsecurity_merge_conf),
};

/// `ngx_http_modsecurity_module`
#[used]
#[allow(non_upper_case_globals)]
#[cfg_attr(not(feature = "export-modules"), unsafe(no_mangle))]
pub static mut ngx_http_modsecurity_module: ngx_module_t = ngx_module_t {
    ctx: &raw const NGX_HTTP_MODSECURITY_CTX as _,
    // SAFETY: the address of a static is taken; nothing is read or written.
    commands: unsafe { &raw mut NGX_HTTP_MODSECURITY_COMMANDS[0] },
    type_: NGX_HTTP_MODULE as ngx_uint_t,
    ..ngx_module_t::default()
};

// ---------------------------------------------------------------------------
// Module callbacks
// ---------------------------------------------------------------------------

/// Preconfiguration: adds the module's variables, so that the
/// configuration can use them.
unsafe extern "C" fn ngx_http_modsecurity_preconfiguration(cf: *mut ngx_conf_t) -> ngx_int_t {
    // SAFETY: called by nginx with the http configuration.
    unsafe {
        conf_catch_panic(cf, "preconfiguration", nginx_sys::NGX_ERROR as ngx_int_t, || {
            crate::variables::add_variables(cf)
        })
    }
}

/// `ngx_http_modsecurity_init` (postconfiguration): registers the access and
/// log phase handlers and the header/body filters.
unsafe extern "C" fn ngx_http_modsecurity_init(cf: *mut ngx_conf_t) -> ngx_int_t {
    // SAFETY: called by nginx with the http configuration.
    unsafe { conf_catch_panic(cf, "postconfiguration", nginx_sys::NGX_ERROR as ngx_int_t, || init(cf)) }
}

/// The body of [`ngx_http_modsecurity_init`].
///
/// # Safety
/// `cf` must be the http configuration.
unsafe fn init(cf: *mut ngx_conf_t) -> ngx_int_t {
    // SAFETY: called by nginx with the http configuration.
    unsafe {
        let cmcf = conf_main_conf(cf, ptr::addr_of!(ngx_http_core_module)) as *mut ngx_http_core_main_conf_t;
        if cmcf.is_null() {
            return nginx_sys::NGX_ERROR as ngx_int_t;
        }

        let handlers: [(_, ngx_http_handler_pt); 3] = [
            // The request phases of ModSecurity run in the access phase, so
            // that the modules of the phases before it (`limit_req`,
            // `limit_conn`) have had the request.
            (ngx_http_phases_NGX_HTTP_ACCESS_PHASE, Some(ngx_http_modsecurity_access_handler)),
            // For the request whose access phase ended before the handler
            // above (`satisfy any` and a module loaded after this one).
            (ngx_http_phases_NGX_HTTP_PRECONTENT_PHASE, Some(ngx_http_modsecurity_precontent_handler)),
            (ngx_http_phases_NGX_HTTP_LOG_PHASE, Some(ngx_http_modsecurity_log_handler)),
        ];
        for (phase, handler) in handlers {
            let slot = ngx_array_push(&mut (*cmcf).phases[phase as usize].handlers) as *mut ngx_http_handler_pt;
            if slot.is_null() {
                return nginx_sys::NGX_ERROR as ngx_int_t;
            }
            *slot = handler;
        }

        let rc = ngx_http_modsecurity_header_filter_init();
        if rc != NGX_OK as ngx_int_t {
            return rc;
        }
        ngx_http_modsecurity_body_filter_init()
    }
}

/// `ngx_http_modsecurity_create_main_conf`: creates the ModSecurity
/// instance, which is released with the configuration pool.
unsafe extern "C" fn ngx_http_modsecurity_create_main_conf(cf: *mut ngx_conf_t) -> *mut c_void {
    // SAFETY: called by nginx with a valid configuration.
    unsafe { conf_catch_panic(cf, "create_main_conf", ptr::null_mut(), || create_main_conf(cf)) }
}

/// The body of [`ngx_http_modsecurity_create_main_conf`].
///
/// # Safety
/// `cf` must be a valid configuration.
unsafe fn create_main_conf(cf: *mut ngx_conf_t) -> *mut c_void {
    // SAFETY: called by nginx with a valid configuration.
    let pool = unsafe { (*cf).pool };
    let mut modsec = ModSecurity::new();
    modsec.set_connector_information(MODSECURITY_NGINX_WHOAMI);
    // The rule message goes to the error log of the request being
    // processed, at `info` level. The callback takes the message itself and
    // writes its text only when the error log keeps `info` messages: below
    // that level (`error`, nginx's default) every matching rule's line would
    // be formatted for nothing.
    // An entry that is no rule's message (a failure of the persistent
    // collections' storage) comes as text, and is a warning.
    let log_rule_message = |data: Option<&(dyn std::any::Any + Send)>, entry: ServerLogEntry<'_, '_>| {
        let Some(log) = data.and_then(|d| d.downcast_ref::<Log>()) else { return };
        match entry {
            ServerLogEntry::RuleMessage(rm, t) if log.enabled(NGX_LOG_INFO as ngx_uint_t) => {
                log.error(NGX_LOG_INFO as ngx_uint_t, rm.log(t, None).as_bytes());
            }
            ServerLogEntry::RuleMessage(..) => {}
            ServerLogEntry::Text(text) => log.error(NGX_LOG_WARN as ngx_uint_t, text.as_bytes()),
        }
    };
    modsec.set_server_log_cb(ServerLogFormat::RuleMessage, Box::new(log_rule_message));
    let conf = MainConf { modsec, rules_inline: 0, rules_file: 0, rules_remote: 0 };
    // SAFETY: the configuration's pool. Null on failure, as nginx expects.
    unsafe { pool_move(pool, conf) as *mut c_void }
}

/// `ngx_http_modsecurity_init_main_conf`: logs the versions and how many
/// rules were loaded.
unsafe extern "C" fn ngx_http_modsecurity_init_main_conf(cf: *mut ngx_conf_t, conf: *mut c_void) -> *mut c_char {
    let mmcf = conf as *mut MainConf;
    // SAFETY: called by nginx with our main conf.
    unsafe { conf_catch_panic(cf, "init_main_conf", NGX_CONF_ERROR, || init_main_conf(cf, mmcf)) }
}

/// The body of [`ngx_http_modsecurity_init_main_conf`].
///
/// # Safety
/// `cf` must be a valid configuration and `mmcf` the module's main conf.
unsafe fn init_main_conf(cf: *mut ngx_conf_t, mmcf: *mut MainConf) -> *mut c_char {
    // SAFETY: per the contract.
    unsafe {
        Log::new((*cf).log).error(
            NGX_LOG_NOTICE as ngx_uint_t,
            format!(
                "{} (rules loaded inline/local/remote: {}/{}/{})",
                MODSECURITY_NGINX_WHOAMI,
                (*mmcf).rules_inline,
                (*mmcf).rules_file,
                (*mmcf).rules_remote
            )
            .as_bytes(),
        );
        Log::new((*cf).log).error(
            NGX_LOG_NOTICE as ngx_uint_t,
            format!("libmodsecurity3 version {}.{}.{}", MODSECURITY_MAJOR, MODSECURITY_MINOR, MODSECURITY_PATCHLEVEL)
                .as_bytes(),
        );
    }
    NGX_CONF_OK
}

/// `ngx_http_modsecurity_create_conf`: per-location configuration with its
/// own rule set, which is released with the configuration pool.
unsafe extern "C" fn ngx_http_modsecurity_create_conf(cf: *mut ngx_conf_t) -> *mut c_void {
    // SAFETY: called by nginx with a valid configuration.
    unsafe { conf_catch_panic(cf, "create_loc_conf", ptr::null_mut(), || create_conf(cf)) }
}

/// The body of [`ngx_http_modsecurity_create_conf`].
///
/// # Safety
/// `cf` must be a valid configuration.
unsafe fn create_conf(cf: *mut ngx_conf_t) -> *mut c_void {
    // SAFETY: called by nginx with a valid configuration.
    let pool = unsafe { (*cf).pool };
    let conf = LocConf {
        rules: LevelRules::default(),
        enable: NGX_CONF_UNSET as ngx_flag_t,
        use_error_log: NGX_CONF_UNSET as ngx_flag_t,
        transaction_id: None,
        tx_vars: None,
        challenge: None,
    };
    // SAFETY: the configuration's pool. Null on failure, as nginx expects.
    unsafe { pool_move(pool, conf) as *mut c_void }
}

/// `ngx_conf_merge_value(conf, prev, default)`
fn merge_value(conf: &mut ngx_flag_t, prev: ngx_flag_t, default: ngx_flag_t) {
    if *conf == NGX_CONF_UNSET as ngx_flag_t {
        *conf = if prev == NGX_CONF_UNSET as ngx_flag_t { default } else { prev };
    }
}

/// `ngx_http_modsecurity_merge_conf`: inherits the flags and the rules of
/// the parent ([`LevelRules::inherit`]), and builds the child's rules when
/// it is enabled.
unsafe extern "C" fn ngx_http_modsecurity_merge_conf(
    cf: *mut ngx_conf_t,
    parent: *mut c_void,
    child: *mut c_void,
) -> *mut c_char {
    // SAFETY: called by nginx with a valid configuration.
    unsafe { conf_catch_panic(cf, "merge_loc_conf", NGX_CONF_ERROR, || merge_conf(cf, parent, child)) }
}

/// The body of [`ngx_http_modsecurity_merge_conf`].
///
/// # Safety
/// `cf` must be a valid configuration, `parent` and `child` two distinct
/// location configurations of this module.
unsafe fn merge_conf(cf: *mut ngx_conf_t, parent: *mut c_void, child: *mut c_void) -> *mut c_char {
    let c = child as *mut LocConf;
    let p = parent as *mut LocConf;
    // SAFETY: nginx passes two distinct location configurations of ours,
    // and merges one level at a time while it reads the configuration:
    // nothing else uses either during the call.
    unsafe {
        let (p, c) = (&mut *p, &mut *c);
        merge_value(&mut c.enable, p.enable, 0);
        c.transaction_id = c.transaction_id.or(p.transaction_id);
        merge_value(&mut c.use_error_log, p.use_error_log, 1);
        // As nginx's array directives: a level's own list replaces the
        // inherited one.
        if c.tx_vars.is_none() {
            c.tx_vars.clone_from(&p.tx_vars);
        }
        if c.challenge.is_none() {
            c.challenge.clone_from(&p.challenge);
        }

        #[cfg(feature = "ddebug")]
        {
            p.rules.dump();
            c.rules.dump();
        }

        if let Err(error) = c.rules.inherit(&mut p.rules) {
            return pool_cstr((*cf).pool, error.message());
        }
        // The rules of this configuration are complete: their plan is
        // compiled here, once, in the master process, and not by the first
        // request of each worker.
        if c.enable == 1 {
            c.rules.build();
        }

        #[cfg(feature = "ddebug")]
        c.rules.dump();
    }
    NGX_CONF_OK
}
