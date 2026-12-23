//! The http module: the variables `$http_ssl_*` and `$http2_fingerprint`.

use core::ffi::CStr;
use core::ptr;

use nginx_common::ngx_string;
use nginx_sys::{
    NGX_ERROR, NGX_HTTP_LIF_CONF, NGX_HTTP_LOC_CONF, NGX_HTTP_LOC_CONF_OFFSET, NGX_HTTP_MAIN_CONF, NGX_HTTP_MODULE,
    NGX_HTTP_SRV_CONF, NGX_OK, ngx_command_t, ngx_conf_t, ngx_http_add_variable, ngx_http_conf_ctx_t,
    ngx_http_core_main_conf_t, ngx_http_core_module, ngx_http_core_srv_conf_t, ngx_http_get_variable_pt,
    ngx_http_module_t, ngx_http_request_t, ngx_http_ssl_module, ngx_http_ssl_srv_conf_t, ngx_int_t, ngx_module_t,
    ngx_uint_t, ngx_variable_value_t,
};

use crate::catch_panic;
use crate::conf::{self, Conf};
use crate::tls::{Protocol, read_client_hellos};
use crate::variable::{self, TlsVariable};

const CONTEXTS: u32 = NGX_HTTP_MAIN_CONF | NGX_HTTP_SRV_CONF | NGX_HTTP_LOC_CONF | NGX_HTTP_LIF_CONF;

static mut COMMANDS: [ngx_command_t; 4] = conf::commands(CONTEXTS, NGX_HTTP_LOC_CONF_OFFSET);

static CONTEXT: ngx_http_module_t = ngx_http_module_t {
    preconfiguration: Some(add_variables),
    postconfiguration: Some(read_servers),
    create_main_conf: None,
    init_main_conf: None,
    create_srv_conf: None,
    merge_srv_conf: None,
    create_loc_conf: Some(conf::create),
    merge_loc_conf: Some(conf::merge),
};

#[allow(non_upper_case_globals)]
pub static mut ngx_http_ssl_fingerprint_module: ngx_module_t = ngx_module_t {
    ctx: &raw const CONTEXT as _,
    commands: &raw mut COMMANDS as _,
    type_: NGX_HTTP_MODULE as ngx_uint_t,
    #[cfg(ngx_feature = "http_v2")]
    init_module: Some(crate::http2::init_module),
    ..ngx_module_t::default()
};

unsafe extern "C" fn add_variables(cf: *mut ngx_conf_t) -> ngx_int_t {
    let add = |name: &'static CStr, get: ngx_http_get_variable_pt, data: usize| {
        // SAFETY: called by nginx with the http configuration.
        unsafe {
            let variable = ngx_http_add_variable(cf, &mut ngx_string(name), 0);
            if variable.is_null() {
                return false;
            }
            (*variable).get_handler = get;
            (*variable).data = data;
            true
        }
    };
    let tls = TlsVariable::ALL.into_iter().all(|variable| {
        let name = match variable {
            TlsVariable::Greased => c"http_ssl_greased",
            TlsVariable::Ja3 => c"http_ssl_ja3",
            TlsVariable::Ja3Hash => c"http_ssl_ja3_hash",
            TlsVariable::Ja4 => c"http_ssl_ja4",
        };
        add(name, Some(tls_variable), variable as usize)
    });
    let added = tls && add(c"http2_fingerprint", Some(http2_variable), 0);
    (if added { NGX_OK as i32 } else { NGX_ERROR }) as ngx_int_t
}

/// Postconfiguration: the TLS contexts of all servers are there.
unsafe extern "C" fn read_servers(cf: *mut ngx_conf_t) -> ngx_int_t {
    // SAFETY: called by nginx with the http configuration, in which each
    // server has the configurations of all modules.
    unsafe {
        let ctx = (*cf).ctx as *mut ngx_http_conf_ctx_t;
        let main = *(*ctx).main_conf.add(ngx_http_core_module.ctx_index) as *mut ngx_http_core_main_conf_t;
        let servers = &(*main).servers;
        for i in 0..servers.nelts {
            let server = *(servers.elts as *mut *mut ngx_http_core_srv_conf_t).add(i);
            let ssl = *(*(*server).ctx).srv_conf.add(ngx_http_ssl_module.ctx_index) as *mut ngx_http_ssl_srv_conf_t;
            read_client_hellos((*ssl).ssl.ctx, Protocol::Http);
        }
    }
    NGX_OK as ngx_int_t
}

unsafe extern "C" fn tls_variable(r: *mut ngx_http_request_t, v: *mut ngx_variable_value_t, data: usize) -> ngx_int_t {
    // SAFETY: called by nginx with a valid request and value. The TLS side
    // of the client lives in the pool of its connection, longer than `r`.
    unsafe {
        let value = catch_panic("a variable", None, || {
            let conf = *(*r).loc_conf.add(ngx_http_ssl_fingerprint_module.ctx_index) as *const Conf;
            TlsVariable::ALL.get(data)?.value((*r).connection, &*conf)
        });
        variable::set(v, value);
    }
    NGX_OK as ngx_int_t
}

unsafe extern "C" fn http2_variable(
    r: *mut ngx_http_request_t,
    v: *mut ngx_variable_value_t,
    _data: usize,
) -> ngx_int_t {
    // SAFETY: called by nginx with a valid request and value.
    unsafe {
        let value = catch_panic("a variable", None, || http2_fingerprint(r));
        variable::set(v, value);
    }
    NGX_OK as ngx_int_t
}

/// The HTTP/2 fingerprint of the client of `r`, in the pool of `r`: it can
/// still change while the client sends its first request.
///
/// # Safety
/// `r` must be a valid request.
#[cfg(ngx_feature = "http_v2")]
unsafe fn http2_fingerprint<'r>(r: *mut ngx_http_request_t) -> Option<&'r str> {
    // SAFETY: per the contract.
    unsafe {
        if (*r).stream.is_null() {
            return None;
        }
        let fingerprint = crate::client::Client::of((*r).connection)?.http2.fingerprint()?;
        let copy = nginx_sys::ngx_pnalloc((*r).pool, fingerprint.len()) as *mut u8;
        if copy.is_null() {
            return None;
        }
        ptr::copy_nonoverlapping(fingerprint.as_ptr(), copy, fingerprint.len());
        Some(str::from_utf8_unchecked(core::slice::from_raw_parts(copy, fingerprint.len())))
    }
}

#[cfg(not(ngx_feature = "http_v2"))]
unsafe fn http2_fingerprint<'r>(_r: *mut ngx_http_request_t) -> Option<&'r str> {
    None
}
