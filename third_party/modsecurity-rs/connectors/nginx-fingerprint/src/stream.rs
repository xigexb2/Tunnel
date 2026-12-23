//! The stream module: the variables `$stream_ssl_*`.

use nginx_common::ngx_string;
use nginx_sys::{
    NGX_ERROR, NGX_OK, NGX_STREAM_MAIN_CONF, NGX_STREAM_MODULE, NGX_STREAM_SRV_CONF, NGX_STREAM_SRV_CONF_OFFSET,
    ngx_command_t, ngx_conf_t, ngx_int_t, ngx_module_t, ngx_stream_add_variable, ngx_stream_conf_ctx_t,
    ngx_stream_core_main_conf_t, ngx_stream_core_module, ngx_stream_core_srv_conf_t, ngx_stream_module_t,
    ngx_stream_session_t, ngx_stream_ssl_module, ngx_stream_ssl_srv_conf_t, ngx_uint_t, ngx_variable_value_t,
};

use crate::catch_panic;
use crate::conf::{self, Conf};
use crate::tls::{Protocol, read_client_hellos};
use crate::variable::{self, TlsVariable};

static mut COMMANDS: [ngx_command_t; 4] =
    conf::commands(NGX_STREAM_MAIN_CONF | NGX_STREAM_SRV_CONF, NGX_STREAM_SRV_CONF_OFFSET);

static CONTEXT: ngx_stream_module_t = ngx_stream_module_t {
    preconfiguration: Some(add_variables),
    postconfiguration: Some(read_servers),
    create_main_conf: None,
    init_main_conf: None,
    create_srv_conf: Some(conf::create),
    merge_srv_conf: Some(conf::merge),
};

#[allow(non_upper_case_globals)]
pub static mut ngx_stream_ssl_fingerprint_module: ngx_module_t = ngx_module_t {
    ctx: &raw const CONTEXT as _,
    commands: &raw mut COMMANDS as _,
    type_: NGX_STREAM_MODULE as ngx_uint_t,
    ..ngx_module_t::default()
};

unsafe extern "C" fn add_variables(cf: *mut ngx_conf_t) -> ngx_int_t {
    let added = TlsVariable::ALL.into_iter().all(|variable| {
        let name = match variable {
            TlsVariable::Greased => c"stream_ssl_greased",
            TlsVariable::Ja3 => c"stream_ssl_ja3",
            TlsVariable::Ja3Hash => c"stream_ssl_ja3_hash",
            TlsVariable::Ja4 => c"stream_ssl_ja4",
        };
        // SAFETY: called by nginx with the stream configuration.
        unsafe {
            let added = ngx_stream_add_variable(cf, &mut ngx_string(name), 0);
            if added.is_null() {
                return false;
            }
            (*added).get_handler = Some(tls_variable);
            (*added).data = variable as usize;
            true
        }
    });
    (if added { NGX_OK as i32 } else { NGX_ERROR }) as ngx_int_t
}

/// Postconfiguration: the TLS contexts of all servers are there.
unsafe extern "C" fn read_servers(cf: *mut ngx_conf_t) -> ngx_int_t {
    // SAFETY: called by nginx with the stream configuration, in which each
    // server has the configurations of all modules.
    unsafe {
        let ctx = (*cf).ctx as *mut ngx_stream_conf_ctx_t;
        let main = *(*ctx).main_conf.add(ngx_stream_core_module.ctx_index) as *mut ngx_stream_core_main_conf_t;
        let servers = &(*main).servers;
        for i in 0..servers.nelts {
            let server = *(servers.elts as *mut *mut ngx_stream_core_srv_conf_t).add(i);
            let ssl = *(*(*server).ctx).srv_conf.add(ngx_stream_ssl_module.ctx_index) as *mut ngx_stream_ssl_srv_conf_t;
            read_client_hellos((*ssl).ssl.ctx, Protocol::Stream);
        }
    }
    NGX_OK as ngx_int_t
}

unsafe extern "C" fn tls_variable(
    s: *mut ngx_stream_session_t,
    v: *mut ngx_variable_value_t,
    data: usize,
) -> ngx_int_t {
    // SAFETY: called by nginx with a valid session and value. The TLS side
    // of the client lives in the pool of its connection, as `s` does.
    unsafe {
        let value = catch_panic("a variable", None, || {
            let conf = *(*s).srv_conf.add(ngx_stream_ssl_fingerprint_module.ctx_index) as *const Conf;
            TlsVariable::ALL.get(data)?.value((*s).connection, &*conf)
        });
        variable::set(v, value);
    }
    NGX_OK as ngx_int_t
}
