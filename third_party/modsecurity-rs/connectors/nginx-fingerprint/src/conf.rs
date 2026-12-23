//! The directives `ja3`, `ja4` and `ja3_hash_sorted`, the same in http and
//! in stream.

use core::ffi::{CStr, c_char, c_void};
use core::mem::offset_of;
use core::ptr;

use client_fingerprint::ExtensionOrder;
use nginx_common::ngx_string;
use nginx_sys::{
    NGX_CONF_FLAG, NGX_CONF_UNSET, ngx_command_t, ngx_conf_set_flag_slot, ngx_conf_t, ngx_flag_t, ngx_palloc,
    ngx_uint_t,
};

/// The configuration of a location (http) or a server (stream).
pub struct Conf {
    ja3: ngx_flag_t,
    ja4: ngx_flag_t,
    ja3_hash_sorted: ngx_flag_t,
}

impl Conf {
    pub fn ja3(&self) -> bool {
        self.ja3 != 0
    }

    pub fn ja4(&self) -> bool {
        self.ja4 != 0
    }

    pub fn ja3_order(&self) -> ExtensionOrder {
        if self.ja3_hash_sorted != 0 { ExtensionOrder::Sorted } else { ExtensionOrder::Wire }
    }
}

/// The directives, for a module that takes them in `contexts` and has its
/// configuration at `conf`.
pub const fn commands(contexts: u32, conf: usize) -> [ngx_command_t; 4] {
    const fn flag(name: &'static CStr, contexts: u32, conf: usize, offset: usize) -> ngx_command_t {
        ngx_command_t {
            name: ngx_string(name),
            type_: (contexts | NGX_CONF_FLAG) as ngx_uint_t,
            set: Some(ngx_conf_set_flag_slot),
            conf: conf as ngx_uint_t,
            offset: offset as ngx_uint_t,
            post: ptr::null_mut(),
        }
    }
    [
        flag(c"ja3", contexts, conf, offset_of!(Conf, ja3)),
        flag(c"ja4", contexts, conf, offset_of!(Conf, ja4)),
        flag(c"ja3_hash_sorted", contexts, conf, offset_of!(Conf, ja3_hash_sorted)),
        ngx_command_t::empty(),
    ]
}

/// Makes a configuration without settings.
pub unsafe extern "C" fn create(cf: *mut ngx_conf_t) -> *mut c_void {
    const UNSET: ngx_flag_t = NGX_CONF_UNSET as ngx_flag_t;
    // SAFETY: called by nginx with a valid configuration, whose pool gives
    // memory that is aligned for a flag.
    unsafe {
        let conf = ngx_palloc((*cf).pool, size_of::<Conf>()) as *mut Conf;
        if !conf.is_null() {
            conf.write(Conf { ja3: UNSET, ja4: UNSET, ja3_hash_sorted: UNSET });
        }
        conf as *mut c_void
    }
}

/// What a level does not set is as in the level around it; all of it is on
/// by default.
pub unsafe extern "C" fn merge(_cf: *mut ngx_conf_t, parent: *mut c_void, child: *mut c_void) -> *mut c_char {
    let inherit = |child: &mut ngx_flag_t, parent: ngx_flag_t| {
        if *child == NGX_CONF_UNSET as ngx_flag_t {
            *child = if parent == NGX_CONF_UNSET as ngx_flag_t { 1 } else { parent };
        }
    };
    // SAFETY: nginx calls it with two configurations of `create`.
    unsafe {
        let (parent, child) = (&*(parent as *const Conf), &mut *(child as *mut Conf));
        inherit(&mut child.ja3, parent.ja3);
        inherit(&mut child.ja4, parent.ja4);
        inherit(&mut child.ja3_hash_sorted, parent.ja3_hash_sorted);
    }
    ptr::null_mut() // NGX_CONF_OK
}
