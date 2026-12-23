//! The variables of a TLS connection, the same in http and in stream.

use client_fingerprint::Transport;
use nginx_sys::{ngx_connection_t, ngx_variable_value_t};

use crate::client::Client;
use crate::conf::Conf;

/// What a variable has. Its number is the `data` of the variable.
#[derive(Clone, Copy)]
#[repr(usize)]
pub enum TlsVariable {
    Greased,
    Ja3,
    Ja3Hash,
    Ja4,
}

impl TlsVariable {
    pub const ALL: [TlsVariable; 4] = [TlsVariable::Greased, TlsVariable::Ja3, TlsVariable::Ja3Hash, TlsVariable::Ja4];

    /// The value for the client of the connection `c`. `None` without TLS,
    /// or when `conf` has it off.
    ///
    /// # Safety
    /// `c` must be a valid connection, which is not closed while the result
    /// is used.
    pub unsafe fn value<'c>(self, c: *mut ngx_connection_t, conf: &Conf) -> Option<&'c str> {
        // SAFETY: per the contract.
        let (tls, transport) = unsafe { (Client::of(c)?.tls.get()?, transport(c)) };
        match self {
            TlsVariable::Greased if conf.ja3() => Some(if tls.greased() { "1" } else { "0" }),
            TlsVariable::Ja3 if conf.ja3() => Some(tls.ja3(conf.ja3_order())),
            TlsVariable::Ja3Hash if conf.ja3() => Some(tls.ja3_hash(conf.ja3_order())),
            TlsVariable::Ja4 if conf.ja4() => Some(tls.ja4(transport)),
            _ => None,
        }
    }
}

/// # Safety
/// `c` must be a valid connection.
unsafe fn transport(c: *mut ngx_connection_t) -> Transport {
    #[cfg(ngx_feature = "quic")]
    // SAFETY: per the contract.
    if unsafe { !(*c).quic.is_null() } {
        return Transport::Quic;
    }
    let _ = c;
    Transport::Tcp
}

/// Sets `v`, the value of a variable: not found for `None` (nginx writes `-`
/// for it in a log).
///
/// # Safety
/// `v` must be the value nginx called a variable handler with, and `value`
/// must live as long as nginx may read it.
pub unsafe fn set(v: *mut ngx_variable_value_t, value: Option<&str>) {
    // SAFETY: per the contract.
    let v = unsafe { &mut *v };
    // `len` is a bit field of 28 bits; a ClientHello has at most 131 KB.
    let value = value.filter(|value| value.len() < 1 << 28);
    v.set_valid(value.is_some().into());
    v.set_no_cacheable(0);
    v.set_not_found(value.is_none().into());
    if let Some(value) = value {
        v.set_len(value.len() as u32);
        v.data = value.as_ptr() as *mut u8;
    }
}
