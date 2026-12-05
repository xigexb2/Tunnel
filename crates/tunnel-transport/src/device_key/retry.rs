//! 通过类型和已认证连接的关闭原因区分临时签发故障。
//!
//! 创建时间：2026-12-05T17:58:08+08:00
//! 版本：0.0.1
//! 作者：xigexb

use h3::error::{Code, ConnectionError as Http3ConnectionError, StreamError};
use quinn::Connection;
use std::{fmt, io::ErrorKind};

#[derive(Debug)]
pub(super) struct RetryableEnrollment;

impl fmt::Display for RetryableEnrollment {
    /// 为可重试的签发故障提供日志上下文。
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        output.write_str("HTTP/3 设备签发暂不可用")
    }
}

/// 判断签发错误是否允许复用当前候选自动重试。
pub fn is_retryable_enrollment_error(error: &anyhow::Error) -> bool {
    error.is::<RetryableEnrollment>()
}

/// 保留原始错误并标记超时、连接中断及服务端临时关闭。
pub(super) fn classify_io_error(error: anyhow::Error) -> anyhow::Error {
    let retryable = error.is::<tokio::time::error::Elapsed>()
        || error
            .downcast_ref::<quinn::ConnectionError>()
            .is_some_and(retryable_quic)
        || error.downcast_ref::<std::io::Error>().is_some_and(|error| {
            matches!(
                error.kind(),
                ErrorKind::AddrNotAvailable
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::ConnectionRefused
                    | ErrorKind::ConnectionReset
                    | ErrorKind::HostUnreachable
                    | ErrorKind::NetworkDown
                    | ErrorKind::NetworkUnreachable
                    | ErrorKind::TimedOut
            )
        })
        || error
            .downcast_ref::<StreamError>()
            .is_some_and(|error| {
                error.is_h3_no_error()
                    || matches!(error, StreamError::RemoteTerminate { code, .. } if retryable_http3_code(*code))
            })
        || error
            .downcast_ref::<Http3ConnectionError>()
            .is_some_and(Http3ConnectionError::is_h3_no_error);
    if retryable && !is_retryable_enrollment_error(&error) {
        return error.context(RetryableEnrollment);
    }
    error
}

/// 连接中断和超时可恢复。QUIC 传输错误可能来自证书或协议验证，需要报错退出。
fn retryable_quic(error: &quinn::ConnectionError) -> bool {
    matches!(
        error,
        quinn::ConnectionError::TimedOut
            | quinn::ConnectionError::Reset
            | quinn::ConnectionError::ApplicationClosed(_)
            | quinn::ConnectionError::ConnectionClosed(_)
    )
}

/// HTTP/3 库隐藏了底层错误的变体，从同一已认证的 QUIC 连接检查实际关闭原因。
pub(super) fn connected_error(error: anyhow::Error, quic: &Connection) -> anyhow::Error {
    if is_retryable_enrollment_error(&error) {
        return error;
    }
    match error {
        error if error.is::<Http3ConnectionError>() || error.is::<StreamError>() => {
            match quic.close_reason() {
                Some(quinn::ConnectionError::ApplicationClosed(close))
                    if retryable_http3_code(Code::from(u64::from(close.error_code))) =>
                {
                    error.context(RetryableEnrollment)
                }
                Some(
                    quinn::ConnectionError::TimedOut
                    | quinn::ConnectionError::Reset
                    | quinn::ConnectionError::ConnectionClosed(_),
                ) => error.context(RetryableEnrollment),
                _ => error,
            }
        }
        _ => error,
    }
}

/// 接受 HTTP/3 正常关闭、取消和暂时不能处理的请求。
fn retryable_http3_code(code: Code) -> bool {
    matches!(
        code,
        Code::H3_NO_ERROR
            | Code::H3_INTERNAL_ERROR
            | Code::H3_REQUEST_REJECTED
            | Code::H3_REQUEST_CANCELLED
    )
}
