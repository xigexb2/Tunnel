//! FRP v0.72.0 的 KCP 和 QUIC 客户端入口。
//!
//! 创建时间：2026-12-11T21:01:00+08:00
//! 版本：0.0.1
//! 作者：xigexb

mod fec;
mod kcp;
mod quic;

pub(super) use kcp::FrpKcpListener;
pub(super) use quic::FrpQuicListener;
