//! 通过映射实际使用的连接方式检查 TCP 目标。

use crate::work::open_work;
use std::{future::Future, time::Duration};
use tokio::time::timeout;
use tunnel_protocol::{Kind, Response};
use tunnel_session::State;
use tunnel_storage::{Mapping, SERVER_PROVIDER};
use tunnel_transport as wire;

pub enum TcpProbe {
    Connected,
    TargetFailed,
    TargetUnconfirmed,
    RelayUnconfirmed,
    Cancelled,
}

/// 调用方先检查映射归属与授权，并传入在映射读锁内登记的失效信号。
/// 提供端仍须通过本地目标许可与工作连接认证。检查完成即释放连接。
pub async fn tcp_target(
    state: &State,
    mapping: &Mapping,
    cancelled: impl Future<Output = ()>,
) -> TcpProbe {
    tokio::select! {
        biased;
        _ = cancelled => TcpProbe::Cancelled,
        result = probe(state, mapping) => result,
    }
}

async fn probe(state: &State, mapping: &Mapping) -> TcpProbe {
    if mapping.provider == SERVER_PROVIDER {
        let local = tunnel_protocol::proxy_protocol::LOCAL_PROBE;
        let header = mapping
            .proxy_protocol
            .map(|version| (version, local, local));
        return match timeout(
            Duration::from_secs(6),
            crate::direct::direct_tcp(&mapping.target, header),
        )
        .await
        {
            Ok(Ok(_)) => TcpProbe::Connected,
            Ok(Err(_)) => TcpProbe::TargetFailed,
            Err(_) => TcpProbe::TargetUnconfirmed,
        };
    }
    let Ok(Ok((mut bound, _))) = timeout(
        Duration::from_secs(4),
        open_work(state, mapping, Kind::Tcp, None),
    )
    .await
    else {
        return TcpProbe::RelayUnconfirmed;
    };
    tokio::select! {
        biased;
        _ = bound.device_use.cancelled() => TcpProbe::Cancelled,
        result = timeout(Duration::from_secs(6), wire::receive::<Response>(&mut bound.socket)) => {
            if bound.expires <= tunnel_pki::now() {
                return TcpProbe::Cancelled;
            }
            match result {
                Ok(Ok(Response::Ready)) => TcpProbe::Connected,
                Ok(Ok(Response::Error { .. })) => TcpProbe::TargetFailed,
                _ => TcpProbe::TargetUnconfirmed,
            }
        }
    }
}
