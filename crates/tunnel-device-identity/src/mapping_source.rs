//! 本地管理发布沿用当前正式设备身份与原生控制入口。

use crate::ActiveIdentity;
use anyhow::{Result, bail};
use tunnel_protocol::{
    CONTROL, Request, Response,
    mapping_source::{Publish, Rejection},
};
use tunnel_transport as wire;

pub async fn publish(
    endpoint: &str,
    active: &ActiveIdentity,
    publication: Publish,
) -> Result<Result<i64, Rejection>> {
    let mut socket = wire::connect(endpoint, CONTROL, &active.tls).await?;
    wire::send(&mut socket, &Request::PublishMapping { publication }).await?;
    match wire::receive(&mut socket).await? {
        Response::MappingPublished { revision } => Ok(Ok(revision)),
        Response::MappingPublishRejected { reason } => Ok(Err(reason)),
        _ => bail!("网关未确认本地映射发布"),
    }
}
