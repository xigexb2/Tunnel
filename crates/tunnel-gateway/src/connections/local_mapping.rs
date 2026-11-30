//! 设备只能编辑所属租户明确委托的现有映射。

use anyhow::Result;
use tunnel_protocol::{
    Response,
    mapping_source::{Publish, Rejection},
};
use tunnel_session::{DeviceUse, State};
use tunnel_storage::{Device, PublicationAuthority, PublishOutcome};
use tunnel_transport::{self as wire, Socket};

use crate::ServerHooks;

pub(super) struct Publisher<'a> {
    pub device: &'a Device,
    pub fingerprint: &'a str,
    pub device_use: &'a DeviceUse,
    pub expires: i64,
}

pub(super) async fn publish(
    state: &State,
    mut socket: Socket,
    publisher: Publisher<'_>,
    hooks: &ServerHooks,
    publication: Publish,
) -> Result<()> {
    let result = apply(state, publisher, hooks, publication).await;
    let response = match result {
        Ok(Ok(revision)) => Response::MappingPublished { revision },
        Ok(Err(reason)) => Response::MappingPublishRejected { reason },
        Err(error) => {
            tracing::warn!(%error, "写入本地映射失败");
            Response::MappingPublishRejected {
                reason: Rejection::Unavailable,
            }
        }
    };
    wire::send(&mut socket, &response).await
}

async fn apply(
    state: &State,
    publisher: Publisher<'_>,
    hooks: &ServerHooks,
    publication: Publish,
) -> Result<Result<i64, Rejection>> {
    if publication.validate().is_err() {
        return Ok(Err(Rejection::Invalid));
    }
    if publisher.device.role != "provider"
        || publisher.device_use.is_revoked()
        || tunnel_pki::now() >= publisher.expires
        || state
            .controls
            .lock()
            .await
            .get(&publisher.device.id)
            .is_none_or(|control| control.certificate != publisher.fingerprint)
    {
        return Ok(Err(Rejection::Forbidden));
    }
    let provider = publisher.device.id.as_str();
    let Some(owner) = state.db.device_owner(provider).await? else {
        return Ok(Err(Rejection::Forbidden));
    };
    let current = state.mapping_gate.read().await;
    let Some(source) = state
        .db
        .mapping_ownership(&owner, &publication.path)
        .await?
    else {
        return Ok(Err(Rejection::Forbidden));
    };
    if source.provider != provider || !source.allowed_targets.contains(&publication.edit.target) {
        return Ok(Err(Rejection::Forbidden));
    }
    let Some(previous) = state.db.mapping(&owner, &publication.path).await? else {
        return Ok(Err(Rejection::Forbidden));
    };
    if !previous.enabled
        || previous.port.is_some()
        || previous.provider != provider
        || !matches!(previous.kind.as_str(), "tcp" | "udp")
    {
        return Ok(Err(Rejection::Forbidden));
    }
    if let Some(change) = state.db.mapping_change(&owner, &publication.path).await? {
        if change.version.operation_id == publication.request_id {
            return if source.confirms(&publication)? {
                Ok(Ok(change.applied_revision))
            } else {
                Ok(Err(Rejection::Conflict))
            };
        }
        if change.version.revision != publication.expected_revision || change.phase.active() {
            return Ok(Err(Rejection::Conflict));
        }
    }
    drop(current);
    let mut desired = previous.clone();
    desired.label = publication.edit.label.clone();
    desired.target = publication.edit.target.to_string();
    let authorized = hooks
        .register_mapping(state, &owner, (&desired).into(), &desired.label)
        .await;
    match authorized {
        Ok(Some(label)) => desired.label = label,
        Ok(None) => {}
        Err(_) => return Ok(Err(Rejection::Forbidden)),
    }
    let _gate = state.mapping_gate.write().await;
    // 映射的安全开关和其他平台字段可在钩子执行期间变化，发布前重验。
    if state.db.mapping(&owner, &publication.path).await?.as_ref() != Some(&previous) {
        return Ok(Err(Rejection::Conflict));
    }
    if publisher.device_use.is_revoked()
        || tunnel_pki::now() >= publisher.expires
        || state
            .controls
            .lock()
            .await
            .get(provider)
            .is_none_or(|control| control.certificate != publisher.fingerprint)
    {
        return Ok(Err(Rejection::Forbidden));
    }
    let outcome = state
        .db
        .publish_owned_mapping(
            PublicationAuthority {
                owner: &owner,
                provider,
                fingerprint: publisher.fingerprint,
                expires: publisher.expires,
            },
            &previous,
            &desired,
            &publication,
        )
        .await?;
    match outcome {
        PublishOutcome::Applied(revision) => {
            state.history.operation(
                &owner,
                &publication.path,
                "mapping_local_publish",
                "success",
            );
            Ok(Ok(revision))
        }
        PublishOutcome::Conflict => Ok(Err(Rejection::Conflict)),
        PublishOutcome::Forbidden => Ok(Err(Rejection::Forbidden)),
    }
}
