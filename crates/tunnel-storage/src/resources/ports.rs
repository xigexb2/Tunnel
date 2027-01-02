//! 端口组按全局、账号或提供端授权，已停用映射保留端口分配。

mod pool_read;
mod pool_write;

use crate::{Database, Mapping};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

const MAX_GROUPS: usize = 256;

pub(crate) fn decode_endpoint_ids(raw: Option<String>) -> Vec<String> {
    let Some(raw) = raw else { return Vec::new() };
    serde_json::from_str(&raw).unwrap_or_else(|_| vec![raw])
}

pub(crate) fn encode_endpoint_ids(ids: &[String]) -> Option<String> {
    (!ids.is_empty()).then(|| serde_json::to_string(ids).expect("Endpoint 编号序列化不应失败"))
}

fn valid_endpoint_id(value: &str) -> bool {
    let value = value.trim();
    !value.is_empty()
        && value.len() <= 36
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// 端口组授权范围，分全局、账号或指定提供端
#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PortScope {
    Global,
    Account,
    Provider,
}

impl PortScope {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Account => "account",
            Self::Provider => "provider",
        }
    }

    pub(crate) fn parse(value: &str) -> Result<Self, sqlx::Error> {
        match value {
            "global" => Ok(Self::Global),
            "account" => Ok(Self::Account),
            "provider" => Ok(Self::Provider),
            _ => Err(sqlx::Error::Protocol("端口组授权范围无效".into())),
        }
    }

    pub(crate) fn allows(self, assignee: &str, owner: &str, provider: &str) -> bool {
        match self {
            Self::Global => true,
            Self::Account => assignee == owner,
            Self::Provider => provider != crate::SERVER_PROVIDER && assignee == provider,
        }
    }
}

/// 端口组新增或更新参数，账号和设备范围需提供对应授权对象
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PortGroupInput {
    pub name: String,
    pub enabled: bool,
    pub scope: PortScope,
    #[serde(default)]
    pub assignee: String,
    /// 入口节点编号列表，空值表示服务端自身。
    #[serde(default)]
    pub endpoint_ids: Vec<String>,
    /// 数据库兼容列，始终为入口节点列表的 JSON 编码，不对外返回。
    #[serde(skip)]
    pub(crate) endpoint_id: Option<String>,
}

/// 持久化端口组标识及可序列化授权参数
#[derive(Serialize)]
pub struct PortGroup {
    pub id: String,
    #[serde(flatten)]
    pub config: PortGroupInput,
}

impl PortGroup {
    pub(crate) fn from_storage(
        (id, name, enabled, scope, assignee, endpoint_id): (
            String,
            String,
            i64,
            String,
            String,
            Option<String>,
        ),
    ) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id,
            config: PortGroupInput {
                name,
                enabled: enabled != 0,
                scope: PortScope::parse(&scope)?,
                assignee,
                endpoint_ids: decode_endpoint_ids(endpoint_id.clone()),
                endpoint_id,
            },
        })
    }
}

/// 删除端口组的结果，仍有端口引用时保留组和端口归属
pub enum PortGroupDeletion {
    Deleted,
    NotFound,
    InUse,
}

/// 端口资源记录，关联授权组及当前启用状态
#[derive(Serialize)]
pub struct PortPoolEntry {
    pub port: u16,
    pub group_id: String,
    pub group_name: String,
    pub enabled: bool,
    pub group_enabled: bool,
    pub endpoint_id: Option<String>,
    pub endpoint_ids: Vec<String>,
    pub tcp_allocated: bool,
    pub udp_allocated: bool,
}

/// 账号和提供端上下文中可见的端口资源候选
#[derive(Serialize)]
pub struct PortAvailability {
    pub port: u16,
    pub group_name: String,
    pub endpoint_id: Option<String>,
}

/// 可被端口组授权的客户端及归属信息
#[derive(Serialize)]
pub struct PortProvider {
    pub(crate) id: String,
    pub(crate) owner: String,
    pub(crate) label: String,
}

impl Database {
    /// 列出用于端口授权的提供端资源与归属
    pub async fn port_providers(&self) -> Result<Vec<PortProvider>> {
        Ok(self
            .port_provider_rows()
            .await?
            .into_iter()
            .map(|(id, owner, label)| PortProvider { id, owner, label })
            .collect())
    }

    /// 读取已登记端口组及其授权约束
    pub async fn port_groups(&self) -> Result<Vec<PortGroup>> {
        self.repository.port_groups().await
    }

    async fn validate_port_group(&self, input: &PortGroupInput) -> Result<()> {
        ensure!(
            !input.name.trim().is_empty() && input.name.len() <= 120,
            "端口组名称无效"
        );
        ensure!(
            input.endpoint_ids.len() <= 64,
            "Endpoint 节点最多选择 64 个"
        );
        for endpoint_id in &input.endpoint_ids {
            ensure!(valid_endpoint_id(endpoint_id), "端点编号无效");
        }
        ensure!(
            self.endpoint_nodes_enabled(&input.endpoint_ids).await?,
            "入口节点不存在或已停用"
        );
        let valid = match input.scope {
            PortScope::Global => input.assignee.is_empty(),
            PortScope::Account => self.account(&input.assignee).await?.is_some(),
            PortScope::Provider => self.port_provider_exists(&input.assignee).await?,
        };
        ensure!(valid, "端口组授权目标无效");
        Ok(())
    }

    /// 验证作用域与授权对象后创建新的端口组
    pub async fn create_port_group(&self, input: PortGroupInput) -> Result<PortGroup> {
        self.validate_port_group(&input).await?;
        let mut input = input;
        input.endpoint_id = encode_endpoint_ids(&input.endpoint_ids);
        let id = Uuid::new_v4().to_string();
        self.repository
            .add_port_group(self, &id, &input, MAX_GROUPS)
            .await?;
        Ok(PortGroup { id, config: input })
    }

    /// 按编号修改归属约束和启用状态，缺少目标时返回 `false`
    pub async fn update_port_group(&self, id: &str, input: PortGroupInput) -> Result<bool> {
        self.validate_port_group(&input).await?;
        let mut input = input;
        input.endpoint_id = encode_endpoint_ids(&input.endpoint_ids);
        self.repository.edit_port_group(self, id, &input).await
    }

    /// 仅删除未被端口资源引用的端口组
    pub async fn delete_port_group(&self, id: &str) -> Result<PortGroupDeletion> {
        match self.repository.remove_port_group(self, id).await {
            Ok(true) => Ok(PortGroupDeletion::Deleted),
            Ok(false) => Ok(PortGroupDeletion::NotFound),
            Err(error)
                if error
                    .downcast_ref::<sqlx::Error>()
                    .and_then(sqlx::Error::as_database_error)
                    .is_some_and(|error| error.is_foreign_key_violation()) =>
            {
                Ok(PortGroupDeletion::InUse)
            }
            Err(error) => Err(error),
        }
    }

    /// 选择入口端口时检查账号归属，写入路径时逐个校验目标客户端。
    pub async fn public_socket_port_available_to(&self, owner: &str, port: u16) -> Result<bool> {
        let Some((scope, assignee, true, _endpoint_id)) = self.web_port_access(owner, port).await?
        else {
            return Ok(false);
        };
        match scope {
            PortScope::Global => Ok(true),
            PortScope::Account => Ok(assignee == owner),
            PortScope::Provider => self.owns_client(owner, &assignee).await,
        }
    }

    /// 所有目的客户端必须获准使用同一个登记入口。
    pub async fn public_socket_ports_permitted(
        &self,
        owner: &str,
        config: &crate::PublicRouteConfig,
    ) -> Result<bool> {
        let Some(port) = config.listener_port() else {
            return Ok(false);
        };
        Ok(self.web_port_access(owner, port).await?.is_some_and(
            |(scope, assignee, enabled, endpoint_id)| {
                let selected_endpoints = if config.ingress_endpoints.is_empty() {
                    config.ingress_endpoint.iter().cloned().collect::<Vec<_>>()
                } else {
                    config.ingress_endpoints.clone()
                };
                let endpoint_matches = if selected_endpoints.is_empty() {
                    endpoint_id.is_empty()
                } else {
                    selected_endpoints
                        .iter()
                        .all(|endpoint| endpoint_id.iter().any(|value| value == endpoint))
                };
                enabled
                    && endpoint_matches
                    && config
                        .members()
                        .all(|(provider, _)| scope.allows(&assignee, owner, provider))
            },
        ))
    }

    /// 根据当前资源登记判断映射主提供端是否获准监听
    pub async fn native_port_permitted(&self, owner: &str, mapping: &Mapping) -> Result<bool> {
        self.native_port_permitted_for(owner, mapping, &[]).await
    }

    /// 根据端口登记和授权组判断指定提供端是否可用，调用方核实提供端归属。
    pub async fn provider_port_permitted(
        &self,
        owner: &str,
        provider: &str,
        port: u16,
    ) -> Result<bool> {
        Ok(self
            .port_access(port)
            .await?
            .is_some_and(|(scope, assignee, enabled)| {
                enabled && scope.allows(&assignee, owner, provider)
            }))
    }

    /// 一个入口只能转发给均获端口组授权的提供端。
    pub async fn native_port_permitted_for(
        &self,
        owner: &str,
        mapping: &Mapping,
        backends: &[crate::NativeBackend],
    ) -> Result<bool> {
        let Some(port) = mapping.port else {
            return Ok(true);
        };
        Ok(match self.port_access(port).await? {
            Some((scope, assignee, enabled)) => {
                enabled
                    && scope.allows(&assignee, owner, &mapping.provider)
                    && backends
                        .iter()
                        .all(|backend| scope.allows(&assignee, owner, &backend.provider))
            }
            None => false,
        })
    }
}
