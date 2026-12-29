//! 签发配置和任务只按资源所属账号读取 DNS 凭据，避免复制密钥或跨账号借用。

use crate::ApiError;
use crate::acme::{
    Credentials, IssueError,
    credentials_shared::{acme_credentials, acme_provider},
};
use axum::http::StatusCode;
use tunnel_session::State;
use tunnel_storage::DomainAcmeProvider;

impl Credentials {
    /// 检查选择的凭据可以用于本次 DNS-01 验证，保存时只提交其编号。
    pub(crate) async fn validate_reference(
        state: &State,
        owner: &str,
        provider: DomainAcmeProvider,
        credential_id: Option<&str>,
    ) -> Result<(), ApiError> {
        if provider == DomainAcmeProvider::Http01 {
            return match credential_id {
                None => Ok(()),
                Some(_) => Err(ApiError(StatusCode::BAD_REQUEST, "HTTP-01 不接受 DNS 凭据")),
            };
        }
        let id = credential_id
            .filter(|id| !id.is_empty())
            .ok_or(ApiError(StatusCode::BAD_REQUEST, "请选择 DNS 凭据"))?;
        Self::resolve_reference(state, owner, provider, id)
            .await
            .map(|_| ())
            .map_err(|error| match error {
                IssueError::Unavailable => ApiError(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "暂时无法读取 DNS 凭据，请稍后重试",
                ),
                _ => ApiError(
                    StatusCode::BAD_REQUEST,
                    "所选 DNS 凭据不可用，请在「资源 → DNS 凭据」检查服务商和认证信息",
                ),
            })
    }

    /// 每次执行都重新读取凭据，轮换密钥后下次签发自动使用新值。
    pub(crate) async fn resolve_reference(
        state: &State,
        owner: &str,
        provider: DomainAcmeProvider,
        id: &str,
    ) -> Result<Self, IssueError> {
        if !(1..=96).contains(&id.len())
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return Err(IssueError::Credential);
        }
        let row = state
            .db
            .ddns_credential(owner, id)
            .await
            .map_err(|_| IssueError::Unavailable)?
            .filter(|row| row.credential_id == id && acme_provider(&row.provider) == Some(provider))
            .ok_or(IssueError::Credential)?;
        let plaintext = state
            .domain_key_cipher
            .as_ref()
            .ok_or(IssueError::Unavailable)?
            .open_ddns_credentials(owner, id, &row.sealed)
            .map_err(|_| IssueError::Credential)?;
        acme_credentials(&row.provider, &plaintext).map_err(|_| IssueError::Credential)
    }
}
