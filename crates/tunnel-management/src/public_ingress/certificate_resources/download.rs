//! 下载当前代次的 SSL 证书、完整证书链和私钥。导出全程在内存中完成。

use super::{ApiError, AppState, Arc, HeaderMap, Path, Permission, State, StatusCode};
use super::{auth, failure, write_guard};
use crate::{
    accounts::totp::{SensitiveProof, confirm_sensitive},
    credential_input::{CredentialJson, Password},
};
use anyhow::{Context, ensure};
use axum::{
    Extension,
    body::Bytes,
    http::header,
    response::{IntoResponse, Response},
};
use flate2::{Compression, write::GzEncoder};
use serde::Deserialize;
use tokio::sync::Semaphore;
use tunnel_storage::{DeviceKeyCipher, normalize_public_domain};
use x509_parser::{extensions::GeneralName, parse_x509_certificate};
use zeroize::Zeroizing;

static EXPORT_SLOTS: Semaphore = Semaphore::const_new(4);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExportInput {
    fingerprint: String,
    password: Option<Password>,
    code: Option<Password>,
}

pub(super) async fn export(
    AppState(state): AppState<Arc<State>>,
    Extension(cipher): Extension<Arc<DeviceKeyCipher>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    CredentialJson(input): CredentialJson<ExportInput>,
) -> Result<Response, ApiError> {
    write_guard(&headers)?;
    let actor = auth(&state, &headers, Permission::Accounts).await?;
    let result = async {
        let permit = state
            .login_gate
            .clone()
            .try_acquire_owned()
            .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "身份验证繁忙，请稍后重试"))?;
        let verify_state = state.clone();
        let account = actor.clone();
        let proof = SensitiveProof {
            password: input.password,
            code: input.code,
        };
        tokio::spawn(async move {
            let _permit = permit;
            confirm_sensitive(&verify_state, &account, proof).await
        })
        .await
        .map_err(failure)??;

        // 二次验证后重新确认会话和归属。压缩阶段不占用业务配置锁。
        let guard = state.mapping_gate.read().await;
        let current = auth(&state, &headers, Permission::Accounts).await?;
        if actor.username != current.username || actor.revision != current.revision {
            return Err(ApiError(StatusCode::CONFLICT, "账号已更新，请重新验证身份"));
        }
        let owner = state
            .db
            .public_certificate_owner_by_id(&id)
            .await
            .map_err(failure)?
            .ok_or(ApiError(StatusCode::NOT_FOUND, "SSL证书不存在"))?;
        if current.role != "admin" && current.username != owner {
            return Err(ApiError(StatusCode::FORBIDDEN, "无权下载该SSL证书"));
        }
        let slot = EXPORT_SLOTS
            .try_acquire()
            .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "证书下载繁忙，请稍后重试"))?;
        let (fingerprint, scope, material) = state
            .db
            .public_certificate_material(&id, &owner)
            .await
            .map_err(failure)?
            .ok_or(ApiError(StatusCode::CONFLICT, "暂无可下载的证书材料"))?;
        if fingerprint != input.fingerprint {
            return Err(ApiError(StatusCode::CONFLICT, "证书已更换，请刷新后重试"));
        }
        let primary = state
            .db
            .public_certificate_issuance(&id, &owner)
            .await
            .map_err(failure)?
            .and_then(|config| config.domains.into_iter().next());
        drop(guard);
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            let key = cipher
                .open_domain_key(&owner, &scope, &fingerprint, &material.sealed_key)
                .map_err(failure)?;
            attachment(
                &material.certificate_pem,
                &key,
                &fingerprint,
                primary.as_deref(),
            )
            .map_err(failure)
        })
        .await
        .map_err(failure)?
    }
    .await;
    state.history.operation(
        &actor.username,
        &id,
        "download_public_certificate",
        if result.is_ok() { "success" } else { "failed" },
    );
    result
}

/// 签发清单可能已被修改，文件名只能来自本次实际下载的叶证书。
fn filename(leaf: &[u8], configured: Option<&str>) -> anyhow::Result<String> {
    let (_, cert) = parse_x509_certificate(leaf).map_err(|_| anyhow::anyhow!("证书解析失败"))?;
    let mut names = Vec::new();
    if let Some(san) = cert.subject_alternative_name()? {
        for name in &san.value.general_names {
            if let GeneralName::DNSName(dns) = name
                && let Ok(host) = normalize_public_domain(dns)
            {
                names.push(host);
            }
        }
    }
    let common = cert
        .subject()
        .iter_common_name()
        .filter_map(|value| value.as_str().ok())
        .find_map(|value| normalize_public_domain(value).ok());
    let listed = |domain: &&str| names.iter().any(|item| item.as_str() == *domain);
    let primary = configured
        .filter(listed)
        .or_else(|| {
            common
                .as_deref()
                .filter(|cn| names.is_empty() || listed(cn))
        })
        .or_else(|| names.first().map(String::as_str))
        .context("SSL证书缺少可用的主域名")?;
    // 通配符不能直接作为跨平台文件名。
    Ok(primary.replacen("*.", "wildcard.", 1))
}

/// 响应引用释放后清除包含私钥的压缩字节。
struct Archive(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for Archive {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

fn attachment(
    chain: &str,
    key: &[u8],
    fingerprint: &str,
    configured: Option<&str>,
) -> anyhow::Result<Response> {
    let certs = tunnel_pki::public_certificates(chain)?;
    let leaf = certs.first().context("SSL证书链为空")?;
    // 与网关一致，按长度前缀及 DER 内容核验整条链，避免拼接不同代次的私钥。
    let mut der = Vec::with_capacity(chain.len());
    for cert in &certs {
        der.extend_from_slice(&u32::try_from(cert.len())?.to_be_bytes());
        der.extend_from_slice(cert.as_ref());
    }
    ensure!(
        tunnel_pki::fingerprint(&der) == fingerprint,
        "证书链与指纹不一致"
    );
    let domain = filename(leaf, configured)?;
    let full = tunnel_pki::public_certificate_pem(chain)?;
    const END: &str = "-----END CERTIFICATE-----\n";
    let single = &full[..full.find(END).context("缺少叶证书")? + END.len()];
    let mut bytes = Zeroizing::new(Vec::with_capacity(
        full.len() + single.len() + key.len() + 8192,
    ));
    let gzip = GzEncoder::new(&mut *bytes, Compression::fast());
    let mut archive = tar::Builder::new(gzip);
    for (suffix, contents, mode) in [
        ("-full.pem", full.as_bytes(), 0o644),
        ("-single.pem", single.as_bytes(), 0o644),
        (".key", key, 0o600),
    ] {
        let mut header = tar::Header::new_gnu();
        header.set_mode(mode);
        header.set_size(contents.len() as u64);
        header.set_mtime(tunnel_pki::now().max(0) as u64);
        archive.append_data(&mut header, format!("{domain}{suffix}"), contents)?;
    }
    archive.into_inner()?.finish()?;
    let disposition = format!("attachment; filename=\"{domain}.tar.gz\"");
    Ok((
        [
            (header::CONTENT_TYPE, "application/gzip"),
            (header::CONTENT_DISPOSITION, disposition.as_str()),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        Bytes::from_owner(Archive(bytes)),
    )
        .into_response())
}
