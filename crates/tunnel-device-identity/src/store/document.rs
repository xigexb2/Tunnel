//! 客户端身份和候选申请的单向升级，旧版无法把新文档误读为未升级的身份。

use super::{CURRENT, MAX_DOCUMENT, PENDING, Pending, read_identity_file};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::path::Path;
use tunnel_pki as pki;

/// 只标记可由根证书重新登记的损坏内容。权限错误、未知版本和扩展字段仍须人工确认。
#[derive(Debug)]
pub(super) struct Damaged;

impl std::fmt::Display for Damaged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("设备身份文档无效")
    }
}

impl std::error::Error for Damaged {}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Document<T> {
    format: String,
    data: T,
}

pub(crate) struct Loaded<T> {
    pub(crate) value: T,
    pub(crate) replacement: Option<Vec<u8>>,
}

fn format_name(file: &str) -> Result<&'static str> {
    match file {
        CURRENT => Ok("xigexb-tunnel.client.current/1"),
        PENDING => Ok("xigexb-tunnel.client.pending/1"),
        _ => bail!("未知客户端身份文件"),
    }
}

pub(super) fn encode(file: &str, data: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(&Document {
        format: format_name(file)?.to_owned(),
        data,
    })?;
    ensure!(bytes.len() as u64 <= MAX_DOCUMENT, "设备身份文档过大");
    Ok(bytes)
}

/// 读操作不写盘。仅接收当前显式格式和 v0.0.1-v0.0.3 的无版本结构，拒绝未知字段。
pub(super) fn read<T: DeserializeOwned>(dir: &Path, file: &str) -> Result<Option<Loaded<T>>> {
    let Some(bytes) = read_identity_file(&dir.join(file), MAX_DOCUMENT, true)? else {
        return Ok(None);
    };
    // 避免反序列化错误把私钥、口令等字段原值带入启动日志。
    let invalid = |_: serde_json::Error| anyhow::Error::new(Damaged);
    let json: serde_json::Value = serde_json::from_slice(&bytes).map_err(invalid)?;
    if json.get("format").is_some() {
        ensure!(
            json["format"].as_str() == Some(format_name(file)?),
            "不支持此设备身份格式，禁止降级"
        );
        ensure!(
            json.as_object().is_some_and(|fields| fields
                .keys()
                .all(|key| matches!(key.as_str(), "format" | "data"))),
            "设备身份包含未知字段，请检查客户端版本"
        );
        check_fields(file, &json["data"])?;
        let document: Document<T> = serde_json::from_slice(&bytes).map_err(invalid)?;
        return Ok(Some(Loaded {
            value: document.data,
            replacement: None,
        }));
    }
    check_fields(file, &json)?;
    // 使用原始字节反序列化以检测重复字段，再原样保留旧文档内的可选字段。
    let value = serde_json::from_slice(&bytes).map_err(invalid)?;
    let replacement = Some(encode(file, &json)?);
    Ok(Some(Loaded { value, replacement }))
}

fn check_fields(file: &str, data: &serde_json::Value) -> Result<()> {
    let fields: &[&str] = match file {
        CURRENT => &[
            "chain",
            "key",
            "expires_at",
            "device_key_fingerprint",
            "transport_token",
            "tunnel_ca",
            "identity_ca",
        ],
        PENDING => &[
            "key",
            "csr",
            "enrollment_key_fingerprint",
            "operation_id",
            "previous",
        ],
        _ => bail!("未知客户端身份文件"),
    };
    let object = data.as_object().context(Damaged)?;
    ensure!(
        object.keys().all(|key| fields.contains(&key.as_str())),
        "设备身份包含未知字段，请检查客户端版本"
    );
    Ok(())
}

/// 校验待确认申请与原始候选私钥的关联。重新签名只用于本地核验，不替换原申请。
pub(super) fn verify_pending(pending: &Pending) -> Result<()> {
    let digest = match (&pending.enrollment_key_fingerprint, &pending.previous) {
        (Some(enrollment), None) if pending.operation_id.is_none() => enrollment,
        (None, Some(previous)) => previous,
        _ => bail!("候选申请缺少有效关联"),
    };
    ensure!(
        digest.len() == 43
            && digest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')),
        "候选申请关联摘要无效"
    );
    let request = pki::DeviceCsr::parse(&pending.csr)?;
    let (_, proof) = pki::make_csr(Some(&pending.key))?;
    ensure!(
        request.public_key_digest() == pki::DeviceCsr::parse(&proof)?.public_key_digest(),
        "候选申请和私钥不匹配"
    );
    Ok(())
}
