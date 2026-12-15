//! 为已授权客户端生成启动配置和 Broker 主题权限说明。

use super::{MqttBrokerSecurity, MqttDeploymentProfiles, client_id, read_material};
use anyhow::{Context, Result};
use data_encoding::BASE64;
use serde_json::json;
use std::path::Path;
use tunnel_storage::{ClientMqttAccess, MqttAuthentication};
use zeroize::Zeroizing;

pub(crate) type DeploymentFiles = Vec<(&'static str, Zeroizing<Vec<u8>>)>;
const MAX_CA_BYTES: usize = 128 * 1024;

impl MqttDeploymentProfiles {
    pub(crate) fn export(&self, row: &ClientMqttAccess) -> Result<DeploymentFiles> {
        let profile = self
            .resolve(row)
            .context("客户端关联的 MQTT 接入配置已失效")?;
        let credential = match row.binding.authentication {
            MqttAuthentication::Shared => &profile.server,
            MqttAuthentication::Independent => row
                .binding
                .credential_ref
                .as_ref()
                .and_then(|id| profile.clients.get(id))
                .context("客户端关联的 MQTT 独立认证凭据已失效")?,
        };
        let mut broker = json!({
            "host": yaml_literal(&profile.host),
            "port": profile.port,
            "client_id": client_id('c', &profile.namespace, &row.client_id),
            "username": yaml_literal(&credential.username),
            "password_file": "mqtt-password",
        });
        let mut files = Vec::with_capacity(6);
        // 原有 PQC 模式省略默认字段，已部署的客户端可继续读取导出配置。
        if profile.security != MqttBrokerSecurity::Pqc {
            broker["security"] = json!(profile.security);
        }
        let ca = match &profile.ca_inline {
            Some(ca) => Some(Zeroizing::new(ca.to_vec())),
            None => profile
                .ca_pem
                .as_deref()
                .map(|path| read_ca(path, profile.security))
                .transpose()?,
        };
        if let Some(ca) = ca {
            broker["ca_pem"] = json!("mqtt-ca.pem");
            files.push(("mqtt-ca.pem", ca));
        } else {
            anyhow::ensure!(
                profile.security != MqttBrokerSecurity::Pqc,
                "MQTT 中继缺少 ML-DSA-87 CA"
            );
        }
        if let Some(identity) = &credential.tls_identity {
            broker["client_cert_pem"] = json!("mqtt-client.pem");
            broker["client_key_pem"] = json!("mqtt-client.key");
            files.extend([
                (
                    "mqtt-client.pem",
                    Zeroizing::new(identity.certificate().to_vec()),
                ),
                (
                    "mqtt-client.key",
                    Zeroizing::new(identity.private_key().to_vec()),
                ),
            ]);
        }
        let mut config = serde_json::to_vec_pretty(&json!({
            "certificate": "client.pem",
            "certificate_key": "client.key",
            "tunnel_ca": "tunnel-ca.pem",
            "mqtt": {
                "broker": broker,
                "topics": {"namespace": profile.namespace, "device": row.client_id},
                "server_name": yaml_literal(&profile.server_name),
            },
        }))?;
        config.push(b'\n');
        let password = credential.password()?;
        files.extend([
            ("app.yml", Zeroizing::new(config)),
            (
                "mqtt-password",
                Zeroizing::new(password.as_bytes().to_vec()),
            ),
            (
                "mqtt-topics.txt",
                Zeroizing::new(topic_permissions(&profile.namespace, &row.client_id).into_bytes()),
            ),
        ]);
        Ok(files)
    }
}

pub(super) fn read_ca(path: &Path, security: MqttBrokerSecurity) -> Result<Zeroizing<Vec<u8>>> {
    let original = read_material(path, MAX_CA_BYTES)?;
    let source = std::str::from_utf8(&original).context("MQTT Broker CA 须为 UTF-8 PEM")?;
    normalize_ca(source, security)
}

pub(super) fn normalize_ca(
    source: &str,
    security: MqttBrokerSecurity,
) -> Result<Zeroizing<Vec<u8>>> {
    anyhow::ensure!(
        !source.is_empty() && source.len() <= MAX_CA_BYTES,
        "MQTT Broker CA 为空或超过大小上限"
    );
    security.validate_ca(source)?;
    normalize_certificates(source, MAX_CA_BYTES)
}

/// 只归档重新编码的公开证书，避免混合 PEM 中的私钥或注释进入配置和部署包。
pub(super) fn normalize_certificates(source: &str, limit: usize) -> Result<Zeroizing<Vec<u8>>> {
    anyhow::ensure!(source.len() <= limit, "MQTT 证书超过大小上限");
    let certificates = tunnel_pki::certificates(source)?;
    let mut pem = Zeroizing::new(Vec::new());
    for certificate in certificates {
        let encoded = BASE64.encode(certificate.as_ref());
        pem.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
        for line in encoded.as_bytes().chunks(64) {
            pem.extend_from_slice(line);
            pem.push(b'\n');
        }
        pem.extend_from_slice(b"-----END CERTIFICATE-----\n");
    }
    anyhow::ensure!(
        !pem.is_empty() && pem.len() <= limit,
        "MQTT 证书无效或超过大小上限"
    );
    Ok(pem)
}

fn yaml_literal(value: &str) -> String {
    value.replace('$', "$$")
}

fn topic_permissions(namespace: &str, device: &str) -> String {
    let prefix = format!("xigexb/tunnel/v1/{namespace}/{device}");
    format!(
        "客户端发布，服务端订阅\n{prefix}/bootstrap/up\n{prefix}/session/+/up\n\n\
         服务端发布，客户端订阅\n{prefix}/bootstrap/down\n{prefix}/session/+/down\n"
    )
}
