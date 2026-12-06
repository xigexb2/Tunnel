//! 为已授权客户端生成启动配置和 Broker 主题权限说明。

use super::{MqttDeploymentProfiles, client_id, read_material};
use anyhow::{Context, Result};
use data_encoding::BASE64;
use rustls::RootCertStore;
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
        let ca = match &profile.ca_inline {
            Some(ca) => Zeroizing::new(ca.to_vec()),
            None => read_ca(
                profile
                    .ca_pem
                    .as_deref()
                    .context("MQTT 中继缺少 ML-DSA-87 CA")?,
            )?,
        };
        broker["ca_pem"] = json!("mqtt-ca.pem");
        files.push(("mqtt-ca.pem", ca));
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

pub(super) fn read_ca(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let original = read_material(path, MAX_CA_BYTES)?;
    let source = std::str::from_utf8(&original).context("MQTT Broker CA 须为 UTF-8 PEM")?;
    normalize_pqc_pem(source)
}

pub(super) fn normalize_pqc_pem(source: &str) -> Result<Zeroizing<Vec<u8>>> {
    anyhow::ensure!(
        !source.is_empty() && source.len() <= MAX_CA_BYTES,
        "MQTT Broker CA 为空或超过大小上限"
    );
    let certificates = tunnel_pki::pqc_certificates(source)?;
    let mut roots = RootCertStore::empty();
    let mut pem = Zeroizing::new(Vec::new());
    for certificate in certificates {
        // 只归档重新编码的公用证书，避免混合 PEM 中的密钥或注释进入部署包。
        let encoded = BASE64.encode(certificate.as_ref());
        roots.add(certificate).context("MQTT Broker CA 无效")?;
        pem.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
        for line in encoded.as_bytes().chunks(64) {
            pem.extend_from_slice(line);
            pem.push(b'\n');
        }
        pem.extend_from_slice(b"-----END CERTIFICATE-----\n");
    }
    anyhow::ensure!(
        !roots.is_empty() && pem.len() <= MAX_CA_BYTES,
        "MQTT Broker CA 无效或超过大小上限"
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
