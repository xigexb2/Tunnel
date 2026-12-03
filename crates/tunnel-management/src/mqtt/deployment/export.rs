//! 为已授权客户端生成启动配置和 Broker 主题权限说明。

use super::{MqttDeploymentProfiles, client_id, read_material};
use anyhow::{Context, Result};
use serde_json::json;
use tunnel_storage::{ClientMqttAccess, MqttAuthentication};
use zeroize::Zeroizing;

pub(crate) type DeploymentFiles = Vec<(&'static str, Zeroizing<Vec<u8>>)>;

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
        let mut files = Vec::with_capacity(4);
        if let Some(ca) = &profile.ca_pem {
            broker["ca_pem"] = json!("mqtt-ca.pem");
            files.push(("mqtt-ca.pem", read_material(ca)?));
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
