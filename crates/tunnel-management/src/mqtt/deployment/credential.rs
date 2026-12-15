//! 解析部署文件中的 Broker 认证材料，客户端证书和私钥按连接方式校验。

use super::{
    Credential, MAX_PASSWORD_BYTES, MqttBrokerSecurity, managed::identity::prepare_identity,
    read_material,
};
use anyhow::{Context, Result, ensure};
use std::{path::Path, sync::Arc};
use zeroize::Zeroizing;

impl Credential {
    pub(super) fn resolve(&mut self, directory: &Path, security: MqttBrokerSecurity) -> Result<()> {
        ensure!(
            !self.username.is_empty()
                && self.username.len() <= 256
                && !self.username.chars().any(char::is_control),
            "MQTT Broker 用户名无效"
        );
        let file = self
            .password_file
            .as_mut()
            .context("MQTT Broker 认证缺少密码文件")?;
        *file = directory.join(&*file);
        self.password()?;
        match (&self.client_cert_pem, &self.client_key_pem) {
            (None, None) => {}
            (Some(cert), Some(key)) => {
                ensure!(
                    security != MqttBrokerSecurity::Plain,
                    "明文 MQTT 不支持客户端证书"
                );
                let certificate = read_material(&directory.join(cert), 32 * 1024)?;
                let private_key = read_material(&directory.join(key), 16 * 1024)?;
                let identity = prepare_identity(
                    security,
                    std::str::from_utf8(&certificate).context("MQTT 客户端证书须为 UTF-8 PEM")?,
                    &private_key,
                )?;
                self.tls_identity = Some(Arc::new(identity));
                self.has_tls_identity = true;
            }
            _ => anyhow::bail!("MQTT 客户端证书和私钥文件必须成对配置"),
        }
        Ok(())
    }

    pub(super) fn password(&self) -> Result<Zeroizing<String>> {
        if let Some(password) = &self.password_inline {
            return Ok((**password).clone());
        }
        let path = self
            .password_file
            .as_ref()
            .context("MQTT Broker 认证缺少密码文件")?;
        let bytes =
            read_material(path, MAX_PASSWORD_BYTES + 2).context("读取 MQTT Broker 密码文件")?;
        let value = std::str::from_utf8(&bytes).context("MQTT 密码需使用 UTF-8")?;
        let value = value
            .strip_suffix("\r\n")
            .or_else(|| value.strip_suffix('\n'))
            .unwrap_or(value);
        ensure!(
            (20..=MAX_PASSWORD_BYTES).contains(&value.len())
                && !value.chars().any(char::is_control),
            "MQTT Broker 密码须为 20 至 1024 字节并且不含控制字符"
        );
        Ok(Zeroizing::new(value.to_owned()))
    }
}
