//! 使用专用派生密钥保护 MQTT 中继密码。

use super::{DeviceKeyCipher, open_scoped, seal_scoped};
use anyhow::{Result, ensure};
use zeroize::Zeroizing;

const MAX_MQTT_PASSWORD: usize = 1024;
const MAX_MQTT_PRIVATE_KEY: usize = 16 * 1024;

impl DeviceKeyCipher {
    pub fn seal_mqtt_private_key(
        &self,
        profile: &str,
        credential: &str,
        key: &[u8],
    ) -> Result<String> {
        ensure!(
            (1..=MAX_MQTT_PRIVATE_KEY).contains(&key.len()),
            "MQTT 私钥为空或超过 16 KiB"
        );
        let aad = format!("{profile}\0{credential}\0tls-private-key");
        seal_scoped(&self.mqtt_relay, aad.as_bytes(), key)
    }

    pub fn open_mqtt_private_key(
        &self,
        profile: &str,
        credential: &str,
        sealed: &str,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let aad = format!("{profile}\0{credential}\0tls-private-key");
        open_scoped(
            &self.mqtt_relay,
            aad.as_bytes(),
            sealed,
            MAX_MQTT_PRIVATE_KEY,
        )
    }

    pub fn seal_mqtt_password(
        &self,
        profile: &str,
        credential: &str,
        password: &str,
    ) -> Result<String> {
        ensure!(
            (1..=MAX_MQTT_PASSWORD).contains(&password.len())
                && !password.chars().any(char::is_control),
            "MQTT 密码须为 1 至 1024 字节且不能含控制字符"
        );
        let aad = format!("{profile}\0{credential}");
        seal_scoped(&self.mqtt_relay, aad.as_bytes(), password.as_bytes())
    }

    pub fn open_mqtt_password(
        &self,
        profile: &str,
        credential: &str,
        sealed: &str,
    ) -> Result<Zeroizing<String>> {
        let aad = format!("{profile}\0{credential}");
        let bytes = open_scoped(&self.mqtt_relay, aad.as_bytes(), sealed, MAX_MQTT_PASSWORD)?;
        Ok(Zeroizing::new(std::str::from_utf8(&bytes)?.to_owned()))
    }
}
