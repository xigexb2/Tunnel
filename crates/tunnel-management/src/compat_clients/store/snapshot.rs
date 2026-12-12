//! 读取兼容入口的加密配置快照，并在受控恢复时废止其中的历史认证策略
//!
//! author: xigexb
//! data: 2026-12-12T14:35:27+08:00
//! since: 0.0.2

use super::{FrpSettings, NeutrinoSettings};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use tunnel_storage::DeviceKeyCipher;
use zeroize::Zeroizing;

#[derive(Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    pub(super) frp: FrpSettings,
    pub(super) neutrino: NeutrinoSettings,
}

impl Settings {
    pub(super) fn open(cipher: &DeviceKeyCipher, sealed: &[u8]) -> Result<Self> {
        let clear = cipher.open_compat_clients(sealed)?;
        serde_json::from_slice(&clear).context("解析兼容客户端配置失败")
    }
}

/// 在恢复事务中停用两种入口，保留监听、TLS 和业务映射供管理员复核
pub fn reset_credentials(cipher: &DeviceKeyCipher, sealed: &[u8]) -> Result<Vec<u8>> {
    let mut settings = Settings::open(cipher, sealed)?;
    let frp = &mut settings.frp;
    frp.options.enabled = false;
    frp.auth_token = None;
    frp.auth_oidc_json = None;
    frp.options.auth_oidc_subject = None;
    frp.revision = frp
        .revision
        .checked_add(1)
        .context("FRP 配置修订号已耗尽")?;
    let neutrino = &mut settings.neutrino;
    neutrino.enabled = false;
    neutrino.credentials = None;
    neutrino.revision = neutrino
        .revision
        .checked_add(1)
        .context("中微子配置修订号已耗尽")?;
    cipher.seal_compat_clients(&Zeroizing::new(serde_json::to_vec(&settings)?))
}
