//! GeoX 文件来源和更新周期。

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use url::Url;

pub const MIN_INTERVAL_MINUTES: u32 = 30;

/// 管理 GeoX 的启用状态、更新间隔、下载地址和可选代理
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub enabled: bool,
    pub auto_update: bool,
    pub update_interval_minutes: u32,
    pub urls: Urls,
    pub proxy_id: Option<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_update: true,
            update_interval_minutes: 1440,
            urls: Urls::default(),
            proxy_id: None,
        }
    }
}

impl Settings {
    /// 验证更新间隔、代理标识及不带认证信息的 HTTPS 下载地址
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.update_interval_minutes >= MIN_INTERVAL_MINUTES,
            "更新时间不能少于 30 分钟"
        );
        for (_, url, _) in self.urls.files() {
            ensure!(url.len() <= 2048, "下载地址过长");
            let url = Url::parse(url)?;
            ensure!(
                url.scheme() == "https"
                    && url.host().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.fragment().is_none(),
                "请输入不含用户名和密码的 HTTPS 下载地址"
            );
        }
        if let Some(id) = &self.proxy_id {
            ensure!(uuid::Uuid::parse_str(id).is_ok(), "请选择有效的下载代理");
        }
        Ok(())
    }
}

/// 一个完整 GeoX 更新批次所需的四个下载地址
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Urls {
    pub geoip: String,
    pub geosite: String,
    pub mmdb: String,
    pub asn: String,
}

pub(crate) const FILES: [(&str, usize); 4] = [
    ("geoip.dat", 64 * 1024 * 1024),
    ("geosite.dat", 64 * 1024 * 1024),
    ("country.mmdb", 64 * 1024 * 1024),
    ("GeoLite2-ASN.mmdb", 64 * 1024 * 1024),
];

impl Urls {
    /// 逐项产生本地文件名、下载地址与最大字节数
    pub(crate) fn files(&self) -> impl Iterator<Item = (&'static str, &str, usize)> {
        FILES
            .into_iter()
            .zip([&self.geoip, &self.geosite, &self.mmdb, &self.asn])
            .map(|((name, limit), url)| (name, url.as_str(), limit))
    }
}

impl Default for Urls {
    fn default() -> Self {
        let url = |file| {
            format!("https://github.com/MetaCubeX/meta-rules-dat/releases/download/latest/{file}")
        };
        Self {
            geoip: url(FILES[0].0),
            geosite: url(FILES[1].0),
            mmdb: url(FILES[2].0),
            asn: url(FILES[3].0),
        }
    }
}
