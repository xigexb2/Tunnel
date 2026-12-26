//! 华为云与百度智能云 DDNS 适配器工厂。

use anyhow::Result;
use reqwest::Client;
use serde_json::Value;
use tunnel_ddns::{DdnsProvider, DdnsProviderKind};

#[path = "providers_cn_baidu.rs"]
mod baidu;
#[path = "providers_cn_huawei.rs"]
mod huawei;

pub(super) fn build(
    kind: DdnsProviderKind,
    credentials: &Value,
    client: Client,
) -> Result<Option<Box<dyn DdnsProvider>>> {
    match kind {
        DdnsProviderKind::Huaweicloud => Ok(Some(Box::new(huawei::HuaweiProvider::new(
            credentials,
            client,
        )))),
        DdnsProviderKind::Baiducloud => Ok(Some(Box::new(baidu::BaiduProvider::new(
            credentials,
            client,
        )))),
        _ => Ok(None),
    }
}
