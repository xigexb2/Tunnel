//! 工作中继的 WebSocket 功能标头与回执校验。

use anyhow::{Result, bail, ensure};
use tokio_tungstenite::tungstenite::http::{HeaderMap, HeaderValue};
use tunnel_protocol::relay_auth::{FEATURES_HEADER, RelayFeatures};

pub fn write_relay_features(headers: &mut HeaderMap, features: RelayFeatures) {
    let value = match (features.multiplex, features.compression) {
        (false, false) => return,
        (true, false) => "yamux-v1",
        (false, true) => "deflate-v1",
        (true, true) => "yamux-v1,deflate-v1",
    };
    headers.insert(FEATURES_HEADER, HeaderValue::from_static(value));
}

pub fn read_relay_features(headers: &HeaderMap) -> Result<RelayFeatures> {
    let entries = headers.get_all(FEATURES_HEADER);
    let mut entries = entries.iter();
    let Some(value) = entries.next() else {
        return Ok(RelayFeatures::default());
    };
    ensure!(entries.next().is_none(), "工作中继功能标头重复");
    let (multiplex, compression) = match value.to_str()? {
        "yamux-v1" => (true, false),
        "deflate-v1" => (false, true),
        "yamux-v1,deflate-v1" => (true, true),
        _ => bail!("工作中继功能标头无效"),
    };
    Ok(RelayFeatures {
        multiplex,
        compression,
    })
}
