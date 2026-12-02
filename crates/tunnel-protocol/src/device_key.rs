//! 设备凭设备 key 在专用加密入口取得运行身份。

use serde::{Deserialize, Serialize};

pub const PATH: &str = "/_xigexb/device-key";
pub const MAX_CSR_BYTES: usize = 4 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub device_key: String,
    pub csr: String,
    /// 仅为相同公钥的现有证书取回传输口令。
    #[serde(default)]
    pub refresh_only: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    Issued {
        chain: String,
        expires_at: i64,
        transport_token: String,
    },
    Rejected,
}
