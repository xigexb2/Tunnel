//! 设备通过 Web HTTP/3 入口使用客户端密钥取得运行身份。

use serde::{Deserialize, Serialize};

pub const PATH: &str = "/_xigexb/device-key";
pub const CLIENT_KEY_BYTES: usize = 32;
pub const CLIENT_KEY_LENGTH: usize = CLIENT_KEY_BYTES * 2;

/// 将永久客户端凭据编码为 64 个小写十六进制字符
pub fn encode_client_key(key: &[u8; CLIENT_KEY_BYTES]) -> String {
    const HEX: &[u8] = b"0123456789abcdef";
    let mut result = String::with_capacity(CLIENT_KEY_LENGTH);
    for byte in key {
        result.push(HEX[(byte >> 4) as usize] as char);
        result.push(HEX[(byte & 0x0f) as usize] as char);
    }
    result
}

/// 只接受固定长度的小写十六进制文本，格式错误返回 `None`
pub fn decode_client_key(encoded: &str) -> Option<[u8; CLIENT_KEY_BYTES]> {
    fn nibble(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            _ => None,
        }
    }

    if encoded.len() != CLIENT_KEY_LENGTH {
        return None;
    }
    let mut key = [0; CLIENT_KEY_BYTES];
    let (pairs, _) = encoded.as_bytes().as_chunks::<2>();
    for (output, &[high, low]) in key.iter_mut().zip(pairs) {
        *output = (nibble(high)? << 4) | nibble(low)?;
    }
    Some(key)
}

/// 判断客户端凭据格式，实际登记与吊销状态由服务端验证
pub fn valid_client_key(value: &str) -> bool {
    decode_client_key(value).is_some()
}

/// HTTP/3 领证请求正文的字节上限
pub const MAX_REQUEST_BYTES: usize = 16 * 1024;
/// ML-DSA-87 公钥与签名的 PEM 编码约 9.6 KiB，预留主体及属性编码空间
pub const MAX_CSR_BYTES: usize = 12 * 1024;

/// 使用永久客户端凭据和持钥签名领取或刷新设备身份
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub device_key: String,
    pub csr: String,
    /// 仅为相同公钥的现有证书取回传输口令。
    #[serde(default)]
    pub refresh_only: bool,
    /// 使用有效证书的私钥核验身份后，返回当前 Tunnel CA 证书。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub include_tunnel_ca: bool,
}

/// 已认证服务端返回的签发结果，证书到期时间使用 Unix 秒
#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    Issued {
        chain: String,
        expires_at: i64,
        transport_token: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tunnel_ca: Option<String>,
    },
    /// 原生客户端已证明持有过期首证的私钥，可重新生成候选。
    InitialCandidateExpired,
    Rejected,
}
