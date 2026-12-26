//! DDNS 记录类型和值的受控模型。

use crate::ObservedAddress;
use serde::{Deserialize, Serialize};

/// DDNS 可管理的常见 DNS 记录类型。
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DdnsRecordType {
    #[default]
    A,
    Aaaa,
    Txt,
    Cname,
    Mx,
    Srv,
    Caa,
    Ns,
    Ptr,
}

impl From<crate::AddressFamily> for DdnsRecordType {
    fn from(family: crate::AddressFamily) -> Self {
        match family {
            crate::AddressFamily::Ipv4 => Self::A,
            crate::AddressFamily::Ipv6 => Self::Aaaa,
        }
    }
}

impl DdnsRecordType {
    /// 返回 DNS 协议中的记录类型名称。
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Txt => "TXT",
            Self::Cname => "CNAME",
            Self::Mx => "MX",
            Self::Srv => "SRV",
            Self::Caa => "CAA",
            Self::Ns => "NS",
            Self::Ptr => "PTR",
        }
    }

    /// 判断该记录是否由客户端公网地址探测驱动。
    pub const fn is_address_record(self) -> bool {
        matches!(self, Self::A | Self::Aaaa)
    }
}

/// 手动 DNS 记录值。地址记录沿用公网地址校验，文本记录限制在受控长度内。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DdnsRecordValue {
    Address(ObservedAddress),
    Text {
        record_type: DdnsRecordType,
        value: String,
    },
}

impl DdnsRecordValue {
    /// 校验记录值和记录类型是否匹配。
    pub fn validate(&self, record_type: DdnsRecordType) -> anyhow::Result<()> {
        match (record_type, self) {
            (DdnsRecordType::A, Self::Address(address)) => {
                anyhow::ensure!(
                    address.family == crate::AddressFamily::Ipv4,
                    "A 记录必须使用 IPv4"
                )
            }
            (DdnsRecordType::Aaaa, Self::Address(address)) => {
                anyhow::ensure!(
                    address.family == crate::AddressFamily::Ipv6,
                    "AAAA 记录必须使用 IPv6"
                )
            }
            (DdnsRecordType::A | DdnsRecordType::Aaaa, Self::Text { .. }) => {
                anyhow::bail!("地址记录必须使用公网 IP")
            }
            (_, Self::Address(_)) => anyhow::bail!("文本记录不能使用公网 IP"),
            (expected, Self::Text { record_type, value }) => {
                anyhow::ensure!(*record_type == expected, "DNS 记录值类型不匹配");
                anyhow::ensure!(
                    !value.trim().is_empty() && value.len() <= 4096,
                    "DNS 记录值无效"
                );
                anyhow::ensure!(!value.contains('\0'), "DNS 记录值包含非法字符");
            }
        }
        Ok(())
    }
}
