//! 支持安全组和登录封禁共用的 IP 地理规则语法。

use anyhow::{Result, ensure};
use std::{fmt, str::FromStr};

/// 已解析的 IP 地理选择条件，支持国家或规则代码与自治系统编号
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GeoSelector {
    GeoIp {
        code: String,
        inverted: bool,
        country: bool,
    },
    Asn(u32),
}

impl FromStr for GeoSelector {
    type Err = anyhow::Error;

    fn from_str(input: &str) -> Result<Self> {
        let mut fields = input.split(',').map(str::trim);
        let kind = fields.next().unwrap_or_default();
        let value = fields.next().unwrap_or_default();
        let option = fields.next();
        ensure!(
            fields.next().is_none()
                && option.is_none_or(|value| value.eq_ignore_ascii_case("no-resolve")),
            "规则只接受 IP 匹配条件"
        );
        if kind.eq_ignore_ascii_case("IP-ASN") {
            let value = value.to_ascii_uppercase();
            let number = value.strip_prefix("AS").unwrap_or(&value);
            ensure!(
                !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()),
                "ASN 须为有效的数字编号"
            );
            let asn = number.parse::<u32>()?;
            ensure!(asn != 0, "ASN 须大于 0");
            return Ok(Self::Asn(asn));
        }
        ensure!(
            kind.eq_ignore_ascii_case("GEOIP"),
            "请输入 GEOIP 或 IP-ASN 规则"
        );
        let inverted = value.starts_with('!');
        let code = value.trim_start_matches('!');
        ensure!(!value.starts_with("!!"), "GeoIP 否定规则只能使用一个感叹号");
        let code = match code.to_ascii_uppercase().as_str() {
            "中国大陆" | "中国" | "国内" => "CN".to_owned(),
            "美国" => "US".to_owned(),
            "日本" => "JP".to_owned(),
            "韩国" => "KR".to_owned(),
            "局域网" | "PRIVATE" => "LAN".to_owned(),
            "国外" | "中国大陆以外" => {
                ensure!(!inverted, "国外规则已排除中国大陆");
                return Ok(Self::GeoIp {
                    code: "CN".to_owned(),
                    inverted: true,
                    country: true,
                });
            }
            upper => upper.to_owned(),
        };
        ensure!(
            valid_code(&code),
            "请输入有效的国家或地区代码，例如 CN、US 或 JP"
        );
        let country = is_country_code(&code);
        Ok(Self::GeoIp {
            code,
            inverted,
            country,
        })
    }
}

fn is_country_code(code: &str) -> bool {
    // ISO 3166-1 alpha-2 和公开地理数据库使用的科索沃代号。
    const CODES: &str = "\
        AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ \
        BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ \
        CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ \
        DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR \
        GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY \
        HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP \
        KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY \
        MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ \
        NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY \
        QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ \
        TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ \
        VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW";
    code.len() == 2 && CODES.split_ascii_whitespace().any(|entry| entry == code)
}

/// 验证 GeoIP 代码的字符范围和长度
pub(crate) fn valid_code(code: &str) -> bool {
    !code.is_empty()
        && code.len() <= 64
        && code
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

impl fmt::Display for GeoSelector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GeoIp { code, inverted, .. } => {
                write!(f, "GEOIP,{}{code}", if *inverted { "!" } else { "" })
            }
            Self::Asn(asn) => write!(f, "IP-ASN,{asn}"),
        }
    }
}
