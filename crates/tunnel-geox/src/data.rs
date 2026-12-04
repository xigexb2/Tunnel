//! 校验完整数据代次，并提供可用于连接路径的只读匹配快照。

use crate::{GeoSelector, dat, settings::FILES};
use anyhow::{Context, Result, ensure};
use maxminddb::{Reader, geoip2};
use std::{collections::HashMap, net::IpAddr, path::Path, sync::Arc};

pub(crate) struct Data {
    ip: HashMap<String, dat::Networks>,
    country: Reader<Vec<u8>>,
    asn: Reader<Vec<u8>>,
}

impl Data {
    pub(crate) fn load(dir: &Path) -> Result<Self> {
        let read = |item: usize| {
            let (name, limit) = FILES[item];
            crate::persistence::read_limited(&dir.join(name), limit)
                .with_context(|| format!("读取 {name}"))
        };
        let ip = dat::geoip(&read(0)?).context("校验 GeoIP 数据")?;
        dat::geosite(&read(1)?).context("校验 GeoSite 数据")?;
        let country = country_reader(read(2)?).context("校验国家和地区数据库")?;
        let asn = asn_reader(read(3)?).context("校验 ASN 数据库")?;
        Ok(Self { ip, country, asn })
    }

    fn country(&self, ip: IpAddr) -> Option<&str> {
        let result = self
            .country
            .lookup(ip)
            .ok()?
            .decode::<geoip2::Country>()
            .ok()??;
        result
            .country
            .iso_code
            .or(result.registered_country.iso_code)
    }
}

fn country_reader<S: AsRef<[u8]>>(bytes: S) -> Result<Reader<S>> {
    let reader = Reader::from_source(bytes)?;
    let database_type = reader.metadata().database_type.to_ascii_lowercase();
    ensure!(
        database_type.contains("country") || database_type.contains("city"),
        "国家和地区下载地址返回了其他类型的数据库"
    );
    Ok(reader)
}

fn asn_reader<S: AsRef<[u8]>>(bytes: S) -> Result<Reader<S>> {
    let reader = Reader::from_source(bytes)?;
    ensure!(
        reader
            .metadata()
            .database_type
            .to_ascii_lowercase()
            .contains("asn"),
        "ASN 下载地址返回了其他类型的数据库"
    );
    Ok(reader)
}

pub(crate) const VALIDATORS: [crate::ValidateDownload; 4] = [
    |bytes| dat::geoip(bytes).map(drop),
    dat::geosite,
    |bytes| Ok(country_reader(bytes)?.verify()?),
    |bytes| Ok(asn_reader(bytes)?.verify()?),
];

#[derive(Clone, Default)]
pub struct GeoSnapshot {
    enabled: bool,
    data: Option<Arc<Data>>,
}

impl GeoSnapshot {
    pub(crate) fn new(enabled: bool, data: Option<Arc<Data>>) -> Self {
        Self { enabled, data }
    }

    pub fn country_code(&self, address: IpAddr) -> Option<&str> {
        if !self.enabled {
            return None;
        }
        self.data.as_ref()?.country(address.to_canonical())
    }

    pub fn autonomous_system_number(&self, address: IpAddr) -> Option<u32> {
        if !self.enabled {
            return None;
        }
        let result = self
            .data
            .as_ref()?
            .asn
            .lookup(address.to_canonical())
            .ok()?
            .decode::<geoip2::Asn>()
            .ok()??;
        result.autonomous_system_number
    }

    pub fn matches(&self, selector: &GeoSelector, address: IpAddr) -> Option<bool> {
        if !self.enabled {
            return None;
        }
        let ip = address.to_canonical();
        match selector {
            GeoSelector::GeoIp { code, inverted, .. } if code == "LAN" => {
                Some(is_lan(ip) ^ inverted)
            }
            GeoSelector::GeoIp {
                code,
                inverted,
                country,
            } => {
                let data = self.data.as_ref()?;
                let direct = data.ip.get(code).map(|ranges| ranges.contains(ip));
                if direct == Some(true) {
                    return Some(!inverted);
                }
                if is_lan(ip) || (direct == Some(false) && !inverted) {
                    return Some(false);
                }
                match (direct, data.country(ip)) {
                    (Some(false), Some(_)) => Some(*inverted),
                    (None, Some(actual)) if *country => {
                        Some(actual.eq_ignore_ascii_case(code) ^ inverted)
                    }
                    _ => None,
                }
            }
            GeoSelector::Asn(asn) => self.autonomous_system_number(ip).map(|value| value == *asn),
        }
    }
}

fn is_lan(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [first, second, _, _] = ip.octets();
            ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || (first == 100 && (64..=127).contains(&second))
        }
        IpAddr::V6(ip) => {
            ip.is_unique_local()
                || ip.is_loopback()
                || ip.is_unicast_link_local()
                || ip.is_unspecified()
        }
    }
}
