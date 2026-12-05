//! 读取 Mihomo 使用的 GeoIPList、GeoSiteList 和 CIDR Protobuf 结构。

use crate::selector::valid_code;
use anyhow::{Result, bail, ensure};
use std::{collections::HashMap, net::IpAddr, str};

/// 已排序的 IPv4 和 IPv6 网络集合，供运行时地址匹配
#[derive(Default)]
pub(crate) struct Networks {
    v4: Vec<(u128, u128)>,
    v6: Vec<(u128, u128)>,
    reverse: bool,
}

impl Networks {
    /// 按地址族在已归并的区间内查询单个地址
    pub(crate) fn contains(&self, addr: IpAddr) -> bool {
        let (ranges, value) = match addr {
            IpAddr::V4(ip) => (&self.v4, u32::from(ip).into()),
            IpAddr::V6(ip) => (&self.v6, u128::from(ip)),
        };
        let index = ranges.partition_point(|&(start, _)| start <= value);
        (index > 0 && value <= ranges[index - 1].1) ^ self.reverse
    }

    fn insert(&mut self, value: &[u8], prefix: u64) -> Result<()> {
        let (ranges, bits, address) = match value.len() {
            4 => (
                &mut self.v4,
                32,
                u128::from(u32::from_be_bytes(value.try_into()?)),
            ),
            16 => (&mut self.v6, 128, u128::from_be_bytes(value.try_into()?)),
            _ => bail!("GeoIP 数据含有无效地址"),
        };
        ensure!(prefix <= bits, "GeoIP 数据含有无效前缀");
        let host_bits = bits - prefix;
        let mask = if host_bits == 128 {
            u128::MAX
        } else {
            (1u128 << host_bits) - 1
        };
        ranges.push((address & !mask, address | mask));
        Ok(())
    }

    fn finish(&mut self) {
        for ranges in [&mut self.v4, &mut self.v6] {
            ranges.sort_unstable();
            let mut written = 0;
            for i in 0..ranges.len() {
                let (start, end) = ranges[i];
                if written > 0 && start <= ranges[written - 1].1.saturating_add(1) {
                    ranges[written - 1].1 = ranges[written - 1].1.max(end);
                } else {
                    ranges[written] = (start, end);
                    written += 1;
                }
            }
            ranges.truncate(written);
        }
    }
}

/// 解析并核验 Mihomo GeoIP 数据，按规则代码建立可查询网络集
pub(crate) fn geoip(bytes: &[u8]) -> Result<HashMap<String, Networks>> {
    let mut list = Fields(bytes);
    let mut groups = HashMap::new();
    let mut total = 0;
    while let Some(entry) = next_entry(&mut list)? {
        let mut group = Fields(entry);
        let mut name = None;
        let mut networks = Networks::default();
        while let Some((tag, value)) = group.next()? {
            match (tag, value) {
                (1, Value::Bytes(value)) => name = Some(group_name(value)?),
                (2, Value::Bytes(value)) => {
                    total += 1;
                    ensure!(total <= 2_000_000, "GeoIP 网段数量超出上限");
                    let mut fields = Fields(value);
                    let mut ip = &[][..];
                    let mut prefix = 0;
                    while let Some((tag, value)) = fields.next()? {
                        match (tag, value) {
                            (1, Value::Bytes(value)) => ip = value,
                            (2, Value::Integer(value)) => prefix = value,
                            _ => {}
                        }
                    }
                    networks.insert(ip, prefix)?;
                }
                (3, Value::Integer(value)) => networks.reverse = value != 0,
                _ => {}
            }
        }
        let name = name.ok_or_else(|| anyhow::anyhow!("GeoIP 数据缺少分类名称"))?;
        networks.finish();
        ensure!(
            groups.insert(name, networks).is_none() && groups.len() <= 8192,
            "GeoIP 分类重复或数量过多"
        );
    }
    ensure!(total != 0 && !groups.is_empty(), "没有找到 GeoIP 数据");
    Ok(groups)
}

/// 验证兼容的 GeoSite 数据结构，验证失败时阻止安装本次更新
pub(crate) fn geosite(bytes: &[u8]) -> Result<()> {
    let mut list = Fields(bytes);
    let mut count = 0;
    while let Some(entry) = next_entry(&mut list)? {
        let mut fields = Fields(entry);
        let mut name = false;
        while let Some((tag, value)) = fields.next()? {
            if let (1, Value::Bytes(value)) = (tag, value) {
                let value = str::from_utf8(value)?;
                ensure!(
                    !value.is_empty() && value.len() <= 255 && !value.chars().any(char::is_control),
                    "GeoSite 分类名称无效"
                );
                name = true;
            }
        }
        ensure!(name, "GeoSite 数据缺少分类名称");
        count += 1;
        ensure!(count <= 32768, "GeoSite 分类数量超出上限");
    }
    ensure!(count != 0, "没有找到 GeoSite 数据");
    Ok(())
}

fn next_entry<'a>(fields: &mut Fields<'a>) -> Result<Option<&'a [u8]>> {
    while let Some((tag, value)) = fields.next()? {
        if let (1, Value::Bytes(bytes)) = (tag, value) {
            return Ok(Some(bytes));
        }
    }
    Ok(None)
}

fn group_name(data: &[u8]) -> Result<String> {
    let name = str::from_utf8(data)?;
    ensure!(valid_code(name), "地理数据含有无效分类名称");
    Ok(name.to_ascii_uppercase())
}

enum Value<'a> {
    Integer(u64),
    Bytes(&'a [u8]),
    Fixed,
}

struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn next(&mut self) -> Result<Option<(u64, Value<'a>)>> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let key = self.varint()?;
        ensure!(key >> 3 > 0, "地理数据字段无效");
        let value = match key & 7 {
            0 => Value::Integer(self.varint()?),
            1 => {
                self.take(8)?;
                Value::Fixed
            }
            2 => {
                let len = usize::try_from(self.varint()?)?;
                Value::Bytes(self.take(len)?)
            }
            5 => {
                self.take(4)?;
                Value::Fixed
            }
            _ => bail!("地理数据字段类型无效"),
        };
        Ok(Some((key >> 3, value)))
    }

    fn varint(&mut self) -> Result<u64> {
        let mut value = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.take(1)?[0];
            ensure!(shift < 63 || byte <= 1, "地理数据整数溢出");
            value |= u64::from(byte & 127) << shift;
            if byte < 128 {
                return Ok(value);
            }
        }
        bail!("地理数据整数过长")
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (result, remaining) = self
            .0
            .split_at_checked(len)
            .ok_or_else(|| anyhow::anyhow!("地理数据文件不完整"))?;
        self.0 = remaining;
        Ok(result)
    }
}
