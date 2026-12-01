#![forbid(unsafe_code)]

//! 服务端和客户端共用的有界启动配置读取。

use anyhow::{Context, Result, bail, ensure};
use serde::de::DeserializeOwned;
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

mod yaml_env;

const MAX_BYTES: u64 = 64 * 1024;

/// 缺省配置只在当前目录存在时读取，显式路径缺失由读取方报错。
pub fn select(explicit: Option<PathBuf>, default: &str) -> Result<Option<PathBuf>> {
    if explicit.is_some() {
        return Ok(explicit);
    }
    let path = PathBuf::from(default);
    Ok(path.try_exists()?.then_some(path))
}

pub fn read<T: DeserializeOwned>(path: &Path) -> Result<T> {
    ensure!(path.is_file(), "配置必须是普通文件 {}", path.display());
    let file = File::open(path).with_context(|| format!("无法打开配置 {}", path.display()))?;
    ensure!(file.metadata()?.is_file(), "配置必须是普通文件");
    let mut input = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut input)?;
    ensure!(
        input.len() as u64 <= MAX_BYTES,
        "单份启动配置文件超过 64 KiB"
    );
    decode(path, &input)
}

/// 按文件扩展名解析 UTF-8 快照，调用方负责限制文件大小。
pub fn decode<T: DeserializeOwned>(path: &Path, bytes: &[u8]) -> Result<T> {
    let input = std::str::from_utf8(bytes).context("配置必须为 UTF-8")?;
    match path.extension().and_then(|extension| extension.to_str()) {
        Some("yml" | "yaml") => read_yaml(input, path),
        Some("toml") => toml::from_str(input).map_err(|error| {
            let offset = error.span().map_or(0, |range| range.start);
            anyhow::anyhow!(
                "TOML 配置字段或格式无效 {}，偏移 {}",
                path.display(),
                offset
            )
        }),
        _ => bail!("启动配置须使用 .yml、.yaml 或 .toml 文件"),
    }
}

fn read_yaml<T: DeserializeOwned>(input: &str, path: &Path) -> Result<T> {
    // 显式解析映射以检测重复键，普通反序列化映射可能覆盖此前的值。
    let value: serde_yaml_ng::Value = serde_yaml_ng::from_str(input).map_err(|error| {
        let position = error.location();
        anyhow::anyhow!(
            "YAML 配置格式无效或包含重复键 {}，第 {} 行第 {} 列",
            path.display(),
            position.as_ref().map_or(0, |value| value.line()),
            position.as_ref().map_or(0, |value| value.column())
        )
    })?;
    ensure!(
        value.is_mapping(),
        "YAML 配置须为键值映射 {}",
        path.display()
    );
    if input.contains('$') {
        return yaml_env::decode(value, path);
    }
    serde_yaml_ng::from_value(value)
        .map_err(|_| anyhow::anyhow!("YAML 配置字段或类型无效 {}", path.display()))
}
