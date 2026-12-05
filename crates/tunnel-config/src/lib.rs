#![forbid(unsafe_code)]

//! 服务端和客户端共用的启动配置选择、参数绑定与有界读取

use anyhow::{Context, Result, bail, ensure};
use clap::{Arg, ArgAction};
use serde::de::DeserializeOwned;
use std::{
    env,
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
};

mod yaml_env;

const MAX_BYTES: u64 = 64 * 1024;

/// 两端程序的数据默认保存在可执行文件同级的 data 目录中。
pub fn default_data_path() -> io::Result<PathBuf> {
    Ok(env::current_exe()?.with_file_name("data"))
}

/// 日志目录默认与数据目录同级。
pub fn default_log_path(data_path: &Path) -> PathBuf {
    if data_path.file_name().is_some() {
        return data_path.with_file_name("logs");
    }
    data_path.join("..").join("logs")
}

/// 为启动参数声明环境变量，保留显式名称并隐藏环境中的参数值。
/// 列表默认以逗号分隔，布尔参数接受显式值和省略值的开关形式
pub fn startup_arg(mut arg: Arg, prefix: &str) -> Arg {
    if arg.get_long().is_none() || matches!(arg.get_action(), ArgAction::Help | ArgAction::Version)
    {
        return arg;
    }
    if arg.get_env().is_none() {
        let name = format!("{prefix}{}", arg.get_id().as_str().to_ascii_uppercase());
        arg = arg.env(name);
    }
    if matches!(arg.get_action(), ArgAction::Append) && arg.get_value_delimiter().is_none() {
        arg = arg.value_delimiter(',');
    }
    if matches!(arg.get_action(), ArgAction::SetTrue) {
        arg = arg
            .action(ArgAction::Set)
            .num_args(0..=1)
            .require_equals(true)
            .default_missing_value("true")
            .default_value("false");
    }
    arg.hide_env_values(true)
}

/// 缺省配置只在当前目录存在时读取，显式路径缺失由读取方报错。
pub fn select(explicit: Option<PathBuf>, default: &str) -> Result<Option<PathBuf>> {
    if explicit.is_some() {
        return Ok(explicit);
    }
    let path = PathBuf::from(default);
    Ok(path.try_exists()?.then_some(path))
}

/// 两种部署共享 app.yml 约定，程序单独安装时也可使用角色文件名。
pub fn select_startup(explicit: Option<PathBuf>, role_default: &str) -> Result<Option<PathBuf>> {
    match select(explicit, "app.yml")? {
        Some(path) => Ok(Some(path)),
        None => select(None, role_default),
    }
}

/// 读取不超过 64 KiB 的 UTF-8 普通文件，按扩展名解析启动配置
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

/// 按扩展名解析 UTF-8 快照并返回拥有自身数据的配置，调用方负责限制输入大小
/// YAML 支持值位置的环境变量展开，解析错误仅报告路径和位置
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
