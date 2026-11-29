//! 将 FRP 客户端的原生端口代理转换为可审查的管理清单

use crate::config;
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use serde::Serialize;
use std::{
    collections::{BTreeSet, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};
use tokio::{fs, io::AsyncReadExt};
use toml::{Table, Value};
use tunnel_protocol::{validate_path, validate_target};

const MAX_FILE_BYTES: u64 = 256 * 1024;
const MAX_MAPPINGS: usize = 500;
const PROXY_FIELDS: &[&str] = &[
    "name",
    "type",
    "enabled",
    "localIP",
    "localPort",
    "remotePort",
];

#[derive(Args)]
pub struct Import {
    /// FRP 客户端 TOML 文件
    #[arg(short, long)]
    config: PathBuf,
    /// xigexb-tunnel 控制入口
    #[arg(long)]
    endpoint: String,
    /// xigexb-tunnel 根证书路径
    #[arg(long)]
    root: PathBuf,
    /// 已注册的 xigexb-tunnel 提供端身份目录
    #[arg(long)]
    identity: PathBuf,
    /// 管理台中注册的提供端设备 ID
    #[arg(long)]
    provider: String,
    /// 可选的独立工作中继入口
    #[arg(long)]
    relay_endpoint: Option<String>,
    /// 保存客户端配置及映射清单的新目录
    #[arg(short, long)]
    output_dir: PathBuf,
}

#[derive(Serialize)]
struct ClientConfig<'a> {
    endpoint: &'a str,
    root: PathBuf,
    identity: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    relay_endpoint: Option<&'a str>,
    allow: BTreeSet<SocketAddr>,
}

#[derive(Serialize)]
struct Mapping<'a> {
    path: String,
    label: &'a str,
    kind: &'a str,
    provider: &'a str,
    port: u16,
    target: SocketAddr,
    enabled: bool,
}

pub async fn run(input: &Import) -> Result<()> {
    config::validate_endpoint(&input.endpoint, false)?;
    if let Some(endpoint) = &input.relay_endpoint {
        config::validate_endpoint(endpoint, true)?;
    }
    ensure!(
        valid_device_id(&input.provider),
        "--provider 必须是提供端设备 UUID"
    );
    let provider = input.provider.to_ascii_lowercase();
    let source = read_toml(&input.config).await?;
    let mappings = convert(&source, &provider)?;
    let client = ClientConfig {
        endpoint: &input.endpoint,
        root: std::path::absolute(&input.root).context("解析根证书路径")?,
        identity: std::path::absolute(&input.identity).context("解析身份目录路径")?,
        relay_endpoint: input.relay_endpoint.as_deref(),
        allow: mappings
            .iter()
            .filter(|mapping| mapping.enabled)
            .map(|mapping| mapping.target)
            .collect(),
    };
    let files = [
        ("client.json", json_file(&client)?),
        ("mappings.json", json_file(&mappings)?),
    ];
    write_output(&input.output_dir, files).await?;
    println!(
        "已生成 {} 条映射，{} 个启用目标。请审核后逐条创建映射。",
        mappings.len(),
        client.allow.len()
    );
    Ok(())
}

async fn read_toml(path: &Path) -> Result<Table> {
    ensure!(
        path.extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("toml")),
        "FRP 导入仅接受 .toml 文件"
    );
    let file = fs::File::open(path).await.context("打开 FRP 配置文件")?;
    ensure!(file.metadata().await?.is_file(), "FRP 配置必须为普通文件");
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .await?;
    ensure!(bytes.len() as u64 <= MAX_FILE_BYTES, "FRP 配置超过 256 KiB");
    let body = std::str::from_utf8(&bytes).context("FRP 配置必须使用 UTF-8")?;
    let spans = |error: toml::de::Error| {
        let offset = error.span().map_or(0, |span| span.start.min(bytes.len()));
        let line = bytes[..offset]
            .iter()
            .filter(|&&byte| byte == b'\n')
            .count()
            + 1;
        anyhow::anyhow!("FRP TOML 第 {line} 行格式无效")
    };
    toml::from_str(body).map_err(spans)
}

fn convert<'a>(source: &'a Table, provider: &'a str) -> Result<Vec<Mapping<'a>>> {
    fields(
        source,
        "",
        &[
            "serverAddr",
            "serverPort",
            "user",
            "auth",
            "start",
            "proxies",
        ],
    )?;
    string(source, "serverAddr", "serverAddr")?;
    if source.contains_key("serverPort") {
        port(source, "serverPort", "serverPort")?;
    }
    if let Some(auth) = source.get("auth") {
        // 旧令牌仅核对配置结构，新入口使用调用方指定的设备证书
        let auth = auth.as_table().context("auth 必须是 TOML 表")?;
        fields(auth, "auth.", &["method", "token"])?;
        ensure!(
            string(auth, "method", "auth.method")?
                .is_none_or(|value| matches!(value, "" | "token")),
            "auth.method 仅支持迁移令牌模式为设备证书"
        );
        string(auth, "token", "auth.token")?;
    }
    let user = string(source, "user", "user")?.unwrap_or_default();
    ensure!(
        user.is_empty() || valid_segment(user),
        "user 不能作为合法的映射命名空间"
    );
    let selected = match source.get("start") {
        Some(value) => value
            .as_array()
            .context("start 必须是名称数组")?
            .iter()
            .map(|name| name.as_str().context("start 中的名称必须是字符串"))
            .collect::<Result<HashSet<_>>>()?,
        None => HashSet::new(),
    };
    let proxies = source
        .get("proxies")
        .and_then(Value::as_array)
        .context("缺少 [[proxies]] 列表")?;
    ensure!(
        !proxies.is_empty() && proxies.len() <= MAX_MAPPINGS,
        "代理数量必须为 1 至 {MAX_MAPPINGS}"
    );

    let mut names = HashSet::new();
    let mut ports = HashSet::new();
    let mut mappings = Vec::with_capacity(proxies.len());
    for (index, proxy) in proxies.iter().enumerate() {
        let location = format!("proxies[{index}]");
        let row = proxy
            .as_table()
            .with_context(|| format!("{location} 必须是 TOML 表"))?;
        let mut mapping = convert_proxy(row, &location, user, provider)?;
        ensure!(
            names.insert(mapping.label),
            "{location}.name 与其他代理重复"
        );
        ensure!(
            ports.insert((mapping.kind, mapping.port)),
            "{location}.remotePort 与其他同协议代理重复"
        );
        mapping.enabled &= selected.is_empty() || selected.contains(mapping.label);
        mappings.push(mapping);
    }
    ensure!(selected.is_subset(&names), "start 包含未声明的代理");
    Ok(mappings)
}

fn convert_proxy<'a>(
    row: &'a Table,
    loc: &str,
    user: &str,
    provider: &'a str,
) -> Result<Mapping<'a>> {
    fields(row, &format!("{loc}."), PROXY_FIELDS)?;
    let name = string(row, "name", &format!("{loc}.name"))?.context("缺少代理名称")?;
    ensure!(
        name.len() <= 120 && valid_segment(name),
        "{loc}.name 不能作为合法的映射标识"
    );
    let path = if user.is_empty() {
        format!("/{name}")
    } else {
        format!("/{user}/{name}")
    };
    validate_path(&path).with_context(|| format!("{loc}.name 无法生成映射标识"))?;
    let kind = string(row, "type", &format!("{loc}.type"))?.context("缺少代理类型")?;
    ensure!(
        matches!(kind, "tcp" | "udp"),
        "{loc}.type 仅支持 tcp 或 udp"
    );
    let enabled = match row.get("enabled") {
        Some(value) => value
            .as_bool()
            .with_context(|| format!("{loc}.enabled 必须是布尔值"))?,
        None => true,
    };
    let ip = match string(row, "localIP", &format!("{loc}.localIP"))? {
        Some(value) if !value.is_empty() => value
            .parse::<IpAddr>()
            .with_context(|| format!("{loc}.localIP 必须是数字 IP 地址"))?,
        _ => IpAddr::V4(Ipv4Addr::LOCALHOST),
    };
    let target = SocketAddr::new(ip, port(row, "localPort", &format!("{loc}.localPort"))?);
    validate_target(target).with_context(|| format!("{loc} 的目标地址无效"))?;
    Ok(Mapping {
        path,
        label: name,
        kind,
        provider,
        port: port(row, "remotePort", &format!("{loc}.remotePort"))?,
        target,
        enabled,
    })
}

fn fields(table: &Table, prefix: &str, allowed: &[&str]) -> Result<()> {
    if let Some(key) = table.keys().find(|key| !allowed.contains(&key.as_str())) {
        let key = if key.len() <= 80 && valid_segment(key) {
            key
        } else {
            "<未知字段>"
        };
        bail!("FRP 字段 {prefix}{key} 暂无对应迁移规则");
    }
    Ok(())
}

fn string<'a>(table: &'a Table, key: &str, label: &str) -> Result<Option<&'a str>> {
    table
        .get(key)
        .map(|value| {
            value
                .as_str()
                .with_context(|| format!("{label} 必须是字符串"))
        })
        .transpose()
}

fn port(table: &Table, key: &str, label: &str) -> Result<u16> {
    table
        .get(key)
        .and_then(Value::as_integer)
        .and_then(|value| u16::try_from(value).ok())
        .filter(|&value| value != 0)
        .with_context(|| format!("{label} 必须是 1 至 65535 的端口"))
}

fn valid_segment(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn valid_device_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

fn json_file(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

async fn write_output(directory: &Path, files: [(&str, Vec<u8>); 2]) -> Result<()> {
    use tokio::io::AsyncWriteExt;

    fs::create_dir(directory)
        .await
        .context("创建输出目录，目录必须尚不存在")?;
    let mut created = Vec::with_capacity(files.len());
    for (name, bytes) in files {
        let path = directory.join(name);
        let written = async {
            let mut file = fs::File::options()
                .create_new(true)
                .write(true)
                .open(&path)
                .await?;
            created.push(path);
            file.write_all(&bytes).await?;
            file.flush().await
        }
        .await;
        if let Err(error) = written {
            // 仅清除本次成功创建的文件，保留其他进程放入目录的数据
            for path in created {
                let _ = fs::remove_file(path).await;
            }
            let _ = fs::remove_dir(directory).await;
            return Err(error).with_context(|| format!("写入 {name}"));
        }
    }
    Ok(())
}
