//! PostgreSQL 用原生快照导出，用单个事务恢复同一数据库。

use super::{decoded, import_sql, parse_url, run, tool};
use anyhow::{Result, ensure};
use std::{env, fs::File, net::IpAddr, path::Path};
use tokio::process::Command;

const CLEAR: &[u8] = br#"
SELECT pg_catalog.pg_advisory_xact_lock(1414876750, 4);
DO $tunnel_backup$
DECLARE namespace text;
BEGIN
    FOR namespace IN
        SELECT nspname FROM pg_catalog.pg_namespace
        WHERE nspname <> 'information_schema' AND left(nspname, 3) <> 'pg_'
    LOOP
        EXECUTE pg_catalog.format('DROP SCHEMA IF EXISTS %I CASCADE', namespace);
    END LOOP;
END
$tunnel_backup$;
CREATE SCHEMA public;
"#;

/// 使用原生一致快照导出当前库结构与数据
pub(super) async fn dump(dsn: &str, output: File) -> Result<()> {
    let mut command = connect(dsn, "pg_dump")?;
    command
        .args([
            "--no-password",
            "--format=plain",
            "--clean",
            "--if-exists",
            "--no-owner",
            "--no-privileges",
        ])
        .stdout(output);
    run(&mut command, "导出 PostgreSQL 数据库").await
}

/// 在同一 PostgreSQL 事务内获取恢复锁、清理当前库并导入快照
pub(super) async fn restore(dsn: &str, sql: &Path) -> Result<()> {
    let mut command = restore_command(dsn)?;
    // 同一事务清理当前数据库的用户 schema，确保快照之后创建的对象也被清除。
    import_sql(&mut command, CLEAR, Some(sql), "恢复 PostgreSQL 数据库").await
}

pub(super) async fn restore_empty(dsn: &str, sql: &Path) -> Result<()> {
    let mut command = restore_command(dsn)?;
    import_sql(
        &mut command,
        b"SELECT pg_catalog.pg_advisory_xact_lock(1414876750, 4);\n",
        Some(sql),
        "冷恢复 PostgreSQL 数据库",
    )
    .await
}

fn restore_command(dsn: &str) -> Result<Command> {
    let mut command = connect(dsn, "psql")?;
    command.args([
        "--no-password",
        "--no-psqlrc",
        "--set=ON_ERROR_STOP=1",
        "--single-transaction",
        "--file=-",
    ]);
    Ok(command)
}

fn connect(dsn: &str, program: &str) -> Result<Command> {
    let url = parse_url(dsn, &["postgres", "postgresql"])?;
    let mut command = tool(program);
    for name in [
        "PGUSER",
        "PGPASSWORD",
        "PGPASSFILE",
        "PGSSLROOTCERT",
        "PGSSLCERT",
        "PGSSLKEY",
    ] {
        if let Ok(value) = env::var(name) {
            command.env(name, value);
        }
    }
    command
        .env("PGCONNECT_TIMEOUT", "10")
        .env("PGGSSENCMODE", "disable")
        .env(
            "PGAPPNAME",
            env::var("PGAPPNAME").unwrap_or_else(|_| "xigexb-tunnel-backup".to_owned()),
        );
    let default_port = env::var("PGPORT")
        .ok()
        .and_then(|value| value.parse::<u16>().ok())
        .unwrap_or(5432);
    let mut port = url.port().unwrap_or(default_port);
    let mut host = env::var("PGHOST").unwrap_or_else(|_| default_host(default_port));
    let mut hostaddr = env::var("PGHOSTADDR")
        .ok()
        .and_then(|value| value.parse::<IpAddr>().ok());
    let mut socket = None;
    if let Some(authority) = url.host_str() {
        let decoded_host = decoded(authority)?;
        if decoded_host.starts_with('/') {
            socket = Some(decoded_host);
        } else {
            host = authority.to_owned();
        }
    }
    if !url.username().is_empty() {
        command.env("PGUSER", decoded(url.username())?);
    }
    if let Some(password) = url.password() {
        command.env("PGPASSWORD", decoded(password)?);
    }
    let mut database = match url.path().trim_start_matches('/') {
        "" => env::var("PGDATABASE").unwrap_or_default(),
        path => decoded(path)?,
    };
    let mut options = env::var("PGOPTIONS").unwrap_or_default();
    let mut ssl_mode = env::var("PGSSLMODE")
        .ok()
        .and_then(|mode| normalize_ssl_mode(&mode))
        .unwrap_or("prefer");
    for (key, value) in url.query_pairs() {
        ensure!(!value.contains('\0'), "PostgreSQL 连接参数无效");
        match key.as_ref() {
            "sslmode" | "ssl-mode" => {
                ssl_mode = normalize_ssl_mode(&value)
                    .ok_or_else(|| anyhow::anyhow!("PostgreSQL TLS 模式无效"))?;
                continue;
            }
            "sslrootcert" | "ssl-root-cert" | "ssl-ca" => {
                command.env("PGSSLROOTCERT", value.as_ref())
            }
            "sslcert" | "ssl-cert" => command.env("PGSSLCERT", value.as_ref()),
            "sslkey" | "ssl-key" => command.env("PGSSLKEY", value.as_ref()),
            "host" => {
                if value.starts_with('/') {
                    socket = Some(value.into_owned());
                } else {
                    host = value.into_owned();
                }
                continue;
            }
            "hostaddr" => {
                hostaddr = Some(
                    value
                        .parse::<IpAddr>()
                        .map_err(|_| anyhow::anyhow!("PostgreSQL 连接 IP 无效"))?,
                );
                continue;
            }
            "port" => {
                port = value
                    .parse::<u16>()
                    .map_err(|_| anyhow::anyhow!("PostgreSQL 连接端口无效"))?;
                continue;
            }
            "user" => command.env("PGUSER", value.as_ref()),
            "password" => command.env("PGPASSWORD", value.as_ref()),
            "application_name" => command.env("PGAPPNAME", value.as_ref()),
            "dbname" => {
                database = value.into_owned();
                continue;
            }
            "options" => {
                options.push(' ');
                options.push_str(&value);
                continue;
            }
            key if key.starts_with("options[") && key.ends_with(']') => {
                let name = &key[8..key.len() - 1];
                ensure!(
                    name.bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_')),
                    "PostgreSQL 会话选项名称无效"
                );
                options.push_str(" -c ");
                options.push_str(name);
                options.push('=');
                for ch in value.chars() {
                    if ch.is_whitespace() || ch == '\\' {
                        options.push('\\');
                    }
                    options.push(ch);
                }
                continue;
            }
            _ => continue,
        };
    }
    ensure!(!database.is_empty(), "备份连接串必须指定 PostgreSQL 数据库");
    // SQLx 优先使用显式 Unix 套接字，其次使用绝对路径主机，最后才用固定地址或 DNS。
    let host = socket.as_deref().unwrap_or(&host);
    ensure!(
        !host.is_empty() && !host.contains(',') && port != 0,
        "PostgreSQL 备份只支持单一明确的数据库端点"
    );
    if !host.starts_with('/')
        && let Some(address) = hostaddr
    {
        command.env("PGHOSTADDR", address.to_string());
    }
    // libpq 将命令行数据库名中的等号识别为连接串，使用环境变量避免该分支。
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    command
        .env("PGHOST", host)
        .env("PGPORT", port.to_string())
        .env("PGSSLMODE", ssl_mode)
        .env("PGDATABASE", database)
        .env("PGOPTIONS", options);
    Ok(command)
}

fn default_host(port: u16) -> String {
    // 按 SQLx 0.9 的顺序查找默认 Unix 套接字，避免切换到另一套数据库服务。
    let socket = format!(".s.PGSQL.{port}");
    ["/var/run/postgresql", "/private/tmp", "/tmp"]
        .into_iter()
        .find(|directory| Path::new(directory).join(&socket).exists())
        .unwrap_or("localhost")
        .to_owned()
}

fn normalize_ssl_mode(value: &str) -> Option<&'static str> {
    [
        "disable",
        "allow",
        "prefer",
        "require",
        "verify-ca",
        "verify-full",
    ]
    .into_iter()
    .find(|mode| mode.eq_ignore_ascii_case(value))
}
