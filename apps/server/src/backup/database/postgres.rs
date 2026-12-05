//! PostgreSQL 用原生快照导出，用单个事务恢复同一数据库。

use super::{decoded, import_sql, parse_url, run, tool};
use anyhow::{Result, ensure};
use std::{env, fs::File, path::Path};
use tokio::process::Command;

const CONNECTION_ENV: &[(&str, &str)] = &[
    ("PGHOST", "localhost"),
    ("PGPORT", "5432"),
    ("PGSSLMODE", "prefer"),
    ("PGAPPNAME", "xigexb-tunnel-backup"),
];

const CLEAR: &[u8] = br#"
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

pub(super) async fn restore(dsn: &str, sql: &Path) -> Result<()> {
    let mut command = connect(dsn, "psql")?;
    command.args([
        "--no-password",
        "--no-psqlrc",
        "--set=ON_ERROR_STOP=1",
        "--single-transaction",
        "--file=-",
    ]);
    // 同一事务清理当前数据库的用户 schema，确保快照之后创建的对象也被清除。
    import_sql(&mut command, CLEAR, sql, "恢复 PostgreSQL 数据库").await
}

fn connect(dsn: &str, program: &str) -> Result<Command> {
    let url = parse_url(dsn, &["postgres", "postgresql"])?;
    let mut command = tool(program);
    for &(name, fallback) in CONNECTION_ENV {
        command.env(name, env::var(name).unwrap_or_else(|_| fallback.to_owned()));
    }
    for name in [
        "PGUSER",
        "PGPASSWORD",
        "PGPASSFILE",
        "PGSSLROOTCERT",
        "PGSSLCERT",
        "PGSSLKEY",
        "PGOPTIONS",
    ] {
        if let Some(value) = env::var_os(name) {
            command.env(name, value);
        }
    }
    command.env("PGCONNECT_TIMEOUT", "10");
    if let Some(host) = url.host_str() {
        command.env("PGHOST", decoded(host.trim_matches(['[', ']']))?);
    }
    if let Some(port) = url.port() {
        command.env("PGPORT", port.to_string());
    }
    if !url.username().is_empty() {
        command.env("PGUSER", decoded(url.username())?);
    }
    if let Some(password) = url.password() {
        command.env("PGPASSWORD", decoded(password)?);
    }
    let mut database = decoded(url.path().trim_start_matches('/'))?;
    let mut options = env::var("PGOPTIONS").unwrap_or_default();
    for (key, value) in url.query_pairs() {
        ensure!(!value.contains('\0'), "PostgreSQL 连接参数无效");
        match key.as_ref() {
            "sslmode" | "ssl-mode" => command.env("PGSSLMODE", value.as_ref()),
            "sslrootcert" | "ssl-root-cert" | "ssl-ca" => {
                command.env("PGSSLROOTCERT", value.as_ref())
            }
            "sslcert" | "ssl-cert" => command.env("PGSSLCERT", value.as_ref()),
            "sslkey" | "ssl-key" => command.env("PGSSLKEY", value.as_ref()),
            "host" => command.env("PGHOST", value.as_ref()),
            "hostaddr" => command.env("PGHOSTADDR", value.as_ref()),
            "port" => command.env("PGPORT", value.as_ref()),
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
    // libpq 将命令行数据库名中的等号识别为连接串，使用环境变量避免该分支。
    command
        .env("PGDATABASE", database)
        .env("PGOPTIONS", options);
    Ok(command)
}
