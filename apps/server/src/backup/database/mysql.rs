//! MySQL 使用 InnoDB 一致快照和当前数据库的全量覆盖恢复。

use super::{decoded, import_sql, parse_url, run, tool};
use anyhow::{Context, Result, ensure};
use std::{ffi::OsStr, fs::File, io::ErrorKind, path::Path, time::Duration};
use tokio::{process::Command, time::timeout};
use zeroize::Zeroizing;

pub(super) async fn dump(dsn: &str, output: File) -> Result<()> {
    let connection = Connection::parse(dsn)?;
    export(&connection, &ClientTool::dump().await?, output).await
}

pub(super) async fn restore(dsn: &str, sql: &Path) -> Result<()> {
    let connection = Connection::parse(dsn)?;
    let client = ClientTool::interactive().await?;
    // DDL 会自动提交，恢复任务在进入此阶段前已持久化回退快照。
    import(&connection, &client, sql).await
}

async fn export(connection: &Connection, tool: &ClientTool, output: File) -> Result<()> {
    let mut command = connection.command(tool)?;
    command.args([
        "--single-transaction",
        "--skip-lock-tables",
        "--skip-add-locks",
        "--quick",
        "--no-tablespaces",
        "--add-drop-table",
        "--hex-blob",
        "--skip-dump-date",
        "--routines",
        "--events",
        "--triggers",
    ]);
    if !tool.maria {
        command.args(["--set-gtid-purged=OFF", "--column-statistics=0"]);
    }
    command.arg("--").arg(&connection.database).stdout(output);
    run(&mut command, "导出 MySQL 数据库").await
}

async fn import(connection: &Connection, tool: &ClientTool, sql: &Path) -> Result<()> {
    let mut command = import_command(connection, tool)?;
    let prefix = clear_prefix(connection, tool).await?;
    import_sql(&mut command, &prefix, sql, "导入 MySQL 数据库").await
}

fn import_command(connection: &Connection, tool: &ClientTool) -> Result<Command> {
    let mut command = connection.command(tool)?;
    command.args([
        "--binary-mode",
        "--batch",
        "--skip-reconnect",
        "--connect-timeout=10",
        "--local-infile=0",
    ]);
    command.arg(option("database", &connection.database));
    Ok(command)
}

const DROP_STATEMENTS: &str = "
    SELECT CONCAT('DROP ', kind, ' IF EXISTS `', REPLACE(name, '`', '``'), '`;')
    FROM (
        SELECT TABLE_NAME name, IF(TABLE_TYPE='VIEW', 'VIEW', 'TABLE') kind
        FROM information_schema.TABLES WHERE TABLE_SCHEMA=DATABASE()
        UNION ALL
        SELECT ROUTINE_NAME, ROUTINE_TYPE
        FROM information_schema.ROUTINES WHERE ROUTINE_SCHEMA=DATABASE()
        UNION ALL
        SELECT EVENT_NAME, 'EVENT'
        FROM information_schema.EVENTS WHERE EVENT_SCHEMA=DATABASE()
    ) objects
    ORDER BY FIELD(kind, 'EVENT', 'VIEW', 'PROCEDURE', 'FUNCTION', 'TABLE'), name
    LIMIT 8193
";

async fn clear_prefix(connection: &Connection, tool: &ClientTool) -> Result<Vec<u8>> {
    // 标识符由当前数据库目录提供，生成语句时转义反引号且不限定其他数据库。
    let output = timeout(
        Duration::from_secs(15),
        import_command(connection, tool)?
            .args(["--skip-column-names", "--raw", "-e", DROP_STATEMENTS])
            .output(),
    )
    .await
    .context("查询 MySQL 恢复对象超时")?
    .context("查询 MySQL 恢复对象失败")?;
    ensure!(
        output.status.success()
            && output.stdout.iter().filter(|byte| **byte == b'\n').count() < 8193,
        "MySQL 恢复对象不可读或数量超出限制"
    );
    let mut commands = b"SET SESSION FOREIGN_KEY_CHECKS=0;\n".to_vec();
    commands.extend(output.stdout);
    commands.push(b'\n');
    Ok(commands)
}

struct ClientTool {
    name: &'static str,
    maria: bool,
}

impl ClientTool {
    async fn dump() -> Result<Self> {
        Self::find("mysqldump", "mariadb-dump").await
    }

    async fn interactive() -> Result<Self> {
        Self::find("mysql", "mariadb").await
    }

    async fn find(primary: &'static str, alternate: &'static str) -> Result<Self> {
        for name in [primary, alternate] {
            let outcome = timeout(
                Duration::from_secs(10),
                tool(name).args(["--no-defaults", "--version"]).output(),
            )
            .await
            .context("查询 MySQL 工具版本超时")?;
            match outcome {
                Ok(output) => {
                    ensure!(output.status.success(), "查询 MySQL 工具 {name} 版本失败");
                    let version = String::from_utf8_lossy(&output.stdout);
                    return Ok(Self {
                        name,
                        maria: name == alternate || version.contains("MariaDB"),
                    });
                }
                Err(error) if error.kind() == ErrorKind::NotFound => continue,
                Err(error) => return Err(error).context("无法运行 MySQL 客户端工具"),
            }
        }
        anyhow::bail!("找不到 MySQL 客户端工具 {primary} 或 {alternate}")
    }
}

struct Connection {
    host: String,
    port: u16,
    database: String,
    username: String,
    password: Option<Zeroizing<String>>,
    socket: Option<String>,
    ssl_mode: String,
    ssl_options: Vec<(&'static str, String)>,
}

impl Connection {
    fn parse(dsn: &str) -> Result<Self> {
        let url = parse_url(dsn, &["mysql"])?;
        let mut connection = Self {
            host: decoded(
                url.host_str()
                    .unwrap_or("localhost")
                    .trim_matches(['[', ']']),
            )?,
            port: url.port().unwrap_or(3306),
            database: decoded(url.path().trim_start_matches('/'))?,
            username: decoded(url.username())?,
            password: url.password().map(decoded).transpose()?.map(Zeroizing::new),
            socket: None,
            ssl_mode: "PREFERRED".to_owned(),
            ssl_options: Vec::new(),
        };
        ensure!(
            !connection.database.is_empty(),
            "备份连接串必须指定 MySQL 数据库"
        );
        if connection.username.is_empty() {
            connection.username = "root".to_owned();
        }
        for (key, value) in url.query_pairs() {
            ensure!(!value.contains('\0'), "MySQL 连接参数无效");
            let option_name = match key.as_ref() {
                "sslmode" | "ssl-mode" => {
                    connection.ssl_mode = value.to_ascii_uppercase();
                    continue;
                }
                "socket" => {
                    connection.socket = Some(value.into_owned());
                    continue;
                }
                "sslca" | "ssl-ca" => "ssl-ca",
                "sslcert" | "ssl-cert" => "ssl-cert",
                "sslkey" | "ssl-key" => "ssl-key",
                "tls-sni-servername" => {
                    ensure!(
                        value == connection.host,
                        "备份工具要求 TLS SNI 与 MySQL 连接主机一致"
                    );
                    continue;
                }
                _ => continue,
            };
            connection
                .ssl_options
                .push((option_name, value.into_owned()));
        }
        Ok(connection)
    }

    fn command(&self, client: &ClientTool) -> Result<Command> {
        let mut command = tool(client.name);
        command.arg("--no-defaults");
        if !client.maria {
            command.arg("--no-login-paths");
        }
        command
            .arg("--default-character-set=utf8mb4")
            .arg(option("host", &self.host))
            .arg(option("port", self.port.to_string()))
            .arg(option("user", &self.username));
        if let Some(password) = &self.password {
            command.env("MYSQL_PWD", password.as_str());
        } else {
            command.arg("--skip-password");
        }
        if let Some(socket) = &self.socket {
            command
                .arg("--protocol=SOCKET")
                .arg(option("socket", socket));
        } else {
            command.arg("--protocol=TCP");
        }
        if client.maria {
            match self.ssl_mode.as_str() {
                "DISABLED" => command.arg("--skip-ssl"),
                "PREFERRED" | "REQUIRED" => {
                    command.args(["--ssl", "--skip-ssl-verify-server-cert"])
                }
                "VERIFY_CA" | "VERIFY_IDENTITY" => {
                    command.args(["--ssl", "--ssl-verify-server-cert"])
                }
                _ => anyhow::bail!("MySQL TLS 模式无效"),
            };
        } else {
            command.arg(option("ssl-mode", &self.ssl_mode));
        }
        for (name, value) in &self.ssl_options {
            command.arg(option(name, value));
        }
        Ok(command)
    }
}

fn option(name: &str, value: impl AsRef<OsStr>) -> std::ffi::OsString {
    let mut option = std::ffi::OsString::from(format!("--{name}="));
    option.push(value);
    option
}
