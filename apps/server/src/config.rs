//! 以启动命令的参数定义校验服务端配置，保持配置、环境和命令行一致。

use super::{Cli, Command};
use crate::run::InitialPassword;
use anyhow::{Context, Result, bail, ensure};
use clap::{Arg, ArgAction, CommandFactory, FromArgMatches, error::ErrorKind, parser::ValueSource};
use serde::Deserialize;
use std::{
    any::TypeId,
    collections::BTreeMap,
    env,
    ffi::OsString,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(untagged)]
enum Value {
    Text(String),
    Number(i64),
    Boolean(bool),
    List(Vec<Value>),
    Unsupported(serde::de::IgnoredAny),
}

/// 合并启动文件、命令行参数和环境变量，并校验有效启动配置
pub(super) fn parse() -> Result<Cli> {
    let mut arguments: Vec<_> = env::args_os().collect();
    let command = Cli::command().mut_args(|arg| {
        if arg.get_id() == "config" {
            arg
        } else {
            tunnel_config::startup_arg(arg, "TUNNEL_")
        }
    });
    let config_arg = command
        .get_arguments()
        .find(|arg| arg.get_id() == "config")
        .context("找不到服务端配置参数")?
        .clone();
    // 给 run 单独加同名参数，避免覆盖 SSH 网关独立的授权配置。
    let command = command.mut_subcommand("run", |run| {
        run.mut_args(|arg| tunnel_config::startup_arg(arg, "TUNNEL_"))
            .arg(config_arg.env("TUNNEL_SERVER_CONFIG").hide_env_values(true))
    });
    let probe = match command.clone().try_get_matches_from(&arguments) {
        Ok(matches) => matches,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            ) =>
        {
            error.exit()
        }
        Err(_) => command
            .clone()
            .ignore_errors(true)
            .try_get_matches_from(&arguments)?,
    };
    let mut path = probe.get_one::<PathBuf>("config").cloned();
    let Some(run) = probe.subcommand_matches("run") else {
        ensure!(path.is_none(), "--config 用于 server run");
        return Ok(Cli::from_arg_matches(&command.get_matches_from(arguments))?);
    };
    let direct_password = run.value_source("admin_password");
    let password_file = run.value_source("admin_password_file");
    let explicit_password = direct_password.is_some() || password_file.is_some();
    let mut configured_password = None;
    let mut frp_auth_token = None;
    if let Some(run_path) = run.get_one::<PathBuf>("config") {
        if run.value_source("config") == Some(ValueSource::CommandLine) {
            ensure!(path.is_none(), "只能指定一份服务端启动配置");
        }
        path.get_or_insert_with(|| run_path.clone());
    }
    if let Some(path) = tunnel_config::select_startup(path, "server.yml")? {
        let path = path
            .canonicalize()
            .with_context(|| format!("找不到服务端配置文件 {}", path.display()))?;
        let settings: BTreeMap<String, Value> = tunnel_config::read(&path)?;
        let parent = path.parent().context("配置缺少父目录")?;
        let spec = command.find_subcommand("run").context("缺少服务启动定义")?;
        for (key, value) in settings {
            // 不把明文 token 放进合成命令行或参数校验错误。
            if key == "frp_auth_token" {
                let Value::Text(token) = value else {
                    bail!("服务端启动配置键 frp_auth_token 需填写字符串");
                };
                frp_auth_token = Some(Zeroizing::new(token));
                continue;
            }
            // 密码来源和类型错误都交给首次安装流程，敏感值不进入合成命令行
            if matches!(key.as_str(), "admin_password" | "admin_password_file") {
                let source = configured_initial_password(&key, value, parent);
                if !explicit_password && configured_password.is_none() {
                    configured_password = Some(source);
                }
                continue;
            }
            let option = spec
                .get_arguments()
                .chain(
                    command
                        .get_arguments()
                        .filter(|arg| matches!(arg.get_id().as_str(), "log_path" | "log_level")),
                )
                .find(|arg| {
                    key != "config" && arg.get_id().as_str() == key && arg.get_long().is_some()
                })
                .with_context(|| format!("未知服务端启动配置键 {key}"))?;
            let explicit = option
                .get_env()
                .is_some_and(|name| env::var_os(name).is_some())
                || [run, &probe].into_iter().any(|matches| {
                    matches.try_contains_id(&key).unwrap_or(false)
                        && matches.value_source(&key) == Some(ValueSource::CommandLine)
                });
            if !explicit {
                append(&mut arguments, option, value, parent)
                    .with_context(|| format!("服务端启动配置键 {key} 无效"))?;
            }
        }
    }
    let mut cli = Cli::from_arg_matches(&command.get_matches_from(arguments))?;
    if let Command::Run(run) = &mut cli.command {
        run.select_admin_password(configured_password, password_file > direct_password);
        run.set_frp_auth_token(frp_auth_token);
    }
    Ok(cli)
}

fn configured_initial_password(key: &str, value: Value, parent: &Path) -> InitialPassword {
    match (key, value) {
        ("admin_password", Value::Text(password)) => {
            InitialPassword::from_config(Zeroizing::new(password))
        }
        ("admin_password_file", Value::Text(path)) if !path.is_empty() => {
            InitialPassword::File(parent.join(path))
        }
        ("admin_password_file", Value::Text(_)) => InitialPassword::File(PathBuf::new()),
        ("admin_password", _) => InitialPassword::InvalidConfig("admin_password"),
        _ => InitialPassword::InvalidConfig("admin_password_file"),
    }
}

fn append(arguments: &mut Vec<OsString>, option: &Arg, value: Value, parent: &Path) -> Result<()> {
    let name = option.get_long().context("缺少参数名称")?;
    match (option.get_action(), value) {
        (ArgAction::SetTrue | ArgAction::SetFalse, value) => {
            let enabled = match value {
                Value::Boolean(enabled) => enabled,
                Value::Text(text) => text.parse::<bool>().context("需填写 true 或 false")?,
                _ => bail!("配置值类型与启动参数不匹配"),
            };
            let switches_on = matches!(option.get_action(), ArgAction::SetTrue);
            if enabled == switches_on {
                arguments.push(format!("--{name}").into());
            }
        }
        (ArgAction::Append, Value::List(values)) => {
            for value in values {
                append_scalar(arguments, option, name, value, parent)?;
            }
        }
        (ArgAction::Set | ArgAction::Append, value) => {
            append_scalar(arguments, option, name, value, parent)?;
        }
        _ => bail!("配置值类型与启动参数不匹配"),
    }
    Ok(())
}

fn append_scalar(
    arguments: &mut Vec<OsString>,
    option: &Arg,
    name: &str,
    value: Value,
    parent: &Path,
) -> Result<()> {
    let value = match value {
        Value::Text(value) => value,
        Value::Number(value) => value.to_string(),
        Value::Boolean(value) => value.to_string(),
        Value::List(_) | Value::Unsupported(_) => bail!("此参数要求字符串、整数或布尔值"),
    };
    let mut argument = OsString::from(format!("--{name}="));
    if option.get_value_parser().type_id() == TypeId::of::<PathBuf>() {
        argument.push(parent.join(value));
    } else {
        argument.push(value);
    }
    arguments.push(argument);
    Ok(())
}
