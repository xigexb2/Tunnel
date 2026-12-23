//! 客户端新旧配置键的合并与冲突校验。

use anyhow::{Context, Result, ensure};
use clap::ArgMatches;

pub(crate) fn choose_alias<T>(
    primary: Option<T>,
    legacy: Option<T>,
    label: &str,
) -> Result<Option<T>> {
    ensure!(primary.is_none() || legacy.is_none(), "{label}不能同时配置");
    Ok(primary.or(legacy))
}

pub(crate) fn choose_vec_alias<T>(
    primary: Option<Vec<T>>,
    legacy: Option<Vec<T>>,
    label: &str,
) -> Result<Vec<T>> {
    ensure!(primary.is_none() || legacy.is_none(), "{label}不能同时配置");
    Ok(primary.or(legacy).unwrap_or_default())
}

pub(crate) fn choose_alias_from_file<T>(
    primary: Option<T>,
    legacy: Option<T>,
    matches: &ArgMatches,
    primary_key: &str,
    legacy_key: &str,
    label: &str,
) -> Result<Option<T>> {
    ensure!(
        !(primary.is_some() && explicit(matches, legacy_key)),
        "{label}不能同时配置"
    );
    ensure!(
        !(legacy.is_some() && explicit(matches, primary_key)),
        "{label}不能同时配置"
    );
    choose_alias(primary, legacy, label)
}

/// 合并新旧服务端控制端点，并执行统一的地址规范化。
pub(crate) fn control_endpoint_alias(
    primary: Option<&str>,
    legacy: Option<&str>,
) -> Result<String> {
    let endpoint = choose_alias(primary, legacy, "服务端端点")?.context("请设置服务端端点")?;
    super::super::endpoints::control_endpoint(endpoint)
}

/// 合并新旧领证端点。未配置时从控制端点推导默认的 9650/UDP 地址。
pub(crate) fn web_endpoint_alias(
    primary: Option<&str>,
    legacy: Option<&str>,
    control: &str,
) -> Result<String> {
    let endpoint = choose_alias(primary, legacy, "服务端领证地址")?;
    match endpoint {
        Some(endpoint) => super::super::identity::normalize_web_endpoint(endpoint),
        None => super::super::endpoints::web_endpoint(control),
    }
}

fn explicit(matches: &ArgMatches, key: &str) -> bool {
    matches.value_source(key).is_some_and(|source| {
        matches!(
            source,
            clap::parser::ValueSource::CommandLine | clap::parser::ValueSource::EnvVariable
        )
    })
}
