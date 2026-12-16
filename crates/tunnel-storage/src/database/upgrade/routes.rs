//! v0.0.1-v0.0.3 的 Web 与 TCPMUX 已按端口入池。透传沿用原进程监听端口，WS/WSS 沿用入口端口。

mod ports;

use crate::{
    Backend, ClientType, PublicKind, PublicRouteConfig,
    database::connection::{Bind, MaintenanceSession},
    public_ingress::{decode_route_settings, encode_route_settings, route_key},
};
use anyhow::{Context, Result, ensure};
use std::{borrow::Cow, collections::HashSet};
use uuid::Uuid;

// 分批读取且不取口令内容。父入口和端口关联须与设置指向同一账号、域名、协议和端口。
const PAGE: &str = "SELECT r.id,r.owner,r.host,r.kind,r.provider,r.target,r.enabled,r.revision,
    r.route_key,r.settings,CASE WHEN r.password_hash='' THEN 'no' ELSE 'yes' END,
    d.owner,p.ingress_id,i.port,t.port,u.port
    FROM public_routes r
    LEFT JOIN public_domains d ON d.host=r.host AND d.owner=r.owner
    LEFT JOIN route_ingress_paths p ON p.route_id=r.id
    LEFT JOIN route_ingresses i ON i.id=p.ingress_id AND i.owner=r.owner
        AND i.host=r.host AND i.kind=r.kind
    LEFT JOIN public_web_ports t ON t.route_id=r.id AND t.protocol='tcp'
    LEFT JOIN public_web_ports u ON u.route_id=r.id AND u.protocol='udp'
    WHERE r.id>? ORDER BY r.id LIMIT 128";

/// 在旧库只读预检和正式事务内执行相同的解码、授权及端口冲突校验。
pub(super) async fn migrate(
    session: &mut MaintenanceSession<'_>,
    backend: Backend,
    https_port: Option<u16>,
    dry_run: bool,
) -> Result<()> {
    let mut ports = ports::Ports::load(session).await?;
    let mut verified = HashSet::new();
    let select = sql(backend, PAGE);
    let update = sql(
        backend,
        "UPDATE public_routes SET settings=?,route_key=? WHERE id=? AND owner=? AND revision=?",
    );
    let mut cursor = String::new();
    loop {
        let rows = session
            .fetch_all(&select, &[cursor.as_str().into()])
            .await?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            cursor = row.required_text(0)?;
            let owner = row.required_text(1)?;
            let revision = row.required_number(7)?;
            let settings = row.required_text(9)?;
            let config = convert(&settings, https_port)
                .with_context(|| format!("v0.0.1-v0.0.3 公网路由 {cursor} 无法转换"))?;
            let target = if config.target.len() <= 80 {
                &config.target[..]
            } else {
                ""
            };
            ensure!(
                revision > 0
                    && row.required_text(2)? == config.host
                    && row.required_text(3)? == config.kind.name()
                    && row.required_text(4)? == config.provider
                    && row.required_text(5)? == target
                    && row.required_number(6)? == i64::from(config.enabled)
                    && (row.required_text(10)? == "yes") == config.username.is_some()
                    && row.text(11)?.as_ref() == Some(&owner),
                "v0.0.1-v0.0.3 公网路由 {cursor} 与域名、目标或认证记录不一致"
            );
            let ingress = config.ingress_id.map(|id| id.to_string());
            let parent_port = if ingress.is_some() {
                config.port.map(i64::from)
            } else {
                None
            };
            ensure!(
                row.text(12)? == ingress && row.number(13)? == parent_port,
                "v0.0.1-v0.0.3 公网路由 {cursor} 与 WebSocket 父入口不一致"
            );
            check_providers(session, backend, &owner, &config, &mut verified)
                .await
                .with_context(|| format!("v0.0.1-v0.0.3 公网路由 {cursor} 目标校验失败"))?;
            ports.register(&cursor, &owner, &config, row.number(14)?, row.number(15)?)?;
            let key = route_key(&config)?;
            // 旧版 TLS Web 键未包含加密标记。保持 ID、版本、认证和安全组不动。
            if !dry_run && (config.kind == PublicKind::Https || key != row.required_text(8)?) {
                let encoded = encode_route_settings(&config)?;
                let affected = session
                    .execute(
                        &update,
                        &[
                            encoded.as_str().into(),
                            key.as_str().into(),
                            cursor.as_str().into(),
                            owner.as_str().into(),
                            revision.into(),
                        ],
                    )
                    .await?;
                ensure!(affected == 1, "v0.0.1-v0.0.3 公网路由 {cursor} 已变更");
            }
        }
    }
    ports.apply(session, backend, dry_run).await
}

fn convert(settings: &str, https_port: Option<u16>) -> Result<PublicRouteConfig> {
    let mut config = decode_route_settings(settings)
        .map_err(|_| anyhow::anyhow!("公网路由设置含无法识别的字段或格式"))?;
    if config.kind == PublicKind::Https {
        ensure!(
            config.listen_port.is_none(),
            "旧版 HTTPS 透传含非预期监听端口"
        );
        config.listen_port =
            Some(https_port.filter(|port| *port != 0).context(
                "检测到旧版 HTTPS 透传路由，请保留原有 --https-proxy 地址和端口后再升级",
            )?);
    }
    // 旧版所有目标均为已登记客户端，禁止将缺失或未知目标改为服务器直连。
    for (provider, target) in config.members() {
        ensure!(
            Uuid::parse_str(provider).is_ok(),
            "旧版公网路由的提供端标识无效"
        );
        if !config.kind.is_socket() {
            let address = target.parse().context("旧版公网路由的回源地址无效")?;
            tunnel_protocol::validate_target(address)?;
        }
    }
    config.normalize()?;
    Ok(config)
}

async fn check_providers(
    session: &mut MaintenanceSession<'_>,
    backend: Backend,
    owner: &str,
    config: &PublicRouteConfig,
    verified: &mut HashSet<(String, String)>,
) -> Result<()> {
    let select = sql(
        backend,
        "SELECT d.id FROM clients d
        JOIN client_owners o ON d.id=o.client_id
        LEFT JOIN runtime_state t ON t.namespace=? AND t.state_key=?
        WHERE d.id=? AND o.owner=? AND (t.state_value IS NULL OR t.state_value=?)",
    );
    for (provider, _) in config.members() {
        if !verified.insert((owner.to_owned(), provider.to_owned())) {
            continue;
        }
        let valid = session
            .fetch_optional(
                &select,
                &[
                    Bind::Binary(crate::device_key::client_type::NAMESPACE.as_bytes()),
                    Bind::Binary(provider.as_bytes()),
                    provider.into(),
                    owner.into(),
                    Bind::Binary(ClientType::Native.bytes()),
                ],
            )
            .await?;
        ensure!(
            valid.is_some(),
            "目标客户端已失效、协议不符或不属于当前账号"
        );
    }
    Ok(())
}

fn sql(backend: Backend, statement: &'static str) -> Cow<'static, str> {
    if !matches!(backend, Backend::Postgres) {
        return Cow::Borrowed(statement);
    }
    let mut query = String::with_capacity(statement.len() + 12);
    for (index, part) in statement.split('?').enumerate() {
        if index != 0 {
            query.push('$');
            query.push_str(&index.to_string());
        }
        query.push_str(part);
    }
    Cow::Owned(query)
}
