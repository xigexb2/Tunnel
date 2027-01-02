//! 公网路由的配置写入、授权校验和持久化历史使用同一事务。

mod read;

use super::history::PublicRouteChange;
use super::{PublicRoute, PublicRouteConfig, settings};
use crate::{
    Database,
    repository::{NativeTransaction, native_transaction},
};
use anyhow::{Context, Result, ensure};
use std::collections::HashSet;
use tunnel_pki as pki;
use uuid::Uuid;

const MAX_ROUTES_PER_OWNER: i64 = 500;
const MAX_ROUTES_PER_DOMAIN: i64 = 128;

impl Database {
    /// 按账号写入公网路由和同事务的配置回执
    pub async fn create_public_route(
        &self,
        owner: &str,
        mut config: PublicRouteConfig,
        password_hash: Option<String>,
    ) -> Result<PublicRouteChange> {
        let key = prepare(&mut config, password_hash.as_deref())?;
        let settings = settings::encode(&config)?;
        let mut tx = self.begin_native_security_write(owner).await?;
        if config.requires_certificate() {
            self.require_route_certificate(&mut tx, owner, &config.host)
                .await?;
        }
        self.check_public_backend_owners(&mut tx, owner, &config)
            .await?;
        let statement = self.native_count_sql("FROM public_routes WHERE owner=?");
        let count: i64 = native_transaction!(&mut tx, connection, {
            sqlx::query_scalar(sqlx::AssertSqlSafe(&*statement))
                .bind(owner)
                .fetch_one(connection)
                .await?
        });
        ensure!(count < MAX_ROUTES_PER_OWNER, "账号路由数量已达上限");
        self.check_public_domain_limit(&mut tx, owner, &config.host, "")
            .await?;
        self.validate_web_port(&mut tx, owner, &config, None)
            .await?;
        self.check_web_route_key(&mut tx, owner, &config, &key, "")
            .await?;
        let id = Uuid::new_v4().to_string();
        let statement = self.sql(
            "INSERT INTO public_routes(id,owner,host,kind,provider,target,enabled,revision,route_key,password_hash,settings) \
             VALUES(?,?,?,?,?,?,?,1,?,?,?)",
        );
        let added = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(&id)
                .bind(owner)
                .bind(&config.host)
                .bind(config.kind.name())
                .bind(crate::mappings::provider::client_id(&config.provider))
                .bind(shadow_target(&config.target))
                .bind(i64::from(config.enabled))
                .bind(key)
                .bind(password_hash.as_deref().unwrap_or_default())
                .bind(settings)
                .execute(connection)
                .await?
                .rows_affected()
        });
        ensure!(added == 1, "提供端不存在或不属于当前账号");
        self.add_route_ingress_path(&mut tx, owner, &id, &config)
            .await?;
        self.save_web_port(&mut tx, &id, &config).await?;
        let change =
            PublicRouteChange::new(make_route(id, owner, 1, config, password_hash), "create", 1);
        self.persist_public_route(&mut tx, &change).await?;
        tx.commit().await?;
        Ok(change)
    }

    /// 验证归属和版本后修改路由，返回供运行层重新发布的配置
    pub async fn update_public_route(
        &self,
        previous: &PublicRoute,
        config: PublicRouteConfig,
        password_hash: Option<String>,
    ) -> Result<Option<PublicRouteChange>> {
        ensure!(
            previous.config.ingress_id == config.ingress_id
                && (config.ingress_id.is_none()
                    || (previous.config.host == config.host
                        && previous.config.kind == config.kind
                        && previous.config.port == config.port)),
            "URL 路径必须属于原有路由入口"
        );
        let mut tx = self.begin_native_security_write(&previous.owner).await?;
        let change = self
            .update_public_route_in(&mut tx, previous, config, password_hash, None)
            .await?;
        tx.commit().await?;
        Ok(change)
    }

    /// 单条修改和整个 WebSocket 入口改端口时复用相同的校验、修订及历史记录。
    pub(super) async fn update_public_route_in(
        &self,
        tx: &mut NativeTransaction,
        previous: &PublicRoute,
        mut config: PublicRouteConfig,
        password_hash: Option<String>,
        checked_wss_host: Option<&str>,
    ) -> Result<Option<PublicRouteChange>> {
        let (owner, id, revision) = (
            previous.owner.as_str(),
            previous.id.as_str(),
            previous.revision,
        );
        let key = prepare(&mut config, password_hash.as_deref())?;
        let settings = settings::encode(&config)?;
        let next = revision.checked_add(1).context("路由配置代次超出范围")?;
        ensure!(revision > 0, "路由配置代次无效");
        let action = match (previous.config.enabled, config.enabled) {
            (true, false) => "disable",
            (false, true) => "enable",
            _ => "update",
        };
        // 批量修改 WSS 入口端口时，同一事务已锁定父入口证书，子路径无需重复查库。
        let already_checked =
            config.kind == super::PublicKind::Wss && checked_wss_host == Some(config.host.as_str());
        if config.requires_certificate()
            && !already_checked
            && (password_hash != previous.password_hash
                || !config.is_disable_only(&previous.config))
        {
            self.require_route_certificate(tx, owner, &config.host)
                .await?;
        }
        self.check_public_backend_owners(tx, owner, &config).await?;
        self.check_public_domain_limit(tx, owner, &config.host, id)
            .await?;
        self.validate_web_port(tx, owner, &config, Some(previous))
            .await?;
        self.check_web_route_key(tx, owner, &config, &key, id)
            .await?;
        let statement = self.sql(
            "UPDATE public_routes SET host=?,kind=?,provider=?,target=?,enabled=?,revision=?,route_key=?,password_hash=?,settings=? \
             WHERE owner=? AND id=? AND revision=?",
        );
        let changed = native_transaction!(tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(&config.host)
                .bind(config.kind.name())
                .bind(crate::mappings::provider::client_id(&config.provider))
                .bind(shadow_target(&config.target))
                .bind(i64::from(config.enabled))
                .bind(next)
                .bind(key)
                .bind(password_hash.as_deref().unwrap_or_default())
                .bind(settings)
                .bind(owner)
                .bind(id)
                .bind(revision)
                .execute(connection)
                .await?
                .rows_affected()
                == 1
        });
        if !changed {
            return Ok(None);
        }
        self.save_web_port(tx, id, &config).await?;
        let route = make_route(id.to_owned(), owner, next, config, password_hash);
        let change = PublicRouteChange::new(route, action, next);
        self.persist_public_route(tx, &change).await?;
        Ok(Some(change))
    }

    /// 删除账号范围内的路由及相应配置关联
    pub async fn delete_public_route(
        &self,
        route: PublicRoute,
    ) -> Result<Option<PublicRouteChange>> {
        let next = route
            .revision
            .checked_add(1)
            .context("路由配置代次超出范围")?;
        let mut tx = self.begin_native_security_write(&route.owner).await?;
        let statement = self.sql("DELETE FROM public_routes WHERE owner=? AND id=? AND revision=?");
        let removed = native_transaction!(&mut tx, connection, {
            sqlx::query(sqlx::AssertSqlSafe(&*statement))
                .bind(&route.owner)
                .bind(&route.id)
                .bind(route.revision)
                .execute(connection)
                .await?
                .rows_affected()
        });
        if removed != 1 {
            return Ok(None);
        }
        self.remove_security_binding(&mut tx, &route.owner, &route.runtime_path())
            .await?;
        let change = PublicRouteChange::new(route, "delete", next);
        self.persist_public_route(&mut tx, &change).await?;
        tx.commit().await?;
        Ok(Some(change))
    }

    async fn check_public_domain_limit(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        host: &str,
        except_id: &str,
    ) -> Result<()> {
        let domain = self.sql("SELECT 1 FROM public_domains WHERE host=? AND owner=?");
        let routes = self.native_count_sql("FROM public_routes WHERE host=? AND owner=? AND id<>?");
        let count: i64 = native_transaction!(tx, connection, {
            let authorized = sqlx::query(sqlx::AssertSqlSafe(&*domain))
                .bind(host)
                .bind(owner)
                .fetch_optional(&mut *connection)
                .await?
                .is_some();
            ensure!(authorized, "域名未授权给当前账号");
            sqlx::query_scalar(sqlx::AssertSqlSafe(&*routes))
                .bind(host)
                .bind(owner)
                .bind(except_id)
                .fetch_one(connection)
                .await?
        });
        ensure!(count < MAX_ROUTES_PER_DOMAIN, "同一域名最多 128 条公网路由");
        Ok(())
    }

    async fn check_public_backend_owners(
        &self,
        tx: &mut NativeTransaction,
        owner: &str,
        config: &PublicRouteConfig,
    ) -> Result<()> {
        if config.provider == crate::SERVER_PROVIDER {
            return crate::mappings::provider::validate_public(config);
        }
        // 在写入路由的同一快照中一次校验主备目标归属及原生协议能力。
        let providers: HashSet<_> = config.members().map(|(provider, _)| provider).collect();
        let statement = self.native_count_sql(&format!(
            "FROM clients d JOIN client_owners o ON d.id=o.client_id {} \
             WHERE o.owner=? AND (t.state_value IS NULL OR t.state_value=?) \
             AND d.id IN (?,?,?,?,?,?,?,?)",
            self.client_type_join()
        ));
        let expected = providers.len() as i64;
        let matched: i64 = native_transaction!(tx, connection, {
            let mut query = sqlx::query_scalar(sqlx::AssertSqlSafe(&*statement))
                .bind(crate::device_key::client_type::NAMESPACE.as_bytes())
                .bind(owner)
                .bind(crate::ClientType::Native.bytes());
            for provider in providers
                .into_iter()
                .chain(std::iter::repeat(""))
                .take(super::MAX_PUBLIC_BACKENDS)
            {
                query = query.bind(provider);
            }
            query.fetch_one(connection).await?
        });
        ensure!(
            matched == expected,
            "公网路由的所有目标都须使用当前账号的原生客户端"
        );
        Ok(())
    }
}

fn prepare(config: &mut PublicRouteConfig, password_hash: Option<&str>) -> Result<String> {
    config.normalize()?;
    ensure!(
        config.username.is_some() == password_hash.is_some_and(|hash| !hash.is_empty()),
        "配置 Basic 用户名时必须配置密码"
    );
    route_key(config)
}

pub(crate) fn route_key(config: &PublicRouteConfig) -> Result<String> {
    if config.kind.is_socket() {
        if config.ingress_endpoint.is_none() {
            return socket_route_key(config.port.context("路由入口缺少端口")?, &config.path, None);
        }
        return socket_route_key(
            config.port.context("路由入口缺少端口")?,
            &config.path,
            config.ingress_endpoint.as_deref(),
        );
    }
    listener_route_key(config, config.web_tls)
}

/// 同域名、同端口及同路径的明文与加密 Web 路由各自拥有独立的匹配键。
pub(super) fn listener_route_key(config: &PublicRouteConfig, tls: bool) -> Result<String> {
    let port = config.listen_port.context("路由缺少业务监听端口")?;
    if let Some(protocol) = config.endpoint_protocol {
        return Ok(pki::fingerprint(&serde_json::to_vec(&(
            port,
            protocol,
            &config.ingress_endpoints,
        ))?));
    }
    if config.ingress_endpoint.is_none() {
        if tls {
            return Ok(pki::fingerprint(&serde_json::to_vec(&(
                port,
                &config.path,
                &config.route_user,
                "tls",
            ))?));
        }
        return Ok(pki::fingerprint(&serde_json::to_vec(&(
            port,
            &config.path,
            &config.route_user,
        ))?));
    }
    if tls {
        return Ok(pki::fingerprint(&serde_json::to_vec(&(
            port,
            &config.path,
            &config.route_user,
            &config.ingress_endpoint,
            "tls",
        ))?));
    }
    Ok(pki::fingerprint(&serde_json::to_vec(&(
        port,
        &config.path,
        &config.route_user,
        &config.ingress_endpoint,
    ))?))
}

fn socket_route_key(port: u16, path: &str, endpoint: Option<&str>) -> Result<String> {
    Ok(pki::fingerprint(&serde_json::to_vec(&(
        port, path, endpoint,
    ))?))
}

fn shadow_target(target: &str) -> &str {
    // settings 保存完整目标，旧摘要列维持原有宽度。
    if target.len() <= 80 { target } else { "" }
}

fn make_route(
    id: String,
    owner: &str,
    revision: i64,
    config: PublicRouteConfig,
    password_hash: Option<String>,
) -> PublicRoute {
    PublicRoute {
        id,
        owner: owner.to_owned(),
        revision,
        config,
        requires_password: password_hash.is_some(),
        password_hash,
    }
}
