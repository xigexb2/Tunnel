//! 公共路由按域名、协议、规范路径和用户选择，写入受乐观代次约束

use super::history::PublicRouteChange;
use super::{PublicKind, PublicRoute, PublicRouteConfig};
use crate::{Database, row};
use anyhow::{Context, Result, ensure};
use sqlx::{FromRow, Row, any::AnyRow};
use std::collections::HashSet;
use tunnel_pki as pki;
use uuid::Uuid;

const MAX_ROUTES_PER_OWNER: i64 = 500;
const MAX_ROUTES_PER_DOMAIN: i64 = 128;

impl FromRow<'_, AnyRow> for PublicRoute {
    fn from_row(row: &AnyRow) -> Result<Self, sqlx::Error> {
        let config = serde_json::from_str(&row::utf8(row, "settings")?).map_err(|source| {
            sqlx::Error::ColumnDecode {
                index: "settings".into(),
                source: Box::new(source),
            }
        })?;
        let password: String = row.try_get("password_hash")?;
        Ok(Self {
            id: row.try_get("id")?,
            owner: row.try_get("owner")?,
            revision: row.try_get("revision")?,
            config,
            requires_password: !password.is_empty(),
            password_hash: (!password.is_empty()).then_some(password),
        })
    }
}

impl Database {
    pub async fn public_routes(&self, owner: &str) -> Result<Vec<PublicRoute>> {
        Ok(sqlx::query_as(&self.sql(
            "SELECT id,owner,revision,settings,password_hash FROM public_routes WHERE owner=? ORDER BY host,id LIMIT 500",
        )).bind(owner).fetch_all(self.read_pool()).await?)
    }

    pub async fn public_route(&self, owner: &str, id: &str) -> Result<Option<PublicRoute>> {
        Ok(sqlx::query_as(&self.sql(
            "SELECT id,owner,revision,settings,password_hash FROM public_routes WHERE owner=? AND id=?",
        )).bind(owner).bind(id).fetch_optional(self.read_pool()).await?)
    }

    /// 查询当前需要公网专用监听的业务类型，结果最多三项。
    pub async fn enabled_public_kinds(&self) -> Result<Vec<PublicKind>> {
        let kinds: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT kind FROM public_routes WHERE enabled=1 ORDER BY kind",
        )
        .fetch_all(self.read_pool())
        .await?;
        kinds
            .iter()
            .map(|kind| match kind.as_str() {
                "http" => Ok(PublicKind::Http),
                "https" => Ok(PublicKind::Https),
                "tcpmux" => Ok(PublicKind::Tcpmux),
                _ => anyhow::bail!("未知的公网业务类型 {kind}"),
            })
            .collect()
    }

    /// 按主键分页扫描启用的路由，避免调度器一次读取全部账号的配置。
    pub async fn public_routes_for_health(&self, after_id: &str) -> Result<Vec<PublicRoute>> {
        Ok(sqlx::query_as(&self.sql(
            "SELECT id,owner,revision,settings,password_hash FROM public_routes \
             WHERE id>? AND enabled=1 ORDER BY id LIMIT 128",
        ))
        .bind(after_id)
        .fetch_all(self.read_pool())
        .await?)
    }

    /// 域名授权是外键，查询主机时最多取一个账号的 128 条已启用路由
    pub async fn public_routes_for_host(
        &self,
        host: &str,
        kind: PublicKind,
    ) -> Result<Vec<PublicRoute>> {
        Ok(sqlx::query_as(&self.sql(
            "SELECT id,owner,revision,settings,password_hash FROM public_routes \
             WHERE host=? AND kind=? AND enabled=1 LIMIT 128",
        ))
        .bind(host)
        .bind(kind.name())
        .fetch_all(self.read_pool())
        .await?)
    }

    pub async fn public_domain_owner(&self, host: &str) -> Result<Option<String>> {
        Ok(
            sqlx::query_scalar(&self.sql("SELECT owner FROM public_domains WHERE host=?"))
                .bind(host)
                .fetch_optional(self.read_pool())
                .await?,
        )
    }

    pub async fn create_public_route(
        &self,
        owner: &str,
        mut config: PublicRouteConfig,
        password_hash: Option<String>,
    ) -> Result<PublicRouteChange> {
        let key = prepare(&mut config, password_hash.as_deref())?;
        self.check_public_backend_owners(owner, &config).await?;
        let count: i64 =
            sqlx::query_scalar(&self.sql("SELECT COUNT(*) FROM public_routes WHERE owner=?"))
                .bind(owner)
                .fetch_one(self.read_pool())
                .await?;
        ensure!(count < MAX_ROUTES_PER_OWNER, "账号路由数量已达上限");
        self.check_public_domain_limit(owner, &config.host, "")
            .await?;
        let id = Uuid::new_v4().to_string();
        let mut tx = self.begin_write().await?;
        let added = sqlx::query(&self.sql(
            "INSERT INTO public_routes(id,owner,host,kind,provider,target,enabled,revision,route_key,password_hash,settings) \
             SELECT ?,?,?,?,?,?,?,1,?,?,? FROM devices d JOIN device_owners o ON d.id=o.device \
             WHERE o.owner=? AND d.id=? AND d.role='provider'",
        )).bind(&id).bind(owner).bind(&config.host).bind(config.kind.name())
            .bind(&config.provider).bind(config.target.to_string()).bind(i64::from(config.enabled))
            .bind(key).bind(password_hash.as_deref().unwrap_or_default()).bind(serde_json::to_string(&config)?)
            .bind(owner).bind(&config.provider).execute(&mut **tx).await?.rows_affected();
        ensure!(added == 1, "提供端不存在或不属于当前账号");
        let change =
            PublicRouteChange::new(make_route(id, owner, 1, config, password_hash), "create", 1);
        self.persist_public_route(&mut tx, &change).await?;
        tx.commit().await?;
        Ok(change)
    }

    pub async fn update_public_route(
        &self,
        previous: &PublicRoute,
        mut config: PublicRouteConfig,
        password_hash: Option<String>,
    ) -> Result<Option<PublicRouteChange>> {
        let (owner, id, revision) = (
            previous.owner.as_str(),
            previous.id.as_str(),
            previous.revision,
        );
        let key = prepare(&mut config, password_hash.as_deref())?;
        self.check_public_backend_owners(owner, &config).await?;
        let next = revision.checked_add(1).context("路由配置代次超出范围")?;
        ensure!(revision > 0, "路由配置代次无效");
        self.check_public_domain_limit(owner, &config.host, id)
            .await?;
        let action = match (previous.config.enabled, config.enabled) {
            (true, false) => "disable",
            (false, true) => "enable",
            _ => "update",
        };
        let mut tx = self.begin_write().await?;
        let changed = sqlx::query(&self.sql(
            "UPDATE public_routes SET host=?,kind=?,provider=?,target=?,enabled=?,revision=?,route_key=?,password_hash=?,settings=? \
             WHERE owner=? AND id=? AND revision=? AND EXISTS \
             (SELECT 1 FROM devices d JOIN device_owners o ON d.id=o.device \
              WHERE o.owner=? AND d.id=? AND d.role='provider')",
        )).bind(&config.host).bind(config.kind.name()).bind(&config.provider).bind(config.target.to_string())
            .bind(i64::from(config.enabled)).bind(next).bind(key)
            .bind(password_hash.as_deref().unwrap_or_default()).bind(serde_json::to_string(&config)?)
            .bind(owner).bind(id).bind(revision).bind(owner).bind(&config.provider)
            .execute(&mut **tx).await?.rows_affected() == 1;
        if !changed {
            return Ok(None);
        }
        let route = make_route(id.to_owned(), owner, next, config, password_hash);
        let change = PublicRouteChange::new(route, action, next);
        self.persist_public_route(&mut tx, &change).await?;
        tx.commit().await?;
        Ok(Some(change))
    }

    pub async fn delete_public_route(
        &self,
        route: PublicRoute,
    ) -> Result<Option<PublicRouteChange>> {
        let next = route
            .revision
            .checked_add(1)
            .context("路由配置代次超出范围")?;
        let mut tx = self.begin_security_write(&route.owner).await?;
        let removed = sqlx::query(
            &self.sql("DELETE FROM public_routes WHERE owner=? AND id=? AND revision=?"),
        )
        .bind(&route.owner)
        .bind(&route.id)
        .bind(route.revision)
        .execute(&mut **tx)
        .await?
        .rows_affected();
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
        owner: &str,
        host: &str,
        except_id: &str,
    ) -> Result<()> {
        ensure!(
            self.public_domain_owner(host).await?.as_deref() == Some(owner),
            "域名未授权给当前账号"
        );
        let count: i64 = sqlx::query_scalar(
            &self.sql("SELECT COUNT(*) FROM public_routes WHERE host=? AND owner=? AND id<>?"),
        )
        .bind(host)
        .bind(owner)
        .bind(except_id)
        .fetch_one(self.read_pool())
        .await?;
        ensure!(count < MAX_ROUTES_PER_DOMAIN, "同一域名最多 128 条公网路由");
        Ok(())
    }

    async fn check_public_backend_owners(
        &self,
        owner: &str,
        config: &PublicRouteConfig,
    ) -> Result<()> {
        // 主目标已由写入语句核对，此处只检查其余提供端。
        let providers: HashSet<_> = config
            .backends
            .iter()
            .map(|member| member.provider.as_str())
            .filter(|provider| *provider != config.provider)
            .collect();
        if providers.is_empty() {
            return Ok(());
        }
        let statement = self.sql(
            "SELECT COUNT(*) FROM devices d JOIN device_owners o ON d.id=o.device \
             WHERE o.owner=? AND d.role='provider' AND d.id IN (?,?,?,?,?,?,?)",
        );
        let expected = providers.len() as i64;
        let mut query = sqlx::query_scalar(&statement).bind(owner);
        for provider in providers
            .into_iter()
            .chain(std::iter::repeat(""))
            .take(super::MAX_PUBLIC_BACKENDS - 1)
        {
            query = query.bind(provider);
        }
        let matched: i64 = query.fetch_one(self.read_pool()).await?;
        ensure!(
            matched == expected,
            "额外目标的提供端不存在或不属于当前账号"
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
    let key = serde_json::to_vec(&(&config.path, &config.route_user))?;
    Ok(pki::fingerprint(&key))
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
