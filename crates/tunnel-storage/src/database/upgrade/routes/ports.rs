//! 仅给实际使用旧入口的账号补充 Web 权限，保留已有端口分组、开关及原生映射。

use super::{Backend, MaintenanceSession, PublicKind, PublicRouteConfig, Uuid, sql};
use crate::{PortScope, public_host_candidates};
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

struct Scope {
    scope: PortScope,
    assignee: String,
}

#[derive(Default)]
struct Listeners {
    owners: BTreeSet<String>,
    routes: Vec<String>,
    terminate: HashSet<String>,
    passthrough: HashSet<String>,
}

#[derive(Default)]
pub(super) struct Ports {
    pool: HashMap<u16, Scope>,
    native_tcp: HashSet<u16>,
    native_udp: HashSet<u16>,
    listeners: BTreeMap<u16, Listeners>,
}

impl Ports {
    pub(super) async fn load(session: &mut MaintenanceSession<'_>) -> Result<Self> {
        let mut ports = Self::default();
        let pool = "SELECT p.port,g.scope,g.assignee FROM ingress_port_pool p
                    JOIN ingress_port_groups g ON g.id=p.group_id";
        for row in session.fetch_all(pool, &[]).await? {
            ports.pool.insert(
                u16::try_from(row.required_number(0)?)?,
                Scope {
                    scope: PortScope::parse(&row.required_text(1)?)?,
                    assignee: row.required_text(2)?,
                },
            );
        }
        for row in session
            .fetch_all("SELECT kind,port FROM native_port_claims", &[])
            .await?
        {
            let port = u16::try_from(row.required_number(1)?)?;
            match row.required_text(0)?.as_str() {
                "tcp" => ports.native_tcp.insert(port),
                "udp" => ports.native_udp.insert(port),
                _ => anyhow::bail!("原生映射的端口协议无效"),
            };
        }
        // 暂时没有子路径的 WS/WSS 入口仍需可供原账号继续编辑。
        let parents = "SELECT DISTINCT i.port,i.owner FROM route_ingresses i
            LEFT JOIN ingress_port_pool p ON p.port=i.port
            LEFT JOIN ingress_port_groups g ON g.id=p.group_id
            LEFT JOIN client_owners c ON g.scope='provider' AND c.client_id=g.assignee
                AND c.owner=i.owner
            WHERE NOT EXISTS(SELECT 1 FROM route_ingress_paths r WHERE r.ingress_id=i.id)
            AND (p.port IS NULL OR (g.scope='account' AND g.assignee<>i.owner)
                OR (g.scope='provider' AND c.owner IS NULL))";
        for row in session.fetch_all(parents, &[]).await? {
            let port = u16::try_from(row.required_number(0)?)?;
            ensure!(port != 0, "旧版 WebSocket 入口端口无效");
            let owner = row.required_text(1)?;
            ports
                .listeners
                .entry(port)
                .or_default()
                .owners
                .insert(owner);
        }
        Ok(ports)
    }

    pub(super) fn register(
        &mut self,
        id: &str,
        owner: &str,
        config: &PublicRouteConfig,
        tcp: Option<i64>,
        udp: Option<i64>,
    ) -> Result<()> {
        let port = config.listener_port().context("旧版路由缺少端口")?;
        let pooled = matches!(config.kind, PublicKind::Http | PublicKind::Tcpmux);
        ensure!(
            tcp == pooled.then_some(i64::from(port))
                && udp == config.web_http3.then_some(i64::from(port)),
            "旧版公网路由 {id} 的监听端口与登记不一致"
        );
        let entry = self.listeners.entry(port).or_default();
        if pooled {
            ensure!(self.pool.contains_key(&port), "旧版路由端口 {port} 未入池");
        } else {
            let granted = self.pool.get(&port).is_some_and(|group| {
                config
                    .members()
                    .all(|(provider, _)| group.scope.allows(&group.assignee, owner, provider))
            });
            if !granted {
                entry.owners.insert(owner.to_owned());
            }
            entry.routes.push(id.to_owned());
        }
        if !config.enabled {
            return Ok(());
        }
        // 原生 UDP 只与 HTTP/3 冲突，不能阻断同号的 TCP 入口。
        ensure!(
            !self.native_tcp.contains(&port),
            "旧版端口 {port} 已被原生 TCP 映射占用"
        );
        ensure!(
            !config.web_http3 || !self.native_udp.contains(&port),
            "旧版端口 {port} 的 HTTP/3 与原生 UDP 映射冲突"
        );
        if config.kind == PublicKind::Https {
            entry.passthrough.insert(config.host.clone());
        } else if config.kind == PublicKind::Wss || config.web_tls {
            entry.terminate.insert(config.host.clone());
        }
        Ok(())
    }

    pub(super) async fn apply(
        self,
        session: &mut MaintenanceSession<'_>,
        backend: Backend,
        dry_run: bool,
    ) -> Result<()> {
        let mut groups = Groups::load(session).await?;
        let insert = sql(
            backend,
            "INSERT INTO ingress_port_pool(port,group_id,enabled) VALUES(?,?,1)",
        );
        let grant = sql(
            backend,
            "INSERT INTO public_web_port_grants(port,owner) VALUES(?,?)",
        );
        let attach = sql(
            backend,
            "INSERT INTO public_web_ports(route_id,protocol,port) VALUES(?,'tcp',?)",
        );
        let mut created = false;
        for (port, mut entry) in self.listeners {
            ensure!(
                !overlap(&entry.passthrough, &entry.terminate)
                    && !overlap(&entry.terminate, &entry.passthrough),
                "旧版端口 {port} 上 TLS 透传与终止的域名匹配范围重叠"
            );
            let value = i64::from(port);
            if !self.pool.contains_key(&port) {
                // 新端口选择一个原有账号组，其他历史使用者只获得 Web 访问权。
                let owner = entry.owners.pop_first().context("旧版端口找不到所属账号")?;
                let group = groups.account(session, backend, &owner, dry_run).await?;
                if !dry_run {
                    session
                        .execute(&insert, &[value.into(), group.into()])
                        .await?;
                    created = true;
                }
            }
            if dry_run {
                continue;
            }
            for owner in entry.owners {
                session
                    .execute(&grant, &[value.into(), owner.as_str().into()])
                    .await?;
            }
            for id in entry.routes {
                session
                    .execute(&attach, &[id.as_str().into(), value.into()])
                    .await?;
            }
        }
        if created {
            session
                .execute(
                    "INSERT INTO ingress_port_policy(id,pool_required) SELECT 1,1
                WHERE NOT EXISTS(SELECT 1 FROM ingress_port_policy WHERE id=1)",
                    &[],
                )
                .await?;
        }
        Ok(())
    }
}

fn overlap(names: &HashSet<String>, other: &HashSet<String>) -> bool {
    !other.is_empty()
        && names.iter().any(|host| {
            public_host_candidates(host)
                .iter()
                .any(|candidate| other.contains(candidate))
        })
}

struct Groups {
    names: HashSet<String>,
    accounts: HashMap<String, String>,
}

impl Groups {
    async fn load(session: &mut MaintenanceSession<'_>) -> Result<Self> {
        let mut names = HashSet::new();
        let mut accounts = HashMap::new();
        let select = "SELECT id,name,scope,assignee,enabled FROM ingress_port_groups ORDER BY id";
        for row in session.fetch_all(select, &[]).await? {
            names.insert(row.required_text(1)?);
            if row.required_text(2)? == "account" && row.required_number(4)? == 1 {
                accounts
                    .entry(row.required_text(3)?)
                    .or_insert(row.required_text(0)?);
            }
        }
        Ok(Self { names, accounts })
    }

    async fn account(
        &mut self,
        session: &mut MaintenanceSession<'_>,
        backend: Backend,
        owner: &str,
        dry_run: bool,
    ) -> Result<&str> {
        if !self.accounts.contains_key(owner) {
            ensure!(
                self.names.len() < 256,
                "旧版入口需要账号端口组，现有端口组已达到 256 个上限"
            );
            let id = Uuid::new_v4().to_string();
            let mut name = format!("原公网入口 {owner}");
            if self.names.contains(&name) {
                name = format!("原公网入口 {id}");
            }
            if !dry_run {
                let insert = sql(
                    backend,
                    "INSERT INTO ingress_port_groups(id,name,enabled,scope,assignee)
                    VALUES(?,?,1,'account',?)",
                );
                session
                    .execute(
                        &insert,
                        &[id.as_str().into(), name.as_str().into(), owner.into()],
                    )
                    .await?;
            }
            self.names.insert(name);
            self.accounts.insert(owner.to_owned(), id);
        }
        Ok(&self.accounts[owner])
    }
}
