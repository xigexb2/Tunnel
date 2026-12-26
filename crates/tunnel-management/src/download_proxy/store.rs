//! 管理持久化代理快照，密码加密保存，写入串行提交

use super::model::{Document, Input, MAX_PROXIES, Report, Row, now};
use anyhow::{Context, Result, ensure};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock, Semaphore};
use tunnel_session::State;
use tunnel_storage::DeviceKeyCipher;
use uuid::Uuid;
use zeroize::Zeroizing;

const DOCUMENT_BYTES: usize = 1024 * 1024;
const NAMESPACE: &str = "download_proxies";
const SETTINGS: &str = "settings";

#[derive(Clone)]
pub struct DownloadProxies(Arc<Inner>);

/// 供服务端业务客户端使用的脱敏代理连接参数。密码只在调用方构造 HTTP 客户端期间存活。
pub struct AcmeProxy {
    pub protocol: &'static str,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
}

struct Inner {
    state: Arc<State>,
    key: Arc<DeviceKeyCipher>,
    document: RwLock<Document>,
    writes: Mutex<()>,
    references: Arc<Mutex<()>>,
    tests: Semaphore,
}

pub(super) struct Endpoint {
    pub(super) row: Row,
    pub(super) password: Option<Zeroizing<String>>,
}

impl DownloadProxies {
    /// 从数据库恢复代理快照，部署密钥在独立加密用途下处理代理密码。
    pub async fn open(state: &Arc<State>, key: Arc<DeviceKeyCipher>) -> Result<Self> {
        let mut document = match state.db.runtime_value(NAMESPACE, SETTINGS).await? {
            Some(bytes) => {
                ensure!(bytes.len() <= DOCUMENT_BYTES, "代理配置超过大小限制");
                serde_json::from_slice::<Document>(&bytes).context("解析系统代理配置失败")?
            }
            None => Document::default(),
        };
        for row in &mut document.rows {
            row.config.validate()?;
        }
        validate_document(&document)?;
        Ok(Self(Arc::new(Inner {
            state: state.clone(),
            key,
            document: RwLock::new(document),
            writes: Mutex::new(()),
            references: Arc::new(Mutex::new(())),
            tests: Semaphore::new(4),
        })))
    }

    pub(super) async fn snapshot(&self) -> Document {
        self.0.document.read().await.clone()
    }

    /// 与 GeoX 设置变更共用锁，保护引用校验与代理删除的先后关系
    pub(crate) fn reference_lock(&self) -> Arc<Mutex<()>> {
        self.0.references.clone()
    }

    pub(crate) async fn contains(&self, id: Uuid) -> bool {
        self.0
            .document
            .read()
            .await
            .rows
            .iter()
            .any(|row| row.id == id)
    }

    /// 读取一个启用中的系统代理，供同进程 Rust 网络客户端建立连接。
    pub async fn acme_proxy(&self, id: Uuid) -> Result<AcmeProxy> {
        let endpoint = self.endpoint(id).await?;
        Ok(AcmeProxy {
            protocol: endpoint.row.config.protocol.label(),
            host: endpoint.row.config.host,
            port: endpoint.row.config.port,
            username: endpoint.row.config.username,
            password: endpoint.password,
        })
    }

    pub(super) fn tests(&self) -> &Semaphore {
        &self.0.tests
    }

    pub(super) async fn change<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&Self, &mut Document) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let store = self.clone();
        // HTTP 请求取消后，已受理的配置写入仍完成数据库提交与内存发布。
        tokio::spawn(async move {
            let _guard = store.0.writes.lock().await;
            let mut next = store.snapshot().await;
            let result = operation(&store, &mut next)?;
            validate_document(&next)?;
            let (next, bytes) = tokio::task::spawn_blocking(move || {
                let bytes = serde_json::to_vec(&next)?;
                ensure!(bytes.len() <= DOCUMENT_BYTES, "代理配置超过大小限制");
                Ok::<_, anyhow::Error>((next, bytes))
            })
            .await
            .context("保存系统代理配置任务失败")??;
            store
                .0
                .state
                .db
                .set_runtime_value(NAMESPACE, SETTINGS, &bytes)
                .await
                .context("提交系统代理配置")?;
            *store.0.document.write().await = next;
            Ok(result)
        })
        .await
        .context("更新系统代理配置任务失败")?
    }

    pub(super) fn candidate(&self, id: Uuid, mut input: Input, old: Option<&Row>) -> Result<Row> {
        input.config.validate()?;
        let sealed_password = match input.password {
            Some(Some(password)) => Some(self.seal(id, &password)?),
            Some(None) => None,
            None => old.and_then(|row| row.sealed_password.clone()),
        };
        ensure!(
            sealed_password.is_none() || input.config.username.is_some(),
            "设置密码时须填写代理用户名"
        );
        let now = now();
        let report = old
            .filter(|row| row.config == input.config && row.sealed_password == sealed_password)
            .and_then(|row| row.report.clone());
        Ok(Row {
            id,
            config: input.config,
            sealed_password,
            created_at: old.map_or(now, |row| row.created_at),
            updated_at: now,
            report,
        })
    }

    pub(super) async fn endpoint(&self, id: Uuid) -> Result<Endpoint> {
        let rows = self.0.document.read().await;
        let row = rows
            .rows
            .iter()
            .find(|row| row.id == id)
            .context("代理不存在")?;
        ensure!(row.config.active(now()), "代理已禁用或到期");
        self.decrypt(row)
    }

    pub(super) async fn chain(&self, id: Uuid) -> Result<Vec<Row>> {
        let document = self.0.document.read().await;
        let by_id = document
            .rows
            .iter()
            .map(|row| (row.id, row))
            .collect::<HashMap<_, _>>();
        let mut cursor = Some(id);
        let mut seen = HashSet::new();
        let mut endpoints = Vec::new();
        let timestamp = now();
        while let Some(id) = cursor {
            ensure!(seen.insert(id), "备用代理存在循环");
            let row = by_id.get(&id).context("所选代理或备用代理已删除")?;
            cursor = row.config.fallback_id;
            if row.config.active(timestamp) {
                endpoints.push((*row).clone());
            }
        }
        ensure!(!endpoints.is_empty(), "所选代理和备用代理均已禁用或到期");
        Ok(endpoints)
    }

    /// 查询期间若配置已变更，拒绝将旧连接结果记入新配置
    pub(super) async fn save_report(&self, checked: Row, report: Report) -> Result<Row> {
        self.change(move |_, document| {
            let row = document
                .rows
                .iter_mut()
                .find(|row| row.id == checked.id)
                .context("代理不存在")?;
            ensure!(
                row.config == checked.config && row.sealed_password == checked.sealed_password,
                "代理配置已修改，请重试"
            );
            if row
                .report
                .as_ref()
                .is_none_or(|old| old.tested_at <= report.tested_at)
            {
                row.report = Some(report);
            }
            Ok(row.clone())
        })
        .await
    }

    fn seal(&self, id: Uuid, password: &str) -> Result<String> {
        ensure!(
            (1..=255).contains(&password.len()) && !password.chars().any(char::is_control),
            "代理密码格式无效"
        );
        self.0.key.seal_download_proxy_password(id, password)
    }

    pub(super) fn decrypt(&self, row: &Row) -> Result<Endpoint> {
        let password = row
            .sealed_password
            .as_deref()
            .map(|sealed| self.open_password(row.id, sealed))
            .transpose()?;
        Ok(Endpoint {
            row: row.clone(),
            password,
        })
    }

    fn open_password(&self, id: Uuid, sealed: &str) -> Result<Zeroizing<String>> {
        self.0.key.open_download_proxy_password(id, sealed)
    }
}

fn validate_document(document: &Document) -> Result<()> {
    ensure!(document.rows.len() <= MAX_PROXIES, "代理数量达到上限");
    let links = document
        .rows
        .iter()
        .map(|row| (row.id, row.config.fallback_id))
        .collect::<HashMap<_, _>>();
    ensure!(links.len() == document.rows.len(), "代理编号重复");
    let mut checked = HashSet::new();
    for id in links.keys().copied() {
        let mut trail = HashSet::new();
        let mut cursor = Some(id);
        while let Some(entry) = cursor {
            if checked.contains(&entry) {
                break;
            }
            ensure!(trail.insert(entry), "备用代理不能形成循环");
            cursor = *links.get(&entry).context("备用代理不存在")?;
        }
        checked.extend(trail);
    }
    Ok(())
}
