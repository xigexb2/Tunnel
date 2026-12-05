//! 管理持久化代理快照，密码加密保存，写入串行提交

use super::model::{Document, Input, MAX_PROXIES, Report, Row, now};
use anyhow::{Context, Result, anyhow, ensure};
use data_encoding::BASE64URL_NOPAD;
use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::{Mutex, RwLock, Semaphore};
use uuid::Uuid;
use zeroize::Zeroizing;

const DOCUMENT_BYTES: usize = 1024 * 1024;
const NONCE_BYTES: usize = 12;

#[derive(Clone)]
pub struct DownloadProxies(Arc<Inner>);

struct Inner {
    path: PathBuf,
    key: LessSafeKey,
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
    pub async fn open(data_directory: &Path) -> Result<Self> {
        let directory = data_directory.to_owned();
        tokio::task::spawn_blocking(move || Self::load(&directory))
            .await
            .context("读取系统代理配置任务失败")?
    }

    fn load(directory: &Path) -> Result<Self> {
        let directory = directory.join("download-proxies");
        let builder = fs::DirBuilder::new();
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = builder;
            builder.mode(0o700);
            builder
        };
        match builder.create(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                ensure!(
                    directory.symlink_metadata()?.is_dir(),
                    "系统代理存储目录无效"
                );
            }
            Err(error) => return Err(error).context("创建系统代理存储目录失败"),
        }
        let path = directory.join("settings.json");
        let mut document = match read_file(&path, DOCUMENT_BYTES)? {
            Some(bytes) => {
                serde_json::from_slice::<Document>(&bytes).context("解析系统代理配置失败")?
            }
            None => Document::default(),
        };
        for row in &mut document.rows {
            row.config.validate()?;
        }
        validate_document(&document)?;
        let secret = load_key(&directory.join("credentials.key"), path.is_file())?;
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &secret).map_err(|_| anyhow!("系统代理加密密钥无效"))?,
        );
        Ok(Self(Arc::new(Inner {
            path,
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

    pub(super) fn tests(&self) -> &Semaphore {
        &self.0.tests
    }

    pub(super) async fn change<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&Self, &mut Document) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let store = self.clone();
        // HTTP 请求取消后，已受理的配置写入仍完成落盘与发布。
        tokio::spawn(async move {
            let _guard = store.0.writes.lock().await;
            let mut next = store.snapshot().await;
            let result = operation(&store, &mut next)?;
            validate_document(&next)?;
            let location = store.0.path.clone();
            let document = tokio::task::spawn_blocking(move || {
                let mut bytes = serde_json::to_vec(&next)?;
                bytes.push(b'\n');
                ensure!(bytes.len() <= DOCUMENT_BYTES, "代理配置文件超过大小限制");
                replace_file(&location, &bytes)?;
                Ok::<_, anyhow::Error>(next)
            })
            .await
            .context("保存系统代理配置任务失败")??;
            *store.0.document.write().await = document;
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
        let mut nonce = [0; NONCE_BYTES];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| anyhow!("生成加密随机数失败"))?;
        let mut ciphertext = Zeroizing::new(password.as_bytes().to_vec());
        self.0
            .key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(id.as_bytes()),
                &mut *ciphertext,
            )
            .map_err(|_| anyhow!("加密代理密码失败"))?;
        let mut envelope = nonce.to_vec();
        envelope.extend_from_slice(&ciphertext);
        Ok(BASE64URL_NOPAD.encode(&envelope))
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
        ensure!(sealed.len() <= 400, "代理密码密文长度无效");
        let mut envelope = Zeroizing::new(BASE64URL_NOPAD.decode(sealed.as_bytes())?);
        ensure!(
            envelope.len() >= NONCE_BYTES + AES_256_GCM.tag_len(),
            "代理密码密文格式无效"
        );
        let (nonce, ciphertext) = envelope.split_at_mut(NONCE_BYTES);
        let nonce =
            Nonce::try_assume_unique_for_key(nonce).map_err(|_| anyhow!("代理密码密文格式无效"))?;
        let password = self
            .0
            .key
            .open_in_place(nonce, Aad::from(id.as_bytes()), ciphertext)
            .map_err(|_| anyhow!("解密代理密码失败"))?;
        Ok(Zeroizing::new(std::str::from_utf8(password)?.to_owned()))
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

fn read_file(path: &Path, maximum: usize) -> Result<Option<Zeroizing<Vec<u8>>>> {
    let metadata = match path.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    ensure!(metadata.is_file(), "代理数据须保存在普通文件");
    let mut bytes = Zeroizing::new(Vec::new());
    File::open(path)?
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= maximum, "代理数据文件超过大小限制");
    Ok(Some(bytes))
}

fn load_key(path: &Path, existing: bool) -> Result<Zeroizing<Vec<u8>>> {
    if let Some(bytes) = read_file(path, 32)? {
        ensure!(bytes.len() == 32, "代理密码加密密钥格式无效");
        return Ok(bytes);
    }
    ensure!(!existing, "已有代理配置，但缺少加密密钥");
    let mut secret = Zeroizing::new(vec![0; 32]);
    SystemRandom::new()
        .fill(&mut secret)
        .map_err(|_| anyhow!("生成代理密码密钥失败"))?;
    replace_file(path, &secret)?;
    Ok(secret)
}

fn replace_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let temporary = path.with_extension(format!("{}.tmp", Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result.context("保存系统代理文件失败")?;
    #[cfg(unix)]
    if let Some(parent) = path.parent()
        && let Err(error) = File::open(parent).and_then(|directory| directory.sync_all())
    {
        tracing::warn!(%error, "同步系统代理配置目录失败");
    }
    Ok(())
}
