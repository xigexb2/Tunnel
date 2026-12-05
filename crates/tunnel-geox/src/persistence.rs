//! 将配置和两代完整数据存入同一运行时数据库命名空间。

use crate::{
    Settings,
    data::{Data, GenerationData},
    settings::FILES,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{future::Future, pin::Pin};
use uuid::Uuid;

const SETTINGS: &str = "settings";
const ACTIVE: &str = "active";
const PREVIOUS: &str = "previous";
// 逐块绑定 SQL 参数，单次报文与分配大小均与全文件大小无关。
const CHUNK_SIZE: usize = 256 * 1024;

/// 由数据库实现提供的异步操作。
pub type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// 惰性产生一次事务中的写入和删除，空值表示删除对应键。
pub type StoreChanges<'a> = Box<dyn Iterator<Item = Result<(String, Option<Vec<u8>>)>> + Send + 'a>;

/// GeoX 专用数据库命名空间，事务必须完整提交或回滚。
pub trait Store: Send + Sync {
    /// 读取单个持久值，记录缺失返回空值。
    fn get<'a>(&'a self, key: &'a str) -> StoreFuture<'a, Option<Vec<u8>>>;

    /// 在同一事务中依次消费变更，失败时保留调用前的数据库状态。
    fn apply<'a>(&'a self, changes: StoreChanges<'a>) -> StoreFuture<'a, ()>;
}

#[derive(Deserialize, Serialize)]
struct FileMeta {
    length: usize,
    digest: [u8; 32],
}

#[derive(Deserialize, Serialize)]
pub(crate) struct Generation {
    id: Uuid,
    updated: u64,
    files: [FileMeta; FILES.len()],
}

impl Generation {
    pub(crate) fn new(data: &GenerationData, updated: u64) -> Self {
        Self {
            id: Uuid::new_v4(),
            updated,
            files: data.files().map(|bytes| FileMeta {
                length: bytes.len(),
                digest: Sha256::digest(bytes).into(),
            }),
        }
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            self.files
                .iter()
                .zip(FILES)
                .all(|(meta, (_, limit))| (1..=limit).contains(&meta.length)),
            "GeoX 批次声明的文件大小无效"
        );
        Ok(())
    }

    fn keys(&self) -> impl Iterator<Item = String> + '_ {
        self.files
            .iter()
            .enumerate()
            .flat_map(move |(index, meta)| {
                (0..meta.length.div_ceil(CHUNK_SIZE))
                    .map(move |part| chunk_key(self.id, index, part))
            })
    }
}

#[derive(Default)]
pub(crate) struct Inventory {
    active: Option<Generation>,
    previous: Option<Generation>,
    pub(crate) using_previous: bool,
}

/// 加载当前有效批次，活动数据损坏时依次检查保留的上一批次。
pub(crate) async fn open(store: &dyn Store) -> Result<(Settings, Inventory, Option<(Data, u64)>)> {
    let settings = store
        .get(SETTINGS)
        .await?
        .map(|bytes| serde_json::from_slice::<Settings>(&bytes).context("读取 GeoX 设置"))
        .transpose()?
        .unwrap_or_default();
    settings.validate().context("校验 GeoX 设置")?;
    let mut inventory = Inventory {
        active: read_manifest(store, ACTIVE).await?,
        previous: read_manifest(store, PREVIOUS).await?,
        using_previous: false,
    };
    if let Some(active) = &inventory.active
        && let Some(data) = load_generation(store, active).await?
    {
        let updated = active.updated;
        return Ok((settings, inventory, Some((data, updated))));
    }
    if let Some(previous) = &inventory.previous
        && let Some(data) = load_generation(store, previous).await?
    {
        let updated = previous.updated;
        inventory.using_previous = true;
        return Ok((settings, inventory, Some((data, updated))));
    }
    Ok((settings, inventory, None))
}

/// 仅在设置信息验证通过后提交数据库变更。
pub(crate) async fn save_settings(store: &dyn Store, settings: &Settings) -> Result<()> {
    let json = serde_json::to_vec(settings)?;
    store
        .apply(Box::new(std::iter::once(Ok((SETTINGS.into(), Some(json))))))
        .await
}

impl Inventory {
    /// 同时写入数据块、发布索引并清理被替换的旧代次。
    pub(crate) async fn install(
        &mut self,
        store: &dyn Store,
        next: Generation,
        data: &GenerationData,
        ready: bool,
    ) -> Result<()> {
        let (retained, obsolete) = if self.using_previous {
            (&self.previous, &self.active)
        } else {
            (&self.active, &self.previous)
        };
        let previous = retained.as_ref().filter(|_| ready);
        let manifest = serde_json::to_vec(&next)?;
        let previous_manifest = previous.map(serde_json::to_vec).transpose()?;
        let writes = data
            .files()
            .into_iter()
            .enumerate()
            .flat_map(|(index, bytes)| {
                bytes
                    .chunks(CHUNK_SIZE)
                    .enumerate()
                    .map(move |(part, chunk)| {
                        Ok((chunk_key(next.id, index, part), Some(chunk.to_vec())))
                    })
            });
        let removes = obsolete
            .iter()
            .chain(retained.iter().filter(|_| !ready))
            .filter(|old| previous.is_none_or(|keep| keep.id != old.id))
            .flat_map(Generation::keys)
            .map(|key| Ok((key, None)));
        let pointers = [
            Ok((ACTIVE.into(), Some(manifest))),
            Ok((PREVIOUS.into(), previous_manifest)),
        ];
        store
            .apply(Box::new(writes.chain(removes).chain(pointers)))
            .await?;
        let previous = if !ready {
            None
        } else if self.using_previous {
            self.previous.take()
        } else {
            self.active.take()
        };
        self.active = Some(next);
        self.previous = previous;
        self.using_previous = false;
        Ok(())
    }
}

async fn read_manifest(store: &dyn Store, key: &str) -> Result<Option<Generation>> {
    let Some(bytes) = store.get(key).await? else {
        return Ok(None);
    };
    let parsed = (|| -> Result<Generation> {
        let manifest = serde_json::from_slice::<Generation>(&bytes)?;
        manifest.validate()?;
        Ok(manifest)
    })();
    match parsed {
        Ok(manifest) => Ok(Some(manifest)),
        Err(error) => {
            tracing::warn!(key, %error, "GeoX 数据批次索引无效");
            Ok(None)
        }
    }
}

async fn load_generation(store: &dyn Store, generation: &Generation) -> Result<Option<Data>> {
    let mut files = std::array::from_fn(|_| Vec::new());
    for (index, (file, meta)) in files.iter_mut().zip(&generation.files).enumerate() {
        file.try_reserve_exact(meta.length)?;
        for part in 0..meta.length.div_ceil(CHUNK_SIZE) {
            let key = chunk_key(generation.id, index, part);
            let expected = CHUNK_SIZE.min(meta.length - file.len());
            let Some(chunk) = store
                .get(&key)
                .await?
                .filter(|bytes| bytes.len() == expected)
            else {
                tracing::warn!(%key, "GeoX 批次缺少有效的数据块");
                return Ok(None);
            };
            file.extend_from_slice(&chunk);
        }
    }
    let digests = generation.files.each_ref().map(|meta| meta.digest);
    match tokio::task::spawn_blocking(move || {
        for (file, digest) in files.iter().zip(digests) {
            ensure!(
                <[u8; 32]>::from(Sha256::digest(file)) == digest,
                "GeoX 数据文件摘要无效"
            );
        }
        Ok::<_, anyhow::Error>(GenerationData::decode(files)?.data)
    })
    .await?
    {
        Ok(data) => Ok(Some(data)),
        Err(error) => {
            tracing::warn!(generation = %generation.id, %error, "GeoX 数据批次无法加载");
            Ok(None)
        }
    }
}

fn chunk_key(id: Uuid, file: usize, part: usize) -> String {
    format!("generation/{id}/{file}/{part}")
}
