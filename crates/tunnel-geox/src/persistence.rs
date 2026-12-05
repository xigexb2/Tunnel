//! 先验证四个文件，再用一个小型清单发布完整代次。

use crate::{Settings, data::Data, settings::FILES};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;

const SETTINGS: &str = "settings.json";
const MANIFEST: &str = "current.json";
const MAX_JSON: usize = 16 * 1024;

#[derive(Deserialize, Serialize)]
struct Manifest {
    active: Uuid,
    updated: u64,
}

/// 读取当前卷的设置和已发布数据批次，未安装数据时返回空批次
pub(crate) fn open(dir: &Path) -> Result<(Settings, Option<Data>, Option<u64>)> {
    fs::create_dir_all(dir)?;
    let settings = json::<Settings>(&dir.join(SETTINGS))?.unwrap_or_default();
    settings.validate().context("读取 GeoX 设置")?;
    let Some(manifest) = json::<Manifest>(&dir.join(MANIFEST))? else {
        return Ok((settings, None, None));
    };
    match Data::load(&dir.join(manifest.active.to_string())) {
        Ok(data) => Ok((settings, Some(data), Some(manifest.updated))),
        Err(error) => {
            tracing::warn!(%error, "已保存的 GeoX 数据暂不可用");
            Ok((settings, None, None))
        }
    }
}

/// 原子持久化通过校验的设置文件
pub(crate) fn save_settings(dir: &Path, settings: &Settings) -> Result<()> {
    write_json(&dir.join(SETTINGS), settings)
}

/// 独立更新暂存目录，未发布即销毁时清理其中的文件
pub(crate) struct Stage {
    id: Uuid,
    path: PathBuf,
    installed: bool,
}

impl Stage {
    /// 分配更新专用的私有暂存目录
    pub(crate) fn new(dir: &Path) -> Result<Self> {
        let id = Uuid::new_v4();
        let path = dir.join(id.to_string());
        fs::create_dir(&path)?;
        Ok(Self {
            id,
            path,
            installed: false,
        })
    }

    /// 返回下载器可写入的新批次路径
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// 将已校验的批次搬入数据目录并发布其索引
    pub(crate) fn install(mut self, dir: &Path, updated: u64) -> Result<()> {
        let manifest = dir.join(MANIFEST);
        let previous = json::<Manifest>(&manifest)?;
        #[cfg(unix)]
        File::open(&self.path)?.sync_all()?;
        write_json(
            &manifest,
            &Manifest {
                active: self.id,
                updated,
            },
        )?;
        self.installed = true;
        if let Some(previous) = previous {
            remove_generation(&dir.join(previous.active.to_string()));
        }
        Ok(())
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        if !self.installed {
            remove_generation(&self.path);
        }
    }
}

fn remove_generation(dir: &Path) {
    for (name, _) in FILES {
        let _ = fs::remove_file(dir.join(name));
    }
    let _ = fs::remove_dir(dir);
}

/// 按指定字节上限读取规则文件，拒绝过大的输入
pub(crate) fn read_limited(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    let file = File::open(path)?;
    ensure!(file.metadata()?.is_file(), "GeoX 数据须为普通文件");
    file.take(limit as u64 + 1).read_to_end(&mut output)?;
    ensure!(output.len() <= limit, "GeoX 数据超过大小上限");
    Ok(output)
}

fn json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match read_limited(path, MAX_JSON) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.kind() == ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let temp = path.with_extension(format!("{}.tmp", Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temp)?;
        serde_json::to_writer(&mut file, value)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result?;
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        let _ = File::open(parent).and_then(|file| file.sync_all());
    }
    Ok(())
}
