//! 分段传输时限制并发和内存，失败后清理分段及本地文件。

use super::{REQUEST_TIMEOUT, request, storage_error};
use anyhow::{Context, Result, anyhow, ensure};
use axum::body::Bytes;
use futures_util::{
    StreamExt, TryStreamExt,
    stream::{FuturesUnordered, try_unfold},
};
use object_store::{
    GetOptions, GetResult, MultipartUpload, ObjectStore, ObjectStoreExt, aws::AmazonS3,
    path::Path as Key,
};
use std::{path::Path, time::Duration};
use tokio::{
    fs,
    io::{AsyncReadExt, AsyncWriteExt},
};

const MIB: u64 = 1024 * 1024;
const MIN_PART_SIZE: u64 = 8 * MIB;
const MAX_PART_SIZE: u64 = 64 * MIB;
const MAX_PARTS: u64 = 10_000;
const PART_CONCURRENCY: usize = 2;
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(600);

/// 上传本地归档，失败时取消未提交的分段上传
pub(super) async fn put(client: &AmazonS3, key: &Key, source: &Path) -> Result<()> {
    ensure!(
        fs::symlink_metadata(source).await?.is_file(),
        "S3 上传源须为普通备份文件"
    );
    let mut file = fs::File::open(source).await.context("打开待上传备份文件")?;
    let size = file.metadata().await?.len();
    ensure!(size > 0, "备份文件内容为空");
    if size <= MIN_PART_SIZE {
        let mut payload = vec![0; size as usize];
        file.read_exact(&mut payload)
            .await
            .context("读取待上传备份文件")?;
        ensure_end(&mut file).await?;
        request("上传", UPLOAD_TIMEOUT, client.put(key, payload.into())).await?;
        return Ok(());
    }

    let part_size = size.div_ceil(MAX_PARTS).max(MIN_PART_SIZE);
    ensure!(part_size <= MAX_PART_SIZE, "备份文件超过 S3 上传大小限制");
    let upload = request("初始化分段上传", REQUEST_TIMEOUT, client.put_multipart(key)).await?;
    let mut upload = Upload(Some(upload));
    let result = upload_parts(upload.writer(), file, size, part_size).await;
    match result {
        Ok(()) => {
            upload.0.take();
            Ok(())
        }
        Err(error) => {
            upload.abort().await;
            Err(error)
        }
    }
}

async fn upload_parts(
    upload: &mut dyn MultipartUpload,
    mut file: fs::File,
    mut size: u64,
    part_size: u64,
) -> Result<()> {
    let mut parts = FuturesUnordered::new();
    while size > 0 {
        if parts.len() >= PART_CONCURRENCY
            && let Some(result) = parts.next().await
        {
            result?;
        }
        let count = size.min(part_size);
        let mut data = vec![0; count as usize];
        file.read_exact(&mut data)
            .await
            .context("读取待上传备份分段")?;
        parts.push(request(
            "分段上传",
            UPLOAD_TIMEOUT,
            upload.put_part(data.into()),
        ));
        size -= count;
    }
    ensure_end(&mut file).await?;
    while let Some(result) = parts.next().await {
        result?;
    }
    request("完成分段上传", REQUEST_TIMEOUT, upload.complete()).await?;
    Ok(())
}

async fn ensure_end(file: &mut fs::File) -> Result<()> {
    let mut remaining = [0; 1];
    ensure!(
        file.read(&mut remaining).await? == 0,
        "上传期间备份文件大小发生变化"
    );
    Ok(())
}

struct Upload(Option<Box<dyn MultipartUpload>>);

impl Upload {
    fn writer(&mut self) -> &mut dyn MultipartUpload {
        self.0.as_deref_mut().expect("备份上传任务持有分段上传句柄")
    }

    async fn abort(&mut self) {
        if let Some(upload) = self.0.as_mut() {
            let _ = request("取消分段上传", REQUEST_TIMEOUT, upload.abort()).await;
        }
        self.0.take();
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        if let Some(mut upload) = self.0.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(async move {
                let _ = request("取消分段上传", REQUEST_TIMEOUT, upload.abort()).await;
            });
        }
    }
}

/// 检查远端大小后写入私有目标，失败时清理暂存文件
pub(super) async fn get(
    client: &AmazonS3,
    key: &Key,
    destination: &Path,
    expected_size: u64,
) -> Result<()> {
    write_download(destination, download(client, key, expected_size).await?).await
}

/// 读取明确版本或固定 ETag 的冷恢复对象，限制压缩体积和总下载时间。
pub(super) async fn get_cold(
    client: &AmazonS3,
    key: &Key,
    destination: &Path,
    expected_size: Option<u64>,
    version: Option<&str>,
) -> Result<u64> {
    let version = version.map(str::to_owned);
    let metadata = request(
        "查询归档",
        REQUEST_TIMEOUT,
        client.get_opts(
            key,
            GetOptions {
                version: version.clone(),
                head: true,
                ..Default::default()
            },
        ),
    )
    .await?
    .meta;
    ensure!(
        (1..=MAX_PART_SIZE * MAX_PARTS).contains(&metadata.size),
        "S3 冷恢复对象大小超出限制"
    );
    ensure!(
        expected_size.is_none_or(|expected| expected == metadata.size),
        "S3 对象大小与指定归档不符"
    );
    let version = version.or_else(|| metadata.version.clone());
    ensure!(
        version.is_some() || metadata.e_tag.is_some(),
        "S3 归档缺少可校验的版本和 ETag"
    );
    let result = request(
        "下载归档",
        REQUEST_TIMEOUT,
        client.get_opts(
            key,
            GetOptions {
                version: version.clone(),
                if_match: metadata.e_tag.clone(),
                ..Default::default()
            },
        ),
    )
    .await?;
    ensure!(
        version.is_none_or(|wanted| result.meta.version.as_ref() == Some(&wanted))
            && metadata
                .e_tag
                .is_none_or(|wanted| result.meta.e_tag.as_ref() == Some(&wanted)),
        "S3 对象在下载前发生变化"
    );
    tokio::time::timeout(
        Duration::from_secs(3600),
        write_download(destination, bounded_download(result, metadata.size)?),
    )
    .await
    .context("冷恢复归档下载超过总时限")??;
    Ok(metadata.size)
}

async fn write_download(
    destination: &Path,
    stream: impl StreamExt<Item = Result<Bytes>>,
) -> Result<()> {
    let mut stream = std::pin::pin!(stream);
    let mut file = fs::OpenOptions::new();
    file.write(true).create_new(true);
    #[cfg(unix)]
    file.mode(0o600);
    let file = file.open(destination).await.context("创建备份下载文件")?;
    // 下载取消时先关闭文件句柄，再由守卫移除未完成文件。
    let mut cleanup = DownloadCleanup(Some(destination));
    let mut file = file;
    while let Some(chunk) = stream.try_next().await? {
        file.write_all(&chunk).await.context("写入备份下载文件")?;
    }
    file.sync_all().await.context("同步备份下载文件")?;
    cleanup.0.take();
    Ok(())
}

/// 读取远端归档并返回受大小约束的下载流
pub(super) async fn download(
    client: &AmazonS3,
    key: &Key,
    expected_size: u64,
) -> Result<impl StreamExt<Item = Result<Bytes>> + Send + use<>> {
    let result = request("下载", REQUEST_TIMEOUT, client.get(key)).await?;
    bounded_download(result, expected_size)
}

fn bounded_download(
    result: GetResult,
    expected_size: u64,
) -> Result<impl StreamExt<Item = Result<Bytes>> + Send + use<>> {
    ensure!(
        result.meta.size == expected_size,
        "S3 对象大小与备份记录不符"
    );
    Ok(try_unfold(
        (result.into_stream(), expected_size),
        |(mut stream, remaining)| async move {
            let chunk = tokio::time::timeout(REQUEST_TIMEOUT, stream.next())
                .await
                .map_err(|_| anyhow!("S3 下载超时"))?;
            let Some(chunk) = chunk else {
                ensure!(remaining == 0, "S3 下载的备份文件不完整");
                return Ok(None);
            };
            let chunk = chunk.map_err(|error| storage_error("下载", error))?;
            let remaining = remaining
                .checked_sub(chunk.len() as u64)
                .ok_or_else(|| anyhow!("S3 下载超过记录大小"))?;
            Ok(Some((chunk, (stream, remaining))))
        },
    ))
}

struct DownloadCleanup<'a>(Option<&'a Path>);

impl Drop for DownloadCleanup<'_> {
    fn drop(&mut self) {
        if let Some(path) = self.0 {
            let _ = std::fs::remove_file(path);
        }
    }
}
