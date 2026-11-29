//! 网关私钥只在本机生成，由带进程锁的身份目录持久化

use super::Published;
use anyhow::{Context, Result};
use std::{
    fs::{self, File, OpenOptions},
    io::ErrorKind,
    path::Path,
    sync::Arc,
};
use tunnel_gateway::Tls;
use tunnel_pki::{self as pki, Identity, Issuer};

const ACTIVE_FILE: &str = "gateway-identity.json";
const STAGING_FILE: &str = "gateway-identity.pending";

pub(super) struct Candidate {
    pub published: Published,
    pub tls: Tls,
}

pub(super) fn load(
    dir: &Path,
    root: &str,
    host: &str,
    issuer: &Issuer,
    enrollment_client_ca: Option<&str>,
) -> Result<(File, Candidate)> {
    fs::create_dir_all(dir).context("创建网关身份目录")?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("gateway-runtime.lock"))
        .context("创建网关证书运行锁")?;
    lock.try_lock()
        .context("网关身份目录已由另一实例使用，或文件系统不支持运行锁")?;
    discard_staging(dir)?;
    let candidate = match fs::read(dir.join(ACTIVE_FILE)) {
        Ok(bytes) => {
            let saved: StoredIdentity =
                serde_json::from_slice(&bytes).context("读取已保存的网关身份")?;
            let chain = pki::certificates(&saved.identity.chain)?;
            let saved_issuer = chain.get(1).context("落盘网关身份缺少签发证书")?;
            if saved.host == host && pki::fingerprint(saved_issuer.as_ref()) == issuer.fingerprint()
            {
                Candidate::new(root, host, saved.identity, true, enrollment_client_ca)?
            } else {
                // 切换主机名或签发 CA 时，使用本次配置生成新的叶证书和私钥
                Candidate::new(
                    root,
                    host,
                    issuer.server(host)?,
                    false,
                    enrollment_client_ca,
                )?
                .install(dir)?
            }
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Candidate::new(
            root,
            host,
            issuer.server(host)?,
            false,
            enrollment_client_ca,
        )?
        .install(dir)?,
        Err(error) => return Err(error.into()),
    };
    Ok((lock, candidate))
}

impl Candidate {
    pub(super) fn new(
        root: &str,
        host: &str,
        identity: Identity,
        allow_expired: bool,
        enrollment_client_ca: Option<&str>,
    ) -> Result<Self> {
        let certificate = if allow_expired && identity.expires_at <= pki::now() {
            pki::verify_server_at(root, host, &identity, identity.expires_at.saturating_sub(1))?
        } else {
            pki::verify_server(root, host, &identity)?
        };
        let tls = Tls::new(root, &identity, enrollment_client_ca)?;
        Ok(Self {
            published: Published {
                identity: Arc::new(identity),
                certificate,
            },
            tls,
        })
    }

    pub(super) fn install(self, dir: &Path) -> Result<Self> {
        discard_staging(dir)?;
        let stage = dir.join(STAGING_FILE);
        let payload = serde_json::to_vec(&IdentityFile {
            host: &self.published.certificate.host,
            identity: self.published.identity.as_ref(),
        })?;
        pki::write_new(&stage, &payload)?;
        fs::rename(stage, dir.join(ACTIVE_FILE)).context("替换网关证书文件")?;
        #[cfg(unix)]
        if let Err(error) = File::open(dir).and_then(|file| file.sync_all()) {
            tracing::warn!(%error, "网关证书目录同步失败");
        }
        Ok(self)
    }
}

#[derive(serde::Deserialize)]
struct StoredIdentity {
    host: String,
    identity: Identity,
}

#[derive(serde::Serialize)]
struct IdentityFile<'a> {
    host: &'a str,
    identity: &'a Identity,
}

fn discard_staging(dir: &Path) -> Result<()> {
    match fs::remove_file(dir.join(STAGING_FILE)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}
